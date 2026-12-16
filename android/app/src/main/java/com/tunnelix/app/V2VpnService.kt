package com.tunnelix.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import com.tunnelix.core.RequestAction
import com.tunnelix.core.V2Server
import com.tunnelix.core.XrayConfig
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * v1.4: V2Ray (VLESS / VMess / Trojan / Shadowsocks / Hysteria2) sessions through the embedded Xray-core.
 * VPN mode: Android VpnService TUN fd handed to Xray's TUN inbound. Proxy mode: Xray mixed (SOCKS5 + HTTP) inbound.
 * Separate from [SstpVpnService]; both report through [VpnHub] (kind = "v2").
 */
class V2VpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.tunnelix.app.V2_CONNECT"
        const val ACTION_DISCONNECT = "com.tunnelix.app.V2_DISCONNECT"
        const val EXTRA_SERVER_ID = "server_id"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1
        private const val MAX_FAILOVER = 15

        fun connect(ctx: Context, serverId: String) {
            val i = Intent(ctx, V2VpnService::class.java).setAction(ACTION_CONNECT).putExtra(EXTRA_SERVER_ID, serverId)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }

        fun disconnect(ctx: Context) {
            try { ctx.startService(Intent(ctx, V2VpnService::class.java).setAction(ACTION_DISCONNECT)) }
            catch (e: Exception) { VpnHub.w("Disconnect request failed: ${e.message}") }
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var prefs: Prefs
    private class RunToken { @Volatile var stop = false }
    @Volatile private var token = RunToken()
    @Volatile private var worker: Thread? = null
    @Volatile private var controller: libv2ray.CoreController? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var current: V2Server? = null
    @Volatile private var proxyMode = false
    @Volatile private var switchGuard = false
    private var wakeLock: PowerManager.WakeLock? = null
    private var rxTotal = 0L; private var txTotal = 0L
    private var lastRx = 0L; private var lastTx = 0L; private var lastTick = 0L
    @Volatile private var lastTrafficAt = 0L
    private val lock = Object()

    override fun onCreate() {
        super.onCreate()
        prefs = Prefs(this)
        Store.init(this)
        V2Store.init(this)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            setWantConnected(false)
            if (worker == null) { stopForegroundCompat(); stopSelf(); return START_NOT_STICKY }
            stopAll()
            return START_NOT_STICKY
        }
        startForegroundCompat(buildNotification(if (worker != null) VpnHub.state.label else "Connecting…", null))
        val sticky = intent == null
        if (sticky && !wantConnected()) { stopForegroundCompat(); stopSelf(); return START_NOT_STICKY }
        val server = V2Store.get(intent?.getStringExtra(EXTRA_SERVER_ID)) ?: V2Store.selected()
        if (server == null) {
            VpnHub.e("No V2Ray server – add one on the V2Ray tab first")
            VpnHub.setStateV2(VpnState.DISCONNECTED)
            stopForegroundCompat(); stopSelf()
            return START_NOT_STICKY
        }
        val w = worker
        if (w != null && w.isAlive && !token.stop && current?.id == server.id) { updateNotification(); return START_STICKY }
        if (sticky) VpnHub.i("Restoring the V2Ray session after the system restarted the service")
        setWantConnected(true)
        startWorker(server)
        return START_STICKY
    }

    private fun sp() = getSharedPreferences("sstp_service", MODE_PRIVATE)
    private fun wantConnected() = sp().getBoolean("v2_want_connected", false)
    private fun setWantConnected(v: Boolean) { sp().edit().putBoolean("v2_want_connected", v).apply() }

    private fun startWorker(server: V2Server) {
        val old = worker
        token.stop = true
        val tk = RunToken(); token = tk
        // v1.5.3: switching while connected – a block interface replaces the old tunnel (no gap with the normal network)
        switchGuard = tun != null && !proxyMode && switchNeedsGuard(prefs) && armSwitchGuard()
        old?.interrupt()
        val t = Thread({
            try { old?.join(6000) } catch (_: InterruptedException) {}
            if (!tk.stop) runLoop(server, tk)
        }, "v2-worker")
        worker = t
        t.start()
    }

    // ------------------------------------------------------------------ main loop

    private fun runLoop(first: V2Server, tk: RunToken) {
        var guarded = switchGuard   // v1.5.3: a block interface covers the switch until this tunnel is up
        switchGuard = false
        // an SSTP session (other service) must be fully down first – both share VpnHub and the VPN slot
        if (VpnHub.kind == "sstp" && VpnHub.state != VpnState.DISCONNECTED) {
            if (!guarded && switchNeedsGuard(prefs)) guarded = armSwitchGuard()
            VpnHub.i("Stopping the SSTP session first…")
            SstpVpnService.disconnect(this)
            val until = System.currentTimeMillis() + 8000
            while (VpnHub.state != VpnState.DISCONNECTED && System.currentTimeMillis() < until && !tk.stop) try { Thread.sleep(150) } catch (_: InterruptedException) { return }
        }
        var server = first
        current = server
        proxyMode = prefs.proxyMode
        val ks = prefs.killSwitch
        val failover = prefs.v2Failover
        val tried = HashSet<String>()
        var attempt = 0; var failovers = 0
        var everConnected = false
        rxTotal = 0; txTotal = 0; lastRx = 0; lastTx = 0; lastTick = 0
        VpnHub.killSwitchActive = false
        VpnHub.clearRequests()
        acquireWakeLock()
        handler.post { handler.removeCallbacks(statsTick); handler.post(statsTick) }
        try {
            XrayCore.init(this)
            while (!tk.stop) {
                current = server
                tried += server.id
                VpnHub.setStateV2(if (attempt == 0 && failovers == 0) VpnState.CONNECTING else VpnState.RECONNECTING, server)
                updateNotification()
                VpnHub.i("V2Ray: connecting to ${server.name} (${server.protocolLabel} · ${server.transportLabel} · ${server.address})")
                // 1) pre-check: one real request through this server (also pins self-signed certificates)
                val delay = V2Tester.realDelay(this, prefs, server)
                if (tk.stop) break
                V2Store.setDelay(server.id, delay)
                if (delay <= 0) {
                    VpnHub.w("V2Ray: ${server.name} does not answer (real-delay test failed)")
                    VpnHub.lastError = "Server does not answer"
                    if (guarded) guarded = switchFailed(ks, tk)
                    val next = if (failover && failovers < MAX_FAILOVER) nextServer(tried) else null
                    if (next != null) { failovers++; VpnHub.i("Failover ($failovers/$MAX_FAILOVER): trying ${next.name}"); server = next; continue }
                    attempt++
                    if (!everConnected && !ks && attempt >= 3) { VpnHub.e("Giving up – the server does not work. Run a test and pick another one."); break }
                    if (!sleepBackoff(attempt, server, tk)) break
                    continue
                }
                VpnHub.i("V2Ray: real delay ${delay} ms – starting Xray")
                // 2) start Xray
                try { startXray(server) } catch (e: Exception) {
                    VpnHub.e("Xray failed to start: ${e.message}")
                    VpnHub.lastError = e.message
                    if (guarded) guarded = switchFailed(ks, tk)
                    stopXray(keepTun = (ks && (everConnected || guarded) && !proxyMode) || token !== tk)
                    attempt++
                    if (!everConnected && !(ks && guarded) && attempt >= 3) break
                    if (!sleepBackoff(attempt, server, tk)) break
                    continue
                }
                if (VpnHub.killSwitchActive) { VpnHub.killSwitchActive = false; VpnHub.i("Kill switch released – tunnel is back") }
                if (guarded) { guarded = false; VpnHub.i("Server switch done – traffic flows through the new tunnel") }
                everConnected = true; attempt = 0
                V2Store.select(server.id)
                VpnHub.setStateV2(VpnState.CONNECTED, server)
                updateNotification()
                // 3) watch the connection: a health check when no traffic arrived for a while
                lastTrafficAt = System.currentTimeMillis()
                var fails = 0
                while (!tk.stop) {
                    try { Thread.sleep(5000) } catch (_: InterruptedException) { break }
                    if (tk.stop) break
                    if (controller?.isRunning != true) { VpnHub.w("Xray stopped unexpectedly"); fails = 2 }
                    else if (System.currentTimeMillis() - lastTrafficAt > 40_000) {
                        val ms = try { controller?.measureDelay(prefs.v2TestUrlOrDefault()) ?: -1L } catch (_: Throwable) { -1L }
                        if (ms > 0) { fails = 0; lastTrafficAt = System.currentTimeMillis(); VpnHub.d("Health check OK ($ms ms)") }
                        else { fails++; VpnHub.w("Health check failed ($fails/2)") }
                    }
                    if (fails >= 2) break
                }
                if (tk.stop) break
                // 4) connection lost
                VpnHub.lastError = "Connection lost"
                val keep = ks && !proxyMode
                stopXray(keepTun = keep || token !== tk)
                if (ks && !VpnHub.killSwitchActive) {
                    VpnHub.killSwitchActive = true
                    VpnHub.w(if (proxyMode) "Kill switch ON: the local proxy stays closed until the tunnel is back or you tap Disconnect"
                        else "Kill switch ON: internet blocked until the VPN is back or you tap Disconnect")
                }
                if (!prefs.autoReconnect && !ks && !failover) break
                val next = if (failover && failovers < MAX_FAILOVER) nextServer(tried) else null
                if (next != null) { failovers++; VpnHub.i("Failover ($failovers/$MAX_FAILOVER): switching to ${next.name}"); server = next; continue }
                attempt++
                if (!sleepBackoff(attempt, server, tk)) break
            }
        } catch (e: Exception) {
            VpnHub.e("V2Ray session error: ${e.message}")
        } finally {
            stopXray(keepTun = token !== tk)   // a newer session (server switch) owns the interface now
            if (VpnHub.killSwitchActive) { VpnHub.killSwitchActive = false; VpnHub.i("Kill switch released – internet unblocked") }
            releaseWakeLock()
            if (worker === Thread.currentThread()) {
                worker = null
                setWantConnected(false)
                VpnHub.setStateV2(VpnState.DISCONNECTED)
                handler.post { handler.removeCallbacks(statsTick); stopForegroundCompat(); stopSelf() }
            }
        }
    }

    /** v1.5.3 – the server we switched to failed. Kill switch off: unblock + error; on: stay blocked. Returns the new guarded flag. */
    private fun switchFailed(ks: Boolean, tk: RunToken): Boolean {
        if (tk.stop) return true
        if (ks) {
            if (!VpnHub.killSwitchActive) {
                VpnHub.killSwitchActive = true
                VpnHub.w("Kill switch ON: the new server did not connect – internet stays blocked until a tunnel is up or you tap Disconnect")
            }
            return true
        }
        if (token === tk) closeTun()
        VpnHub.lastError = "Server switch failed – ${VpnHub.lastError ?: "no connection"}"
        VpnHub.e("Server switch failed – internet unblocked (the kill switch is off)")
        return false
    }

    private fun armSwitchGuard(): Boolean = try {
        swapTun(establishBlockTun(prefs, "${getString(R.string.app_name)} – switching server"))
        VpnHub.i("Server switch: internet blocked until the new tunnel is up")
        true
    } catch (e: Exception) { VpnHub.w("Server switch: could not block the internet during the switch (${e.message})"); false }

    private fun sleepBackoff(attempt: Int, server: V2Server, tk: RunToken): Boolean {
        val d = minOf(30, 1 shl minOf(attempt, 5))
        VpnHub.w("Reconnecting in ${d}s (attempt $attempt)…")
        VpnHub.setStateV2(VpnState.RECONNECTING, server)
        updateNotification()
        return try { Thread.sleep(d * 1000L); !tk.stop } catch (_: InterruptedException) { false }
    }

    /** Best untried server: lowest real delay, then lowest ping. */
    private fun nextServer(tried: Set<String>): V2Server? {
        val all = V2Store.all().filter { it.id !in tried }
        return all.filter { it.delayMs > 0 }.minByOrNull { it.delayMs } ?: all.filter { it.pingMs > 0 }.minByOrNull { it.pingMs }
    }

    // ------------------------------------------------------------------ Xray

    private fun logDir() = File(cacheDir, "xray").apply { mkdirs() }

    private fun startXray(server: V2Server) {
        val o = prefs.xrayOptions(!proxyMode)
        val access = File(logDir(), "access.log"); val error = File(logDir(), "error.log")
        access.delete(); error.delete()
        o.accessLog = true; o.accessLogPath = access.absolutePath; o.errorLogPath = error.absolutePath
        o.stats = true
        if (!proxyMode) {
            // v1.5.3: local inbound with a random login for the app's own downloads (see AppNet)
            o.checkPort = try { java.net.ServerSocket(0).use { it.localPort } } catch (_: Exception) { 0 }
            val rnd = java.security.SecureRandom()
            o.checkUser = "tx" + java.lang.Long.toHexString(rnd.nextLong())
            o.checkPass = java.lang.Long.toHexString(rnd.nextLong()) + java.lang.Long.toHexString(rnd.nextLong())
        }
        val json = XrayConfig.build(DohResolver.forXray(server), o)   // v2.3: DoH-resolved address, name kept as SNI / Host
        val rules = prefs.bypassRules()
        if (!rules.isEmpty) VpnHub.i("Bypass: ${rules.ipRangeCount} IP range(s)${if (rules.hasDomains) " + ${rules.domainList.size} domain rule(s)" else ""} go direct")
        val c = libv2ray.Libv2ray.newCoreController(object : libv2ray.CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(code: Long, msg: String?): Long { if (!msg.isNullOrBlank()) VpnHub.d("xray: $msg"); return 0 }
        })
        var fd = 0
        if (!proxyMode) {
            val pfd = establishV2(server)
            swapTun(pfd)
            fd = pfd.fd
        }
        synchronized(lock) { controller = c }
        c.startLoop(json, fd)
        startTailers(access, error)
        val ip6 = if (o.ipv6) "IPv4 + IPv6" else "IPv4 (IPv6 blocked)"
        val info = StringBuilder()
        info.append("Protocol   : ").append(server.protocolLabel).append(" · ").append(server.transportLabel).append('\n')
        info.append("Server     : ").append(server.address).append('\n')
        if (server.sni.isNotEmpty()) info.append("SNI        : ").append(server.sni).append('\n')
        info.append("Core       : Xray ").append(XrayCore.version().substringBefore(' ').ifEmpty { "" }).append('\n')
        info.append("DNS        : ").append(o.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }.joinToString()).append('\n')
        info.append("IP         : ").append(ip6).append('\n')
        val extras = listOfNotNull(if (o.fragment) "TLS fragment" else null, if (o.mux) "Mux ×${o.muxConcurrency}" else null, if (server.pinSha256.isNotEmpty()) "pinned cert" else null)
        if (extras.isNotEmpty()) info.append("Extras     : ").append(extras.joinToString()).append('\n')
        VpnHub.v2Info = info.toString()
        AppNet.current = if (proxyMode) AppProxy(o.proxyPort, o.proxyUser, o.proxyPass)
            else if (o.checkPort > 0) AppProxy(o.checkPort, o.checkUser, o.checkPass) else null
        if (proxyMode) {
            val host = if (o.proxyLan) lanAddress() ?: "0.0.0.0" else "127.0.0.1"
            VpnHub.proxyEndpoint = "$host:${o.proxyPort}"
            VpnHub.i("Proxy mode: set apps to SOCKS5 or HTTP proxy $host:${o.proxyPort} (no VPN interface is created)")
            if (o.proxyLan) {
                if (o.proxyUser.isNotEmpty()) VpnHub.i("Proxy LAN sharing: other devices must log in as \"${o.proxyUser}\" (password in Settings)")
                else VpnHub.w("Proxy LAN sharing without a login: any device on your Wi-Fi / hotspot can use this proxy")
            }
        } else VpnHub.proxyEndpoint = ""
    }

    private fun stopXray(keepTun: Boolean) {
        val c = synchronized(lock) { val x = controller; controller = null; x }
        stopTailers()
        try { c?.stopLoop() } catch (e: Throwable) { VpnHub.d("stopLoop: ${e.message}") }
        VpnHub.proxyEndpoint = ""
        AppNet.current = null
        if (!keepTun) closeTun()
    }

    private fun establishV2(server: V2Server): ParcelFileDescriptor {
        val b = Builder().setSession(server.name.ifEmpty { server.address }).setMtu(1500)
            .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        b.addAddress("10.10.14.1", 30)
        b.addRoute("0.0.0.0", 0)
        // Xray answers DNS itself (dns-out → its DoH resolver through the tunnel)
        b.addDnsServer("1.1.1.1")
        // IPv6 always goes into the tunnel: Xray proxies it (IPv6 on) or blocks it – no leak outside
        try { b.addAddress("fd66:7475:6e6c::1", 126); b.addRoute("::", 0) } catch (e: Exception) { VpnHub.d("IPv6 route: ${e.message}") }
        val filter = prefs.appFilterMode
        val apps = prefs.appFilterSet() - packageName
        var allow = false
        if (filter == "allow" && apps.isNotEmpty()) {
            var n = 0
            for (p in apps) try { b.addAllowedApplication(p); n++ } catch (_: Exception) {}
            if (n > 0) { allow = true; VpnHub.i("Per-app: only $n selected app(s) use the VPN") }
        } else if (filter == "block" && apps.isNotEmpty()) {
            var n = 0
            for (p in apps) try { b.addDisallowedApplication(p); n++ } catch (_: Exception) {}
            VpnHub.i("Per-app: $n selected app(s) bypass the VPN")
        }
        // Xray's own connections (and this app's tests / downloads) must not loop into the tunnel
        if (!allow) try { b.addDisallowedApplication(packageName) } catch (e: Exception) { VpnHub.e("Cannot exclude the app from its own VPN: ${e.message}") }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        val pfd = b.establish() ?: throw IOException("VPN permission was revoked (establish() returned null)")
        VpnHub.i("Tunnel interface created (MTU 1500, all IPv4 + IPv6 traffic → Xray)")
        return pfd
    }

    private fun swapTun(pfd: ParcelFileDescriptor) {
        val old = tun; tun = pfd
        if (old != null && old !== pfd) handler.postDelayed({ try { old.close() } catch (_: Exception) {} }, 1500)
    }

    private fun closeTun() {
        val t = tun; tun = null
        try { t?.close() } catch (_: Exception) {}
    }

    private fun stopAll() {
        token.stop = true
        VpnHub.setStateV2(VpnState.DISCONNECTING)
        worker?.interrupt()
        Thread { stopXray(keepTun = false) }.start()
    }

    // ------------------------------------------------------------------ access / error log

    @Volatile private var tailStop: (() -> Unit)? = null

    private fun startTailers(access: File, error: File) {
        stopTailers()
        val stopFlag = java.util.concurrent.atomic.AtomicBoolean(false)
        val t = Thread({
            var pa = 0L; var pe = 0L
            val sbA = StringBuilder(); val sbE = StringBuilder()
            while (!stopFlag.get()) {
                pa = tail(access, pa, sbA) { line ->
                    XrayConfig.parseAccess(line)?.let { r -> if (!r.dest.startsWith("1.1.1.1:53") || r.action != RequestAction.PROXIED) VpnHub.addRequest(r) }
                }
                pe = tail(error, pe, sbE) { line ->
                    if (line.contains("[Warning]") || line.contains("[Error]")) VpnHub.d("xray: " + line.substringAfter("] ", line).take(300))
                }
                try { Thread.sleep(500) } catch (_: InterruptedException) { break }
            }
        }, "xray-log")
        t.isDaemon = true
        tailStop = { stopFlag.set(true); t.interrupt() }
        t.start()
    }

    private fun tail(f: File, pos: Long, partial: StringBuilder, onLine: (String) -> Unit): Long {
        if (!f.exists()) return 0
        var p = pos
        try {
            if (f.length() < p) p = 0
            if (f.length() == p) return p
            RandomAccessFile(f, "r").use { raf ->
                raf.seek(p)
                val buf = ByteArray(minOf(256 * 1024L, raf.length() - p).toInt())
                val n = raf.read(buf)
                if (n > 0) {
                    p += n
                    partial.append(String(buf, 0, n, Charsets.UTF_8))
                    var nl = partial.indexOf("\n")
                    while (nl >= 0) {
                        val line = partial.substring(0, nl).trimEnd('\r')
                        partial.delete(0, nl + 1)
                        if (line.isNotBlank()) onLine(line)
                        nl = partial.indexOf("\n")
                    }
                }
            }
            // keep the files small
            if (p > 8L * 1024 * 1024) { RandomAccessFile(f, "rw").use { it.setLength(0) }; p = 0 }
        } catch (_: Exception) {}
        return p
    }

    private fun stopTailers() { tailStop?.invoke(); tailStop = null }

    // ------------------------------------------------------------------ stats & notification

    private val statsTick = object : Runnable {
        override fun run() {
            val c = controller
            if (c != null) {
                val s = try { c.queryAllOutboundTrafficStats() } catch (_: Throwable) { null }
                if (!s.isNullOrBlank()) {
                    for (e in s.split(';')) {
                        if (e.isBlank() || e.contains("block")) continue
                        val v = e.substringAfterLast(',').trim().toLongOrNull() ?: e.split(Regex("[^0-9]+")).lastOrNull { it.isNotEmpty() }?.toLongOrNull() ?: continue
                        if (e.contains("down", ignoreCase = true)) rxTotal += v else if (e.contains("up", ignoreCase = true)) txTotal += v
                    }
                }
            }
            val now = System.currentTimeMillis()
            val dt = if (lastTick == 0L) 1000 else (now - lastTick).coerceAtLeast(1)
            val rxR = if (rxTotal >= lastRx) (rxTotal - lastRx) * 1000 / dt else 0
            val txR = if (txTotal >= lastTx) (txTotal - lastTx) * 1000 / dt else 0
            if (rxTotal > lastRx) lastTrafficAt = now
            lastRx = rxTotal; lastTx = txTotal; lastTick = now
            VpnHub.setStats(rxTotal, txTotal, rxR, txR)
            if (VpnHub.state == VpnState.CONNECTED && prefs.trafficNotification) updateNotification()
            if (worker != null) handler.postDelayed(this, 1000)
        }
    }

    private fun lanAddress(): String? = try {
        NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.name.startsWith("tun") }
            .flatMap { it.inetAddresses.toList() }.firstOrNull { it is Inet4Address && it.isSiteLocalAddress }?.hostAddress
    } catch (_: Exception) { null }

    override fun onRevoke() {
        VpnHub.w("VPN permission revoked by the system or another VPN app")
        setWantConnected(false)
        stopAll()
    }

    override fun onDestroy() {
        token.stop = true
        worker?.interrupt()
        Thread { stopXray(keepTun = false) }.start()
        handler.removeCallbacks(statsTick)
        releaseWakeLock()
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val ch = NotificationChannel(CHANNEL_ID, "VPN status", NotificationManager.IMPORTANCE_LOW)
            ch.description = "Connection status, speed and data usage"
            ch.setShowBadge(false)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun updateNotification() {
        val st = VpnHub.state
        val name = current?.name ?: ""
        val n = if (st == VpnState.CONNECTED) {
            if (prefs.trafficNotification) buildNotification("↓ ${Fmt.rate(VpnHub.rxRate)}   ↑ ${Fmt.rate(VpnHub.txRate)}",
                "Used: ↓ ${Fmt.bytes(VpnHub.rxTotal)}   ↑ ${Fmt.bytes(VpnHub.txTotal)}   ·   ${Fmt.duration(System.currentTimeMillis() - VpnHub.connectedSince)}\n" +
                    (if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy ${VpnHub.proxyEndpoint} · " else "") + "V2Ray · $name")
            else buildNotification(if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy ${VpnHub.proxyEndpoint}" else "Connected", "V2Ray · $name")
        } else if (VpnHub.killSwitchActive) buildNotification("${st.label} · internet blocked", "Kill switch on – tap Disconnect in the app to unblock · $name")
        else buildNotification(st.label, "V2Ray · $name")
        try { getSystemService(NotificationManager::class.java).notify(NOTIF_ID, n) } catch (_: Exception) {}
    }

    @Suppress("DEPRECATION")
    private fun buildNotification(title: String, text: String?): Notification {
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID) else Notification.Builder(this)
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 2, Intent(this, V2VpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        b.setSmallIcon(R.drawable.ic_stat_vpn).setContentTitle(title).setOngoing(true).setOnlyAlertOnce(true).setShowWhen(false)
            .setContentIntent(open).setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
        if (Build.VERSION.SDK_INT < 26) b.setPriority(Notification.PRIORITY_LOW)
        if (text != null) { b.setContentText(text.lineSequence().first()); b.setStyle(Notification.BigTextStyle().bigText(text)) }
        if (Build.VERSION.SDK_INT >= 31) b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        return b.build()
    }

    private fun startForegroundCompat(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(NOTIF_ID, n)
    }

    @Suppress("DEPRECATION")
    private fun stopForegroundCompat() { if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else stopForeground(true) }

    private fun acquireWakeLock() {
        if (!prefs.wakeLock) return
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Tunnelix:v2").apply { setReferenceCounted(false); acquire() }
        } catch (e: Exception) { VpnHub.w("Wake lock failed: ${e.message}") }
    }

    private fun releaseWakeLock() {
        try { wakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        wakeLock = null
    }
}
