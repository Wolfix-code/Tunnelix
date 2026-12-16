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
import com.tunnelix.core.NegotiatedInfo
import com.tunnelix.core.NetStack
import com.tunnelix.core.ProxyServer
import com.tunnelix.core.IpTunnel
import com.tunnelix.core.SocketProtector
import com.tunnelix.core.TunnelDns
import com.tunnelix.core.BypassRules
import com.tunnelix.core.ProxyAuth
import com.tunnelix.core.SocketDialer
import com.tunnelix.core.TunnelDialer
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.CountDownLatch
import javax.net.ssl.HttpsURLConnection

class SstpVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.tunnelix.app.CONNECT"
        const val ACTION_DISCONNECT = "com.tunnelix.app.DISCONNECT"
        const val EXTRA_SERVER_ID = "server_id"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1

        fun connect(ctx: Context, serverId: String) {
            val i = Intent(ctx, SstpVpnService::class.java).setAction(ACTION_CONNECT).putExtra(EXTRA_SERVER_ID, serverId)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }

        fun disconnect(ctx: Context) {
            try { ctx.startService(Intent(ctx, SstpVpnService::class.java).setAction(ACTION_DISCONNECT)) }
            catch (e: Exception) { VpnHub.w("Disconnect request failed: ${e.message}") }
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var prefs: Prefs
    @Volatile private var worker: Thread? = null
    @Volatile private var client: IpTunnel? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var proxy: ProxyServer? = null
    @Volatile private var netStack: NetStack? = null
    private class RunToken { @Volatile var stop = false }
    @Volatile private var token = RunToken()
    private val userStop get() = token.stop
    @Volatile private var currentServer: ServerEntry? = null
    @Volatile private var switchGuard = false
    private var wakeLock: PowerManager.WakeLock? = null
    private var lastRx = 0L; private var lastTx = 0L; private var lastTick = 0L
    private var baseRx = 0L; private var baseTx = 0L

    override fun onCreate() {
        super.onCreate()
        prefs = Prefs(this)
        Store.init(this)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            setWantConnected(false)
            if (worker == null) { stopForegroundCompat(); stopSelf(); return START_NOT_STICKY }
            stopVpn()
            return START_NOT_STICKY
        }
        // Every startForegroundService() call must be answered with startForeground() – even duplicates.
        startForegroundCompat(buildNotification(if (worker != null) VpnHub.state.label else "Connecting…", null))
        val sticky = intent == null
        val alwaysOn = intent?.action == SERVICE_INTERFACE
        if (sticky && !wantConnected()) {
            // The system recreated the service after killing the process, but the user had disconnected.
            VpnHub.d("Service restarted by the system with no active session – staying disconnected")
            stopForegroundCompat(); stopSelf()
            return START_NOT_STICKY
        }
        if (alwaysOn && prefs.homeTab == "v2" && worker == null) {
            // v1.4: always-on VPN starts this (first) service – hand over to V2Ray when that is the chosen family
            V2VpnService.connect(this, "")
            stopForegroundCompat(); stopSelf()
            return START_NOT_STICKY
        }
        val id = intent?.getStringExtra(EXTRA_SERVER_ID)
        val server = Store.get(id) ?: prefs.selectedServer()
        if (server == null) {
            VpnHub.e("No server configured – add a server first")
            VpnHub.setState(VpnState.DISCONNECTED)
            stopForegroundCompat(); stopSelf()
            return START_NOT_STICKY
        }
        // A tunnel to this very server is already running (or reconnecting): don't tear it down.
        // Before v1.1 every repeated start request – a sticky restart, an always-on ping or a second
        // tap – killed a working session and started a new one, which looked like random reconnects.
        val w = worker
        if (w != null && w.isAlive && !token.stop && currentServer?.id == server.id) {
            VpnHub.d("Start request ignored – session to ${server.address} is already ${VpnHub.state.label.lowercase()}")
            updateNotification()
            return START_STICKY
        }
        if (sticky) VpnHub.i("Restoring the VPN session after the system restarted the service")
        if (alwaysOn) VpnHub.i("Started by Android always-on VPN")
        setWantConnected(true)
        startWorker(server)
        return START_STICKY
    }

    private fun sp() = getSharedPreferences("sstp_service", MODE_PRIVATE)
    private fun wantConnected() = sp().getBoolean("want_connected", false)
    private fun setWantConnected(v: Boolean) { sp().edit().putBoolean("want_connected", v).apply() }

    /** protect() with a fallback through a dup'ed fd (SO_MARK is per socket, so marking the dup protects it). */
    private fun protectSocket(s: java.net.Socket): Boolean {
        try { if (protect(s)) return true } catch (e: Exception) { VpnHub.d("protect(Socket) threw ${e.javaClass.simpleName}") }
        return try { ParcelFileDescriptor.fromSocket(s).use { protect(it.fd) } } catch (e: Exception) {
            VpnHub.d("protect(fd) failed: ${e.javaClass.simpleName}: ${e.message}"); false }
    }

    /** v1.5: keeps the transport sockets (TCP for SSTP/OpenVPN-TCP, UDP for L2TP/IPsec and OpenVPN-UDP) out of the tunnel. */
    private val protector = object : SocketProtector {
        override fun protect(s: java.net.Socket) = protectSocket(s)
        override fun protect(s: java.net.DatagramSocket): Boolean {
            try { if (this@SstpVpnService.protect(s)) return true } catch (e: Exception) { VpnHub.d("protect(DatagramSocket) threw ${e.javaClass.simpleName}") }
            return try { ParcelFileDescriptor.fromDatagramSocket(s).use { this@SstpVpnService.protect(it.fd) } } catch (e: Exception) {
                VpnHub.d("protect(udp fd) failed: ${e.javaClass.simpleName}: ${e.message}"); false }
        }
    }

    private fun startWorker(server: ServerEntry) {
        // v2.3: DoH lookups (reconnects, WireGuard endpoint) must not loop through our own tunnel
        DohResolver.protector = protector
        val old = worker
        token.stop = true
        val newToken = RunToken()
        token = newToken
        client?.let { c -> Thread { c.disconnect() }.start() }
        // v1.5.3: switching while connected – a block interface replaces the old tunnel (no gap with the normal network)
        val guard = tun != null && switchNeedsGuard(prefs) && armSwitchGuard()
        if (!guard) closeTun()
        switchGuard = guard
        old?.interrupt()
        val t = Thread({
            try { old?.join(5000) } catch (_: InterruptedException) {}
            if (!newToken.stop) runLoop(server, newToken)
        }, "vpn-worker")
        worker = t
        t.start()
    }

    private fun runLoop(server: ServerEntry, tk: RunToken) {
        var guarded = switchGuard   // v1.5.3: a block interface covers the switch until this tunnel is up
        switchGuard = false
        if (VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED) {
            if (!guarded && switchNeedsGuard(prefs)) guarded = armSwitchGuard()
            VpnHub.i("Stopping the V2Ray session first…")
            V2VpnService.disconnect(this)
            val until = System.currentTimeMillis() + 8000
            while (VpnHub.state != VpnState.DISCONNECTED && System.currentTimeMillis() < until && !tk.stop) try { Thread.sleep(150) } catch (_: InterruptedException) { return }
        }
        currentServer = server
        var attempt = 0
        var everConnected = false
        val ks = prefs.killSwitch
        VpnHub.killSwitchActive = false
        baseRx = 0; baseTx = 0; lastRx = 0; lastTx = 0; lastTick = 0
        acquireWakeLock()
        handler.post { handler.removeCallbacks(statsTick); handler.post(statsTick) }
        try {
            while (!tk.stop) {
                VpnHub.setState(if (attempt == 0) VpnState.CONNECTING else VpnState.RECONNECTING, server)
                updateNotification()
                val proxyMode = prefs.proxyMode
                // In proxy mode there is no VPN interface, so the transport socket needs no protect().
                val c = try {
                    Tunnels.create(prefs, server, VpnHub, if (proxyMode) SocketProtector.NONE else protector,
                        HttpsURLConnection.getDefaultHostnameVerifier())
                } catch (e: Exception) {
                    VpnHub.e("Cannot start ${server.protocolLabel}: ${e.message}")
                    VpnHub.lastError = e.message
                    Store.setStatus(server.id, LastStatus.FAILED, e.message ?: "Invalid configuration")
                    break
                }
                client = c
                val ended = CountDownLatch(1)
                var endReason = ""
                c.onClosed = { r, _ -> endReason = r; ended.countDown() }
                try {
                    val info = c.connect()
                    if (tk.stop) { c.disconnect(); break }
                    if (proxyMode) {
                        startProxy(c, info)
                        if (guarded) { guarded = false; closeTunFor(tk) }
                        attempt = 0
                        everConnected = true
                        Store.setStatus(server.id, LastStatus.OK, "Connected · proxy mode · ${info.auth}")
                        VpnHub.setState(VpnState.CONNECTED, server, info)
                        updateNotification()
                        ended.await()
                        VpnHub.lastError = endReason
                        stopProxy()   // proxy mode + kill switch: the port stays closed, so proxied apps get no connection
                        baseRx += c.rxBytes.get(); baseTx += c.txBytes.get()
                        client = null
                        if (tk.stop) break
                        if (!prefs.autoReconnect && !ks) break
                        if (ks && !VpnHub.killSwitchActive) {
                            VpnHub.killSwitchActive = true
                            VpnHub.w("Kill switch ON: the local proxy stays closed until the tunnel is back or you tap Disconnect")
                        }
                        attempt++
                        val delay = minOf(30, 1 shl minOf(attempt, 5))
                        VpnHub.w("Reconnecting in ${delay}s (attempt $attempt)…")
                        VpnHub.setState(VpnState.RECONNECTING, server)
                        updateNotification()
                        try { Thread.sleep(delay * 1000L) } catch (_: InterruptedException) { break }
                        continue
                    }
                    val pfd = establish(info, server, c.socketProtected)
                    swapTun(pfd)   // replaces the kill-switch block interface (if any) without a gap
                    if (VpnHub.killSwitchActive) { VpnHub.killSwitchActive = false; VpnHub.i("Kill switch released – tunnel is back") }
                    if (guarded) { guarded = false; VpnHub.i("Server switch done – traffic flows through the new tunnel") }
                    attempt = 0
                    everConnected = true
                    Store.setStatus(server.id, LastStatus.OK, "Connected · ${server.protocolLabel} · ${info.tlsProtocol} · ${info.auth}")
                    VpnHub.setState(VpnState.CONNECTED, server, info)
                    updateNotification()
                    val out = FileOutputStream(pfd.fileDescriptor)
                    c.packetSink = { b, o, l -> out.write(b, o, l) }
                    val reader = Thread({
                        val inp = FileInputStream(pfd.fileDescriptor)
                        val buf = ByteArray(32767)
                        try {
                            while (!c.isClosed) {
                                val n = inp.read(buf)
                                if (n > 0) c.sendIpPacket(buf, 0, n) else if (n < 0) break
                            }
                        } catch (_: IOException) { }
                    }, "tun-reader")
                    reader.isDaemon = true
                    reader.start()
                    ended.await()
                    VpnHub.lastError = endReason
                } catch (e: InterruptedException) {
                    c.disconnect(); break
                } catch (e: Exception) {
                    VpnHub.lastError = e.message
                    if (!tk.stop) {
                        VpnHub.e("Connection failed: ${e.message}")
                        if (!everConnected) Store.setStatus(server.id, LastStatus.FAILED, e.message ?: "Connection failed")
                    }
                    c.disconnect()
                }
                stopProxy()
                baseRx += c.rxBytes.get(); baseTx += c.txBytes.get()
                client = null
                if (guarded && !everConnected && !tk.stop && !ks) {
                    // the server we switched to failed and the kill switch is off: unblock and show why
                    guarded = false
                    VpnHub.lastError = "Server switch failed – ${VpnHub.lastError ?: "no connection"}"
                    VpnHub.e("Server switch failed – internet unblocked (the kill switch is off)")
                }
                if (ks && (everConnected || guarded) && !tk.stop && !proxyMode) {
                    // Kill switch: swap the tunnel for a block-everything interface (LAN stays reachable) instead of
                    // closing it – closing would let apps fall back to the normal network.
                    try {
                        if (!VpnHub.killSwitchActive) swapTun(establishBlock())
                        if (!VpnHub.killSwitchActive) VpnHub.w("Kill switch ON: internet blocked until the VPN is back or you tap Disconnect (local network stays reachable)")
                        VpnHub.killSwitchActive = true
                    } catch (e: Exception) {
                        VpnHub.e("Kill switch: could not create the block interface (${e.message})")
                        closeTunFor(tk)
                    }
                } else closeTunFor(tk)
                if (tk.stop) break
                if (!prefs.autoReconnect && !(ks && (everConnected || guarded))) break
                attempt++
                if (!everConnected && !(ks && guarded) && attempt >= 4) {
                    VpnHub.e("Giving up after $attempt failed attempts – try another server.")
                    break
                }
                val delay = minOf(30, 1 shl minOf(attempt, 5))
                VpnHub.w("Reconnecting in ${delay}s (attempt $attempt)…")
                VpnHub.setState(VpnState.RECONNECTING, server)
                updateNotification()
                try { Thread.sleep(delay * 1000L) } catch (_: InterruptedException) { break }
            }
        } finally {
            closeTunFor(tk)
            stopProxy()
            if (VpnHub.killSwitchActive) { VpnHub.killSwitchActive = false; VpnHub.i("Kill switch released – internet unblocked") }
            client = null
            releaseWakeLock()
            if (worker === Thread.currentThread()) {
                worker = null
                setWantConnected(false)
                VpnHub.setState(VpnState.DISCONNECTED)
                handler.post {
                    handler.removeCallbacks(statsTick)
                    stopForegroundCompat()
                    stopSelf()
                }
            }
        }
    }

    private fun establish(info: NegotiatedInfo, server: ServerEntry, protectedSocket: Boolean): ParcelFileDescriptor {
        val b = Builder()
            .setSession(server.name.ifEmpty { server.address })
            .setMtu(info.mtu)
            .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        val rules = prefs.bypassRules()
        var routeNote = "0.0.0.0/0"
        info.localIPv4?.let {
            b.addAddress(it, 32)
            routeNote = addIpv4Routes(b, rules)
        }
        info.localIPv6?.let {
            try { b.addAddress(it, 64); b.addRoute("::", 0) } catch (e: Exception) { VpnHub.w("IPv6 address rejected by Android: ${e.message}") }
        }
        for (d in info.dnsServers) try { b.addDnsServer(d) } catch (e: Exception) { VpnHub.w("DNS ${d.hostAddress} rejected: ${e.message}") }
        val filter = prefs.appFilterMode
        val apps = prefs.appFilterSet() - packageName
        var allowMode = false
        if (filter == "allow" && apps.isNotEmpty()) {
            var n = 0
            for (p in apps) try { b.addAllowedApplication(p); n++ } catch (e: Exception) { VpnHub.d("Per-app: $p not installed") }
            if (n > 0) { allowMode = true; VpnHub.i("Per-app: only $n selected app(s) use the VPN") }
            else VpnHub.w("Per-app: none of the selected apps is installed – all apps use the VPN")
        } else if (filter == "block" && apps.isNotEmpty()) {
            var n = 0
            for (p in apps) try { b.addDisallowedApplication(p); n++ } catch (e: Exception) { VpnHub.d("Per-app: $p not installed") }
            VpnHub.i("Per-app: $n selected app(s) bypass the VPN")
        }
        // In allow-list mode this app is not in the list, so its own SSTP socket bypasses the tunnel anyway.
        if (!protectedSocket && !allowMode) {
            // protect() failed: exclude this app from the VPN so the SSTP connection can't loop into its own tunnel
            try { b.addDisallowedApplication(packageName); VpnHub.w("This app's own traffic bypasses the tunnel (protect() unavailable)") }
            catch (e: Exception) { VpnHub.e("Cannot exclude app from VPN: ${e.message}") }
        }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        // Domain rules in VPN mode: apps that honour the system proxy (browsers, most apps) are sent through a local
        // proxy that dials matching domains outside the tunnel. Not possible in allow-list mode (this app is outside the VPN).
        if (rules.hasDomains) {
            if (Build.VERSION.SDK_INT < 29) VpnHub.w("Bypass: domain rules need Android 10+ in VPN mode (IP rules still work). Use proxy mode for domains.")
            else if (allowMode) VpnHub.w("Bypass: domain rules are not applied in per-app allow-list mode (IP rules still work)")
            else startDomainHelper(b, rules)
        }
        b.setBlocking(true)
        val pfd = b.establish() ?: throw IOException("VPN permission was revoked (establish() returned null)")
        VpnHub.i("Tunnel interface created (MTU ${info.mtu}, routes: ${listOfNotNull(info.localIPv4?.let { routeNote }, info.localIPv6?.let { "::/0" }).joinToString()})")
        return pfd
    }

    /** Full-tunnel IPv4 route, minus the bypass IP ranges (excludeRoute on Android 13+, complement routes before). */
    private fun addIpv4Routes(b: Builder, rules: BypassRules): String {
        if (rules.invalid.isNotEmpty()) VpnHub.w("Bypass: ignored invalid entries: ${rules.invalid.take(8).joinToString()}")
        if (!rules.hasIps) { b.addRoute("0.0.0.0", 0); return "0.0.0.0/0" }
        return try {
            if (Build.VERSION.SDK_INT >= 33) {
                b.addRoute("0.0.0.0", 0)
                val ex = rules.cidrs()
                for ((v, p) in ex) b.excludeRoute(android.net.IpPrefix(InetAddress.getByName(BypassRules.ipString(v)), p))
                VpnHub.i("Bypass: ${ex.size} IP range(s) excluded from the tunnel")
                "0.0.0.0/0 minus ${ex.size} bypass range(s)"
            } else {
                val (inc, kept) = rules.complementCidrsLimited(1500)
                for ((v, p) in inc) b.addRoute(BypassRules.ipString(v), p)
                VpnHub.i("Bypass: tunnel uses ${inc.size} routes (everything except the bypass ranges)")
                if (kept < rules.ipRangeCount) VpnHub.w("Bypass: Android < 13 limits routes – ${rules.ipRangeCount - kept} of ${rules.ipRangeCount} small IP ranges still use the tunnel")
                "${inc.size} routes (bypass ranges excluded)"
            }
        } catch (e: Exception) {
            VpnHub.e("Bypass routes rejected (${e.message}) – sending everything through the tunnel")
            b.addRoute("0.0.0.0", 0); "0.0.0.0/0"
        }
    }

    /**
     * Local loopback proxy (VPN mode, domain rules): unprotected sockets of this app go through the VPN, protected
     * sockets go direct. Installed as the VPN's system HTTP proxy so cooperating apps get per-domain bypass.
     */
    private fun startDomainHelper(b: Builder, rules: BypassRules) {
        stopDomainHelper()
        val px = ProxyServer(SocketDialer(null), SocketDialer({ protectSocket(it) }), rules,
            InetAddress.getByName("127.0.0.1"), 0, VpnHub, getString(R.string.app_name))
        try { px.start() } catch (e: Exception) { VpnHub.w("Bypass: cannot start domain helper: ${e.message}"); return }
        domainHelper = px
        if (Build.VERSION.SDK_INT >= 29) b.setHttpProxy(android.net.ProxyInfo.buildDirectProxy("127.0.0.1", px.boundPort))
        VpnHub.i("Bypass: domain rules active for apps that use the system proxy (helper on 127.0.0.1:${px.boundPort})")
    }

    @Volatile private var domainHelper: ProxyServer? = null
    private fun stopDomainHelper() { domainHelper?.let { p -> domainHelper = null; try { p.stop() } catch (_: Exception) {} } }

    private fun startProxy(c: IpTunnel, info: NegotiatedInfo) {
        val ip = info.localIPv4 ?: throw IOException("The server assigned no IPv4 address (needed for proxy mode)")
        val stack = NetStack(ip, info.mtu, { b, o, l -> c.sendIpPacket(b, o, l) }, VpnHub)
        c.packetSink = { b, o, l -> stack.input(b, o, l) }
        val custom = if (prefs.customDnsEnabled) prefs.splitList(prefs.dnsList).mapNotNull {
            runCatching { InetAddress.getByName(it) }.getOrNull()?.takeIf { a -> a is Inet4Address } } else emptyList()
        val dns = TunnelDns(stack, custom + info.dnsServers, VpnHub)
        val lan = prefs.localProxyLan
        val port = prefs.localProxyPort.coerceIn(1024, 65535)
        val rules = prefs.bypassRules()
        if (rules.invalid.isNotEmpty()) VpnHub.w("Bypass: ignored invalid entries: ${rules.invalid.take(8).joinToString()}")
        // No VPN interface in proxy mode: a plain socket already goes out through the normal network.
        val direct = SocketDialer(null)
        val auth = prefs.lanLogin()
        val px = ProxyServer(TunnelDialer(stack, dns, rules, direct), direct, rules,
            InetAddress.getByName(if (lan) "0.0.0.0" else "127.0.0.1"), port, VpnHub, getString(R.string.app_name),
            auth = auth, privateOnly = lan)
        if (!rules.isEmpty) VpnHub.i("Bypass: ${rules.ipRangeCount} IP range(s)${if (rules.hasDomains) " + domain rules" else ""} go direct")
        if (auth != null) VpnHub.i("Proxy LAN sharing: other devices must log in as \"${auth.user}\" (password in Settings)")
        else if (lan) VpnHub.w("Proxy LAN sharing without a login: any device on your Wi-Fi / hotspot can use this proxy")
        try { px.start() } catch (e: Exception) {
            stack.close()
            throw IOException("Cannot open proxy port $port: ${e.message}")
        }
        netStack = stack; proxy = px
        AppNet.current = AppProxy(port, auth?.user ?: "", auth?.pass ?: "")
        val host = if (lan) lanAddress() ?: "0.0.0.0" else "127.0.0.1"
        VpnHub.proxyEndpoint = "$host:$port"
        VpnHub.i("Proxy mode: set apps to SOCKS5 or HTTP proxy $host:$port (no VPN interface is created)")
    }

    private fun stopProxy() {
        stopDomainHelper()
        proxy?.let { p -> proxy = null; try { p.stop() } catch (_: Exception) {} }
        netStack?.let { s -> netStack = null; s.close() }
        VpnHub.proxyEndpoint = ""
        AppNet.current = null
    }

    private fun lanAddress(): String? = try {
        NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.name.startsWith("tun") }
            .flatMap { it.inetAddresses.toList() }.firstOrNull { it is Inet4Address && it.isSiteLocalAddress }?.hostAddress
    } catch (_: Exception) { null }

    private fun stopVpn() {
        token.stop = true
        VpnHub.setState(VpnState.DISCONNECTING)
        val c = client
        Thread {
            c?.disconnect()
            closeTun()
            stopProxy()
        }.start()
        worker?.interrupt()
    }

    private fun closeTun() {
        val t = tun; tun = null
        try { t?.close() } catch (_: Exception) {}
    }

    /** Installs a new interface first, then closes the old one, so there is no moment without a VPN. */
    private fun swapTun(pfd: ParcelFileDescriptor) {
        val old = tun; tun = pfd
        if (old != null && old !== pfd) try { old.close() } catch (_: Exception) {}
    }

    /**
     * v1.4 kill switch: a VPN interface that swallows all internet traffic. Local network ranges are left out of the
     * routes (LAN stays reachable), bypass rules are NOT applied (they are blocked too). This app is outside the VPN
     * so the reconnect can reach the server. Packets are read and dropped.
     */
    private fun establishBlock(): ParcelFileDescriptor = establishBlockTun(prefs, "${getString(R.string.app_name)} – kill switch")

    /** v1.5.3: block the internet while switching servers (see [establishBlockTun]). */
    private fun armSwitchGuard(): Boolean = try {
        swapTun(establishBlockTun(prefs, "${getString(R.string.app_name)} – switching server"))
        VpnHub.i("Server switch: internet blocked until the new tunnel is up")
        true
    } catch (e: Exception) { VpnHub.w("Server switch: could not block the internet during the switch (${e.message})"); false }

    /** Closes the interface only if [tk] is still the current session – an old session must not close the new one's. */
    private fun closeTunFor(tk: RunToken) { if (token === tk) closeTun() }

    override fun onRevoke() {
        VpnHub.w("VPN permission revoked by the system or another VPN app")
        setWantConnected(false)
        stopVpn()
    }

    override fun onDestroy() {
        DohResolver.protector = SocketProtector.NONE
        token.stop = true
        client?.let { c -> Thread { c.disconnect() }.start() }
        closeTun()
        worker?.interrupt()
        handler.removeCallbacks(statsTick)
        releaseWakeLock()
        super.onDestroy()
    }

    // ----------------------------------------------------------------- stats & notification

    private val statsTick = object : Runnable {
        override fun run() {
            val c = client
            val rx = baseRx + (c?.rxBytes?.get() ?: 0)
            val tx = baseTx + (c?.txBytes?.get() ?: 0)
            val now = System.currentTimeMillis()
            val dt = if (lastTick == 0L) 1000 else (now - lastTick).coerceAtLeast(1)
            val rxR = if (rx >= lastRx) (rx - lastRx) * 1000 / dt else 0
            val txR = if (tx >= lastTx) (tx - lastTx) * 1000 / dt else 0
            lastRx = rx; lastTx = tx; lastTick = now
            VpnHub.setStats(rx, tx, rxR, txR)
            if (VpnHub.state == VpnState.CONNECTED && prefs.trafficNotification) updateNotification()
            if (worker != null) handler.postDelayed(this, 1000)
        }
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
        val server = currentServer?.name ?: ""
        val n = if (st == VpnState.CONNECTED) {
            if (prefs.trafficNotification) {
                buildNotification("↓ ${Fmt.rate(VpnHub.rxRate)}   ↑ ${Fmt.rate(VpnHub.txRate)}",
                    "Used: ↓ ${Fmt.bytes(VpnHub.rxTotal)}   ↑ ${Fmt.bytes(VpnHub.txTotal)}   ·   ${Fmt.duration(System.currentTimeMillis() - VpnHub.connectedSince)}\n" +
                        (if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy ${VpnHub.proxyEndpoint} · " else "") + server)
            } else buildNotification(if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy ${VpnHub.proxyEndpoint}" else "Connected", server)
        } else if (VpnHub.killSwitchActive) buildNotification("${st.label} · internet blocked", "Kill switch on – tap Disconnect in the app to unblock · $server")
        else buildNotification(st.label, server)
        try { getSystemService(NotificationManager::class.java).notify(NOTIF_ID, n) } catch (_: Exception) {}
    }

    @Suppress("DEPRECATION")
    private fun buildNotification(title: String, text: String?): Notification {
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID) else Notification.Builder(this)
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, SstpVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        b.setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setContentIntent(open)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
        if (Build.VERSION.SDK_INT < 26) b.setPriority(Notification.PRIORITY_LOW)
        if (text != null) { b.setContentText(text.lineSequence().first()); b.setStyle(Notification.BigTextStyle().bigText(text)) }
        if (Build.VERSION.SDK_INT >= 31) b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        return b.build()
    }

    private fun startForegroundCompat(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIF_ID, n)
    }

    @Suppress("DEPRECATION")
    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else stopForeground(true)
    }

    private fun acquireWakeLock() {
        if (!prefs.wakeLock) return
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Tunnelix:vpn").apply { setReferenceCounted(false); acquire() }
        } catch (e: Exception) { VpnHub.w("Wake lock failed: ${e.message}") }
    }

    private fun releaseWakeLock() {
        try { wakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        wakeLock = null
    }
}
