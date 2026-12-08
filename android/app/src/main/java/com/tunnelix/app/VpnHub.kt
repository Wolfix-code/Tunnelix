package com.tunnelix.app

import android.os.Handler
import android.os.Looper
import com.tunnelix.core.NegotiatedInfo
import com.tunnelix.core.VpnLogger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

enum class VpnState(val label: String) {
    DISCONNECTED("Disconnected"), CONNECTING("Connecting…"), CONNECTED("Connected"),
    RECONNECTING("Reconnecting…"), DISCONNECTING("Disconnecting…")
}

/** Process-wide state shared between the VPN service and the UI. */
object VpnHub : VpnLogger {
    interface Listener {
        fun onState() {}
        fun onStats() {}
        fun onLog(line: String) {}
        fun onLogCleared() {}
        /** v1.4: new entries in the V2Ray request log (batched, main thread). */
        fun onRequests() {}
    }

    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<Listener>()
    private val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    private val lines = ArrayDeque<String>()
    private const val MAX_LINES = 5000

    @Volatile var state = VpnState.DISCONNECTED; private set
    @Volatile var serverName: String = ""; private set
    @Volatile var serverId: String = ""; private set
    @Volatile var info: NegotiatedInfo? = null; private set
    @Volatile var connectedSince = 0L; private set
    @Volatile var lastError: String? = null
    /** "host:port" of the local proxy while connected in proxy mode, else "". */
    @Volatile var proxyEndpoint: String = ""
    /** v1.4: true while the kill switch blocks the internet after an unexpected drop. */
    @Volatile var killSwitchActive = false
    @Volatile var rxTotal = 0L; @Volatile var txTotal = 0L
    @Volatile var rxRate = 0L; @Volatile var txRate = 0L
    /** v1.4: "sstp" or "v2" – which service owns the current session. */
    @Volatile var kind: String = "sstp"
    /** v1.5: protocol of the classic session: sstp / l2tp / ovpn. */
    @Volatile var protocol: String = "sstp"
    /** v1.4: details of the running V2Ray session (Status page). */
    @Volatile var v2Info: String = ""
    @Volatile var v2Server: com.tunnelix.core.V2Server? = null

    // ---- v1.4: V2Ray request log (from Xray's access log)
    private val reqs = ArrayDeque<com.tunnelix.core.RequestEntry>()
    private const val MAX_REQS = 5000
    @Volatile private var reqPosted = false
    @Volatile var requestCount = 0L; private set
    fun addRequest(r: com.tunnelix.core.RequestEntry) {
        synchronized(reqs) { reqs.addLast(r); while (reqs.size > MAX_REQS) reqs.removeFirst(); requestCount++ }
        if (!reqPosted) { reqPosted = true; main.postDelayed({ reqPosted = false; listeners.forEach { it.onRequests() } }, 400) }
    }
    fun requests(): List<com.tunnelix.core.RequestEntry> = synchronized(reqs) { reqs.toList() }
    fun clearRequests() { synchronized(reqs) { reqs.clear(); requestCount = 0 }; main.post { listeners.forEach { it.onRequests() } } }

    /** v1.4: state change of a V2Ray session. */
    fun setStateV2(s: VpnState, server: com.tunnelix.core.V2Server? = null) {
        kind = "v2"
        if (server != null) { v2Server = server; serverName = server.name.ifEmpty { server.address }; serverId = server.id }
        state = s
        info = null
        when (s) {
            VpnState.CONNECTED -> { connectedSince = System.currentTimeMillis(); lastError = null }
            VpnState.DISCONNECTED -> { connectedSince = 0; rxRate = 0; txRate = 0; v2Info = ""; Lifetime.flush() }
            else -> {}
        }
        main.post { listeners.forEach { it.onState() } }
    }

    fun addListener(l: Listener) = listeners.add(l)
    fun removeListener(l: Listener) = listeners.remove(l)

    fun setState(s: VpnState, server: ServerEntry? = null, info: NegotiatedInfo? = null) {
        kind = "sstp"
        state = s
        if (server != null) { serverName = server.name; serverId = server.id; protocol = server.protocol }
        when (s) {
            VpnState.CONNECTED -> { this.info = info; connectedSince = System.currentTimeMillis(); lastError = null }
            VpnState.DISCONNECTED -> { this.info = null; connectedSince = 0; rxRate = 0; txRate = 0; Lifetime.flush() }
            else -> this.info = null
        }
        main.post { listeners.forEach { it.onState() } }
    }

    private var seenRx = 0L; private var seenTx = 0L

    fun setStats(rx: Long, tx: Long, rxR: Long, txR: Long) {
        // v1.5: lifetime totals – session counters restart at 0 for every new session
        val dRx = if (rx >= seenRx) rx - seenRx else rx
        val dTx = if (tx >= seenTx) tx - seenTx else tx
        seenRx = rx; seenTx = tx
        Lifetime.add(dRx, dTx)
        rxTotal = rx; txTotal = tx; rxRate = rxR; txRate = txR
        main.post { listeners.forEach { it.onStats() } }
    }

    override fun log(level: Char, msg: String) {
        val line = "${fmt.format(Date())} [$level] $msg"
        synchronized(lines) {
            lines.addLast(line)
            while (lines.size > MAX_LINES) lines.removeFirst()
        }
        android.util.Log.println(when (level) { 'E' -> 6; 'W' -> 5; 'D' -> 3; else -> 4 }, "Tunnelix", msg)
        main.post { listeners.forEach { it.onLog(line) } }
    }

    fun allLogs(): String = synchronized(lines) { lines.joinToString("\n") }

    fun clearLogs() {
        synchronized(lines) { lines.clear() }
        main.post { listeners.forEach { it.onLogCleared() } }
    }

    fun statusReport(): String {
        val i = info
        val sb = StringBuilder()
        sb.append("State      : ").append(state.label).append('\n')
        if (serverName.isNotEmpty()) sb.append("Server     : ").append(serverName).append('\n')
        if (kind == "v2" && state == VpnState.CONNECTED) {
            sb.append("Type       : V2Ray (Xray-core)").append('\n')
            if (proxyEndpoint.isNotEmpty()) sb.append("Mode       : Proxy (SOCKS5 / HTTP) on ").append(proxyEndpoint).append('\n')
            else sb.append("Mode       : VPN (all traffic)").append('\n')
            if (v2Info.isNotEmpty()) sb.append(v2Info.trimEnd()).append('\n')
            sb.append("Duration   : ").append(Fmt.duration(System.currentTimeMillis() - connectedSince)).append('\n')
            sb.append("Download   : ").append(Fmt.rate(rxRate)).append("   total ").append(Fmt.bytes(rxTotal)).append('\n')
            sb.append("Upload     : ").append(Fmt.rate(txRate)).append("   total ").append(Fmt.bytes(txTotal)).append('\n')
        }
        if (i != null) {
            if (proxyEndpoint.isNotEmpty()) sb.append("Mode       : Proxy (SOCKS5 / HTTP) on ").append(proxyEndpoint).append('\n')
            else sb.append("Mode       : VPN (all traffic)").append('\n')
            sb.append("Protocol   : ").append(protoLabel(protocol)).append('\n')
            sb.append("Server IP  : ").append(i.serverAddress?.hostAddress ?: "-").append('\n')
            sb.append("Local IPv4 : ").append(i.localIPv4?.hostAddress ?: "-").append('\n')
            if (i.localIPv6 != null) sb.append("Local IPv6 : ").append(i.localIPv6?.hostAddress).append('\n')
            sb.append("DNS        : ").append(i.dnsServers.joinToString { it.hostAddress ?: "" }).append('\n')
            sb.append("MTU        : ").append(i.mtu).append('\n')
            sb.append(if (protocol == PROTO_L2TP) "Security   : " else "TLS        : ").append(i.tlsProtocol).append(" / ").append(i.cipherSuite).append('\n')
            sb.append("SNI        : ").append(i.sni ?: "(none)").append('\n')
            sb.append("Auth       : ").append(i.auth).append('\n')
            sb.append("Duration   : ").append(Fmt.duration(System.currentTimeMillis() - connectedSince)).append('\n')
            sb.append("Download   : ").append(Fmt.rate(rxRate)).append("   total ").append(Fmt.bytes(rxTotal)).append('\n')
            sb.append("Upload     : ").append(Fmt.rate(txRate)).append("   total ").append(Fmt.bytes(txTotal)).append('\n')
        }
        lastError?.let { if (state != VpnState.CONNECTED) sb.append("Last error : ").append(it).append('\n') }
        return sb.toString().trimEnd()
    }
}

object Fmt {
    fun bytes(b: Long): String = when {
        b < 1024 -> "$b B"
        b < 1024L * 1024 -> String.format(Locale.US, "%.1f KB", b / 1024.0)
        b < 1024L * 1024 * 1024 -> String.format(Locale.US, "%.2f MB", b / 1048576.0)
        else -> String.format(Locale.US, "%.2f GB", b / 1073741824.0)
    }
    fun rate(b: Long) = bytes(b) + "/s"
    fun duration(ms: Long): String {
        val s = ms / 1000
        return String.format(Locale.US, "%02d:%02d:%02d", s / 3600, (s / 60) % 60, s % 60)
    }
}

/** v1.5: total upload/download used by the app across all sessions and protocols (persisted). */
object Lifetime {
    private var sp: android.content.SharedPreferences? = null
    @Volatile var rx = 0L; private set
    @Volatile var tx = 0L; private set
    @Volatile var since = 0L; private set
    private var lastSave = 0L

    @Synchronized fun init(ctx: android.content.Context) {
        if (sp != null) return
        val p = ctx.applicationContext.getSharedPreferences("sstp_settings", android.content.Context.MODE_PRIVATE)
        sp = p
        rx = p.getLong("lifetimeRx", 0L); tx = p.getLong("lifetimeTx", 0L)
        since = p.getLong("lifetimeSince", 0L)
        if (since == 0L) { since = System.currentTimeMillis(); p.edit().putLong("lifetimeSince", since).apply() }
    }

    @Synchronized fun add(dRx: Long, dTx: Long) {
        if (dRx <= 0 && dTx <= 0) return
        rx += maxOf(0, dRx); tx += maxOf(0, dTx)
        val now = System.currentTimeMillis()
        if (now - lastSave > 10_000) flush(now)
    }

    @Synchronized fun flush(now: Long = System.currentTimeMillis()) {
        lastSave = now
        sp?.edit()?.putLong("lifetimeRx", rx)?.putLong("lifetimeTx", tx)?.apply()
    }

    @Synchronized fun reset() {
        rx = 0; tx = 0; since = System.currentTimeMillis()
        sp?.edit()?.putLong("lifetimeRx", 0)?.putLong("lifetimeTx", 0)?.putLong("lifetimeSince", since)?.apply()
    }
}
