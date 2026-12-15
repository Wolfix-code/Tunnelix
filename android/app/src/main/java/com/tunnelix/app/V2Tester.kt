package com.tunnelix.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.tunnelix.core.V2Server
import com.tunnelix.core.XrayConfig
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** v1.4: the embedded Xray-core (libv2ray.aar, AndroidLibXrayLite). */
object XrayCore {
    @Volatile private var ready = false
    @Synchronized fun init(ctx: Context) {
        if (ready) return
        go.Seq.setContext(ctx.applicationContext)
        libv2ray.Libv2ray.initCoreEnv(ctx.applicationContext.filesDir.absolutePath, "")
        ready = true
        VpnHub.d("Xray-core ${runCatching { libv2ray.Libv2ray.checkVersionX() }.getOrDefault("?")} ready")
    }
    fun version(): String = runCatching { libv2ray.Libv2ray.checkVersionX() }.getOrDefault("")
}

/**
 * v1.4: Xray removed allowInsecure, so for "insecure" servers whose certificate does not validate we pin
 * the certificate (SHA-256) we see on first use. Returns "" = valid, hex = pin, null = probe failed.
 */
object CertProbe {
    private fun probe(host: String, port: Int, sni: String, alpn: String): String? = try {
        var valid = true
        var leaf: X509Certificate? = null
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as java.security.KeyStore?) }
        val sys = tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<out X509Certificate>, a: String) {
                leaf = c.firstOrNull()
                try { sys.checkServerTrusted(c, a) } catch (_: Exception) { valid = false }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), null) }
        val raw = Socket()
        raw.connect(InetSocketAddress(host, port), 5000)
        raw.soTimeout = 5000
        (ctx.socketFactory.createSocket(raw, sni, port, true) as SSLSocket).use { s ->
            val p: SSLParameters = s.sslParameters
            if (sni.isNotEmpty() && !com.tunnelix.core.isIpLiteral(sni)) p.serverNames = listOf(javax.net.ssl.SNIHostName(sni))
            if (android.os.Build.VERSION.SDK_INT >= 29 && alpn.isNotEmpty()) p.applicationProtocols = alpn.split(',').map { it.trim() }.toTypedArray()
            s.sslParameters = p
            s.startHandshake()
            if (valid && !HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, s.session)) valid = false
        }
        if (valid) "" else leaf?.let { MessageDigest.getInstance("SHA-256").digest(it.encoded).joinToString("") { b -> "%02x".format(b) } }
    } catch (_: Exception) { null }

    /** Fills pinSha256 for insecure TLS servers whose certificate does not validate. False = probe failed. */
    fun prepare(s: V2Server): Boolean {
        if (!s.insecure || s.security != "tls" || s.pinSha256.isNotEmpty() || s.protocol == "hysteria2") return true
        val sni = s.sni.ifEmpty { s.hostHeader.substringBefore(',').ifEmpty { s.host } }
        val pin = probe(s.host, s.port, sni, if (s.network == "ws" || s.network == "httpupgrade") "http/1.1" else s.alpn) ?: return false
        if (pin.isNotEmpty()) s.pinSha256 = pin
        return true
    }
}

/**
 * v1.4: V2Ray server tests. Ping = TCP connect time (Hysteria2 is UDP – it gets a real-delay test instead).
 * Real delay = a full request through Xray (libv2ray MeasureOutboundDelay → HTTP 204 URL).
 * Results: -1 untested, -2 failed.
 */
object V2Tester {
    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    val running: MutableSet<String> = ConcurrentHashMap.newKeySet()
    @Volatile private var pool: ExecutorService? = null
    @Volatile private var generation = 0
    val total = AtomicInteger(); val done = AtomicInteger(); val ok = AtomicInteger()
    @Volatile var kind = ""; private set
    @Volatile private var notifyPending = false

    val isBusy get() = total.get() > 0 && done.get() < total.get()

    fun addListener(l: () -> Unit) = listeners.add(l)
    fun removeListener(l: () -> Unit) = listeners.remove(l)
    private fun notifyUi() {
        if (notifyPending) return
        notifyPending = true
        main.postDelayed({ notifyPending = false; listeners.forEach { runCatching { it() } } }, 250)
    }

    fun tcpPing(s: V2Server, timeout: Int = 3000): Int {
        if (s.protocol == "hysteria2") return -1
        return try {
            val t0 = System.nanoTime()
            Socket().use { it.connect(InetSocketAddress(s.host, s.port), timeout) }
            ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
        } catch (_: Exception) { -2 }
    }

    /** One real-delay measurement (blocking). Returns ms or -2. */
    fun realDelay(ctx: Context, prefs: Prefs, s0: V2Server): Int {
        XrayCore.init(ctx)
        val s = s0.copy()
        if (!CertProbe.prepare(s)) return -2
        if (s.pinSha256 != s0.pinSha256) { s0.pinSha256 = s.pinSha256 }
        return try {
            val json = XrayConfig.buildSingle(s, prefs.xrayOptions(false))
            val ms = libv2ray.Libv2ray.measureOutboundDelay(json, prefs.v2TestUrlOrDefault())
            if (ms > 0) ms.toInt() else -2
        } catch (_: Throwable) { -2 }
    }

    /**
     * v2.2: download speed through one server (blocking): a private Xray instance with a local mixed inbound on a free
     * port → [SpeedTest]. Returns kbit/s or -2.
     */
    fun speed(ctx: Context, prefs: Prefs, s0: V2Server, cancelled: () -> Boolean): Int {
        XrayCore.init(ctx)
        val s = s0.copy()
        if (!CertProbe.prepare(s)) return -2
        if (s.pinSha256 != s0.pinSha256) { s0.pinSha256 = s.pinSha256 }
        val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val c = libv2ray.Libv2ray.newCoreController(object : libv2ray.CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(code: Long, msg: String?): Long = 0
        })
        return try {
            c.startLoop(XrayConfig.buildSpeed(s, port, prefs.xrayOptions(false)), 0)
            // wait until the inbound accepts connections
            val until = System.currentTimeMillis() + 5000
            while (System.currentTimeMillis() < until && !cancelled()) {
                if (runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 300) } }.isSuccess) break
                Thread.sleep(100)
            }
            SpeedTest.measure(SpeedTest.localProxy(port), cancelled)
        } catch (e: Throwable) {
            if (!cancelled()) VpnHub.d("V2Ray speed test ${s0.name}: ${e.message}")
            -2
        } finally {
            runCatching { c.stopLoop() }
        }
    }

    /**
     * kind: "ping", "delay", "smart" (ping everything, then real delay for the servers that answered) or
     * "speed" (v2.2: download speed test, one server at a time).
     */
    fun test(ctx: Context, prefs: Prefs, servers: List<V2Server>, kind: String) {
        if (servers.isEmpty()) return
        cancel()
        val gen = ++generation
        this.kind = kind
        val app = ctx.applicationContext
        val par = prefs.v2TestParallel.coerceIn(2, 64)
        val p = Executors.newFixedThreadPool(when (kind) { "ping" -> 48; "speed" -> 1; else -> par }) { r -> Thread(r, "v2test").apply { isDaemon = true } }
        pool = p
        total.set(servers.size); done.set(0); ok.set(0)
        VpnHub.i("V2Ray ${when (kind) { "ping" -> "ping"; "delay" -> "real-delay"; "speed" -> "download speed"; else -> "smart" }} test: ${servers.size} server(s)…")
        fun finish() {
            if (gen == generation && done.incrementAndGet() >= total.get()) {
                VpnHub.i("V2Ray test finished: ${ok.get()}/${total.get()} working")
                main.post { listeners.forEach { runCatching { it() } } }
            }
            notifyUi()
        }
        fun runDelay(list: List<V2Server>) {
            for (s in list) p.execute {
                if (gen != generation) return@execute
                running += s.id; notifyUi()
                val ms = realDelay(app, prefs, s)
                running -= s.id
                if (gen != generation) return@execute
                if (ms > 0) ok.incrementAndGet()
                V2Store.setDelay(s.id, ms)
                finish()
            }
        }
        when (kind) {
            "delay" -> runDelay(servers)
            "speed" -> for (s in servers) p.execute {
                if (gen != generation) return@execute
                running += s.id; notifyUi()
                val kbps = speed(app, prefs, s) { gen != generation }
                running -= s.id
                if (gen != generation) return@execute
                if (kbps > 0) { ok.incrementAndGet(); VpnHub.i("Speed ✓ ${s.name} – ${SpeedTest.format(kbps)}") }
                else VpnHub.w("Speed ✗ ${s.name}")
                V2Store.setSpeed(s.id, kbps)
                finish()
            }
            else -> {
                val answered = java.util.Collections.synchronizedList(ArrayList<V2Server>())
                val pingDone = AtomicInteger()
                val udp = servers.filter { it.protocol == "hysteria2" }
                val tcp = servers.filter { it.protocol != "hysteria2" }
                if (kind == "ping") total.set(tcp.size)
                val pingPool = if (kind == "smart") Executors.newFixedThreadPool(48) { r -> Thread(r, "v2ping").apply { isDaemon = true } } else p
                for (s in tcp) pingPool.execute {
                    if (gen != generation) return@execute
                    running += s.id; notifyUi()
                    val ms = tcpPing(s)
                    running -= s.id
                    if (gen != generation) return@execute
                    V2Store.setPing(s.id, ms)
                    if (ms > 0) answered += s
                    if (kind == "ping") { if (ms > 0) ok.incrementAndGet(); finish() }
                    else if (pingDone.incrementAndGet() == tcp.size) {
                        pingPool.shutdown()
                        // phase 2: real delay, fastest pings first (max 300 + every Hysteria2 server)
                        val next = answered.sortedBy { it.pingMs }.take(300) + udp
                        if (gen == generation) {
                            total.set(next.size); done.set(0)
                            VpnHub.i("Smart test: ${answered.size}/${tcp.size} answered the ping – measuring real delay of ${next.size}")
                            if (next.isEmpty()) { total.set(0); main.post { listeners.forEach { runCatching { it() } } } }
                            runDelay(next)
                        }
                    }
                }
                if (kind == "smart" && tcp.isEmpty()) { pingPool.shutdown(); total.set(udp.size); runDelay(udp) }
            }
        }
        notifyUi()
    }

    fun cancel() {
        generation++
        pool?.shutdownNow(); pool = null
        running.clear(); total.set(0); done.set(0)
        main.post { listeners.forEach { runCatching { it() } } }
    }
}
