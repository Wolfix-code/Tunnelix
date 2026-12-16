package com.tunnelix.app

import android.os.Handler
import android.os.Looper
import com.tunnelix.core.IpTunnel
import com.tunnelix.core.NegotiatedInfo
import com.tunnelix.core.NetStack
import com.tunnelix.core.ProxyServer
import com.tunnelix.core.TunnelDns
import com.tunnelix.core.SocketProtector
import com.tunnelix.core.VpnLogger
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Tests servers by performing a full SSTP + PPP handshake (TLS, auth, IPCP) and disconnecting again.
 * Results update each server's ✓ / ✗ mark automatically.
 * v2.2: [speed] = after the handshake, a download speed test runs through the tunnel (one server at a time,
 * so the servers do not share the bandwidth).
 */
object Tester {
    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    val running: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val clients = ConcurrentHashMap<String, IpTunnel>()
    @Volatile private var pool: ExecutorService? = null
    @Volatile private var generation = 0
    val total = AtomicInteger(); val done = AtomicInteger(); val ok = AtomicInteger()
    /** True while the current run is a download speed test. */
    @Volatile var speedRun = false; private set

    val isBusy get() = running.isNotEmpty() || (pool?.isTerminated == false && done.get() < total.get())

    fun addListener(l: () -> Unit) = listeners.add(l)
    fun removeListener(l: () -> Unit) = listeners.remove(l)
    private fun notifyUi() = main.post { listeners.forEach { runCatching { it() } } }

    fun test(prefs: Prefs, servers: List<ServerEntry>, speed: Boolean = false) {
        if (servers.isEmpty()) return
        cancel()
        val gen = ++generation
        speedRun = speed
        total.set(servers.size); done.set(0); ok.set(0)
        val p = Executors.newFixedThreadPool(if (speed) 1 else minOf(4, servers.size)) { r -> Thread(r, "tester").apply { isDaemon = true } }
        pool = p
        VpnHub.i(if (speed) "Download speed test: ${servers.size} server(s), one at a time…" else "Testing ${servers.size} server(s)…")
        for (s in servers) p.execute {
            if (gen != generation) return@execute
            running += s.id; notifyUi()
            val quiet = object : VpnLogger { override fun log(level: Char, msg: String) {} }
            val c = try { Tunnels.create(prefs, s, quiet, SocketProtector.NONE, timeoutMs = 10000) } catch (e: Exception) {
                Store.setStatus(s.id, LastStatus.FAILED, e.message ?: "Invalid configuration")
                if (speed) Store.setSpeed(s.id, -2)
                running -= s.id
                if (gen == generation) done.incrementAndGet()
                notifyUi(); return@execute
            }
            clients[s.id] = c
            val t0 = System.currentTimeMillis()
            try {
                val info = c.connect()
                val ms = System.currentTimeMillis() - t0
                if (s.protocol == PROTO_WG && gen == generation) Store.setPing(s.id, ms.toInt())
                if (speed && gen == generation) {
                    val kbps = try { measure(c, info, quiet) { gen != generation } } catch (e: Exception) {
                        if (gen == generation) {
                            Store.setSpeed(s.id, -2)
                            Store.setStatus(s.id, LastStatus.OK, "Connected in $ms ms · speed test failed: ${e.message}")
                            VpnHub.w("Speed ✗ ${s.name} (${s.shownAddress}) – ${e.message}")
                        }
                        -1
                    }
                    if (kbps > 0 && gen == generation) {
                        ok.incrementAndGet()
                        Store.setSpeed(s.id, kbps)
                        Store.setStatus(s.id, LastStatus.OK, "Download ${SpeedTest.format(kbps)} · connected in $ms ms · ${s.protocolLabel}")
                        VpnHub.i("Speed ✓ ${s.name} (${s.shownAddress}) – ${SpeedTest.format(kbps)}")
                    }
                } else if (gen == generation) {
                    ok.incrementAndGet()
                    Store.setStatus(s.id, LastStatus.OK, "Test OK in $ms ms · ${s.protocolLabel} · ${info.tlsProtocol} · ${info.auth}")
                    VpnHub.i("Test ✓ ${s.name} (${s.shownAddress}) – ${ms} ms")
                }
            } catch (e: Exception) {
                if (gen == generation) {
                    Store.setStatus(s.id, LastStatus.FAILED, e.message ?: e.javaClass.simpleName)
                    if (speed) Store.setSpeed(s.id, -2)
                    VpnHub.w("Test ✗ ${s.name} (${s.shownAddress}) – ${e.message}")
                }
            } finally {
                try { c.disconnect() } catch (_: Exception) {}
                clients.remove(s.id)
                running -= s.id
                if (gen == generation && done.incrementAndGet() == total.get())
                    VpnHub.i(if (speed) "Speed test finished: ${ok.get()}/${total.get()} servers measured" else "Test finished: ${ok.get()}/${total.get()} servers working")
                notifyUi()
            }
        }
        p.shutdown()
        notifyUi()
    }

    /** Download test through a connected tunnel: user-space TCP/IP stack → local HTTP proxy → [SpeedTest]. */
    fun measure(c: IpTunnel, info: NegotiatedInfo, log: VpnLogger, cancelled: () -> Boolean): Int {
        val ip = info.localIPv4 ?: throw java.io.IOException("The server assigned no IPv4 address")
        val stack = NetStack(ip, info.mtu, { b, o, l -> c.sendIpPacket(b, o, l) }, log)
        c.packetSink = { b, o, l -> stack.input(b, o, l) }
        val px = ProxyServer(stack, TunnelDns(stack, info.dnsServers, log), java.net.InetAddress.getByName("127.0.0.1"), 0, log)
        try {
            px.start()
            return SpeedTest.measure(SpeedTest.localProxy(px.boundPort), cancelled)
        } finally {
            runCatching { px.stop() }
            runCatching { stack.close() }
        }
    }

    fun cancel() {
        generation++
        pool?.shutdownNow(); pool = null
        clients.values.forEach { c -> Thread { runCatching { c.disconnect() } }.start() }
        clients.clear(); running.clear()
        total.set(0); done.set(0)
        notifyUi()
    }
}
