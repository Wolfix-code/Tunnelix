package com.tunnelix.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/** DNS over the tunnel (UDP through [NetStack]) with a small TTL cache. */
class TunnelDns(private val stack: NetStack, servers: List<InetAddress>, private val log: VpnLogger) {
    private val servers: List<Inet4Address> = (servers.filterIsInstance<Inet4Address>() +
        listOf("8.8.8.8", "1.1.1.1").map { InetAddress.getByName(it) as Inet4Address }).distinct()
    private class Entry(val addrs: List<Inet4Address>, val expires: Long)
    private val cache = ConcurrentHashMap<String, Entry>()
    private val rnd = SecureRandom()

    fun resolve(nameIn: String): List<Inet4Address> {
        val name = nameIn.trim().trimEnd('.').lowercase()
        if (isIpLiteral(name)) {
            val a = InetAddress.getByName(name)
            if (a is Inet4Address) return listOf(a)
            throw IOException("IPv6 targets are not supported in proxy mode")
        }
        if (name == "localhost") throw IOException("Refusing to proxy to localhost")
        cache[name]?.let { if (it.expires > System.currentTimeMillis()) return it.addrs }
        var lastErr = "no answer"
        for (attempt in 0 until 2) for (srv in servers) {
            val id = rnd.nextInt(65536)
            val reply = stack.udpRequest(srv, 53, query(id, name), if (attempt == 0) 2000 else 3500) ?: continue
            try {
                val (addrs, ttl) = parse(reply, id) ?: continue
                if (addrs.isEmpty()) { lastErr = "no IPv4 address for $name"; continue }
                cache[name] = Entry(addrs, System.currentTimeMillis() + ttl.coerceIn(30, 3600) * 1000L)
                return addrs
            } catch (e: IOException) { lastErr = e.message ?: lastErr }
        }
        throw IOException("DNS lookup failed for $name ($lastErr)")
    }

    private fun query(id: Int, name: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf((id ushr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in name.split('.')) {
            val b = java.net.IDN.toASCII(label).toByteArray()
            if (b.isEmpty() || b.size > 63) throw IOException("Bad host name: $name")
            out.write(b.size); out.write(b)
        }
        out.write(byteArrayOf(0, 0, 1, 0, 1))
        return out.toByteArray()
    }

    /** Returns (A records, min TTL) or null if the packet is not our reply. */
    private fun parse(r: ByteArray, id: Int): Pair<List<Inet4Address>, Int>? {
        if (r.size < 12 || NetStack.u16(r, 0) != id) return null
        val rcode = r[3].toInt() and 0x0F
        if (rcode == 3) throw IOException("no such domain")
        if (rcode != 0) throw IOException("DNS error code $rcode")
        val qd = NetStack.u16(r, 4); val an = NetStack.u16(r, 6)
        var p = 12
        repeat(qd) { p = skipName(r, p) + 4 }
        val res = ArrayList<Inet4Address>(); var ttl = Int.MAX_VALUE
        repeat(an) {
            p = skipName(r, p)
            if (p + 10 > r.size) return res to ttl
            val type = NetStack.u16(r, p); val t = NetStack.s32(r, p + 4); val rdl = NetStack.u16(r, p + 8)
            p += 10
            if (type == 1 && rdl == 4 && p + 4 <= r.size) {
                res += InetAddress.getByAddress(r.copyOfRange(p, p + 4)) as Inet4Address
                ttl = minOf(ttl, maxOf(t, 0))
            }
            p += rdl
        }
        return res to (if (ttl == Int.MAX_VALUE) 300 else ttl)
    }

    private fun skipName(r: ByteArray, start: Int): Int {
        var p = start
        while (p < r.size) {
            val l = r[p].toInt() and 0xFF
            if (l == 0) return p + 1
            if (l and 0xC0 == 0xC0) return p + 2
            p += l + 1
        }
        throw IOException("Malformed DNS reply")
    }
}

/**
 * A local "mixed" proxy: SOCKS5, SOCKS4/4a and HTTP (CONNECT and plain absolute-URI requests)
 * on a single port. Every outgoing connection goes through the tunnel via [NetStack].
 */
/** A bidirectional byte stream: a TCP connection through the tunnel or a normal socket. */
interface ProxyConn {
    fun write(b: ByteArray, off: Int, len: Int)
    fun read(b: ByteArray, off: Int, len: Int): Int
    fun shutdownOutput()
    fun abort()
    fun close()
}

fun interface Dialer { fun open(host: String, port: Int): ProxyConn }

private class TunnelConn(val c: TcpConn) : ProxyConn {
    override fun write(b: ByteArray, off: Int, len: Int) = c.write(b, off, len)
    override fun read(b: ByteArray, off: Int, len: Int) = c.read(b, off, len)
    override fun shutdownOutput() = c.shutdownOutput()
    override fun abort() = c.abort()
    override fun close() = c.close()
}

class SocketConn(val s: Socket) : ProxyConn {
    private val ins = s.getInputStream(); private val out = s.getOutputStream()
    override fun write(b: ByteArray, off: Int, len: Int) { out.write(b, off, len) }
    override fun read(b: ByteArray, off: Int, len: Int): Int = ins.read(b, off, len)
    override fun shutdownOutput() { try { s.shutdownOutput() } catch (_: Exception) {} }
    override fun abort() { try { s.setSoLinger(true, 0); s.close() } catch (_: Exception) {} }
    override fun close() { try { s.close() } catch (_: Exception) {} }
}

/** Connects through the tunnel (user-space TCP/IP stack). Destinations whose IP matches a bypass rule go [direct]. */
class TunnelDialer(private val stack: NetStack, private val dns: TunnelDns,
                   private val rules: BypassRules = BypassRules.EMPTY, private val direct: Dialer? = null) : Dialer {
    override fun open(host: String, port: Int): ProxyConn {
        val addrs = dns.resolve(host)
        if (direct != null && rules.hasIps) addrs.firstOrNull { rules.matchIp(it) }?.let { return direct.open(it.hostAddress!!, port) }
        var last: IOException? = null
        for (a in addrs.take(3)) {
            try { return TunnelConn(stack.connect(a, port, 15000)) } catch (e: IOException) { last = e }
        }
        throw last ?: IOException("Cannot connect to $host")
    }
}

/**
 * Normal OS socket. With [protect] (Android VpnService.protect) the socket bypasses the VPN — used for "direct" traffic
 * while the VPN is up. Without it, the socket follows the system routing table.
 */
class SocketDialer(private val protect: ((Socket) -> Boolean)? = null, private val timeoutMs: Int = 15000) : Dialer {
    override fun open(host: String, port: Int): ProxyConn {
        val all = InetAddress.getAllByName(host).sortedBy { if (it is java.net.Inet4Address) 0 else 1 }
        var last: IOException? = null
        for (a in all.take(3)) {
            val s = Socket()
            try {
                s.tcpNoDelay = true               // forces the fd to exist before protect()
                protect?.invoke(s)
                s.connect(InetSocketAddress(a, port), timeoutMs)
                return SocketConn(s)
            } catch (e: IOException) { last = e; try { s.close() } catch (_: Exception) {} }
        }
        throw last ?: IOException("Cannot connect to $host")
    }
}

class ProxyServer(
    private val tunnel: Dialer,
    private val direct: Dialer?,
    private val rules: BypassRules,
    private val bind: InetAddress,
    val port: Int,
    private val log: VpnLogger,
    private val appName: String = "Tunnelix",
    /** Required from every non-loopback client when set (LAN sharing). */
    private val auth: ProxyAuth? = null,
    /** Refuse clients that are not on a private network (protects against becoming an open proxy). */
    private val privateOnly: Boolean = false,
) {
    constructor(stack: NetStack, dns: TunnelDns, bind: InetAddress, port: Int, log: VpnLogger, appName: String = "Tunnelix")
        : this(TunnelDialer(stack, dns), null, BypassRules.EMPTY, bind, port, log, appName)

    @Volatile private var warnedPublic = false
    private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "proxy").apply { isDaemon = true } }
    private val clients = ConcurrentHashMap.newKeySet<Socket>()
    val active = AtomicInteger()
    val total = AtomicInteger()
    @Volatile private var running = false
    /** Actual listening port (differs from [port] when 0 = any free port was requested). */
    @Volatile var boundPort = port; private set

    fun start() {
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(bind, port), 128)
        server = ss
        boundPort = ss.localPort
        running = true
        Thread({ acceptLoop(ss) }, "proxy-accept").apply { isDaemon = true; start() }
        log.i("Proxy listening on ${bind.hostAddress}:$boundPort (SOCKS5 / SOCKS4 / HTTP${if (auth != null) ", login required for other devices" else ""})")
    }

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        clients.forEach { try { it.close() } catch (_: Exception) {} }
        clients.clear()
        pool.shutdownNow()
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running) {
            val s = try { ss.accept() } catch (e: IOException) { if (running) log.w("Proxy accept: ${e.message}"); break }
            clients += s
            pool.execute { handle(s) }
        }
    }

    private fun handle(s: Socket) {
        active.incrementAndGet(); total.incrementAndGet()
        try {
            val peer = s.inetAddress
            if (privateOnly && !isPrivateClient(peer)) {
                if (!warnedPublic) { warnedPublic = true; log.w("Proxy: refused client ${peer.hostAddress} (not on a private network)") }
                return
            }
            needAuth.set(auth != null && !peer.isLoopbackAddress)
            s.tcpNoDelay = true
            s.soTimeout = 30000
            val ins = PushbackInputStream(s.getInputStream(), 1)
            val out = s.getOutputStream()
            val first = ins.read()
            if (first < 0) return
            ins.unread(first)
            when (first) {
                5 -> socks5(s, ins, out)
                4 -> socks4(s, ins, out)
                else -> http(s, ins, out)
            }
        } catch (e: Exception) {
            log.d("proxy: ${e.message}")
        } finally {
            try { s.close() } catch (_: Exception) {}
            clients -= s
            active.decrementAndGet()
        }
    }

    private fun readN(ins: InputStream, n: Int): ByteArray {
        val b = ByteArray(n); var o = 0
        while (o < n) { val k = ins.read(b, o, n - o); if (k < 0) throw IOException("Unexpected EOF"); o += k }
        return b
    }

    private val needAuth = object : ThreadLocal<Boolean>() { override fun initialValue() = false }   // withInitial needs API 26

    private fun open(host: String, port: Int): ProxyConn {
        if (direct != null && rules.matchHost(host)) {
            log.d("direct: $host:$port")
            return direct.open(host, port)
        }
        return tunnel.open(host, port)
    }

    // ---------------------------------------------------------------- SOCKS

    private fun socks5(s: Socket, ins: InputStream, out: OutputStream) {
        val hdr = readN(ins, 2)
        val methods = readN(ins, hdr[1].toInt() and 0xFF)
        if (needAuth.get()) {
            if (methods.none { it.toInt() == 2 }) { out.write(byteArrayOf(5, 0xFF.toByte())); out.flush(); return }
            out.write(byteArrayOf(5, 2)); out.flush()
            readN(ins, 1)                                                     // sub-negotiation version (1)
            val u = String(readN(ins, readN(ins, 1)[0].toInt() and 0xFF), Charsets.UTF_8)
            val p = String(readN(ins, readN(ins, 1)[0].toInt() and 0xFF), Charsets.UTF_8)
            val ok = auth!!.check(u, p)
            out.write(byteArrayOf(1, if (ok) 0 else 1)); out.flush()
            if (!ok) { log.w("Proxy: wrong username/password from ${s.inetAddress.hostAddress}"); return }
        } else {
            if (methods.none { it.toInt() == 0 }) { out.write(byteArrayOf(5, 0xFF.toByte())); return }
            out.write(byteArrayOf(5, 0)); out.flush()
        }
        val req = readN(ins, 4)
        val cmd = req[1].toInt(); val atyp = req[3].toInt()
        val host = when (atyp) {
            1 -> InetAddress.getByAddress(readN(ins, 4)).hostAddress
            3 -> String(readN(ins, readN(ins, 1)[0].toInt() and 0xFF), Charsets.US_ASCII)
            4 -> { readN(ins, 16); readN(ins, 2); socksReply(out, 8); return }
            else -> { socksReply(out, 8); return }
        }
        val pb = readN(ins, 2)
        val port = ((pb[0].toInt() and 0xFF) shl 8) or (pb[1].toInt() and 0xFF)
        if (cmd != 1) { socksReply(out, 7); return } // only CONNECT
        val conn = try { open(host, port) } catch (e: IOException) {
            log.d("SOCKS5 $host:$port failed: ${e.message}")
            socksReply(out, if (e.message?.contains("refused") == true) 5 else if (e.message?.contains("DNS") == true) 4 else 1); return
        }
        socksReply(out, 0)
        relay(s, ins, out, conn, "$host:$port")
    }

    private fun socksReply(out: OutputStream, rep: Int) {
        out.write(byteArrayOf(5, rep.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
    }

    private fun socks4(s: Socket, ins: InputStream, out: OutputStream) {
        val h = readN(ins, 8)
        val cmd = h[1].toInt()
        val port = ((h[2].toInt() and 0xFF) shl 8) or (h[3].toInt() and 0xFF)
        val ip = h.copyOfRange(4, 8)
        readZ(ins) // user id
        val host = if (ip[0].toInt() == 0 && ip[1].toInt() == 0 && ip[2].toInt() == 0 && ip[3].toInt() != 0) readZ(ins) // 4a
                   else InetAddress.getByAddress(ip).hostAddress
        fun reply(ok: Boolean) { out.write(byteArrayOf(0, if (ok) 0x5A else 0x5B, 0, 0, 0, 0, 0, 0)); out.flush() }
        if (cmd != 1 || needAuth.get()) { reply(false); return }   // SOCKS4 has no password support
        val conn = try { open(host, port) } catch (e: IOException) { reply(false); return }
        reply(true)
        relay(s, ins, out, conn, "$host:$port")
    }

    private fun readZ(ins: InputStream): String {
        val sb = StringBuilder()
        while (sb.length < 512) { val c = ins.read(); if (c <= 0) break; sb.append(c.toChar()) }
        return sb.toString()
    }

    // ---------------------------------------------------------------- HTTP

    private fun http(s: Socket, ins: InputStream, out: OutputStream) {
        val head = readHead(ins) ?: return
        val lines = head.split("\r\n")
        val parts = lines[0].split(' ')
        if (parts.size < 3) { httpError(out, 400, "Bad Request"); return }
        val (method, target, version) = Triple(parts[0], parts[1], parts[2])
        if (needAuth.get()) {
            val cred = lines.drop(1).firstOrNull { it.substringBefore(':').trim().equals("proxy-authorization", true) }
                ?.substringAfter(':')?.trim()
            val ok = cred != null && cred.startsWith("Basic ", true) &&
                (b64(cred.substring(6).trim())?.let { auth!!.check(it.substringBefore(':'), it.substringAfter(':', "")) } ?: false)
            if (!ok) {
                out.write(("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"$appName\"\r\n" +
                    "Content-Length: 0\r\nConnection: close\r\n\r\n").toByteArray()); out.flush()
                return
            }
        }
        if (method.equals("CONNECT", true)) {
            val hp = AddressParser.parse(target, 443) ?: run { httpError(out, 400, "Bad Request"); return }
            val conn = try { open(hp.first, hp.second) } catch (e: IOException) { httpError(out, 502, "Bad Gateway", e.message); return }
            out.write("HTTP/1.1 200 Connection established\r\nProxy-Agent: $appName\r\n\r\n".toByteArray()); out.flush()
            relay(s, ins, out, conn, target)
            return
        }
        if (!target.startsWith("http://", true)) {
            if (target.startsWith("https://", true)) { httpError(out, 400, "Bad Request", "Use CONNECT for https"); return }
            val body = "<html><body style='font-family:sans-serif'><h2>$appName proxy is running</h2>" +
                "<p>Use this address as an HTTP or SOCKS5 proxy. Active connections: ${active.get()}</p></body></html>"
            out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${body.toByteArray().size}\r\n" +
                "Connection: close\r\n\r\n$body").toByteArray()); out.flush()
            return
        }
        val rest = target.substring(7)
        val authority = rest.substringBefore('/').substringBefore('?')
        val path = rest.substring(authority.length).ifEmpty { "/" }.let { if (it.startsWith("?")) "/$it" else it }
        val hp = AddressParser.parse(authority, 80) ?: run { httpError(out, 400, "Bad Request"); return }
        val sb = StringBuilder("$method $path $version\r\n")
        var hasHost = false
        for (l in lines.drop(1)) {
            if (l.isEmpty()) continue
            val name = l.substringBefore(':').trim().lowercase()
            if (name.startsWith("proxy-") || name == "connection" || name == "keep-alive") continue
            if (name == "host") hasHost = true
            sb.append(l).append("\r\n")
        }
        if (!hasHost) sb.append("Host: ").append(authority).append("\r\n")
        sb.append("Connection: close\r\n\r\n")
        val conn = try { open(hp.first, hp.second) } catch (e: IOException) { httpError(out, 502, "Bad Gateway", e.message); return }
        val req = sb.toString().toByteArray(Charsets.ISO_8859_1)
        try { conn.write(req, 0, req.size) } catch (e: IOException) { conn.abort(); httpError(out, 502, "Bad Gateway", e.message); return }
        relay(s, ins, out, conn, authority)
    }

    private fun b64(s: String): String? { return try {
        val tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val o = java.io.ByteArrayOutputStream(); var acc = 0; var bits = 0
        for (ch in s) {
            if (ch == '=') break
            val v = tbl.indexOf(ch); if (v < 0) return null
            acc = (acc shl 6) or v; bits += 6
            if (bits >= 8) { bits -= 8; o.write((acc shr bits) and 0xFF) }
        }
        o.toString("UTF-8")
    } catch (_: Exception) { null } }

    private fun readHead(ins: InputStream): String? {
        val buf = java.io.ByteArrayOutputStream()
        var state = 0
        while (buf.size() < 65536) {
            val c = ins.read()
            if (c < 0) return null
            buf.write(c)
            state = when {
                c == '\r'.code && (state == 0 || state == 2) -> state + 1
                c == '\n'.code && (state == 1 || state == 3) -> state + 1
                else -> 0
            }
            if (state == 4) return buf.toString("ISO-8859-1").removeSuffix("\r\n\r\n")
        }
        return null
    }

    private fun httpError(out: OutputStream, code: Int, text: String, detail: String? = null) {
        val body = "$code $text${detail?.let { ": $it" } ?: ""}\n"
        out.write("HTTP/1.1 $code $text\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray())
        out.flush()
    }

    // ---------------------------------------------------------------- relay

    private fun relay(s: Socket, ins: InputStream, out: OutputStream, conn: ProxyConn, label: String) {
        s.soTimeout = 0
        val up = Thread({
            val b = ByteArray(16 * 1024)
            try {
                while (true) { val n = ins.read(b); if (n < 0) break; if (n > 0) conn.write(b, 0, n) }
                conn.shutdownOutput()
            } catch (e: Exception) {
                conn.abort()
            }
        }, "proxy-up").apply { isDaemon = true; start() }
        val b = ByteArray(32 * 1024)
        try {
            while (true) { val n = conn.read(b, 0, b.size); if (n < 0) break; out.write(b, 0, n) }
            out.flush()
            try { s.shutdownOutput() } catch (_: Exception) {}
            up.join(30000)
        } catch (e: Exception) {
            log.d("relay $label: ${e.message}")
        } finally {
            conn.close()
            try { s.close() } catch (_: Exception) {}
            up.join(2000)
        }
    }
}
