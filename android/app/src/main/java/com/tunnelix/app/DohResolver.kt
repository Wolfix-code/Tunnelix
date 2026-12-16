package com.tunnelix.app

import android.util.Base64
import com.tunnelix.core.SocketProtector
import com.tunnelix.core.VpnLogger
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * v2.3: resolves server names through encrypted DNS (RFC 8484, wire format over HTTPS GET) when the system DNS is
 * poisoned. The DoH servers are given as IP URLs (https://1.1.1.1/dns-query), so no DNS is needed to reach them.
 * Used before tests and connections of every protocol (each has its own switch); the app resolves the name itself and
 * hands the address to the protocol code / Xray. Answers are cached for their TTL (60 s – 30 min).
 *
 * The HTTPS request is made on a plain socket that goes through [protector] first, so it also works while the VPN is
 * up (reconnects). HTTP/1.1 only – servers that insist on HTTP/2 (Quad9 answers 505) are reported as such.
 */
object DohResolver {
    enum class Mode { OFF, AUTO, ALWAYS }

    val DEFAULTS = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "tls://9.9.9.9",                       // Quad9: DNS over TLS (port 853) – its DoH needs HTTP/2
        "https://208.67.222.222/dns-query",
        "https://94.140.14.14/dns-query",
        "https://1.0.0.1/dns-query",
        "https://8.8.4.4/dns-query",
    )

    // ------------------------------------------------------------------ configuration (set from Prefs)

    @Volatile var mode = Mode.AUTO; private set
    @Volatile var servers: List<String> = DEFAULTS; private set
    @Volatile private var forSstp = true
    @Volatile private var forL2tp = true
    @Volatile private var forOvpn = true
    @Volatile private var forV2 = true
    @Volatile private var forWg = true
    /** Set by the VPN services while a tunnel is up, so the DoH sockets bypass it. */
    @Volatile var protector: SocketProtector = SocketProtector.NONE
    @Volatile var log: VpnLogger = VpnHub

    /** Applies the settings. Changing the server list clears the cache. */
    fun configure(mode: Mode, list: List<String>, sstp: Boolean, l2tp: Boolean, ovpn: Boolean, v2: Boolean, wg: Boolean = true) {
        val l = list.map { normalize(it) }.filter { it.isNotEmpty() }.distinct().ifEmpty { DEFAULTS }
        if (l != servers) clearCache()
        this.mode = mode; servers = l
        forSstp = sstp; forL2tp = l2tp; forOvpn = ovpn; forV2 = v2; forWg = wg
    }

    fun modeOf(name: String): Mode = runCatching { Mode.valueOf(name.uppercase()) }.getOrDefault(Mode.AUTO)

    /** "sstp", "l2tp", "ovpn", "v2", "wg"; anything else (scanner, tools) follows the mode only. */
    fun enabledFor(proto: String): Boolean = mode != Mode.OFF && when (proto.lowercase()) {
        "sstp" -> forSstp
        "l2tp", "ipsec" -> forL2tp
        "ovpn", "openvpn" -> forOvpn
        "v2", "v2ray", "xray" -> forV2
        "wg", "wireguard" -> forWg
        else -> true
    }

    /** "1.1.1.1" or "dns.example/dns-query" → full https URL; "tls://9.9.9.9" stays DNS over TLS; "" when it can't be one. */
    fun normalize(s0: String): String {
        var s = s0.trim().trimEnd(',', ';')
        if (s.isEmpty()) return ""
        if (s.startsWith("tls://", true)) return dot(s)?.let { (h, port) -> "tls://" + (if (h.contains(':')) "[$h]" else h) + if (port != 853) ":$port" else "" } ?: ""
        if (!s.contains("://")) s = "https://" + if (s.contains('/')) s else ((if (s.count { it == ':' } >= 2 && !s.startsWith("[")) "[$s]" else s) + "/dns-query")
        return try { val u = URL(s); if (u.protocol == "https" && u.host.isNotEmpty()) u.toString() else "" } catch (_: Exception) { "" }
    }

    // ------------------------------------------------------------------ cache

    private class Entry(val ips: List<InetAddress>, val expires: Long, val via: String)
    private val cache = ConcurrentHashMap<String, Entry>()
    fun clearCache() = cache.clear()
    private fun key(host: String, v6: Boolean) = (if (v6) "6|" else "4|") + host.lowercase().trimEnd('.')

    // ------------------------------------------------------------------ resolve (blocking)

    /**
     * Resolves [host] for [proto] honouring the mode and the per-protocol switch. IP literals come back unchanged.
     * Throws [UnknownHostException] when nothing answers. [ipv6]: also ask for AAAA (IPv4 always first).
     */
    fun resolve(host0: String, proto: String, ipv6: Boolean = false): List<InetAddress> {
        val host = host0.trim().removePrefix("[").removeSuffix("]")
        if (host.isEmpty()) throw UnknownHostException("empty host")
        literal(host)?.let { return listOf(it) }
        if (!enabledFor(proto)) return system(host, ipv6)
        cache[key(host, ipv6)]?.takeIf { it.expires > System.currentTimeMillis() }?.let { return it.ips }

        if (mode == Mode.ALWAYS) {
            val (d, via) = dohResolve(host, ipv6)
            if (d.isNotEmpty()) { log.i("DoH: $host → ${fmt(d)} (via $via)"); return d }
            log.w("DoH: no DoH server answered for $host – falling back to the system DNS")
            return system(host, ipv6)
        }

        // AUTO: system first, DoH when it fails or looks filtered
        var sys: List<InetAddress> = emptyList()
        val reason = try {
            sys = system(host, ipv6)
            if (sys.all { looksPoisoned(it) }) "system DNS gave ${sys.first().hostAddress} – poisoned" else return sys
        } catch (e: InterruptedException) { throw e } catch (e: Exception) { "system DNS failed: ${short(e)}" }

        val (d, via) = dohResolve(host, ipv6)
        if (d.isNotEmpty()) { log.i("DoH: $host → ${fmt(d)} ($reason; via $via)"); return d }
        if (sys.isNotEmpty()) { log.w("DoH: no DoH server answered for $host; using the system answer ${fmt(sys)}"); return sys }
        log.w("DoH: $host could not be resolved ($reason; no DoH server answered)")
        throw UnknownHostException(host)
    }

    /**
     * V2Ray: the app resolves the server name (Xray would use the poisoned system DNS) and gives Xray the IP; the name
     * stays as TLS SNI / Host header (see [IpScanner.retarget]). Returns [s] itself when nothing is to do or on failure.
     */
    fun forXray(s: com.tunnelix.core.V2Server): com.tunnelix.core.V2Server {
        val host = s.host.trim().removePrefix("[").removeSuffix("]")
        if (host.isEmpty() || isLiteral(host) || !enabledFor("v2")) return s
        val ip = try { resolveOne(host, "v2") } catch (e: Exception) { log.d("DoH: $host not resolved for V2Ray (${short(e)}) – Xray resolves it"); return s }
        val c = IpScanner.retarget(s, ip.hostAddress ?: return s, s.port, asNew = false)
        if (c.sni.isEmpty() && s.protocol == "hysteria2") c.sni = host
        return c
    }

    /** First address of [resolve] (IPv4 preferred unless [ipv6]). */
    fun resolveOne(host: String, proto: String, ipv6: Boolean = false): InetAddress = resolve(host, proto, ipv6).first()

    /** The address as text, or the host itself when it can't be resolved (callers then fail as before). */
    fun resolveText(host: String, proto: String, ipv6: Boolean = false): String =
        try { resolveOne(host, proto, ipv6).hostAddress ?: host } catch (_: Exception) { host }

    fun isLiteral(host: String) = literal(host.trim().removePrefix("[").removeSuffix("]")) != null

    private fun literal(h: String): InetAddress? {
        val v4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(h) && h.split('.').all { it.toInt() <= 255 }
        val v6 = h.contains(':') && Regex("^[0-9a-fA-F:.]+(%\\w+)?$").matches(h)
        return if (v4 || v6) runCatching { InetAddress.getByName(h) }.getOrNull() else null
    }

    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "doh").apply { isDaemon = true } }

    private fun system(host: String, ipv6: Boolean): List<InetAddress> {
        val f = pool.submit(java.util.concurrent.Callable { InetAddress.getAllByName(host).toList() })
        val all = try { f.get(5, TimeUnit.SECONDS) } catch (e: java.util.concurrent.TimeoutException) {
            f.cancel(true); throw UnknownHostException("$host: system DNS timed out")
        } catch (e: java.util.concurrent.ExecutionException) { throw (e.cause as? Exception) ?: UnknownHostException(host) }
        val ok = all.filter { it is Inet4Address || (ipv6 && it is Inet6Address) }.sortedBy { if (it is Inet4Address) 0 else 1 }
        if (ok.isEmpty()) throw UnknownHostException("$host: no address")
        return ok
    }

    // ------------------------------------------------------------------ DoH

    /**
     * Asks the configured DoH servers (the first two at once, the others 700 ms later) and returns the first
     * non-empty answer and the server that gave it. Uses and fills the cache. Never throws.
     */
    fun dohResolve(host0: String, ipv6: Boolean = false): Pair<List<InetAddress>, String> {
        val host = host0.trim().removePrefix("[").removeSuffix("]").trimEnd('.')
        literal(host)?.let { return listOf(it) to "literal" }
        cache[key(host, ipv6)]?.takeIf { it.expires > System.currentTimeMillis() }?.let { return it.ips to it.via + ", cached" }
        val list = servers
        val ecs = ExecutorCompletionService<Triple<List<InetAddress>, Int, String>>(pool)
        val futures = ArrayList<Future<Triple<List<InetAddress>, Int, String>>>()
        list.forEachIndexed { i, srv ->
            futures += ecs.submit {
                if (i >= 2) Thread.sleep(700)
                val (ips, ttl) = lookup(srv, host, ipv6)
                Triple(ips, ttl, srv)
            }
        }
        val deadline = System.currentTimeMillis() + 9000
        try {
            repeat(list.size) {
                val left = deadline - System.currentTimeMillis()
                if (left <= 0) return emptyList<InetAddress>() to ""
                val f = ecs.poll(left, TimeUnit.MILLISECONDS) ?: return emptyList<InetAddress>() to ""
                val r = try { f.get() } catch (_: Exception) { null }
                if (r != null && r.first.isNotEmpty()) {
                    val via = hostOf(r.third)
                    cache[key(host, ipv6)] = Entry(r.first, System.currentTimeMillis() + r.second.coerceIn(60, 1800) * 1000L, via)
                    return r.first to via
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            futures.forEach { it.cancel(true) }
        }
        return emptyList<InetAddress>() to ""
    }

    /** A (and AAAA when asked) through one DoH server: addresses (IPv4 first, filtered ones dropped) and the smallest TTL. */
    fun lookup(server: String, host: String, ipv6: Boolean, timeoutMs: Int = 6000): Pair<List<InetAddress>, Int> {
        val (a, t4) = query(server, host, 1, timeoutMs)
        val (b, t6) = if (ipv6) runCatching { query(server, host, 28, timeoutMs) }.getOrDefault(emptyList<InetAddress>() to Int.MAX_VALUE) else emptyList<InetAddress>() to Int.MAX_VALUE
        return (a + b).filter { !looksPoisoned(it) } to minOf(t4, t6)
    }

    /** v2.3.1: the provider behind a well-known server address (for the test results), "" when unknown. */
    fun providerName(server: String): String = when (hostOf(server.trim())) {
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", "cloudflare-dns.com", "one.one.one.one" -> "Cloudflare"
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", "dns.google" -> "Google"
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "9.9.9.11", "2620:fe::fe", "2620:fe::9", "dns.quad9.net" -> "Quad9"
        "208.67.222.222", "208.67.220.220", "doh.opendns.com" -> "OpenDNS"
        "94.140.14.14", "94.140.15.15", "dns.adguard-dns.com" -> "AdGuard"
        else -> ""
    }

    /** Test button: resolves [testHost] through one server. (ok, ms, "1.2.3.4" or the error). */
    fun testServer(server: String, testHost: String = "www.google.com"): Triple<Boolean, Int, String> {
        val url = normalize(server)
        if (url.isEmpty()) return Triple(false, 0, "not an https:// or tls:// address")
        val t0 = System.nanoTime()
        return try {
            val (ips, _) = lookup(url, testHost, false)
            val ms = ((System.nanoTime() - t0) / 1_000_000).toInt()
            if (ips.isNotEmpty()) Triple(true, ms, ips.take(2).joinToString(", ") { it.hostAddress ?: "" }) else Triple(false, ms, "empty answer")
        } catch (e: Exception) { Triple(false, ((System.nanoTime() - t0) / 1_000_000).toInt(), short(e)) }
    }

    /** "tls://host[:port]" → (host, port); null when malformed. */
    private fun dot(s: String): Pair<String, Int>? {
        val rest = s.substring(6).substringBefore('/').trim()
        if (rest.isEmpty()) return null
        val (h, p) = if (rest.startsWith("[")) rest.substringAfter('[').substringBefore(']') to rest.substringAfter("]", "").removePrefix(":")
            else if (rest.count { it == ':' } == 1) rest.substringBefore(':') to rest.substringAfter(':')
            else rest to ""
        val port = if (p.isEmpty()) 853 else p.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        return if (h.isEmpty() || h.contains(' ')) null else h to port
    }

    /** One RFC 7858 DNS-over-TLS query (2-byte length prefix) over a protected socket; the certificate must match the host or IP. */
    private fun queryDot(server: String, host: String, type: Int, timeoutMs: Int): Pair<List<InetAddress>, Int> {
        val (h, port) = dot(server) ?: throw IllegalArgumentException("bad DNS-over-TLS address")
        val addr = literal(h) ?: InetAddress.getByName(h)
        val raw = Socket()
        try {
            runCatching { protector.protect(raw) }
            raw.connect(InetSocketAddress(addr, port), minOf(timeoutMs, 4000))
            raw.soTimeout = timeoutMs
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, h, port, true) as SSLSocket
            ssl.use { sk ->
                sk.soTimeout = timeoutMs
                sk.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(h, sk.session))
                    throw SSLPeerUnverifiedException("certificate is not valid for $h")
                val q = buildQuery(host, type)
                val out = ByteArray(q.size + 2); out[0] = (q.size ushr 8).toByte(); out[1] = q.size.toByte(); System.arraycopy(q, 0, out, 2, q.size)
                sk.outputStream.write(out); sk.outputStream.flush()
                val din = java.io.DataInputStream(sk.inputStream)
                val n = din.readUnsignedShort()
                if (n < 12) throw java.io.IOException("short DNS answer")
                val m = ByteArray(n); din.readFully(m)
                return parseAnswer(m, type)
            }
        } finally { runCatching { raw.close() } }
    }

    /** One query for record type 1 (A) or 28 (AAAA): RFC 8484 GET (https://) or DNS over TLS (tls://). Returns the addresses and the smallest TTL. */
    fun query(server: String, host: String, type: Int, timeoutMs: Int = 6000): Pair<List<InetAddress>, Int> {
        if (server.startsWith("tls://", true)) return queryDot(server, host, type, timeoutMs)
        val u = URL(server)
        val h = u.host.removePrefix("[").removeSuffix("]")
        val port = if (u.port > 0) u.port else 443
        val b64 = Base64.encodeToString(buildQuery(host, type), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val path = (u.path.ifEmpty { "/dns-query" }) + (if (u.query.isNullOrEmpty()) "?" else "?${u.query}&") + "dns=" + b64
        val addr = literal(h) ?: InetAddress.getByName(h)   // a host-name URL needs one system lookup (bootstrap)
        val raw = Socket()
        try {
            runCatching { protector.protect(raw) }
            raw.connect(InetSocketAddress(addr, port), minOf(timeoutMs, 4000))
            raw.soTimeout = timeoutMs
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, h, port, true) as SSLSocket
            ssl.use { s ->
                s.soTimeout = timeoutMs
                s.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(h, s.session))
                    throw SSLPeerUnverifiedException("certificate is not valid for $h")
                val hostHeader = if (h.contains(':')) "[$h]" else h
                val req = "GET $path HTTP/1.1\r\nHost: $hostHeader${if (port != 443) ":$port" else ""}\r\nAccept: application/dns-message\r\n" +
                    "User-Agent: Tunnelix-DoH/1.0\r\nConnection: close\r\n\r\n"
                s.outputStream.write(req.toByteArray(Charsets.US_ASCII)); s.outputStream.flush()
                val body = readHttpBody(s.inputStream)
                return parseAnswer(body, type)
            }
        } finally { runCatching { raw.close() } }
    }

    /** Reads a whole HTTP/1.1 response (Content-Length, chunked or until close) and returns the body of a 2xx answer. */
    private fun readHttpBody(ins: InputStream): ByteArray {
        val buf = ByteArrayOutputStream()
        val tmp = ByteArray(4096)
        var headEnd = -1
        while (headEnd < 0) {
            val n = ins.read(tmp); if (n <= 0) throw IOException("connection closed")
            buf.write(tmp, 0, n)
            if (buf.size() > 65536) throw IOException("answer too large")
            headEnd = indexOf(buf.toByteArray(), "\r\n\r\n".toByteArray())
        }
        val all = buf.toByteArray()
        val head = String(all, 0, headEnd, Charsets.ISO_8859_1)
        val status = Regex("^HTTP/\\d(?:\\.\\d)? (\\d{3})").find(head)?.groupValues?.get(1)?.toInt() ?: throw IOException("not an HTTP answer")
        if (status !in 200..299) throw IOException("HTTP $status" + if (status == 505) " – the server needs HTTP/2" else "")
        val headers = head.lines().drop(1).associate { l -> l.substringBefore(':').trim().lowercase() to l.substringAfter(':', "").trim() }
        val rest = ByteArrayOutputStream().apply { write(all, headEnd + 4, all.size - headEnd - 4) }
        val len = headers["content-length"]?.toIntOrNull()
        val chunked = headers["transfer-encoding"]?.contains("chunked", true) == true
        while (true) {
            if (len != null && rest.size() >= len) break
            if (chunked && indexOf(rest.toByteArray(), "\r\n0\r\n".toByteArray()) >= 0 || chunked && rest.toByteArray().let { it.size >= 3 && String(it, 0, 3) == "0\r\n" }) break
            val n = ins.read(tmp); if (n <= 0) break
            rest.write(tmp, 0, n)
            if (rest.size() > 65536) throw IOException("answer too large")
        }
        val body = rest.toByteArray()
        return when {
            chunked -> dechunk(body)
            len != null -> body.copyOf(minOf(len, body.size))
            else -> body
        }
    }

    private fun dechunk(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var p = 0
        while (p < b.size) {
            val eol = indexOf(b, "\r\n".toByteArray(), p); if (eol < 0) break
            val size = String(b, p, eol - p, Charsets.US_ASCII).substringBefore(';').trim().toIntOrNull(16) ?: break
            if (size == 0) break
            val start = eol + 2
            if (start + size > b.size) { out.write(b, start, b.size - start); break }
            out.write(b, start, size)
            p = start + size + 2
        }
        return out.toByteArray()
    }

    private fun indexOf(a: ByteArray, pat: ByteArray, from: Int = 0): Int {
        outer@ for (i in from..a.size - pat.size) {
            for (j in pat.indices) if (a[i + j] != pat[j]) continue@outer
            return i
        }
        return -1
    }

    // ------------------------------------------------------------------ DNS wire format

    private fun buildQuery(host: String, type: Int): ByteArray {
        val out = ByteArrayOutputStream()
        // id 0 (RFC 8484 §4.1), flags: RD, 1 question
        out.write(byteArrayOf(0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        val ascii = runCatching { java.net.IDN.toASCII(host.trimEnd('.')) }.getOrDefault(host.trimEnd('.'))
        for (label in ascii.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            if (b.isEmpty() || b.size > 63) throw IllegalArgumentException("Bad host name: $host")
            out.write(b.size); out.write(b)
        }
        out.write(0)
        out.write(type shr 8); out.write(type and 0xFF)
        out.write(0); out.write(1)   // class IN
        return out.toByteArray()
    }

    private fun u16(m: ByteArray, p: Int) = ((m[p].toInt() and 0xFF) shl 8) or (m[p + 1].toInt() and 0xFF)

    private fun parseAnswer(m: ByteArray, want: Int): Pair<List<InetAddress>, Int> {
        val ips = ArrayList<InetAddress>()
        var ttlMin = Int.MAX_VALUE
        if (m.size < 12) throw IOException("short DNS answer")
        val rcode = m[3].toInt() and 0x0F
        if (rcode == 3) return ips to 300            // NXDOMAIN → empty
        if (rcode != 0) throw IOException("DNS error $rcode")
        val qd = u16(m, 4); val an = u16(m, 6)
        var p = 12
        repeat(qd) { p = skipName(m, p) + 4 }
        for (i in 0 until an) {
            if (p >= m.size) break
            p = skipName(m, p)
            if (p + 10 > m.size) break
            val type = u16(m, p)
            val ttl = ((m[p + 4].toLong() and 0xFF) shl 24 or ((m[p + 5].toLong() and 0xFF) shl 16) or ((m[p + 6].toLong() and 0xFF) shl 8) or (m[p + 7].toLong() and 0xFF))
                .coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            val len = u16(m, p + 8)
            p += 10
            if (p + len > m.size) break
            if (type == want && ((type == 1 && len == 4) || (type == 28 && len == 16))) {
                ips += InetAddress.getByAddress(m.copyOfRange(p, p + len))
                ttlMin = minOf(ttlMin, ttl)
            }
            p += len
        }
        return ips to (if (ttlMin == Int.MAX_VALUE) 300 else ttlMin)
    }

    private fun skipName(m: ByteArray, p0: Int): Int {
        var p = p0
        while (p < m.size) {
            val len = m[p].toInt() and 0xFF
            if (len == 0) return p + 1
            if (len and 0xC0 == 0xC0) return p + 2
            p += len + 1
        }
        return p
    }

    // ------------------------------------------------------------------ helpers

    /** Addresses a filtered resolver hands out instead of the real one (private, loopback, link-local, 10.10.34.x …). */
    fun looksPoisoned(a: InetAddress): Boolean {
        if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress || a.isMulticastAddress) return true
        val b = a.address
        if (a is Inet6Address) return a.isSiteLocalAddress || (b[0].toInt() and 0xFE) == 0xFC
        val b0 = b[0].toInt() and 0xFF; val b1 = b[1].toInt() and 0xFF
        return b0 == 10 || b0 == 0 || b0 == 127 || (b0 == 172 && (b1 and 0xF0) == 16) || (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254) || b0 >= 224
    }

    private fun hostOf(url: String) = if (url.startsWith("tls://", true)) dot(url)?.first ?: url else runCatching { URL(url).host.removePrefix("[").removeSuffix("]") }.getOrDefault(url)
    private fun fmt(ips: List<InetAddress>) = ips.take(3).joinToString(", ") { it.hostAddress ?: "" } + if (ips.size > 3) " (+${ips.size - 3})" else ""
    private fun short(e: Exception): String {
        val m = (e.message ?: e.javaClass.simpleName)
        return if (m.length > 90) m.take(90) + "…" else m
    }
}
