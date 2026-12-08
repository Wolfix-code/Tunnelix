package com.tunnelix.core

import java.net.Inet4Address
import java.net.InetAddress

/**
 * "Direct" (bypass) rules: destinations that must NOT go through the tunnel but use the user's own internet.
 *
 * Accepted forms (one per line, or separated by commas / spaces; `#` starts a comment):
 *  - `192.168*`, `192.168.*`, `10.10.*`, `10.*`   → IPv4 prefix on octet boundaries (192.168.0.0/16 …)
 *  - `10.0.0.0/8`, `5.160.0.0/14`                 → CIDR
 *  - `1.2.3.4`                                      → single address
 *  - `*.ir`, `.ir`                                  → every domain ending in .ir
 *  - `example.com`                                  → example.com and all of its sub-domains
 *  - `*.example.com`                                → sub-domains of example.com (and example.com itself)
 */
class BypassRules private constructor(
    /** Sorted, merged, non-overlapping [start, end] ranges (unsigned IPv4 as Long). */
    private val starts: LongArray,
    private val ends: LongArray,
    /** Domain suffixes without leading dot, lower case. */
    private val domains: List<String>,
    val invalid: List<String>,
) {
    val isEmpty get() = starts.isEmpty() && domains.isEmpty()
    val hasDomains get() = domains.isNotEmpty()
    val hasIps get() = starts.isNotEmpty()
    val ipRangeCount get() = starts.size
    /** v1.4: domain suffixes (for the Xray routing rules). */
    val domainList: List<String> get() = domains
    /** v1.4: IPv4 ranges as CIDR strings (for the Xray routing rules). */
    fun cidrStrings(): List<String> = cidrs().map { "${ipString(it.first)}/${it.second}" }

    fun matchIp(a: InetAddress): Boolean = a is Inet4Address && matchIp(toLong(a.address))

    fun matchIp(v: Long): Boolean {
        var lo = 0; var hi = starts.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            when {
                v < starts[mid] -> hi = mid - 1
                v > ends[mid] -> lo = mid + 1
                else -> return true
            }
        }
        return false
    }

    fun matchDomain(hostIn: String): Boolean {
        if (domains.isEmpty()) return false
        val h = hostIn.trim().trimEnd('.').lowercase()
        for (d in domains) if (h == d || h.endsWith(".$d")) return true
        return false
    }

    /** Host may be a domain name or an IPv4 literal. */
    fun matchHost(host: String): Boolean {
        val ip = parseIpv4(host)
        return if (ip != null) matchIp(ip) else matchDomain(host)
    }

    /** The IP rules as CIDR blocks (address, prefix length) — for routing tables / excludeRoute. */
    fun cidrs(): List<Pair<Long, Int>> {
        val out = ArrayList<Pair<Long, Int>>()
        for (i in starts.indices) rangeToCidrs(starts[i], ends[i], out)
        return out
    }

    /**
     * Like [complementCidrs] but with at most [maxRoutes] routes (a VpnService config with thousands of routes can
     * exceed Android's binder limit). Small bypass blocks are dropped first – they then simply use the tunnel.
     * Returns the routes and how many bypass ranges are still honoured.
     */
    fun complementCidrsLimited(maxRoutes: Int): Pair<List<Pair<Long, Int>>, Int> {
        for (minBits in 0..24) {
            val keep = starts.indices.filter { ends[it] - starts[it] + 1 >= (1L shl minBits) }
            val r = BypassRules(LongArray(keep.size) { starts[keep[it]] }, LongArray(keep.size) { ends[keep[it]] }, emptyList(), emptyList())
            val c = r.complementCidrs()
            if (c.size <= maxRoutes) return c to keep.size
        }
        return listOf(0L to 0) to 0
    }

    /** CIDRs covering everything EXCEPT the IP rules (for Android < 13, which has no excludeRoute). */
    fun complementCidrs(): List<Pair<Long, Int>> {
        val out = ArrayList<Pair<Long, Int>>()
        var next = 0L
        for (i in starts.indices) {
            if (starts[i] > next) rangeToCidrs(next, starts[i] - 1, out)
            next = ends[i] + 1
        }
        if (next <= 0xFFFFFFFFL) rangeToCidrs(next, 0xFFFFFFFFL, out)
        return out
    }

    companion object {
        val EMPTY = BypassRules(LongArray(0), LongArray(0), emptyList(), emptyList())

        /** Built-in Iran IPv4 list (shared/ir-ipv4.txt, bundled as a resource). */
        val iranCidrs: List<String> by lazy {
            try {
                (BypassRules::class.java.getResourceAsStream("/ir-ipv4.txt") ?: return@lazy emptyList())
                    .bufferedReader().readLines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            } catch (_: Exception) { emptyList() }
        }

        fun parse(text: String, iranPreset: Boolean = false): BypassRules {
            val ranges = ArrayList<LongArray>()
            val doms = LinkedHashSet<String>()
            val bad = ArrayList<String>()
            val tokens = text.lineSequence().map { it.substringBefore('#') }
                .flatMap { it.split(',', ';', ' ', '\t').asSequence() }.map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
            if (iranPreset) { tokens += iranCidrs; tokens += "*.ir"; tokens += "*.xn--mgba3a4f16a" /* .ایران */ }
            for (t in tokens) {
                val r = parseRange(t)
                if (r != null) { ranges += r; continue }
                val d = parseDomain(t)
                if (d != null) doms += d else bad += t
            }
            ranges.sortBy { it[0] }
            val s = ArrayList<Long>(); val e = ArrayList<Long>()
            for (r in ranges) {
                if (s.isNotEmpty() && r[0] <= e.last() + 1) { if (r[1] > e.last()) e[e.size - 1] = r[1] }
                else { s += r[0]; e += r[1] }
            }
            return BypassRules(s.toLongArray(), e.toLongArray(), doms.toList(), bad)
        }

        /** IPv4 rule → [start, end] or null when the token is not an IP rule. */
        fun parseRange(tIn: String): LongArray? {
            val t = tIn.trim()
            if (t.contains('/')) {
                val ip = parseIpv4(t.substringBefore('/')) ?: return null
                val p = t.substringAfter('/').toIntOrNull()?.takeIf { it in 0..32 } ?: return null
                val mask = if (p == 0) 0L else (0xFFFFFFFFL shl (32 - p)) and 0xFFFFFFFFL
                val start = ip and mask
                return longArrayOf(start, start or (mask.inv() and 0xFFFFFFFFL))
            }
            if (t.contains('*') || t.endsWith('.')) {
                val body = t.trimEnd('*').trimEnd('.')
                if (!Regex("^\\d{1,3}(\\.\\d{1,3}){0,2}$").matches(body)) return null
                val oct = body.split('.').map { it.toInt() }
                if (oct.any { it > 255 }) return null
                var start = 0L
                for (i in 0 until 4) start = (start shl 8) or (oct.getOrNull(i)?.toLong() ?: 0L)
                val bits = 8 * oct.size
                val mask = (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
                return longArrayOf(start, start or (mask.inv() and 0xFFFFFFFFL))
            }
            val ip = parseIpv4(t) ?: return null
            return longArrayOf(ip, ip)
        }

        fun parseDomain(tIn: String): String? {
            var t = tIn.trim().lowercase()
            t = t.removePrefix("http://").removePrefix("https://").substringBefore('/')
            if (t.startsWith("*.")) t = t.substring(2) else if (t.startsWith(".")) t = t.substring(1)
            t = t.trimEnd('.')
            if (t.isEmpty() || t.contains('*') || !Regex("^[a-z0-9\\-_.]+$").matches(t) || t.startsWith('-')) return null
            if (Regex("^[0-9.]+$").matches(t)) return null      // half an IP – not a domain
            return t
        }

        fun parseIpv4(s: String): Long? {
            val p = s.trim().split('.')
            if (p.size != 4) return null
            var v = 0L
            for (x in p) { val n = x.toIntOrNull() ?: return null; if (n !in 0..255 || x.isEmpty() || x.length > 3) return null; v = (v shl 8) or n.toLong() }
            return v
        }

        fun toLong(b: ByteArray): Long =
            ((b[0].toLong() and 0xFF) shl 24) or ((b[1].toLong() and 0xFF) shl 16) or ((b[2].toLong() and 0xFF) shl 8) or (b[3].toLong() and 0xFF)

        fun ipString(v: Long) = "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"

        private fun rangeToCidrs(startIn: Long, end: Long, out: MutableList<Pair<Long, Int>>) {
            var start = startIn
            while (start <= end) {
                var size = 32
                while (size > 0) {
                    val mask = (0xFFFFFFFFL shl (33 - size)) and 0xFFFFFFFFL
                    if ((start and mask) != start) break
                    if (start + (1L shl (33 - size)) - 1 > end) break
                    size--
                }
                out += start to size
                start += 1L shl (32 - size)
            }
        }
    }
}

/** Local proxy authentication (SOCKS5 user/password, HTTP Basic). */
data class ProxyAuth(val user: String, val pass: String) {
    fun check(u: String, p: String): Boolean = constEq(u, user) and constEq(p, pass)
    private fun constEq(a: String, b: String): Boolean {
        val x = a.toByteArray(); val y = b.toByteArray()
        var r = x.size xor y.size
        for (i in 0 until maxOf(x.size, y.size)) r = r or ((x.getOrElse(i) { 0 }.toInt()) xor (y.getOrElse(i) { 0 }.toInt()))
        return r == 0
    }
}

/** True for loopback, RFC 1918, link-local and CGNAT (100.64/10) addresses – who may use a LAN-shared proxy. */
fun isPrivateClient(a: InetAddress): Boolean {
    if (a.isLoopbackAddress || a.isSiteLocalAddress || a.isLinkLocalAddress) return true
    val b = a.address
    if (a is Inet4Address) return (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xC0) == 64
    return (b[0].toInt() and 0xFE) == 0xFC   // IPv6 ULA fc00::/7
}
