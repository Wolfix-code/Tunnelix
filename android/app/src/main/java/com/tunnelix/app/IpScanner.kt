package com.tunnelix.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.tunnelix.core.V2Link
import com.tunnelix.core.V2Server
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

// =====================================================================================================
// v2.3: IP scanner – any ranges (CIDR, start-end, single IPs, IPv6, host names) on any ports.
// Stages, in order: TCP connect → TLS handshake with SNI (or HTTP with Host) → Xray real delay with a template
// config → optional download speed test. Settings and named lists live in their own preferences ("scanner"),
// the last result in files/scan-last.json. Same behaviour as the desktop IpScanner.
// =====================================================================================================

/** One live address. Times: -1 not tested, -2 failed. */
class ScanResult(
    val ip: String,
    val port: Int,
    var tcpMs: Int = -1,
    var tlsMs: Int = -1,
    /** Lost TCP connects in percent. */
    var loss: Int = 0,
    var delayMs: Int = -1,
    var kbps: Int = -1,
    /** "TLS", "HTTP 200", "TCP" … */
    var probe: String = "",
    var note: String = "",
) {
    val endpoint get() = if (ip.contains(':')) "[$ip]:$port" else "$ip:$port"
    /** Passed the second stage (or TCP when the scan is TCP only). */
    val handshake get() = tlsMs >= 0 || (tlsMs == -1 && tcpMs >= 0 && probe == "TCP")

    fun toJson(): JSONObject = JSONObject().put("ip", ip).put("port", port).put("tcp", tcpMs).put("tls", tlsMs).put("loss", loss)
        .put("delay", delayMs).put("kbps", kbps).put("probe", probe).put("note", note)

    companion object {
        fun fromJson(o: JSONObject) = ScanResult(o.optString("ip"), o.optInt("port"), o.optInt("tcp", -1), o.optInt("tls", -1), o.optInt("loss"),
            o.optInt("delay", -1), o.optInt("kbps", -1), o.optString("probe"), o.optString("note"))
    }
}

/** Scanner settings + named lists (own SharedPreferences, kept apart from the app settings). */
class ScanSettings(ctx: Context) {
    private val sp = ctx.applicationContext.getSharedPreferences("scanner", Context.MODE_PRIVATE)

    var targets: String get() = sp.getString("targets", "") ?: ""; set(v) = sp.edit().putString("targets", v).apply()
    var ports: String get() = sp.getString("ports", "443, 2053, 2083, 2087, 2096, 8443, 80, 8080") ?: ""; set(v) = sp.edit().putString("ports", v).apply()
    var maxIps: Int get() = sp.getInt("maxIps", 500); set(v) = sp.edit().putInt("maxIps", v).apply()
    /** Random addresses per /24 block; 0 = every address. */
    var perBlock: Int get() = sp.getInt("perBlock", 2); set(v) = sp.edit().putInt("perBlock", v).apply()
    var concurrency: Int get() = sp.getInt("concurrency", 64); set(v) = sp.edit().putInt("concurrency", v).apply()
    var timeoutMs: Int get() = sp.getInt("timeoutMs", 2000); set(v) = sp.edit().putInt("timeoutMs", v).apply()
    var retries: Int get() = sp.getInt("retries", 1); set(v) = sp.edit().putInt("retries", v).apply()
    /** "auto", "tls", "http", "tcp" */
    var probe: String get() = sp.getString("probe", "auto") ?: "auto"; set(v) = sp.edit().putString("probe", v).apply()
    var sni: String get() = sp.getString("sni", "") ?: ""; set(v) = sp.edit().putString("sni", v).apply()
    var hostHeader: String get() = sp.getString("hostHeader", "") ?: ""; set(v) = sp.edit().putString("hostHeader", v).apply()
    var httpPath: String get() = sp.getString("httpPath", "/") ?: "/"; set(v) = sp.edit().putString("httpPath", v).apply()
    var verifyCert: Boolean get() = sp.getBoolean("verifyCert", false); set(v) = sp.edit().putBoolean("verifyCert", v).apply()
    var realDelay: Boolean get() = sp.getBoolean("realDelay", true); set(v) = sp.edit().putBoolean("realDelay", v).apply()
    var realDelayTop: Int get() = sp.getInt("realDelayTop", 60); set(v) = sp.edit().putInt("realDelayTop", v).apply()
    var speed: Boolean get() = sp.getBoolean("speed", false); set(v) = sp.edit().putBoolean("speed", v).apply()
    var speedTop: Int get() = sp.getInt("speedTop", 3); set(v) = sp.edit().putInt("speedTop", v).apply()
    // v2.3: WireGuard mode – own targets / ports so the CDN settings stay as they are
    var wgMode: Boolean get() = sp.getBoolean("wgMode", false); set(v) = sp.edit().putBoolean("wgMode", v).apply()
    var wgServerId: String get() = sp.getString("wgServerId", "") ?: ""; set(v) = sp.edit().putString("wgServerId", v).apply()
    var wgTargets: String get() = sp.getString("wgTargets", null) ?: Warp.ENDPOINT_RANGES.filter { !it.contains(':') }.joinToString("\n"); set(v) = sp.edit().putString("wgTargets", v).apply()
    var wgPorts: String get() = sp.getString("wgPorts", null) ?: Warp.PORTS.take(12).joinToString(", "); set(v) = sp.edit().putString("wgPorts", v).apply()
    var templateId: String get() = sp.getString("templateId", "") ?: ""; set(v) = sp.edit().putString("templateId", v).apply()
    /** 0 IP, 1 port, 2 TCP, 3 handshake, 4 loss, 5 real delay, 6 speed */
    var sortColumn: Int get() = sp.getInt("sortCol", 3); set(v) = sp.edit().putInt("sortCol", v).apply()
    var sortDesc: Boolean get() = sp.getBoolean("sortDesc", false); set(v) = sp.edit().putBoolean("sortDesc", v).apply()

    /** Named custom lists, in the order they were saved. */
    fun lists(): List<Pair<String, String>> = runCatching {
        val a = JSONArray(sp.getString("lists", "[]")); (0 until a.length()).map { a.getJSONObject(it).let { o -> o.optString("name") to o.optString("text") } }
    }.getOrDefault(emptyList())

    fun saveList(name: String, text: String) = putLists(lists().filter { !it.first.equals(name, true) } + (name to text))
    fun deleteList(name: String) = putLists(lists().filter { it.first != name })
    private fun putLists(l: List<Pair<String, String>>) {
        val a = JSONArray(); l.forEach { a.put(JSONObject().put("name", it.first).put("text", it.second)) }
        sp.edit().putString("lists", a.toString()).apply()
    }

    /** Ranges downloaded with "Update from the official list". */
    fun presetCache(name: String): String = sp.getString("preset_$name", "") ?: ""
    fun setPresetCache(name: String, text: String?) { if (text == null) sp.edit().remove("preset_$name").apply() else sp.edit().putString("preset_$name", text).apply() }

    fun portList(): List<Int> = parsePorts(ports)

    companion object {
        fun parsePorts(text: String): List<Int> {
            val out = ArrayList<Int>()
            for (t in text.split(',', ';', ' ', '\n', '\t').map { it.trim() }.filter { it.isNotEmpty() }) {
                val m = Regex("^(\\d{1,5})(?:-(\\d{1,5}))?$").find(t) ?: continue
                var a = m.groupValues[1].toInt(); var b = m.groupValues[2].toIntOrNull() ?: a
                if (a > b) { val x = a; a = b; b = x }
                for (p in maxOf(1, a)..minOf(65535, b)) { if (out.size >= 64) break; if (p !in out) out += p }
            }
            return out
        }
    }
}

// =====================================================================================================
// Presets
// =====================================================================================================

class ScanPreset(val name: String, val url: String, val builtin: String, val hint: String)

object ScanPresets {
    val ALL = listOf(
        ScanPreset("Cloudflare", "https://www.cloudflare.com/ips-v4",
            "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 " +
                "197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22",
            "TLS ports 443 2053 2083 2087 2096 8443 · HTTP ports 80 8080 8880 2052 2082 2086 2095"),
        ScanPreset("Cloudflare IPv6", "https://www.cloudflare.com/ips-v6",
            "2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32",
            "Only useful when your network has IPv6"),
        ScanPreset("Fastly", "https://api.fastly.com/public-ip-list",
            "23.235.32.0/20 43.249.72.0/22 103.244.50.0/24 103.245.222.0/23 103.245.224.0/24 104.156.80.0/20 140.248.64.0/18 140.248.128.0/17 " +
                "146.75.0.0/17 151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20 167.82.224.0/20 172.111.64.0/18 " +
                "185.31.16.0/22 199.27.72.0/21 199.232.0.0/16",
            "Ports 443 (TLS) and 80 (HTTP)"),
        ScanPreset("Gcore", "https://api.gcore.com/cdn/public-ip-list",
            "92.223.124.0/24 93.123.17.0/24 92.223.118.0/24 92.223.116.0/24 92.223.107.0/24 85.234.75.0/24 90.84.153.0/24 93.123.11.0/24 " +
                "79.133.108.0/24 92.223.63.0/24",
            "Built-in: the busiest Gcore edge networks – Update loads the full list"),
        ScanPreset("CloudFront", "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",
            "13.32.0.0/15 13.35.0.0/16 13.224.0.0/14 13.249.0.0/16 18.64.0.0/14 18.154.0.0/15 18.160.0.0/15 18.164.0.0/15 18.172.0.0/15 " +
                "18.238.0.0/15 18.244.0.0/15 52.84.0.0/15 52.222.128.0/17 54.182.0.0/16 54.192.0.0/16 54.230.0.0/17 54.239.128.0/18 " +
                "54.240.128.0/18 65.8.0.0/16 65.9.0.0/17 99.84.0.0/16 99.86.0.0/16 108.138.0.0/15 108.156.0.0/14 143.204.0.0/16 " +
                "144.220.0.0/16 204.246.164.0/22 205.251.192.0/19 3.160.0.0/14 3.164.0.0/18",
            "Amazon CloudFront edge locations"),
    )

    /** The downloaded copy when there is one, otherwise the built-in list. */
    fun text(p: ScanPreset, s: ScanSettings): String = s.presetCache(p.name).ifEmpty { p.builtin.replace(' ', '\n') }

    /** Downloads a list (blocking) and keeps every IP / CIDR found in it (JSON, text or HTML). */
    fun fetch(url: String, prefs: Prefs): String {
        val c = V2Store.open(url, prefs, 25000)
        val body = try { c.inputStream.bufferedReader().use { it.readText() } } finally { c.disconnect() }
        val found = ScanTargets.extract(body)
        if (found.isEmpty()) throw java.io.IOException("No IP ranges found at ${URL(url).host}")
        return found.joinToString("\n")
    }
}

// =====================================================================================================
// Target parsing and sampling (addresses as BigInteger; IPv4 in the low 32 bits)
// =====================================================================================================

object ScanTargets {
    class Range(val v6: Boolean, val start: BigInteger, val end: BigInteger, val single: Boolean) {
        val count: BigInteger get() = end - start + BigInteger.ONE
    }

    private val TOKEN = Regex("(?<![\\w:.])(?:\\d{1,3}(?:\\.\\d{1,3}){3}(?:/\\d{1,2}|-\\d{1,3}(?:\\.\\d{1,3}){3}|-\\d{1,3})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\\d{1,3})?)(?![\\w.])")
    private val HOST = Regex("^(?=.{1,253}$)([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}\\.?$")
    private val V4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val V6 = Regex("^[0-9a-fA-F:.]+$")

    /** Every IP, CIDR and range found anywhere in [text] (for downloaded lists). */
    fun extract(text: String): List<String> {
        val seen = LinkedHashSet<String>()
        for (m in TOKEN.findAll(text)) {
            val v = m.value
            if (v.length >= 7 && v.any { it.isDigit() } && parseToken(v) != null) seen += v
        }
        return seen.toList()
    }

    class Parsed(val ranges: MutableList<Range>, val hosts: List<String>, val bad: List<String>)

    /** One entry per token (whitespace, comma or semicolon separated; "#" starts a comment). */
    fun parse(text: String): Parsed {
        val ranges = ArrayList<Range>(); val hosts = ArrayList<String>(); val bad = ArrayList<String>()
        for (raw in text.lines()) {
            val line = raw.substringBefore('#')
            for (t0 in line.split(',', ';', ' ', '\t', '\r')) {
                val t = t0.trim().trim('"', '\'')
                if (t.isEmpty()) continue
                val r = parseToken(t)
                if (r != null) { ranges += r; continue }
                val h = if (t.contains("://")) runCatching { URL(t).host }.getOrDefault(t) else t
                if (HOST.matches(h)) hosts += h.trimEnd('.') else bad += t
            }
        }
        return Parsed(ranges, hosts, bad)
    }

    private fun ip(s: String): InetAddress? {
        val ok = (V4.matches(s) && s.split('.').all { it.toInt() <= 255 }) || (s.contains(':') && V6.matches(s))
        return if (ok) runCatching { InetAddress.getByName(s) }.getOrNull() else null
    }

    fun toNum(a: InetAddress) = BigInteger(1, a.address)

    fun toIp(n: BigInteger, v6: Boolean): InetAddress {
        val len = if (v6) 16 else 4
        val raw = n.toByteArray()
        val b = ByteArray(len)
        val copy = minOf(len, raw.size)
        System.arraycopy(raw, raw.size - copy, b, len - copy, copy)
        return InetAddress.getByAddress(b)
    }

    fun parseToken(t0: String): Range? {
        var t = t0.trim()
        if (t.startsWith("[") && t.contains(']')) t = t.substring(1, t.indexOf(']'))
        val slash = t.indexOf('/')
        if (slash > 0) {
            val a = ip(t.substring(0, slash)) ?: return null
            val bits = t.substring(slash + 1).toIntOrNull() ?: return null
            val v6 = a is Inet6Address
            val max = if (v6) 128 else 32
            if (bits < (if (v6) 8 else 4) || bits > max) return null
            val host = BigInteger.ONE.shiftLeft(max - bits) - BigInteger.ONE
            val net = toNum(a).andNot(host)
            return Range(v6, net, net.or(host), bits == max)
        }
        val dash = t.indexOf('-')
        if (dash > 0 && !t.contains(':')) {
            val a = ip(t.substring(0, dash)) ?: return null
            if (a is Inet6Address) return null
            val right = t.substring(dash + 1)
            val b = right.toIntOrNull()?.takeIf { it in 0..255 }?.let { last -> InetAddress.getByAddress(a.address.copyOf().also { it[3] = last.toByte() }) }
                ?: ip(right)?.takeIf { it !is Inet6Address } ?: return null
            var x = toNum(a); var y = toNum(b)
            if (x > y) { val z = x; x = y; y = z }
            return Range(false, x, y, x == y)
        }
        val a = ip(t) ?: return null
        return Range(a is Inet6Address, toNum(a), toNum(a), true)
    }

    /** Number of addresses (saturates at Long.MAX_VALUE). */
    fun countAll(ranges: List<Range>): Long {
        var n = BigInteger.ZERO
        for (r in ranges) n += r.count
        return if (n.bitLength() >= 63) Long.MAX_VALUE else n.toLong()
    }

    private val rnd = SecureRandom()

    /** [k] distinct random numbers in [0, n). */
    private fun distinctRandom(n: BigInteger, k: Int): List<BigInteger> {
        if (k <= 0 || n.signum() <= 0) return emptyList()
        if (BigInteger.valueOf(k.toLong()) >= n) return (0 until n.toInt()).map { BigInteger.valueOf(it.toLong()) }.shuffled(rnd)
        val seen = LinkedHashSet<BigInteger>()
        var guard = k * 20 + 100
        while (seen.size < k && guard-- > 0) seen += BigInteger(n.bitLength() + 8, rnd).mod(n)
        return seen.toList()
    }

    /**
     * At most [max] addresses: every single IP; from IPv4 ranges [perBlock] random addresses of randomly chosen /24
     * blocks (0 = every address, randomly sampled when there are more than [max]); from IPv6 ranges random addresses.
     */
    fun sample(ranges: List<Range>, max: Int, perBlock: Int): List<InetAddress> {
        val seen = HashSet<String>()
        val out = ArrayList<InetAddress>()
        fun add(v6: Boolean, n: BigInteger) { if (out.size < max && seen.add((if (v6) "6" else "4") + n.toString(16))) out += toIp(n, v6) }

        ranges.filter { it.single }.forEach { add(it.v6, it.start) }
        val v4 = ranges.filter { !it.single && !it.v6 }
        val v6 = ranges.filter { !it.single && it.v6 }
        val room = max - out.size
        if (room <= 0) return out.shuffled(rnd)
        val v6Room = if (v6.isEmpty()) 0 else if (v4.isEmpty()) room else maxOf(1, room * v6.size / (v4.size + v6.size))
        val v4Room = room - v6Room

        if (v4.isNotEmpty() && v4Room > 0) {
            if (perBlock <= 0) {
                val total = v4.fold(BigInteger.ZERO) { s, r -> s + r.count }
                if (total <= BigInteger.valueOf(v4Room.toLong())) {
                    for (r in v4) { var n = r.start; while (n <= r.end) { add(false, n); n += BigInteger.ONE } }
                } else for (idx in distinctRandom(total, v4Room)) {
                    var i = idx
                    for (r in v4) { if (i < r.count) { add(false, r.start + i); break }; i -= r.count }
                }
            } else {
                class Blk(val r: Range, val first: Long, val count: Long)
                val blocks = ArrayList<Blk>()
                var totalBlocks = 0L
                for (r in v4) {
                    val b0 = r.start.shiftRight(8).toLong(); val b1 = r.end.shiftRight(8).toLong()
                    blocks += Blk(r, totalBlocks, b1 - b0 + 1); totalBlocks += b1 - b0 + 1
                }
                val want = minOf(totalBlocks, Math.ceil(v4Room / perBlock.toDouble()).toLong()).toInt()
                for (bi in distinctRandom(BigInteger.valueOf(totalBlocks), want)) {
                    val idx = bi.toLong()
                    val blk = blocks.last { it.first <= idx }
                    val block = blk.r.start.shiftRight(8) + BigInteger.valueOf(idx - blk.first)
                    var lo = blk.r.start.max(block.shiftLeft(8)); var hi = blk.r.end.min(block.shiftLeft(8).or(BigInteger.valueOf(255)))
                    if (hi - lo == BigInteger.valueOf(255)) { lo += BigInteger.ONE; hi -= BigInteger.ONE }   // skip .0 and .255
                    val size = hi - lo + BigInteger.ONE
                    for (off in distinctRandom(size, minOf(perBlock.toLong(), size.toLong()).toInt())) add(false, lo + off)
                    if (out.size >= max - v6Room) break
                }
            }
        }
        if (v6.isNotEmpty() && v6Room > 0) {
            val each = maxOf(1, v6Room / v6.size)
            for (r in v6) for (off in distinctRandom(r.count, if (r.count < BigInteger.valueOf(each.toLong())) r.count.toInt() else each)) add(true, r.start + off)
        }
        return out.shuffled(rnd)
    }
}

// =====================================================================================================
// The scanner (one at a time, app-wide)
// =====================================================================================================

object IpScanner {
    /** Ports on which "auto" sends HTTP instead of TLS (the Cloudflare plain-HTTP ports). */
    val HTTP_PORTS = setOf(80, 8080, 8880, 2052, 2082, 2086, 2095)

    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val results = ArrayList<ScanResult>()
    @Volatile private var notifyPending = false
    @Volatile private var cancelled = false
    @Volatile private var worker: Thread? = null
    private val total = AtomicInteger(); private val done = AtomicInteger(); private val alive = AtomicInteger()
    @Volatile private var stageStart = 0L

    @Volatile var running = false; private set
    @Volatile var stage = ""; private set
    @Volatile var summary = ""; private set
    @Volatile var finishedAt = 0L; private set
    @Volatile var template: V2Server? = null; private set
    /** v2.3: WireGuard mode – every endpoint gets a UDP handshake with these keys (WARP endpoint search). */
    @Volatile var wgTemplate: com.tunnelix.core.WgConfig? = null; private set
    val totalCount get() = total.get()
    val doneCount get() = done.get()
    val aliveCount get() = alive.get()

    fun addListener(l: () -> Unit) = listeners.add(l)
    fun removeListener(l: () -> Unit) = listeners.remove(l)
    private fun changed() {
        if (notifyPending) return
        notifyPending = true
        main.postDelayed({ notifyPending = false; listeners.forEach { runCatching { it() } } }, 300)
    }

    fun snapshot(): List<ScanResult> = synchronized(results) { ArrayList(results) }

    /** Remaining time of the current stage in ms, or -1. */
    fun etaMs(): Long {
        val d = done.get(); val t = total.get()
        if (!running || d < 3 || t <= d) return -1
        return (System.currentTimeMillis() - stageStart) / d * (t - d)
    }

    private fun lastFile(ctx: Context) = File(ctx.filesDir, "scan-last.json")

    /** Loads the saved result of the last scan (once, when the page opens). */
    fun loadLast(ctx: Context) {
        if (running || synchronized(results) { results.isNotEmpty() }) return
        runCatching {
            val o = JSONObject(lastFile(ctx).readText())
            val a = o.getJSONArray("results")
            synchronized(results) { for (i in 0 until a.length()) results += ScanResult.fromJson(a.getJSONObject(i)) }
            summary = o.optString("summary"); finishedAt = o.optLong("finished")
        }
    }

    private fun saveLast(ctx: Context, list: List<ScanResult>) = runCatching {
        val a = JSONArray(); list.forEach { a.put(it.toJson()) }
        lastFile(ctx).writeText(JSONObject().put("finished", finishedAt).put("summary", summary).put("template", template?.id ?: "").put("results", a).toString())
    }

    fun clear(ctx: Context) {
        if (running) return
        synchronized(results) { results.clear() }
        summary = ""; finishedAt = 0
        runCatching { lastFile(ctx).delete() }
        changed()
    }

    fun stop() { cancelled = true; worker?.interrupt() }

    private fun stageOf(name: String, count: Int) {
        stage = name; total.set(count); done.set(0); stageStart = System.currentTimeMillis(); changed()
    }

    /** Starts a scan in the background. [tpl] enables the real-delay and speed stages. */
    fun start(ctx: Context, prefs: Prefs, s: ScanSettings, targets: String, tpl: V2Server?, wg: com.tunnelix.core.WgConfig? = null) {
        if (running) return
        val app = ctx.applicationContext
        running = true; cancelled = false; template = if (wg != null) null else tpl; wgTemplate = wg
        synchronized(results) { results.clear() }
        summary = ""; finishedAt = 0; total.set(0); done.set(0); alive.set(0)
        changed()
        val t = Thread({
            val t0 = System.currentTimeMillis()
            var error = ""
            try { if (wg != null) runWg(s, targets, wg) else run(app, prefs, s, targets, tpl) } catch (_: InterruptedException) {
            } catch (e: Exception) { if (!cancelled) { error = e.message ?: e.javaClass.simpleName; VpnHub.w("Scanner: $error") } }
            val list = snapshot()
            val hs = list.count { it.handshake }; val rd = list.count { it.delayMs > 0 }
            summary = if (error.isNotEmpty()) "Stopped: $error" else if (wg != null) (if (cancelled) "Stopped · " else "") +
                "${list.size} WireGuard endpoint(s) answered the handshake · ${Fmt.duration(System.currentTimeMillis() - t0)}"
            else (if (cancelled) "Stopped · " else "") +
                "${list.size} answered TCP · $hs passed the handshake" + (if (tpl != null && s.realDelay) " · $rd with real delay" else "") +
                " · ${Fmt.duration(System.currentTimeMillis() - t0)}"
            finishedAt = System.currentTimeMillis()
            VpnHub.i("Scanner finished: $summary")
            saveLast(app, list)
            running = false; stage = ""; worker = null
            changed()
        }, "ip-scanner")
        t.isDaemon = true
        worker = t
        t.start()
    }

    private fun check() { if (cancelled || Thread.currentThread().isInterrupted) throw InterruptedException() }

    private fun run(ctx: Context, prefs: Prefs, s: ScanSettings, targets: String, tpl: V2Server?) {
        stageOf("Preparing", 0)
        val p = ScanTargets.parse(targets)
        if (p.bad.isNotEmpty()) VpnHub.w("Scanner: ignored ${p.bad.size} invalid entr${if (p.bad.size == 1) "y" else "ies"}: ${p.bad.take(5).joinToString(", ")}${if (p.bad.size > 5) " …" else ""}")
        for (h in p.hosts) {
            check()
            try {
                val ips = DohResolver.resolve(h, "scanner")
                ips.forEach { a -> ScanTargets.parseToken(a.hostAddress ?: "")?.let { p.ranges += it } }
                VpnHub.i("Scanner: $h → ${ips.take(4).joinToString(", ") { it.hostAddress ?: "" }}")
            } catch (e: Exception) { VpnHub.w("Scanner: could not resolve $h – ${e.message}") }
        }
        if (p.ranges.isEmpty()) throw IllegalArgumentException("nothing to scan – enter IPs, ranges or CIDRs")
        val ports = s.portList()
        if (ports.isEmpty()) throw IllegalArgumentException("enter at least one port")
        val addrs = ScanTargets.sample(p.ranges, s.maxIps.coerceIn(1, 20000), s.perBlock.coerceIn(0, 256))
        val jobs = addrs.flatMap { a -> ports.map { a to it } }
        val inRanges = ScanTargets.countAll(p.ranges)
        val par = s.concurrency.coerceIn(1, 256); val timeout = s.timeoutMs.coerceIn(200, 20000); val retries = s.retries.coerceIn(0, 5)
        VpnHub.i("Scanner: ${addrs.size} address(es) of ${if (inRanges == Long.MAX_VALUE) "≫ 10¹⁸" else "%,d".format(inRanges)} × ${ports.size} port(s) = ${jobs.size} probes · $par at once · timeout $timeout ms · ${s.probe}")

        // ---- stage 1 + 2: TCP, then TLS / HTTP on the same connection
        stageOf("TCP + handshake", jobs.size)
        val pool = Executors.newFixedThreadPool(par) { r -> Thread(r, "scan").apply { isDaemon = true } }
        try {
            for ((a, port) in jobs) pool.execute {
                try {
                    if (!cancelled) probe(a, port, s, timeout, retries)?.let { r -> synchronized(results) { results += r }; alive.incrementAndGet() }
                } catch (_: Exception) {
                } finally { done.incrementAndGet(); changed() }
            }
            pool.shutdown()
            while (!pool.awaitTermination(250, TimeUnit.MILLISECONDS)) if (cancelled) { pool.shutdownNow(); throw InterruptedException() }
        } finally { pool.shutdownNow() }
        check()
        val passed = snapshot().filter { it.handshake }.sortedWith(compareBy<ScanResult> { if (it.tlsMs >= 0) it.tlsMs else it.tcpMs }.thenBy { it.loss })
        VpnHub.i("Scanner: ${alive.get()} answered TCP, ${passed.size} passed the handshake")

        // ---- stage 3: real delay through Xray with the template
        if (tpl == null || !s.realDelay || passed.isEmpty()) return
        val cand = passed.take(s.realDelayTop.coerceIn(1, 1000))
        val base = tpl.copy()
        runCatching { CertProbe.prepare(base) }
        stageOf("Real delay", cand.size)
        val dp = Executors.newFixedThreadPool(prefs.v2TestParallel.coerceIn(2, 32)) { r -> Thread(r, "scan-delay").apply { isDaemon = true } }
        val ok = AtomicInteger()
        try {
            for (r in cand) dp.execute {
                try {
                    if (!cancelled) {
                        val ms = V2Tester.realDelay(ctx, prefs, retarget(base, r.ip, r.port, false))
                        r.delayMs = if (ms > 0) ms else -2
                        if (ms > 0) ok.incrementAndGet()
                    }
                } catch (_: Throwable) { r.delayMs = -2 } finally { done.incrementAndGet(); changed() }
            }
            dp.shutdown()
            while (!dp.awaitTermination(250, TimeUnit.MILLISECONDS)) if (cancelled) { dp.shutdownNow(); throw InterruptedException() }
        } finally { dp.shutdownNow() }
        VpnHub.i("Scanner: real delay ${ok.get()}/${cand.size} working with ${tpl.name}")
        check()

        // ---- stage 4: speed, one at a time
        if (!s.speed) return
        val fast = snapshot().filter { it.delayMs > 0 }.sortedBy { it.delayMs }.take(s.speedTop.coerceIn(1, 20))
        if (fast.isEmpty()) return
        stageOf("Speed", fast.size)
        for (r in fast) {
            check()
            val k = V2Tester.speed(ctx, prefs, retarget(base, r.ip, r.port, false)) { cancelled }
            r.kbps = if (k > 0) k else -2
            if (k > 0) VpnHub.i("Scanner speed ✓ ${r.endpoint} – ${SpeedTest.format(k)}")
            done.incrementAndGet(); changed()
        }
    }

    /** v2.3: WireGuard mode – UDP handshake (with the config's keys, reserved bytes and noise) on every endpoint. */
    private fun runWg(s: ScanSettings, targets: String, wg: com.tunnelix.core.WgConfig) {
        stageOf("Preparing", 0)
        val p = ScanTargets.parse(targets)
        if (p.bad.isNotEmpty()) VpnHub.w("Scanner: ignored ${p.bad.size} invalid entr${if (p.bad.size == 1) "y" else "ies"}")
        for (h in p.hosts) {
            check()
            try { DohResolver.resolve(h, "wg").forEach { a -> ScanTargets.parseToken(a.hostAddress ?: "")?.let { p.ranges += it } } }
            catch (e: Exception) { VpnHub.w("Scanner: could not resolve $h – ${e.message}") }
        }
        if (p.ranges.isEmpty()) throw IllegalArgumentException("nothing to scan – enter IPs, ranges or CIDRs")
        val ports = ScanSettings.parsePorts(s.wgPorts)
        if (ports.isEmpty()) throw IllegalArgumentException("enter at least one port")
        val addrs = ScanTargets.sample(p.ranges, s.maxIps.coerceIn(1, 20000), s.perBlock.coerceIn(0, 256))
        val jobs = addrs.flatMap { a -> ports.map { a to it } }
        // UDP handshakes cost the edge more than a TCP SYN – WARP throttles floods, so keep it gentler
        val par = s.concurrency.coerceIn(1, 64); val timeout = s.timeoutMs.coerceIn(500, 20000); val retries = s.retries.coerceIn(0, 5)
        VpnHub.i("Scanner (WireGuard): ${addrs.size} address(es) × ${ports.size} port(s) = ${jobs.size} handshakes · $par at once · timeout $timeout ms · keys of ${wg.name.ifEmpty { "the WARP config" }}")
        stageOf("WireGuard handshake", jobs.size)
        val pool = Executors.newFixedThreadPool(par) { r -> Thread(r, "scan-wg").apply { isDaemon = true } }
        try {
            for ((a, port) in jobs) pool.execute {
                try {
                    if (!cancelled) {
                        var best = -1; var lost = 0
                        for (i in 0..retries) {
                            if (cancelled) break
                            val ms = try { com.tunnelix.core.WireGuardClient.probe(wg, InetSocketAddress(a, port), timeout, com.tunnelix.core.SocketProtector.NONE) { cancelled } } catch (_: Exception) { -1 }
                            if (ms >= 0) { if (best < 0 || ms < best) best = ms } else lost++
                            if (best < 0) break        // never answered on the first try → dead, don't retry
                        }
                        if (best >= 0) {
                            val r = ScanResult(a.hostAddress ?: "", port, tcpMs = -1, tlsMs = best, loss = Math.round(lost * 100f / (1 + retries)), probe = "WireGuard")
                            synchronized(results) { results += r }; alive.incrementAndGet()
                        }
                    }
                } catch (_: Exception) {
                } finally { done.incrementAndGet(); changed() }
            }
            pool.shutdown()
            while (!pool.awaitTermination(250, TimeUnit.MILLISECONDS)) if (cancelled) { pool.shutdownNow(); throw InterruptedException() }
        } finally { pool.shutdownNow() }
        VpnHub.i("Scanner (WireGuard): ${alive.get()} endpoint(s) answered")
        // v2.3.1: data check – many networks pass the handshake but drop the data that follows
        val cand = synchronized(results) { results.filter { it.tlsMs >= 0 }.sortedWith(compareBy({ it.tlsMs }, { it.loss })).take(s.realDelayTop.coerceIn(1, 1000)) }
        if (cand.isEmpty()) return
        stageOf("Data check", cand.size)
        val dp = Executors.newFixedThreadPool((par / 8).coerceIn(2, 6)) { r -> Thread(r, "scan-wg-data").apply { isDaemon = true } }
        try {
            for (r in cand) dp.execute {
                try {
                    if (!cancelled) {
                        val d = try { com.tunnelix.core.WireGuardClient.test(wg, InetSocketAddress(InetAddress.getByName(r.ip), r.port), maxOf(4000, timeout * 2)).second } catch (_: Exception) { -2 }
                        r.delayMs = if (d == -1) -1 else if (d > 0) d else -2
                    }
                } catch (_: Exception) {
                } finally { done.incrementAndGet(); changed() }
            }
            dp.shutdown()
            while (!dp.awaitTermination(250, TimeUnit.MILLISECONDS)) if (cancelled) { dp.shutdownNow(); throw InterruptedException() }
        } finally { dp.shutdownNow() }
        val pass = cand.count { it.delayMs > 0 }
        VpnHub.i("Scanner (WireGuard): $pass of ${cand.size} endpoint(s) pass data through the tunnel" + if (pass == 0) " – this network drops WireGuard data to these endpoints" else "")
    }

    /** v2.3: a WireGuard server for a scan result – same keys, the found endpoint, "Name @ ip:port". */
    fun wgFor(base: com.tunnelix.core.WgConfig, r: ScanResult): com.tunnelix.core.WgConfig = base.clone().also {
        it.endpoint = com.tunnelix.core.WgConfig.joinEndpoint(r.ip, r.port)
        it.name = baseName(base.name.ifEmpty { "WARP" }) + " @ " + r.endpoint
    }

    /** TCP connect (+ retries for the loss value) and the TLS / HTTP probe. Null when the address doesn't answer. */
    private fun probe(a: InetAddress, port: Int, s: ScanSettings, timeout: Int, retries: Int): ScanResult? {
        val attempts = 1 + retries
        var lost = 0; var best = Int.MAX_VALUE
        val kind = when (s.probe) { "tls", "http", "tcp" -> s.probe; else -> if (port in HTTP_PORTS) "http" else "tls" }
        var r: ScanResult? = null
        for (i in 0 until attempts) {
            if (cancelled) return r
            val sock = Socket()
            try {
                val t0 = System.nanoTime()
                val ok = try { sock.connect(InetSocketAddress(a, port), timeout); true } catch (_: Exception) { false }
                val ms = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                if (!ok) { lost++; if (r == null) return null; continue }
                best = minOf(best, ms)
                if (r == null) {
                    r = ScanResult(a.hostAddress ?: "", port, tcpMs = ms)
                    handshake(sock, r, kind, s, timeout)
                }
            } finally { runCatching { sock.close() } }
        }
        if (r == null) return null
        if (best != Int.MAX_VALUE) r.tcpMs = best
        r.loss = Math.round(lost * 100f / attempts)
        return r
    }

    private val trustAll: SSLSocketFactory by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), SecureRandom()) }.socketFactory
    }

    private fun handshake(sock: Socket, r: ScanResult, kind: String, s: ScanSettings, timeout: Int) {
        if (kind == "tcp") { r.probe = "TCP"; return }
        sock.soTimeout = timeout + 1500
        val t0 = System.nanoTime()
        try {
            if (kind == "tls") {
                r.probe = "TLS"
                val sni = s.sni.trim()
                val f = if (s.verifyCert) SSLSocketFactory.getDefault() as SSLSocketFactory else trustAll
                val ssl = f.createSocket(sock, sni.ifEmpty { r.ip }, r.port, false) as SSLSocket
                if (sni.isNotEmpty()) runCatching { ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(sni)) } }
                ssl.startHandshake()
                if (s.verifyCert && sni.isNotEmpty() && !HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, ssl.session))
                    throw javax.net.ssl.SSLPeerUnverifiedException("certificate not valid for $sni")
                r.tlsMs = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                r.note = ssl.session.protocol.replace("TLSv", "TLS ")
            } else {
                r.probe = "HTTP"
                val host = s.hostHeader.trim().ifEmpty { s.sni.trim() }.ifEmpty { r.ip }
                val path = s.httpPath.trim().takeIf { it.startsWith("/") } ?: "/"
                sock.getOutputStream().write("GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                val buf = ByteArray(512); var n = 0
                val ins = sock.getInputStream()
                while (n < 12) { val k = ins.read(buf, n, buf.size - n); if (k <= 0) break; n += k }
                val m = Regex("^HTTP/\\d(?:\\.\\d)? (\\d{3})").find(String(buf, 0, n, Charsets.ISO_8859_1)) ?: throw java.io.IOException("no HTTP answer")
                r.tlsMs = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                r.probe = "HTTP " + m.groupValues[1]
            }
        } catch (e: Exception) {
            r.tlsMs = -2
            r.note = when (e) {
                is java.net.SocketTimeoutException -> "handshake timed out"
                is javax.net.ssl.SSLException -> "TLS refused"
                else -> "reset"
            }
        }
    }

    // ------------------------------------------------------------------ configs

    /**
     * Copy of [s] that connects to [ip] (and [port] when > 0) but keeps the original name in the TLS SNI and the HTTP
     * Host header – the Xray config would otherwise fall back to the address (now an IP). REALITY uses its own SNI.
     * [asNew]: fresh id, "Name @ IP", no test results (for "Create servers"). Also used by DoH for V2Ray.
     */
    fun retarget(s: V2Server, ip: String, port: Int, asNew: Boolean): V2Server {
        val c = s.copy()
        val orig = s.host.removePrefix("[").removeSuffix("]")
        val named = orig.isNotEmpty() && !DohResolver.isLiteral(orig)
        val hostNet = c.network in setOf("ws", "httpupgrade", "xhttp") || (c.network == "tcp" && c.headerType == "http")
        if (named) {
            if (c.security == "tls" && c.sni.isEmpty())
                c.sni = if (c.hostHeader.isNotEmpty() && c.network in setOf("ws", "httpupgrade", "xhttp")) c.hostHeader.split(',')[0].trim() else orig
            if (hostNet && c.hostHeader.isEmpty()) c.hostHeader = orig
        }
        c.host = ip.removePrefix("[").removeSuffix("]")
        if (port > 0) c.port = port
        if (asNew) {
            c.id = UUID.randomUUID().toString().replace("-", "")
            c.name = "${baseName(s.name)} @ ${c.host}"
            c.pingMs = -1; c.delayMs = -1; c.dlKbps = -1; c.testedAt = 0L
        }
        c.link = runCatching { V2Link.toLink(c) }.getOrDefault("")
        return c
    }

    /** "Name @ 1.2.3.4" → "Name". */
    fun baseName(name: String): String { val i = name.lastIndexOf(" @ "); return if (i > 0) name.substring(0, i) else name }

    // ------------------------------------------------------------------ export / sort

    fun toCsv(list: List<ScanResult>): String {
        fun cell(v: Int) = if (v >= 0) v.toString() else if (v == -2) "fail" else ""
        val sb = StringBuilder("ip,port,tcp_ms,handshake_ms,loss_pct,real_delay_ms,speed_kbps,probe,note\n")
        for (r in list) sb.append("${r.ip},${r.port},${cell(r.tcpMs)},${cell(r.tlsMs)},${r.loss},${cell(r.delayMs)},${cell(r.kbps)},${r.probe},${r.note.replace(',', ' ')}\n")
        return sb.toString()
    }

    fun toTxt(list: List<ScanResult>) = list.joinToString("\n") { it.endpoint } + "\n"

    /** 0 IP, 1 port, 2 TCP, 3 handshake, 4 loss, 5 real delay, 6 speed. Failed / untested last. */
    fun sort(list: List<ScanResult>, col: Int, desc: Boolean): List<ScanResult> {
        fun ms(v: Int): Long = if (v >= 0) v.toLong() else Long.MAX_VALUE / 2 - v
        val ipKey = { r: ScanResult -> runCatching { ScanTargets.toNum(InetAddress.getByName(r.ip)).let { if (r.ip.contains(':')) it.setBit(130) else it } }.getOrDefault(BigInteger.ZERO) }
        val c: Comparator<ScanResult> = when (col) {
            0 -> compareBy(ipKey)
            1 -> compareBy { it.port }
            2 -> if (desc) compareByDescending { it.tcpMs } else compareBy { ms(it.tcpMs) }
            4 -> compareBy { it.loss }
            5 -> if (desc) compareByDescending { it.delayMs } else compareBy { ms(it.delayMs) }
            6 -> if (desc) compareBy { if (it.kbps > 0) it.kbps else Int.MAX_VALUE } else compareByDescending { it.kbps }
            else -> if (desc) compareByDescending { it.tlsMs } else compareBy { ms(it.tlsMs) }
        }
        val dir = if (desc && col in setOf(0, 1, 4)) c.reversed() else c
        return list.sortedWith(dir.thenBy { ms(it.delayMs) }.thenBy { ms(it.tlsMs) }.thenBy { ms(it.tcpMs) })
    }
}
