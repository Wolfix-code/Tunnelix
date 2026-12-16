package com.tunnelix.core

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.UUID

/**
 * One V2Ray-family server (VLESS / VMess / Trojan / Shadowsocks / Hysteria2) parsed from a share link.
 * Kotlin twin of desktop/Tunnelix.Core/V2Ray.cs – keep the link rules and config builder in sync.
 */
class V2Server(
    var id: String = UUID.randomUUID().toString().replace("-", ""),
    var name: String = "",
    /** vless | vmess | trojan | ss | hysteria2 */
    var protocol: String = "vless",
    var host: String = "",
    var port: Int = 443,
    /** Hysteria2 port hopping range ("20000-30000,443"), empty = single port. */
    var ports: String = "",
    /** UUID (vless/vmess) or password (trojan/ss/hy2). */
    var user: String = "",
    var method: String = "",
    var alterId: Int = 0,
    var flow: String = "",
    var encryption: String = "none",
    /** tcp | ws | grpc | httpupgrade | xhttp | kcp | hysteria */
    var network: String = "tcp",
    var headerType: String = "",
    var path: String = "",
    var hostHeader: String = "",
    var serviceName: String = "",
    var mode: String = "",
    var extra: String = "",
    var seed: String = "",
    /** none | tls | reality */
    var security: String = "none",
    var sni: String = "",
    var alpn: String = "",
    var fingerprint: String = "",
    var insecure: Boolean = false,
    var publicKey: String = "",
    var shortId: String = "",
    var spiderX: String = "",
    var mldsa65Verify: String = "",
    var ech: String = "",
    var obfs: String = "",
    var obfsPassword: String = "",
    var pinSha256: String = "",
    var link: String = "",
    // ---- metadata / test results
    var countryCode: String = "",
    var country: String = "",
    var subId: String = "",
    /** -1 untested, -2 failed */
    var pingMs: Int = -1,
    /** -1 untested, -2 failed */
    var delayMs: Int = -1,
    var testedAt: Long = 0L,
    /** v2.2: measured download speed (kbit/s); -1 untested, -2 failed. */
    var dlKbps: Int = -1,
) {
    val key get() = "$protocol|${host.lowercase()}|$port|$user|$network|$path|$serviceName|${sni.lowercase()}|$security"
    val address get() = if (host.contains(':')) "[$host]:$port" else "$host:$port"
    val protocolLabel get() = when (protocol) { "vless" -> "VLESS"; "vmess" -> "VMess"; "trojan" -> "Trojan"; "ss" -> "Shadowsocks"; "hysteria2" -> "Hysteria2"; else -> protocol }
    val transportLabel: String get() {
        val n = when (network) {
            "tcp" -> if (headerType == "http") "TCP-HTTP" else "TCP"; "ws" -> "WS"; "grpc" -> "gRPC"; "httpupgrade" -> "HTTPUpgrade"
            "xhttp" -> "XHTTP"; "kcp" -> "mKCP"; "hysteria" -> "QUIC"; else -> network.uppercase()
        }
        val s = when (security) { "reality" -> "REALITY"; "tls" -> "TLS"; else -> "" }
        return if (s.isNotEmpty()) "$n · $s" else n
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("name", name); put("protocol", protocol); put("host", host); put("port", port); put("ports", ports)
        put("user", user); put("method", method); put("alterId", alterId); put("flow", flow); put("encryption", encryption)
        put("network", network); put("headerType", headerType); put("path", path); put("hostHeader", hostHeader)
        put("serviceName", serviceName); put("mode", mode); put("extra", extra); put("seed", seed); put("security", security)
        put("sni", sni); put("alpn", alpn); put("fingerprint", fingerprint); put("insecure", insecure); put("publicKey", publicKey)
        put("shortId", shortId); put("spiderX", spiderX); put("mldsa65Verify", mldsa65Verify); put("ech", ech); put("obfs", obfs)
        put("obfsPassword", obfsPassword); put("pinSha256", pinSha256); put("link", link); put("countryCode", countryCode)
        put("country", country); put("subId", subId); put("pingMs", pingMs); put("delayMs", delayMs); put("testedAt", testedAt); put("dl", dlKbps)
    }

    fun copy(): V2Server = fromJson(toJson())

    companion object {
        fun fromJson(o: JSONObject) = V2Server(
            id = o.optString("id").ifEmpty { UUID.randomUUID().toString().replace("-", "") }, name = o.optString("name"),
            protocol = o.optString("protocol", "vless"), host = o.optString("host"), port = o.optInt("port", 443), ports = o.optString("ports"),
            user = o.optString("user"), method = o.optString("method"), alterId = o.optInt("alterId"), flow = o.optString("flow"),
            encryption = o.optString("encryption", "none"), network = o.optString("network", "tcp"), headerType = o.optString("headerType"),
            path = o.optString("path"), hostHeader = o.optString("hostHeader"), serviceName = o.optString("serviceName"), mode = o.optString("mode"),
            extra = o.optString("extra"), seed = o.optString("seed"), security = o.optString("security", "none"), sni = o.optString("sni"),
            alpn = o.optString("alpn"), fingerprint = o.optString("fingerprint"), insecure = o.optBoolean("insecure"), publicKey = o.optString("publicKey"),
            shortId = o.optString("shortId"), spiderX = o.optString("spiderX"), mldsa65Verify = o.optString("mldsa65Verify"), ech = o.optString("ech"),
            obfs = o.optString("obfs"), obfsPassword = o.optString("obfsPassword"), pinSha256 = o.optString("pinSha256"), link = o.optString("link"),
            countryCode = o.optString("countryCode"), country = o.optString("country"), subId = o.optString("subId"),
            pingMs = o.optInt("pingMs", -1), delayMs = o.optInt("delayMs", -1), testedAt = o.optLong("testedAt"), dlKbps = o.optInt("dl", -1),
        )
    }
}

/** Anti-filtering and runtime options that shape the generated Xray config. */
class XrayOptions(
    var tun: Boolean = false,
    var tunName: String = "xray0",
    var mtu: Int = 1500,
    /** Android passes the TUN fd itself (no routes from Xray). */
    var androidTun: Boolean = true,
    var proxyPort: Int = 10808,
    var proxyLan: Boolean = false,
    var proxyUser: String = "",
    var proxyPass: String = "",
    var bypassDomains: List<String> = emptyList(),
    var bypassCidrs: List<String> = emptyList(),
    var fragment: Boolean = false,
    var fragmentLengths: String = "100-200",
    var fragmentDelays: String = "10-20",
    var mux: Boolean = false,
    var muxConcurrency: Int = 8,
    var fingerprint: String = "chrome",
    var forceFingerprint: Boolean = false,
    var dns: List<String> = emptyList(),
    var accessLog: Boolean = true,
    var accessLogPath: String = "",
    /** Android: Xray error/warning log file ("" = stderr). */
    var errorLogPath: String = "",
    /** Android: traffic counters read with QueryAllOutboundTrafficStats. */
    var stats: Boolean = false,
    /** Extra local SOCKS5 / HTTP inbound (Android TUN mode, 127.0.0.1): v1.5.3 – the app's own downloads go through it
     *  (the app itself is outside its VPN so the in-process Xray does not loop); 0 = none. */
    var checkPort: Int = 0,
    /** Login for [checkPort] – random per session, so other apps on the device cannot use the port. */
    var checkUser: String = "",
    var checkPass: String = "",
    var ipv6: Boolean = false,
    var logLevel: String = "warning",
    /** v1.5: custom SNI from the app settings – used only for plain TLS (never REALITY), "" = off. */
    var sni: String = "",
    /** v1.5: TLS version from the app settings ("1.2", "1.3" or "" = automatic). */
    var tlsVersion: String = "",
    /** v1.5: upstream HTTP proxy (TCP transports dial through it), "" = none. */
    var upstreamHost: String = "",
    var upstreamPort: Int = 0,
    var upstreamUser: String = "",
    var upstreamPass: String = "",
)

class V2ParseResult(val ok: List<V2Server>, val unsupported: Int, val bad: Int)

private class NotSupported(msg: String) : Exception(msg)

object V2Link {
    val schemes = listOf("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")
    private val unsupportedSchemes = listOf("tuic://", "hysteria://", "ssr://", "socks://", "http://", "https://")

    fun looksLikeLink(s: String): Boolean { val t = s.trim(); return schemes.any { t.startsWith(it, ignoreCase = true) } }

    /** Parses every supported link in a blob of text (subscription body, clipboard…). Base64 bodies are decoded. */
    fun parseMany(text: String): V2ParseResult {
        var body = text.trim()
        if (body.isNotEmpty() && !body.contains("://")) tryB64(body)?.let { if (it.contains("://")) body = it }
        val ok = ArrayList<V2Server>(); var uns = 0; var bad = 0
        for (raw in body.split('\n')) {
            val line = raw.trim().trim('\r', '\uFEFF')
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            if (!line.contains("://")) continue
            if (line.startsWith("wireguard://", true) || line.startsWith("wg://", true)) continue   // v2.3: WireGuard list
            if (unsupportedSchemes.any { line.startsWith(it, ignoreCase = true) }) { uns++; continue }
            if (!looksLikeLink(line)) { bad++; continue }
            try { val s = parse(line); if (s != null) ok.add(s) else bad++ }
            catch (e: NotSupported) { uns++ }
            catch (e: Exception) { bad++ }
        }
        return V2ParseResult(ok, uns, bad)
    }

    /** Returns null for broken links; throws for links that are valid but not supported by Xray. */
    fun parse(input: String): V2Server? {
        val link = input.trim()
        val lower = link.lowercase()
        val s = when {
            lower.startsWith("vmess://") -> parseVmess(link)
            lower.startsWith("vless://") -> parseStd(link, "vless")
            lower.startsWith("trojan://") -> parseStd(link, "trojan")
            lower.startsWith("hysteria2://") || lower.startsWith("hy2://") -> parseStd(link, "hysteria2")
            lower.startsWith("ss://") -> parseSs(link)
            else -> null
        } ?: return null
        if (s.host.isEmpty() || s.port <= 0 || s.port > 65535) return null
        if (s.protocol != "ss" && s.user.isEmpty()) return null
        if ((s.protocol == "vless" || s.protocol == "vmess") && !isUuid(s.user) && s.user.toByteArray().size > 30) return null
        if (s.network == "none" || s.network.isEmpty()) s.network = "tcp"
        if (s.network in setOf("h2", "http", "quic")) throw NotSupported("transport removed from Xray")
        if (s.network !in setOf("tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp", "hysteria")) throw NotSupported("unknown transport ${s.network}")
        if (s.security == "reality" && s.network !in setOf("tcp", "xhttp", "grpc")) throw NotSupported("REALITY over ${s.network}")
        if (s.security == "reality" && !Regex("^([0-9a-fA-F]{2}){0,8}$").matches(s.shortId)) return null
        if (s.protocol == "vless" && !validVlessEncryption(s.encryption)) throw NotSupported("unsupported VLESS encryption")
        if (s.pinSha256.isNotEmpty() && !Regex("^[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*$").matches(s.pinSha256)) s.pinSha256 = ""
        // Xray refuses plain-text VLESS / Trojan to public hosts
        if (s.security == "none" && (s.protocol == "trojan" || s.protocol == "vless" && s.encryption == "none") && !isPrivateIp(s.host))
            throw NotSupported("unencrypted VLESS/Trojan (refused by Xray)")
        s.link = link
        if (s.name.isEmpty()) s.name = "${s.protocolLabel} ${s.address}"
        s.countryCode = flagCode(s.name) ?: ""
        val clean = stripFlags(s.name)
        if (clean.isNotEmpty()) s.name = clean
        return s
    }

    private fun isUuid(s: String) = Regex("^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$").matches(s.trim('{', '}'))

    /** "none" or mlkem768x25519plus.(native|xorpub|random).(0rtt|1rtt)[.padding…].key[.key…] (keys: 43 or 1579 base64url chars). */
    fun validVlessEncryption(e: String): Boolean {
        if (e == "none" || e.isEmpty()) return true
        val p = e.split('.')
        if (p.size < 4 || p[0] != "mlkem768x25519plus" || p[1] !in setOf("native", "xorpub", "random") || p[2] !in setOf("0rtt", "1rtt")) return false
        fun key(k: String) = (k.length == 43 || k.length == 1579) && Regex("^[A-Za-z0-9_-]+$").matches(k)
        if (!key(p.last())) return false
        for (i in 3 until p.size - 1) if (!key(p[i]) && !Regex("^[0-9-]+$").matches(p[i])) return false
        return true
    }

    private fun isPrivateIp(h: String): Boolean {
        if (!isIpLiteral(h)) return false
        val a = try { InetAddress.getByName(h) } catch (_: Exception) { return false }
        val b = a.address
        if (b.size == 4) {
            val b0 = b[0].toInt() and 255; val b1 = b[1].toInt() and 255
            return b0 == 10 || b0 == 127 || b0 == 172 && b1 in 16..31 || b0 == 192 && b1 == 168 || b0 == 100 && b1 in 64..127 || b0 == 169 && b1 == 254
        }
        return a.isLinkLocalAddress || a.isSiteLocalAddress || a.isLoopbackAddress || (b[0].toInt() and 0xfe) == 0xfc
    }

    // ---------------------------------------------------------------- helpers
    fun tryB64(s: String): String? = try {
        var t = s.trim().replace('-', '+').replace('_', '/').replace("\r", "").replace("\n", "").replace(" ", "").trimEnd('=')
        when (t.length % 4) { 2 -> t += "=="; 3 -> t += "="; 1 -> throw IllegalArgumentException() }
        String(B64.decode(t), Charsets.UTF_8)
    } catch (_: Exception) { null }

    private fun dec(s: String) = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }
    private fun decQ(s: String) = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }

    private fun query(q: String): Map<String, String> {
        val d = java.util.TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER)
        for (part in q.split('&')) {
            if (part.isEmpty()) continue
            val i = part.indexOf('=')
            val k = if (i < 0) part else part.substring(0, i)
            val v = if (i < 0) "" else decQ(part.substring(i + 1))
            d[decQ(k)] = v
        }
        return d
    }

    private class HP(val host: String, val port: Int, val ports: String)

    private fun hostPort(input: String): HP? {
        val hp = input.trim().trimEnd('/')
        val host: String; var portStr: String
        if (hp.startsWith("[")) {
            val e = hp.indexOf(']'); if (e < 0) return null
            host = hp.substring(1, e); portStr = if (e + 1 < hp.length && hp[e + 1] == ':') hp.substring(e + 2) else ""
        } else {
            val c = hp.lastIndexOf(':'); if (c < 0) return null
            host = hp.substring(0, c); portStr = hp.substring(c + 1)
            if (host.contains(':')) return null
        }
        var ports = ""
        if (portStr.contains(',') || portStr.contains('-')) { ports = portStr; portStr = Regex("\\d+").find(portStr)?.value ?: "" }
        val port = portStr.toIntOrNull() ?: return null
        return HP(host.trim(), port, ports)
    }

    /** Removes flag emoji (the app draws its own flag). */
    fun stripFlags(name: String): String {
        val sb = StringBuilder(name.length)
        var i = 0
        while (i < name.length) {
            val c = name[i]
            if (Character.isHighSurrogate(c) && i + 1 < name.length) {
                val cp = Character.toCodePoint(c, name[i + 1])
                if (cp in 0x1F1E6..0x1F1FF) { i += 2; continue }
            }
            sb.append(c); i++
        }
        return sb.toString().replace(Regex("\\s{2,}"), " ").trim(' ', '|', '-', '_', '\u00B7')
    }

    /** Country from a flag emoji (regional indicator pair) in the remark. */
    fun flagCode(name: String): String? {
        var i = 0
        while (i + 3 < name.length) {
            if (Character.isHighSurrogate(name[i]) && Character.isHighSurrogate(name[i + 2])) {
                val a = Character.toCodePoint(name[i], name[i + 1]); val b = Character.toCodePoint(name[i + 2], name[i + 3])
                if (a in 0x1F1E6..0x1F1FF && b in 0x1F1E6..0x1F1FF) return "${'a' + (a - 0x1F1E6)}${'a' + (b - 0x1F1E6)}"
            }
            i++
        }
        return null
    }

    private fun parseStd(link: String, proto: String): V2Server? {
        var rest = link.substring(link.indexOf("://") + 3)
        var name = ""
        val h = rest.indexOf('#')
        if (h >= 0) { name = decQ(rest.substring(h + 1)); rest = rest.substring(0, h) }
        var q = ""
        val qi = rest.indexOf('?')
        if (qi >= 0) { q = rest.substring(qi + 1); rest = rest.substring(0, qi) }
        val at = rest.lastIndexOf('@')
        if (at < 0) return null
        val user = dec(rest.substring(0, at))
        var hpPart = rest.substring(at + 1)
        val slash = hpPart.indexOf('/'); if (slash >= 0) hpPart = hpPart.substring(0, slash)
        val hp = hostPort(hpPart) ?: return null
        val p = query(q)
        fun g(k: String, def: String = "") = p[k] ?: def
        val s = V2Server(protocol = proto, name = name.trim(), host = hp.host, port = hp.port, ports = hp.ports, user = user)
        if (proto == "hysteria2") {
            s.network = "hysteria"; s.security = "tls"
            s.sni = g("sni", g("peer"))
            s.insecure = g("insecure") == "1" || g("insecure") == "true"
            s.obfs = g("obfs"); s.obfsPassword = g("obfs-password", g("obfsParam"))
            s.pinSha256 = g("pinSHA256", g("pcs")).replace(":", "")
            val mp = g("mport"); if (mp.isNotEmpty()) s.ports = mp
            s.alpn = g("alpn")
            return s
        }
        s.network = g("type", "tcp").lowercase()
        if (s.network == "raw") s.network = "tcp"
        if (s.network == "splithttp") s.network = "xhttp"
        if (s.network == "websocket") s.network = "ws"
        s.security = g("security", if (proto == "trojan") "tls" else "none").lowercase()
        if (s.security == "xtls") s.security = "tls"
        if (s.security != "tls" && s.security != "reality") s.security = "none"
        s.encryption = g("encryption", "none").ifEmpty { "none" }
        s.flow = g("flow")
        s.headerType = g("headerType")
        s.hostHeader = g("host")
        s.path = g("path")
        s.serviceName = g("serviceName")
        if (s.network == "grpc" && s.serviceName.isEmpty()) s.serviceName = s.path
        if (s.network == "kcp") s.seed = g("seed", s.path)
        s.mode = g("mode")
        s.extra = g("extra")
        s.sni = g("sni", g("peer"))
        s.alpn = g("alpn")
        s.fingerprint = g("fp")
        val ins = g("allowInsecure", g("insecure")); s.insecure = ins == "1" || ins == "true"
        s.publicKey = g("pbk"); s.shortId = g("sid"); s.spiderX = g("spx"); s.mldsa65Verify = g("pqv")
        s.ech = g("ech")
        s.pinSha256 = g("pcs").replace(":", "")
        if (s.security == "reality" && s.publicKey.isEmpty()) return null
        return s
    }

    private fun parseVmess(link: String): V2Server? {
        var body = link.substring(8)
        val h = body.indexOf('#'); var tail = ""
        if (h >= 0) { tail = decQ(body.substring(h + 1)); body = body.substring(0, h) }
        val json = tryB64(body)
        if (json == null || !json.trimStart().startsWith("{"))
            return parseStd("vmess://" + body + (if (tail.isNotEmpty()) "#$tail" else ""), "vmess")
        val o = JSONObject(json)
        fun g(k: String): String { val v = o.opt(k) ?: return ""; return if (v == JSONObject.NULL) "" else v.toString().trim() }
        val s = V2Server(
            protocol = "vmess", name = g("ps").ifEmpty { tail }.trim(), host = g("add"), port = g("port").toIntOrNull() ?: 0, user = g("id"),
            alterId = g("aid").toIntOrNull() ?: 0, method = g("scy").ifEmpty { "auto" }, network = g("net").ifEmpty { "tcp" }.lowercase(),
            headerType = g("type"), hostHeader = g("host"), path = g("path"),
            security = g("tls").let { if (it == "tls" || it == "reality") it else "none" }, sni = g("sni"), alpn = g("alpn"), fingerprint = g("fp"),
            insecure = g("allowInsecure") == "1" || g("allowInsecure") == "true", publicKey = g("pbk"), shortId = g("sid"), spiderX = g("spx"), mode = g("mode"),
        )
        if (s.headerType == "none") s.headerType = ""
        if (s.network == "raw") s.network = "tcp"
        if (s.network == "splithttp") s.network = "xhttp"
        if (s.network == "grpc") { s.serviceName = s.path; if (s.mode.isEmpty() && s.headerType == "multi") s.mode = "multi" }
        if (s.network == "kcp") s.seed = s.path
        return s
    }

    private val ssMethods = setOf(
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "xchacha20-poly1305", "none", "plain",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    )

    private fun parseSs(link: String): V2Server? {
        var rest = link.substring(5)
        var name = ""
        val h = rest.indexOf('#')
        if (h >= 0) { name = decQ(rest.substring(h + 1)); rest = rest.substring(0, h) }
        var q = ""
        val qi = rest.indexOf('?')
        if (qi >= 0) { q = rest.substring(qi + 1); rest = rest.substring(0, qi) }
        rest = rest.trimEnd('/')
        var method: String; val pass: String; val hostPortS: String
        var at = rest.lastIndexOf('@')
        if (at < 0) {
            val d = tryB64(rest) ?: return null
            at = d.lastIndexOf('@'); if (at < 0) return null
            val mp = d.substring(0, at); hostPortS = d.substring(at + 1)
            val c = mp.indexOf(':'); if (c < 0) return null
            method = mp.substring(0, c); pass = mp.substring(c + 1)
        } else {
            hostPortS = rest.substring(at + 1)
            var u = decQ(rest.substring(0, at))
            if (!u.contains(':')) u = tryB64(u) ?: return null
            val c = u.indexOf(':'); if (c < 0) return null
            method = u.substring(0, c); pass = u.substring(c + 1)
        }
        val p = query(q)
        val plugin = p["plugin"] ?: ""
        if (plugin.isNotEmpty() && !plugin.startsWith("none")) return null
        val hp = hostPort(hostPortS) ?: return null
        method = method.trim().lowercase()
        if (method == "chacha20-poly1305") method = "chacha20-ietf-poly1305"
        if (method !in ssMethods) return null
        return V2Server(protocol = "ss", name = name.trim(), host = hp.host, port = hp.port, method = method, user = pass, network = "tcp", security = "none")
    }

    /** Removes duplicates (same endpoint + credentials + transport), keeping the first. */
    fun dedup(list: List<V2Server>, existing: Collection<V2Server> = emptyList()): List<V2Server> {
        val seen = existing.mapTo(HashSet()) { it.key }
        return list.filter { seen.add(it.key) }
    }

    // ---------------------------------------------------------------- share link (rebuilt from the model)
    fun toLink(s: V2Server): String {
        fun e(v: String) = URLEncoder.encode(v, "UTF-8").replace("+", "%20")
        val hp = if (s.host.contains(':')) "[${s.host}]:${s.port}" else "${s.host}:${s.port}"
        val name = e(s.name)
        if (s.protocol == "vmess") {
            val o = JSONObject().apply {
                put("v", "2"); put("ps", s.name); put("add", s.host); put("port", s.port.toString()); put("id", s.user); put("aid", s.alterId.toString())
                put("scy", s.method); put("net", s.network)
                put("type", if (s.network == "grpc") s.mode else s.headerType.ifEmpty { "none" }); put("host", s.hostHeader)
                put("path", when (s.network) { "grpc" -> s.serviceName; "kcp" -> s.seed; else -> s.path })
                put("tls", if (s.security == "none") "" else s.security); put("sni", s.sni); put("alpn", s.alpn); put("fp", s.fingerprint)
            }
            return "vmess://" + B64.encode(o.toString().toByteArray())
        }
        if (s.protocol == "ss")
            return "ss://" + B64.encode("${s.method}:${s.user}".toByteArray(), url = true, pad = false) + "@$hp#$name"
        val q = ArrayList<String>()
        fun a(k: String, v: String) { if (v.isNotEmpty()) q.add("$k=${e(v)}") }
        if (s.protocol == "hysteria2") {
            a("sni", s.sni); if (s.insecure) q.add("insecure=1"); a("obfs", s.obfs); a("obfs-password", s.obfsPassword); a("pinSHA256", s.pinSha256)
            a("mport", s.ports); a("alpn", s.alpn)
            return "hysteria2://${e(s.user)}@$hp/?${q.joinToString("&")}#$name"
        }
        if (s.protocol == "vless") a("encryption", s.encryption)
        a("type", s.network); a("security", s.security); a("flow", s.flow); a("headerType", s.headerType); a("host", s.hostHeader)
        a("path", if (s.network == "kcp") "" else s.path); a("serviceName", s.serviceName); a("mode", s.mode); a("extra", s.extra); a("seed", s.seed)
        a("sni", s.sni); a("alpn", s.alpn); a("fp", s.fingerprint); a("pbk", s.publicKey); a("sid", s.shortId); a("spx", s.spiderX); a("pqv", s.mldsa65Verify); a("ech", s.ech)
        if (s.insecure) q.add("allowInsecure=1")
        return "${s.protocol}://${e(s.user)}@$hp?${q.joinToString("&")}#$name"
    }
}

/** Builds Xray-core JSON configs (outbound per server, full client config, multi-server test config). */
object XrayConfig {
    private fun arr(xs: Iterable<String>) = JSONArray().apply { xs.forEach { put(it) } }
    private fun csv(s: String) = s.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    private fun obj(vararg kv: Pair<String, Any?>) = JSONObject().apply { kv.forEach { (k, v) -> put(k, v) } }

    fun outbound(s: V2Server, o: XrayOptions, tag: String): JSONObject {
        val ob = JSONObject().put("tag", tag)
        when (s.protocol) {
            "vless" -> {
                val u = obj("id" to s.user, "encryption" to s.encryption.ifEmpty { "none" }, "level" to 0)
                if (s.flow.isNotEmpty()) u.put("flow", s.flow)
                ob.put("protocol", "vless")
                ob.put("settings", obj("vnext" to JSONArray().put(obj("address" to s.host, "port" to s.port, "users" to JSONArray().put(u)))))
            }
            "vmess" -> {
                ob.put("protocol", "vmess")
                ob.put("settings", obj("vnext" to JSONArray().put(obj("address" to s.host, "port" to s.port,
                    "users" to JSONArray().put(obj("id" to s.user, "alterId" to s.alterId, "security" to s.method.ifEmpty { "auto" }, "level" to 0))))))
            }
            "trojan" -> {
                ob.put("protocol", "trojan")
                ob.put("settings", obj("servers" to JSONArray().put(obj("address" to s.host, "port" to s.port, "password" to s.user, "level" to 0))))
            }
            "ss" -> {
                ob.put("protocol", "shadowsocks")
                ob.put("settings", obj("servers" to JSONArray().put(obj("address" to s.host, "port" to s.port,
                    "method" to (if (s.method == "plain") "none" else s.method), "password" to s.user, "level" to 0))))
            }
            "hysteria2" -> {
                ob.put("protocol", "hysteria")
                ob.put("settings", obj("version" to 2, "address" to s.host, "port" to s.port))
            }
            else -> throw IllegalArgumentException("Unsupported protocol ${s.protocol}")
        }

        val ss = JSONObject()
        val net = if (s.protocol == "hysteria2") "hysteria" else s.network
        ss.put("network", net)
        when (net) {
            "tcp" -> if (s.headerType == "http") {
                val req = obj("path" to arr(csv(s.path.ifEmpty { "/" })))
                if (s.hostHeader.isNotEmpty()) req.put("headers", obj("Host" to arr(csv(s.hostHeader))))
                ss.put("tcpSettings", obj("header" to obj("type" to "http", "request" to req)))
            }
            "ws" -> ss.put("wsSettings", obj("path" to s.path.ifEmpty { "/" }).apply { if (s.hostHeader.isNotEmpty()) put("host", s.hostHeader) })
            "httpupgrade" -> ss.put("httpupgradeSettings", obj("path" to s.path.ifEmpty { "/" }).apply { if (s.hostHeader.isNotEmpty()) put("host", s.hostHeader) })
            "grpc" -> ss.put("grpcSettings", obj("serviceName" to s.serviceName, "multiMode" to (s.mode == "multi")))
            "xhttp" -> {
                val x = obj("path" to s.path.ifEmpty { "/" }, "mode" to s.mode.ifEmpty { "auto" })
                if (s.hostHeader.isNotEmpty()) x.put("host", s.hostHeader)
                if (s.extra.isNotEmpty()) try { x.put("extra", integralNumbers(JSONObject(s.extra))) } catch (_: Exception) {}
                ss.put("xhttpSettings", x)
            }
            "kcp" -> ss.put("kcpSettings", obj("header" to obj("type" to s.headerType.ifEmpty { "none" })).apply { if (s.seed.isNotEmpty()) put("seed", s.seed) })
            "hysteria" -> ss.put("hysteriaSettings", obj("version" to 2, "auth" to s.user))
        }

        val fp = if (o.forceFingerprint || s.fingerprint.isEmpty()) o.fingerprint else s.fingerprint
        if (s.security == "tls") {
            val t = JSONObject()
            val sni = o.sni.trim().ifEmpty { s.sni.ifEmpty { if (s.hostHeader.isNotEmpty() && net in setOf("ws", "httpupgrade", "xhttp")) s.hostHeader.split(',')[0].trim() else s.host } }
            t.put("serverName", sni)
            if (o.tlsVersion.isNotEmpty() && net != "hysteria") { t.put("minVersion", o.tlsVersion); t.put("maxVersion", o.tlsVersion) }
            if (s.alpn.isNotEmpty()) t.put("alpn", arr(csv(s.alpn))) else if (net == "hysteria") t.put("alpn", arr(listOf("h3")))
            if (net != "hysteria" && fp.isNotEmpty()) t.put("fingerprint", fp)
            if (s.pinSha256.isNotEmpty()) t.put("pinnedPeerCertSha256", s.pinSha256)
            if (s.ech.isNotEmpty()) t.put("echConfigList", s.ech)
            ss.put("security", "tls"); ss.put("tlsSettings", t)
        } else if (s.security == "reality") {
            val r = obj("serverName" to s.sni, "fingerprint" to fp.ifEmpty { "chrome" }, "publicKey" to s.publicKey, "shortId" to s.shortId, "spiderX" to s.spiderX)
            if (s.mldsa65Verify.isNotEmpty()) r.put("mldsa65Verify", s.mldsa65Verify)
            ss.put("security", "reality"); ss.put("realitySettings", r)
        }

        val fm = JSONObject()
        val udp = JSONArray()
        if (net == "hysteria" && s.obfs == "salamander" && s.obfsPassword.isNotEmpty())
            udp.put(obj("type" to "salamander", "settings" to obj("password" to s.obfsPassword)))
        if (net == "hysteria" && s.ports.isNotEmpty())
            udp.put(obj("type" to "udphop", "settings" to obj("mode" to "intervallocal", "interval" to "5-10", "remotePorts" to s.ports.replace(" ", "").replace(":", "-"))))
        if (udp.length() > 0) fm.put("udp", udp)
        if (o.fragment && net in setOf("tcp", "ws", "httpupgrade", "grpc", "xhttp") && (s.security == "tls" || s.security == "reality"))
            fm.put("tcp", JSONArray().put(obj("type" to "fragment", "settings" to obj("packets" to "tlshello",
                "lengths" to arr(listOf(o.fragmentLengths)), "delays" to arr(listOf(o.fragmentDelays))))))
        if (fm.length() > 0) ss.put("finalmask", fm)
        if (o.upstreamHost.isNotEmpty() && o.upstreamPort > 0 && net !in setOf("hysteria", "kcp"))
            ss.put("sockopt", obj("dialerProxy" to UPSTREAM_TAG))
        ob.put("streamSettings", ss)

        val muxOk = o.mux && s.flow.isEmpty() && net != "hysteria" && net != "xhttp" && s.protocol != "ss"
        if (muxOk) ob.put("mux", obj("enabled" to true, "concurrency" to o.muxConcurrency.coerceIn(1, 128), "xudpConcurrency" to 16, "xudpProxyUDP443" to "reject"))
        return ob
    }

    const val UPSTREAM_TAG = "upstream-http"

    /** v1.5: the HTTP proxy outbound that TCP transports dial through (Settings → HTTP proxy). */
    private fun upstream(o: XrayOptions): JSONObject? {
        if (o.upstreamHost.isEmpty() || o.upstreamPort <= 0) return null
        val srv = obj("address" to o.upstreamHost, "port" to o.upstreamPort)
        if (o.upstreamUser.isNotEmpty()) srv.put("users", JSONArray().put(obj("user" to o.upstreamUser, "pass" to o.upstreamPass)))
        return obj("tag" to UPSTREAM_TAG, "protocol" to "http", "settings" to obj("servers" to JSONArray().put(srv)))
    }

    /** Links often carry "20.0" where Xray wants an integer – rewrite integral doubles as integers. */
    private fun integralNumbers(n: Any?): Any? = when (n) {
        is JSONObject -> { val ks = n.keys().asSequence().toList(); ks.forEach { n.put(it, integralNumbers(n.get(it))) }; n }
        is JSONArray -> { for (i in 0 until n.length()) n.put(i, integralNumbers(n.get(i))); n }
        is Double -> if (n == Math.floor(n) && Math.abs(n) < 9e15) n.toLong() else n
        is Float -> if (n.toDouble() == Math.floor(n.toDouble())) n.toLong() else n
        is java.math.BigDecimal -> if (n.stripTrailingZeros().scale() <= 0) n.toLong() else n.toDouble()
        else -> n
    }

    private fun sniff() = obj("enabled" to true, "destOverride" to arr(listOf("http", "tls", "quic")), "routeOnly" to true)

    private fun dns(o: XrayOptions): JSONObject {
        val list = o.dns.filter { it.isNotEmpty() }.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        return obj("servers" to arr(list), "queryStrategy" to (if (o.ipv6) "UseIP" else "UseIPv4"))
    }

    /** Full client config: TUN (Android fd) or mixed (SOCKS5 + HTTP) inbound → proxy, with bypass rules, stats and access log. */
    fun build(s: V2Server, o: XrayOptions): String {
        val root = JSONObject()
        val log = obj("loglevel" to o.logLevel, "access" to (if (o.accessLog) o.accessLogPath else "none"))
        if (o.errorLogPath.isNotEmpty()) log.put("error", o.errorLogPath)
        root.put("log", log)
        val inbounds = JSONArray()
        if (o.tun) {
            val ts = obj("name" to o.tunName, "mtu" to o.mtu.coerceIn(1280, 9000))
            inbounds.put(obj("tag" to "tun-in", "protocol" to "tun", "settings" to ts, "sniffing" to sniff()))
            if (o.checkPort > 0) {
                val cs = obj("udp" to false)
                if (o.checkUser.isNotEmpty()) {
                    cs.put("auth", "password")
                    cs.put("accounts", JSONArray().put(obj("user" to o.checkUser, "pass" to o.checkPass)))
                }
                inbounds.put(obj("tag" to "check-in", "protocol" to "mixed", "listen" to "127.0.0.1", "port" to o.checkPort, "settings" to cs))
            }
        } else {
            val ms = obj("udp" to true)
            if (o.proxyLan && o.proxyUser.isNotEmpty()) {
                ms.put("auth", "password")
                ms.put("accounts", JSONArray().put(obj("user" to o.proxyUser, "pass" to o.proxyPass)))
            }
            inbounds.put(obj("tag" to "mixed-in", "protocol" to "mixed", "listen" to (if (o.proxyLan) "0.0.0.0" else "127.0.0.1"), "port" to o.proxyPort, "settings" to ms, "sniffing" to sniff()))
        }
        root.put("inbounds", inbounds)
        root.put("outbounds", JSONArray()
            .put(outbound(s, o, "proxy"))
            .put(obj("tag" to "direct", "protocol" to "freedom", "streamSettings" to obj("sockopt" to obj("domainStrategy" to (if (o.ipv6) "UseIP" else "UseIPv4")))))
            .put(obj("tag" to "block", "protocol" to "blackhole")))
        upstream(o)?.let { root.getJSONArray("outbounds").put(it) }
        // Android TUN: DNS queries from apps are answered by Xray's own (DoH) resolver instead of being relayed as UDP
        if (o.tun && o.androidTun) root.getJSONArray("outbounds").put(obj("tag" to "dns-out", "protocol" to "dns"))
        val rules = JSONArray()
        if (o.tun && o.androidTun) rules.put(obj("type" to "field", "inboundTag" to arr(listOf("tun-in")), "port" to "53", "outboundTag" to "dns-out"))
        rules.put(obj("type" to "field", "ip" to arr(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4",
            "255.255.255.255/32", "fc00::/7", "fe80::/10")), "outboundTag" to "direct"))
        if (o.bypassDomains.isNotEmpty()) rules.put(obj("type" to "field", "domain" to arr(o.bypassDomains.map { "domain:$it" }), "outboundTag" to "direct"))
        if (o.bypassCidrs.isNotEmpty()) rules.put(obj("type" to "field", "ip" to arr(o.bypassCidrs), "outboundTag" to "direct"))
        if (!o.ipv6 && o.tun) rules.put(obj("type" to "field", "ip" to arr(listOf("::/0")), "outboundTag" to "block"))
        root.put("routing", obj("domainStrategy" to "AsIs", "rules" to rules))
        root.put("dns", dns(o))
        if (o.stats) {
            root.put("stats", JSONObject())
            root.put("policy", obj("system" to obj("statsOutboundUplink" to true, "statsOutboundDownlink" to true)))
        }
        return root.toString()
    }

    /** One Xray instance testing many servers at once: SOCKS inbound basePort+i → outbound i. */
    fun buildTest(list: List<V2Server>, basePort: Int, o: XrayOptions): String {
        val inb = JSONArray(); val outb = JSONArray(); val rules = JSONArray()
        list.forEachIndexed { i, s ->
            inb.put(obj("tag" to "in$i", "protocol" to "socks", "listen" to "127.0.0.1", "port" to basePort + i, "settings" to obj("udp" to false)))
            outb.put(try { outbound(s, o, "out$i") } catch (_: Exception) { obj("tag" to "out$i", "protocol" to "blackhole") })
            rules.put(obj("type" to "field", "inboundTag" to arr(listOf("in$i")), "outboundTag" to "out$i"))
        }
        upstream(o)?.let { outb.put(it) }
        return obj("log" to obj("loglevel" to "warning", "access" to "none"), "inbounds" to inb, "outbounds" to outb,
            "routing" to obj("rules" to rules), "dns" to dns(o)).toString()
    }

    /** v2.2: download speed test of one server – a local mixed (HTTP + SOCKS5) inbound on 127.0.0.1:[port] → the server. */
    fun buildSpeed(s: V2Server, port: Int, o: XrayOptions): String {
        val inb = JSONArray().put(obj("tag" to "speed-in", "protocol" to "mixed", "listen" to "127.0.0.1", "port" to port, "settings" to obj("udp" to false)))
        val outb = JSONArray().put(outbound(s, o, "proxy"))
        upstream(o)?.let { outb.put(it) }
        return obj("log" to obj("loglevel" to "warning", "access" to "none"), "inbounds" to inb, "outbounds" to outb, "dns" to dns(o)).toString()
    }

    /** Single-server delay test config (libv2ray MeasureOutboundDelay wants a full config with one outbound). */
    fun buildSingle(s: V2Server, o: XrayOptions): String =
        obj("log" to obj("loglevel" to "warning", "access" to "none"), "outbounds" to JSONArray().put(outbound(s, o, "proxy")).apply { upstream(o)?.let { put(it) } }, "dns" to dns(o)).toString()

    private val accessRx = Regex("^(\\S+ \\S+)\\s+from\\s+(\\S+)\\s+(accepted|rejected)\\s+(\\S+)\\s+\\[([^\\]]+)\\]")

    /** Parses one Xray access-log line: "2026/12/06 06:14:10.546062 from tcp:127.0.0.1:46668 accepted tcp:www.gstatic.com:80 [mixed-in >> proxy]". */
    fun parseAccess(line: String): RequestEntry? {
        val m = accessRx.find(line) ?: return null
        var dest = m.groupValues[4]; var proto = "TCP"
        when {
            dest.startsWith("udp:") -> { proto = "UDP"; dest = dest.substring(4) }
            dest.startsWith("tcp:") -> dest = dest.substring(4)
            dest.startsWith("//") -> { proto = "HTTP"; dest = dest.substring(2) }
        }
        val parts = m.groupValues[5].split("->", ">>").map { it.trim() }
        val outTag = if (parts.size > 1) parts.last() else ""
        val action = if (m.groupValues[3] == "rejected" || outTag == "block") RequestAction.BLOCKED else if (outTag == "direct") RequestAction.DIRECT else RequestAction.PROXIED
        val t = try { java.text.SimpleDateFormat("yyyy/MM/dd HH:mm:ss", java.util.Locale.US).parse(m.groupValues[1].substringBefore('.'))?.time } catch (_: Exception) { null }
        return RequestEntry(t ?: System.currentTimeMillis(), dest, proto, action, parts[0])
    }
}

enum class RequestAction { PROXIED, DIRECT, BLOCKED }
class RequestEntry(val time: Long, val dest: String, val proto: String, val action: RequestAction, val inbound: String)
