package com.tunnelix.core

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.net.URLEncoder

data class VpnGateServer(
    val country: String,
    val ddnsHost: String,
    val ip: String,
    val ispHost: String,
    val sstpHost: String,
    val sstpPort: Int,
    val sessions: Int,
    val uptime: String,
    val totalUsers: Long,
    val speedMbps: Double,
    val pingMs: Int,          // -1 when unknown
    val transfers: String,
    val loggingPolicy: String,
    val operator: String,
    val score: Long,
    val countryCode: String = "",   // ISO 3166-1 alpha-2 from the flag image, e.g. "JP"
    val hasSstp: Boolean = true,
    val hasL2tp: Boolean = false,
    val ovpnTcpPort: Int = 0,       // 0 = no OpenVPN over TCP
    val ovpnUdpPort: Int = 0,       // 0 = no OpenVPN over UDP
    val ovpnSid: String = "",
    val ovpnHid: String = "",
    /** Base URL of the site the list came from (config downloads go to the same site/mirror). */
    val site: String = "",
) {
    val hasOpenVpn get() = ovpnTcpPort > 0 || ovpnUdpPort > 0
    val address get() = "$sstpHost:$sstpPort"
    val ipAddress get() = "$ip:$sstpPort"
    fun supports(p: VpnGateProtocol) = when (p) { VpnGateProtocol.SSTP -> hasSstp; VpnGateProtocol.L2TP -> hasL2tp; VpnGateProtocol.OPENVPN -> hasOpenVpn }
}

/**
 * Scrapes a VPN Gate (or mirror) server list page. It reproduces what a user does in the browser:
 * untick "SoftEther VPN (SSL-VPN)", "L2TP/IPsec" and "OpenVPN", keep "MS-SSTP" and press "Refresh Servers List"
 * (an ASP.NET post-back), then parses *all* the server tables/sections on the result page.
 */
data class VpnGateMirror(val url: String, val location: String)

enum class VpnGateProtocol(val field: String, val label: String) { SSTP("C_SSTP", "MS-SSTP"), L2TP("C_L2TP", "L2TP/IPsec"), OPENVPN("C_OpenVPN", "OpenVPN") }

object VpnGateFetcher {
    private const val UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

    fun fetch(url: String, proxy: Proxy? = null, proxyAuth: String? = null, log: VpnLogger? = null,
              protocol: VpnGateProtocol = VpnGateProtocol.SSTP): List<VpnGateServer> {
        val target = normalizeUrl(url)
        log?.i("Fetch: GET $target")
        val cookies = LinkedHashMap<String, String>()
        val (finalUrl, page) = http("GET", target, null, proxy, proxyAuth, cookies)
        val fields = hiddenFields(page)
        var servers = emptyList<VpnGateServer>()
        if (fields.containsKey("__VIEWSTATE")) {
            val action = Regex("<form[^>]*action=\"([^\"]*)\"", RegexOption.IGNORE_CASE).find(page)?.groupValues?.get(1)?.replace("&amp;", "&") ?: "./"
            val postUrl = URL(URL(finalUrl), action).toString()
            val body = LinkedHashMap(fields)
            // Only the wanted protocol is checked: unchecked checkboxes are simply not sent.
            body[protocol.field] = "on"
            body["Button3"] = "Refresh Servers List"
            val form = body.entries.joinToString("&") { URLEncoder.encode(it.key, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8") }
            log?.i("Fetch: POST $postUrl (only ${protocol.label} ticked, ${VpnGateProtocol.values().filter { it != protocol }.joinToString { it.label }} and SoftEther unticked → Refresh Servers List)")
            try {
                val (_, result) = http("POST", postUrl, form, proxy, proxyAuth, cookies)
                servers = parse(result, finalUrl).filter { it.supports(protocol) }
            } catch (e: Exception) {
                log?.w("Post-back failed (${e.message}); falling back to the unfiltered list")
            }
        }
        if (servers.isEmpty()) servers = parse(page, finalUrl).filter { it.supports(protocol) }
        log?.i("Fetch: found ${servers.size} ${protocol.label} servers")
        return servers
    }

    /** `http://host:port/anything` -> `http://host:port/en/sites.aspx` (the mirror list page). */
    /**
     * Mirrors known at build time (from www.vpngate.net/en/sites.aspx, 2026-12-05). Used when the official site is
     * filtered and nothing has been saved yet; any mirror that answers refreshes the list.
     */
    val SEED_MIRRORS = listOf(
        "http://150.40.105.16:33958/en/", "http://150.40.105.20:16086/en/", "http://150.40.105.9:26500/en/",
        "http://150.40.105.11:4917/en/", "http://150.40.105.8:61446/en/", "http://150.40.105.21:15326/en/",
        "http://v160-251-62-107.41z4.static.cnode.io:46080/en/",
    )

    /**
     * Tries all [urls] at the same time and returns the first site that delivers a server list
     * (instead of waiting for dead mirrors one after another). Throws with a summary when all fail.
     */
    fun fetchFirst(urls: List<String>, proxy: Proxy? = null, proxyAuth: String? = null, log: VpnLogger? = null,
                   deadlineMs: Long = 45000, protocol: VpnGateProtocol = VpnGateProtocol.SSTP): Pair<String, List<VpnGateServer>> =
        race(urls, deadlineMs, log) { u -> fetch(u, proxy, proxyAuth, null, protocol).also { if (it.isEmpty()) throw java.io.IOException("no ${protocol.label} servers on the page") } }

    /**
     * Downloads the OpenVPN profile of one server only (the same link as the "OpenVPN Config file" page), using the
     * server's IP address so it works where the *.opengw.net names are filtered.
     */
    fun downloadOpenVpn(s: VpnGateServer, tcp: Boolean, proxy: Proxy? = null, proxyAuth: String? = null, log: VpnLogger? = null): String {
        val port = if (tcp) s.ovpnTcpPort else s.ovpnUdpPort
        if (port <= 0) throw java.io.IOException("This server has no OpenVPN ${if (tcp) "TCP" else "UDP"} port")
        val host = s.ip.ifEmpty { s.ddnsHost }
        val p = if (tcp) "tcp" else "udp"
        val base = URL(normalizeUrl(s.site.ifEmpty { "https://www.vpngate.net/en/" }))
        val u = URL(base, "/common/openvpn_download.aspx?sid=${s.ovpnSid}&$p=1&host=$host&port=$port&hid=${s.ovpnHid}&/vpngate_${host}_${p}_$port.ovpn").toString()
        log?.i("OpenVPN: downloading the profile of $host ($p $port)")
        val (_, body) = http("GET", u, null, proxy, proxyAuth, LinkedHashMap())
        if (!OvpnProfile.looksLike(body)) throw java.io.IOException("The site did not return an OpenVPN profile")
        return body
    }

    /** Same as [fetchFirst] for the mirror list (sites.aspx of each site). */
    fun fetchMirrorsFirst(sites: List<String>, proxy: Proxy? = null, proxyAuth: String? = null, log: VpnLogger? = null,
                          deadlineMs: Long = 25000): Pair<String, List<VpnGateMirror>> =
        race(sites, deadlineMs, log) { u -> fetchMirrors(sitesUrl(u), proxy, proxyAuth, null).also { if (it.isEmpty()) throw java.io.IOException("no mirrors on the page") } }

    private fun <T> race(urlsIn: List<String>, deadlineMs: Long, log: VpnLogger?, job: (String) -> T): Pair<String, T> {
        val urls = urlsIn.map { it.trim() }.filter { it.isNotEmpty() }.distinctBy { it.trimEnd('/').lowercase() }
        if (urls.isEmpty()) throw java.io.IOException("No address")
        val pool = java.util.concurrent.Executors.newFixedThreadPool(minOf(urls.size, 8)) { r -> Thread(r, "fetch").apply { isDaemon = true } }
        val cs = java.util.concurrent.ExecutorCompletionService<Pair<String, T>>(pool)
        val errors = java.util.Collections.synchronizedList(ArrayList<String>())
        val won = java.util.concurrent.atomic.AtomicBoolean(false)
        for (u in urls) cs.submit {
            try { u to job(u) } catch (e: Exception) {
                if (won.get()) throw e
                val msg = (e.message ?: e.javaClass.simpleName).let { m -> if (e is java.net.SocketTimeoutException || m.contains("timed out", true)) "${hostOf(u)}: no answer (timeout)" else if (m.startsWith(hostOf(u))) m else "${hostOf(u)}: $m" }
                errors += msg; log?.d("Fetch: $msg"); throw e
            }
        }
        val end = System.currentTimeMillis() + deadlineMs
        try {
            repeat(urls.size) {
                val left = end - System.currentTimeMillis()
                if (left <= 0) return@repeat
                val f = cs.poll(left, java.util.concurrent.TimeUnit.MILLISECONDS) ?: return@repeat
                try { val r = f.get(); won.set(true); return r } catch (_: Exception) {}
            }
        } finally { pool.shutdownNow() }
        throw java.io.IOException(if (errors.isEmpty()) "No site answered in ${deadlineMs / 1000} s" else errors.take(4).joinToString("; "))
    }

    private fun hostOf(u: String) = try { URL(u).let { if (it.port > 0) "${it.host}:${it.port}" else it.host } } catch (_: Exception) { u }

    /**
     * v2.2: mirror test – is the site reachable and does it still serve a VPN Gate page? Returns the response time in ms;
     * throws an IOException with a short reason (timeout, connection refused, HTTP status, not a VPN Gate page).
     */
    fun probe(url: String, proxy: Proxy? = null, proxyAuth: String? = null, timeoutMs: Int = 12000): Int {
        val t0 = System.nanoTime()
        var current = normalizeUrl(url)
        try {
            repeat(5) {
                val c = (if (proxy != null) URL(current).openConnection(proxy) else URL(current).openConnection()) as HttpURLConnection
                c.instanceFollowRedirects = false
                c.connectTimeout = minOf(8000, timeoutMs); c.readTimeout = timeoutMs
                c.setRequestProperty("User-Agent", UA)
                c.setRequestProperty("Accept", "text/html,application/xhtml+xml,*/*")
                c.setRequestProperty("Accept-Language", "en-US,en;q=0.9")
                if (proxyAuth != null) c.setRequestProperty("Proxy-Authorization", "Basic $proxyAuth")
                try {
                    val code = c.responseCode
                    if (code in 300..399) {
                        current = URL(URL(current), c.getHeaderField("Location") ?: throw java.io.IOException("redirect without Location")).toString()
                        return@repeat
                    }
                    if (code >= 400) throw java.io.IOException(if (code == 403) "blocked (403)" else "HTTP $code")
                    val ms = ((System.nanoTime() - t0) / 1_000_000).toInt()
                    // the title / logo is near the top: 256 KB is plenty and keeps the test light
                    val buf = ByteArray(256 * 1024); var n = 0
                    c.inputStream.use { st -> while (n < buf.size) { val k = st.read(buf, n, buf.size - n); if (k <= 0) break; n += k } }
                    val text = String(buf, 0, n, Charsets.UTF_8)
                    if (!text.contains("VPN Gate", true) && !text.contains("vpngate", true)) throw java.io.IOException("not a VPN Gate page")
                    return maxOf(1, ms)
                } finally { c.disconnect() }
            }
            throw java.io.IOException("too many redirects")
        } catch (e: java.net.SocketTimeoutException) { throw java.io.IOException("timeout") }
        catch (e: java.net.ConnectException) { throw java.io.IOException(if (e.message?.contains("refused", true) == true) "connection refused" else "no connection") }
        catch (e: java.net.UnknownHostException) { throw java.io.IOException("host not found") }
    }

    fun sitesUrl(input: String): String {
        val u = URL(normalizeUrl(input))
        val port = if (u.port > 0) ":${u.port}" else ""
        return "${u.protocol}://${u.host}$port/en/sites.aspx"
    }

    /** Downloads and parses the mirror list of any VPN Gate site or mirror. */
    fun fetchMirrors(url: String, proxy: Proxy? = null, proxyAuth: String? = null, log: VpnLogger? = null): List<VpnGateMirror> {
        val target = sitesUrl(url)
        log?.i("Mirrors: GET $target")
        val (_, page) = http("GET", target, null, proxy, proxyAuth, LinkedHashMap())
        val list = parseMirrors(page)
        log?.i("Mirrors: found ${list.size} mirror sites")
        return list
    }

    fun parseMirrors(html: String): List<VpnGateMirror> {
        val out = LinkedHashMap<String, VpnGateMirror>()
        val href = Regex("href\\s*=\\s*['\"](https?://[^'\"]+)['\"]", RegexOption.IGNORE_CASE)
        for (m in Regex("<li[^>]*>(.*?)</li>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).findAll(html)) {
            val li = m.groupValues[1]
            if (!li.contains("Mirror location", true)) continue
            val link = href.find(li)?.groupValues?.get(1)?.trim() ?: continue
            val t = text(li)
            var loc = t.substringAfter("Mirror location:", "").trim().removeSuffix(")").trim()
            loc = loc.replace(Regex("\\s*\\(LOCAL Name:.*$", RegexOption.IGNORE_CASE), "").trim()
            out.putIfAbsent(link, VpnGateMirror(link, loc))
        }
        if (out.isEmpty()) { // unknown layout: take every http://ip:port/ link
            Regex("https?://\\d{1,3}(?:\\.\\d{1,3}){3}:\\d{2,5}/[^'\"<\\s]*").findAll(html).forEach {
                out.putIfAbsent(it.value, VpnGateMirror(it.value, ""))
            }
        }
        return out.values.toList()
    }

    fun normalizeUrl(u: String): String {
        var s = u.trim().trim('*', '[', ']', '(', ')', '<', '>', ' ')
        Regex("\\((https?://[^)]+)\\)").find(u)?.let { s = it.groupValues[1] }
        if (!Regex("^https?://", RegexOption.IGNORE_CASE).containsMatchIn(s)) s = "http://$s"
        return s
    }

    private fun http(method: String, url: String, form: String?, proxy: Proxy?, proxyAuth: String?,
                     cookies: MutableMap<String, String>): Pair<String, String> {
        var current = url
        var m = method; var f = form
        repeat(6) {
            val c = (if (proxy != null) URL(current).openConnection(proxy) else URL(current).openConnection()) as HttpURLConnection
            c.instanceFollowRedirects = false
            c.connectTimeout = 8000; c.readTimeout = 20000
            c.requestMethod = m
            c.setRequestProperty("User-Agent", UA)
            c.setRequestProperty("Accept", "text/html,application/xhtml+xml,*/*")
            c.setRequestProperty("Accept-Language", "en-US,en;q=0.9")
            if (proxyAuth != null) c.setRequestProperty("Proxy-Authorization", "Basic $proxyAuth")
            if (cookies.isNotEmpty()) c.setRequestProperty("Cookie", cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
            if (f != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                c.setRequestProperty("Referer", current)
                c.outputStream.use { it.write(f!!.toByteArray(Charsets.UTF_8)) }
            }
            val code = c.responseCode
            c.headerFields["Set-Cookie"]?.forEach { sc ->
                val kv = sc.substringBefore(';'); val k = kv.substringBefore('=').trim()
                if (k.isNotEmpty()) cookies[k] = kv.substringAfter('=', "")
            }
            if (code in 300..399) {
                val loc = c.getHeaderField("Location") ?: throw java.io.IOException("Redirect without Location")
                current = URL(URL(current), loc).toString()
                if (code == 301 || code == 302 || code == 303) { m = "GET"; f = null }
                c.disconnect(); return@repeat
            }
            val stream = if (code >= 400) c.errorStream else c.inputStream
            val bytes = ByteArrayOutputStream().also { out -> stream?.use { it.copyTo(out) } }.toByteArray()
            c.disconnect()
            if (code >= 400) {
                val body = String(bytes, Charsets.UTF_8)
                if (body.contains("Attack Detected", true))
                    throw java.io.IOException("${URL(current).host}: blocked by VPN Gate's anti-bot filter (403 \"Attack Detected\")")
                throw java.io.IOException("HTTP $code from ${URL(current).host}")
            }
            return current to String(bytes, Charsets.UTF_8)
        }
        throw java.io.IOException("Too many redirects")
    }

    fun hiddenFields(html: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (m in Regex("<input\\b[^>]*>", RegexOption.IGNORE_CASE).findAll(html)) {
            val tag = m.value
            fun attr(n: String) = Regex("\\b$n\\s*=\\s*(\"([^\"]*)\"|'([^']*)')", RegexOption.IGNORE_CASE).find(tag)
                ?.let { it.groupValues[2].ifEmpty { it.groupValues[3] } }
            if (attr("type")?.lowercase() == "hidden") {
                val name = attr("name") ?: continue
                out[name] = decode(attr("value") ?: "")
            }
        }
        return out
    }

    private fun decode(s: String) = s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&#039;", "'").replace("&amp;", "&")

    private fun text(html: String): String =
        decode(html.replace(Regex("<br\\s*/?>", RegexOption.IGNORE_CASE), "\n").replace(Regex("</p>", RegexOption.IGNORE_CASE), "\n")
            .replace(Regex("<[^>]+>"), "")).lines().map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")

    private fun num(s: String?) = s?.replace(",", "")?.trim()

    fun parse(html: String, site: String = ""): List<VpnGateServer> {
        val out = ArrayList<VpnGateServer>()
        val seen = HashSet<String>()
        val rows = html.split(Regex("<tr[\\s>]", RegexOption.IGNORE_CASE))
        for (rowRaw in rows) {
            val row = rowRaw.substringBefore("</tr>").let { if (it.length == rowRaw.length) rowRaw.substringBefore("</TR>") else it }
            val sstp = row.contains("SSTP Hostname", ignoreCase = true)
            val l2tp = row.contains("howto_l2tp", ignoreCase = true)
            val ovpn = Regex("do_openvpn\\.aspx\\?([^'\"]+)", RegexOption.IGNORE_CASE).find(row)?.groupValues?.get(1)?.replace("&amp;", "&")
            if (!sstp && !l2tp && ovpn == null) continue
            val cells = Regex("<td\\b[^>]*>(.*?)</td>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                .findAll(row).map { it.groupValues[1] }.toList()
            if (cells.size < 4) continue
            val c1 = text(cells[1]).lines()
            val ip = Regex("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b").find(text(cells[1]))?.value ?: ""
            val hostM = Regex("SSTP Hostname\\s*:?\\s*(?:<[^>]*>\\s*)*([A-Za-z0-9.\\-:\\[\\]]+)", RegexOption.IGNORE_CASE).find(row)
            val (sh, sp) = (if (hostM != null) AddressParser.parse(hostM.groupValues[1], 443) else null)
                ?: (if (sstp) null else (c1.firstOrNull()?.takeIf { it.contains('.') } ?: ip).takeIf { it.isNotEmpty() }?.let { it to 443 }) ?: continue
            val oq = ovpn?.split('&')?.associate { it.substringBefore('=') to it.substringAfter('=', "") } ?: emptyMap()
            val all = text(row)
            val isp = c1.firstOrNull { it.startsWith("(") }?.trim('(', ')') ?: ""
            val c2 = text(cells[2])
            val speed = num(Regex("([\\d.,]+)\\s*Mbps", RegexOption.IGNORE_CASE).find(all)?.groupValues?.get(1))?.toDoubleOrNull() ?: 0.0
            val ping = Regex("Ping:\\s*(\\d+)", RegexOption.IGNORE_CASE).find(all)?.groupValues?.get(1)?.toIntOrNull() ?: -1
            val transfers = Regex("([\\d.,]+\\s*[KMGTP]B)\\b").find(text(cells[3]))?.value ?: ""
            val logging = Regex("Logging policy:\\s*\\n?\\s*([^\\n]+)", RegexOption.IGNORE_CASE).find(text(cells[3]))?.groupValues?.get(1)?.trim() ?: ""
            val sessions = num(Regex("([\\d,]+)\\s*sessions?", RegexOption.IGNORE_CASE).find(c2)?.groupValues?.get(1))?.toIntOrNull() ?: 0
            val users = num(Regex("Total\\s*([\\d,]+)\\s*users?", RegexOption.IGNORE_CASE).find(c2)?.groupValues?.get(1))?.toLongOrNull() ?: 0
            val uptime = c2.lines().getOrNull(1)?.takeIf { !it.startsWith("Total", true) } ?: ""
            val score = num(text(cells.last()))?.toLongOrNull() ?: 0
            val operator = if (cells.size >= 10) text(cells[cells.size - 2]).lines().firstOrNull() ?: "" else ""
            val key = "$sh:$sp/$ip"
            if (!seen.add(key)) continue
            out += VpnGateServer(
                country = text(cells[0]).lines().lastOrNull() ?: "", ddnsHost = c1.firstOrNull() ?: "", ip = ip, ispHost = isp,
                sstpHost = sh, sstpPort = sp, sessions = sessions, uptime = uptime, totalUsers = users,
                speedMbps = speed, pingMs = ping, transfers = transfers, loggingPolicy = logging, operator = operator, score = score,
                countryCode = Regex("flags/(?:\\d+/)?([A-Za-z]{2})\\.png").find(cells[0])?.groupValues?.get(1)?.uppercase() ?: "",
                hasSstp = sstp, hasL2tp = l2tp,
                ovpnTcpPort = oq["tcp"]?.toIntOrNull() ?: 0, ovpnUdpPort = oq["udp"]?.toIntOrNull() ?: 0,
                ovpnSid = oq["sid"] ?: "", ovpnHid = oq["hid"] ?: "", site = site,
            )
        }
        return out
    }
}
