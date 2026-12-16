package com.tunnelix.app

import com.tunnelix.core.B64
import com.tunnelix.core.WgConfig
import com.tunnelix.core.X25519
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

// =====================================================================================================
// v2.3: free WireGuard configs for Discover – Cloudflare WARP (a free device registration, optional WARP+
// key) and public wireguard:// lists on GitHub. The private key is made here and never leaves the app;
// Cloudflare only receives the public key.
// =====================================================================================================

data class WarpAccount(val deviceId: String, val token: String, var license: String, var accountType: String) {
    /** "warp_plus" is true for every account; only the type says whether it is WARP+ (limited / unlimited). */
    val warpPlus get() = accountType.isNotEmpty() && accountType != "free"
}

data class WgSource(val name: String, val url: String, val hint: String)

object Warp {
    private const val API_HOST = "api.cloudflareclient.com"
    private const val API_PATH = "/v0a1922"

    /** Cloudflare's WARP edge (WireGuard): ranges for the endpoint list and the scanner. */
    val ENDPOINT_RANGES = listOf(
        "162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24",
        "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
        "2606:4700:d0::/48", "2606:4700:d1::/48",
    )

    /** UDP ports the WARP edge answers WireGuard on (2408 is the official one). */
    val PORTS = listOf(
        2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
        987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233,
        5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
    )

    const val DEFAULT_ENDPOINT = "engage.cloudflareclient.com:2408"

    /** Public lists with complete wireguard:// links (updated hourly by their authors). */
    val PUBLIC_SOURCES = listOf(
        WgSource("hos2500", "https://raw.githubusercontent.com/hos2500/wg-config-fetcher/main/configs/wireguard_configs.txt", "WARP configs with anti-filter noise, from a public Telegram channel"),
        WgSource("NVrabiei", "https://raw.githubusercontent.com/NVrabiei/wg-config-fetcher/main/configs/wireguard_configs.txt", "A second copy of the same kind of list"),
    )

    /** Anti-filter noise that many Iranian WARP configs use (Hiddify format). */
    fun applyDefaultNoise(c: WgConfig) {
        c.noiseMode = "random"; c.noiseCount = "5"; c.noiseDelay = "2-5"; c.noiseSize = "10-40"
    }

    // ------------------------------------------------------------------ API (HTTP/1.1 over TLS 1.2)

    /**
     * One API request. Raw HTTP/1.1 on an SSLSocket: HttpURLConnection has no PATCH and the API answers 403 to TLS
     * fingerprints other than the official app's (TLS 1.2). The name is resolved like the WireGuard servers (DoH
     * when enabled) and kept as SNI. [proxy]: optional HTTP proxy (CONNECT) + Basic auth.
     */
    private fun call(method: String, path: String, body: JSONObject?, token: String?, proxy: Pair<Proxy?, String?>): JSONObject {
        val payload = body?.toString()?.toByteArray(Charsets.UTF_8)
        val raw = Socket()
        try {
            raw.soTimeout = 20000
            val px = proxy.first
            if (px != null && px.type() == Proxy.Type.HTTP) {
                raw.connect(px.address(), 10000)
                val auth = proxy.second?.let { "Proxy-Authorization: Basic $it\r\n" } ?: ""
                raw.getOutputStream().write("CONNECT $API_HOST:443 HTTP/1.1\r\nHost: $API_HOST:443\r\n$auth\r\n".toByteArray())
                val line = readHead(raw.getInputStream()).lineSequence().firstOrNull() ?: ""
                if (!line.contains(" 200")) throw IOException("the proxy refused the connection ($line)")
            } else {
                val ip = DohResolver.resolveOne(API_HOST, "wg")
                raw.connect(InetSocketAddress(ip, 443), 10000)
            }
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, API_HOST, 443, true) as SSLSocket
            ssl.enabledProtocols = ssl.supportedProtocols.filter { it == "TLSv1.2" }.toTypedArray().ifEmpty { ssl.enabledProtocols }
            ssl.soTimeout = 20000
            // certificate must be valid for the API name (checked by TLS itself and again by the hostname verifier below)
            ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            ssl.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(API_HOST, ssl.session)) throw IOException("the certificate of $API_HOST is not valid")
            val head = StringBuilder()
                .append("$method $API_PATH$path HTTP/1.1\r\n")
                .append("Host: $API_HOST\r\n")
                .append("User-Agent: okhttp/3.12.1\r\n")
                .append("CF-Client-Version: a-6.3-1922\r\n")
                .append("Accept: application/json\r\n")
                .append("Connection: close\r\n")
            if (token != null) head.append("Authorization: Bearer $token\r\n")
            if (payload != null) head.append("Content-Type: application/json; charset=UTF-8\r\nContent-Length: ${payload.size}\r\n")
            head.append("\r\n")
            val out = ssl.outputStream
            out.write(head.toString().toByteArray()); if (payload != null) out.write(payload); out.flush()
            val all = ssl.inputStream.readBytes()
            ssl.close()
            val split = indexOf(all, "\r\n\r\n".toByteArray())
            if (split < 0) throw IOException("bad answer from Cloudflare")
            val headers = String(all, 0, split, Charsets.ISO_8859_1)
            var content = all.copyOfRange(split + 4, all.size)
            if (headers.lowercase().contains("transfer-encoding: chunked")) content = dechunk(content)
            val status = headers.lineSequence().first().split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            val text = String(content, Charsets.UTF_8)
            if (status !in 200..299) {
                var msg = when (status) {
                    429 -> "Cloudflare is limiting new registrations – wait a minute and try again"
                    403 -> "Cloudflare refused the request (403) – the API may be filtered on this network; try again with a VPN or the fetch proxy"
                    else -> "HTTP $status"
                }
                if (status != 429) runCatching { JSONObject(text).optJSONArray("errors")?.optJSONObject(0)?.optString("message") }.getOrNull()
                    ?.takeIf { it.isNotEmpty() }?.let { msg += " – $it" }
                throw IOException(msg)
            }
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } finally { runCatching { raw.close() } }
    }

    private fun readHead(inp: InputStream): String {
        val b = ByteArrayOutputStream()
        while (true) {
            val c = inp.read(); if (c < 0) break
            b.write(c)
            val a = b.toByteArray()
            if (a.size >= 4 && a[a.size - 4] == '\r'.code.toByte() && a[a.size - 3] == '\n'.code.toByte() && a[a.size - 2] == '\r'.code.toByte() && a[a.size - 1] == '\n'.code.toByte()) break
            if (a.size > 16384) break
        }
        return String(b.toByteArray(), Charsets.ISO_8859_1)
    }

    private fun indexOf(a: ByteArray, p: ByteArray): Int {
        outer@ for (i in 0..a.size - p.size) { for (j in p.indices) if (a[i + j] != p[j]) continue@outer; return i }
        return -1
    }

    private fun dechunk(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(); var i = 0
        while (i < b.size) {
            val eol = indexOf(b.copyOfRange(i, minOf(b.size, i + 32)), "\r\n".toByteArray()).takeIf { it >= 0 } ?: break
            val size = String(b, i, eol, Charsets.ISO_8859_1).substringBefore(';').trim().toIntOrNull(16) ?: break
            i += eol + 2
            if (size == 0 || i + size > b.size) break
            out.write(b, i, size); i += size + 2
        }
        return out.toByteArray()
    }

    /**
     * Registers a new free WARP device and returns a ready WireGuard config (+ the account). Blocking.
     * [license]: optional WARP+ key; [endpoint]: host:port to put in the config.
     */
    fun register(license: String?, endpoint: String?, proxy: Pair<Proxy?, String?>): Pair<WgConfig, WarpAccount> {
        val priv = X25519.newPrivateKey()
        val pub = B64.encode(X25519.publicKey(priv))
        val tos = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date())
        var reg = call("POST", "/reg", JSONObject().put("install_id", "").put("fcm_token", "").put("key", pub).put("locale", "en_US")
            .put("model", "PC").put("tos", tos).put("type", "Android"), null, proxy)
        val accountJson = reg.optJSONObject("account")
        val acct = WarpAccount(reg.optString("id"), reg.optString("token"), accountJson?.optString("license") ?: "", accountJson?.optString("account_type")?.ifEmpty { "free" } ?: "free")
        if (acct.deviceId.isEmpty() || acct.token.isEmpty()) throw IOException("Cloudflare did not return a device")
        try { reg = call("PATCH", "/reg/${acct.deviceId}", JSONObject().put("warp_enabled", true), acct.token, proxy) } catch (_: IOException) { /* works without it */ }
        if (!license.isNullOrBlank()) {
            call("PUT", "/reg/${acct.deviceId}/account", JSONObject().put("license", license.trim()), acct.token, proxy)
            val a = call("GET", "/reg/${acct.deviceId}/account", null, acct.token, proxy)
            acct.license = a.optString("license").ifEmpty { license.trim() }
            acct.accountType = a.optString("account_type").ifEmpty { acct.accountType }
        }
        val cfgNode = reg.optJSONObject("config") ?: throw IOException("Cloudflare did not return a config")
        val peer = cfgNode.optJSONArray("peers")?.optJSONObject(0)
        val addrs = cfgNode.optJSONObject("interface")?.optJSONObject("addresses")
        val v4 = addrs?.optString("v4")?.ifEmpty { null } ?: "172.16.0.2"
        val v6 = addrs?.optString("v6")?.ifEmpty { null }
        val cfg = WgConfig().apply {
            privateKey = B64.encode(priv)
            publicKey = peer?.optString("public_key")?.ifEmpty { null } ?: WgConfig.WARP_PUBLIC_KEY
            addresses = mutableListOf("$v4/32").also { if (v6 != null) it += "$v6/128" }
            dns = mutableListOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111")
            mtu = 1280
            this.endpoint = endpoint?.trim()?.ifEmpty { null } ?: DEFAULT_ENDPOINT
        }
        cfgNode.optString("client_id").takeIf { it.isNotEmpty() }?.let { cid -> runCatching { B64.decode(cid) }.getOrNull()?.takeIf { it.size == 3 }?.let { cfg.reserved = it } }
        cfg.name = (if (acct.warpPlus) "WARP+ " else "WARP ") + cfg.endpoint
        return cfg to acct
    }

    /** Downloads one public list (plain or base64) and returns the usable configs. Blocking. */
    fun fetchList(url: String, proxy: Pair<Proxy?, String?>): List<WgConfig> {
        val c = (if (proxy.first != null) URL(url).openConnection(proxy.first) else URL(url).openConnection()) as HttpURLConnection
        try {
            c.connectTimeout = 10000; c.readTimeout = 30000
            c.setRequestProperty("User-Agent", "Tunnelix")
            proxy.second?.let { c.setRequestProperty("Proxy-Authorization", "Basic $it") }
            if (c.responseCode !in 200..299) throw IOException("HTTP ${c.responseCode}")
            val text = c.inputStream.bufferedReader().use { it.readText() }
            return WgConfig.parseMany(text).filter { it.validate() == null }.distinctBy { it.dedupKey }
        } finally { c.disconnect() }
    }

    /** "162.159.192.7:2408" style endpoints: [count] random IPv4 addresses × the given ports. */
    fun randomEndpoints(count: Int, ports: List<Int> = listOf(2408)): List<String> {
        val p = ports.ifEmpty { listOf(2408) }
        val v4 = ENDPOINT_RANGES.filter { !it.contains(':') }
        val o = LinkedHashSet<String>()
        var guard = count * 20
        val r = java.util.Random()
        while (o.size < count && guard-- > 0) {
            val range = v4[r.nextInt(v4.size)]
            o += "${range.substringBeforeLast('.')}.${1 + r.nextInt(254)}:${p[r.nextInt(p.size)]}"
        }
        return o.toList()
    }
}
