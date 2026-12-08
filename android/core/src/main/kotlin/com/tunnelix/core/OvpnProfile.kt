package com.tunnelix.core

/** One `remote` line of an OpenVPN profile. */
data class OvpnRemote(val host: String, val port: Int, val tcp: Boolean) {
    override fun toString() = "$host:$port/${if (tcp) "TCP" else "UDP"}"
}

/**
 * The subset of an OpenVPN client profile (.ovpn) that the built-in client understands.
 * Unsupported directives that would change the wire protocol make [parse] throw with a readable reason.
 */
class OvpnProfile(
    val remotes: List<OvpnRemote>,
    val cipher: String,
    val dataCiphers: List<String>,
    val auth: String,
    val ca: String?,
    val cert: String?,
    val key: String?,
    /** 256-byte OpenVPN static key for tls-auth, or null. */
    val tlsAuth: ByteArray?,
    /** key-direction for tls-auth (0, 1 or null = bidirectional). */
    val keyDirection: Int?,
    /** 256-byte OpenVPN static key for tls-crypt, or null. */
    val tlsCrypt: ByteArray?,
    val authUserPass: Boolean,
    /** Inline credentials from an <auth-user-pass> block. */
    val inlineUser: String?,
    val inlinePass: String?,
    /** "lzo" (comp-lzo), "stub", "stub-v2", "lz4", "lz4-v2" or null. */
    val compression: String?,
    val tunMtu: Int?,
    val tlsVersionMin: String?,
    val warnings: List<String>,
) {
    val firstRemote get() = remotes.first()
    val hasClientCert get() = cert != null && key != null

    fun describe(): String = buildString {
        append(remotes.joinToString { it.toString() })
        append(" · ").append(dataCiphers.firstOrNull() ?: cipher)
        if (tlsCrypt != null) append(" · tls-crypt") else if (tlsAuth != null) append(" · tls-auth")
        if (authUserPass) append(" · user/password")
    }

    companion object {
        val SUPPORTED_CIPHERS = listOf("AES-256-GCM", "AES-128-GCM", "AES-192-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-128-CBC", "AES-192-CBC")
        val SUPPORTED_AUTH = listOf("SHA1", "SHA256", "SHA384", "SHA512", "MD5")

        /** Quick check used by import: does this text look like an OpenVPN profile at all? */
        fun looksLike(text: String) = Regex("(?m)^\\s*remote\\s+\\S+").containsMatchIn(text) &&
            (text.contains("<ca>") || Regex("(?m)^\\s*(client|tls-client|dev\\s+tun)").containsMatchIn(text))

        fun parse(text: String): OvpnProfile {
            val blocks = HashMap<String, String>()
            val lines = ArrayList<String>()
            var cur: String? = null
            val sb = StringBuilder()
            for (raw in text.replace("\r", "").lines()) {
                val l = raw.trim()
                if (cur != null) {
                    if (l.equals("</$cur>", true)) { blocks[cur] = sb.toString().trim(); cur = null; sb.setLength(0) }
                    else sb.append(raw).append('\n')
                    continue
                }
                val open = Regex("^<([a-z0-9-]+)>$", RegexOption.IGNORE_CASE).find(l)
                if (open != null) { cur = open.groupValues[1].lowercase(); continue }
                if (l.isEmpty() || l.startsWith("#") || l.startsWith(";")) continue
                lines += l
            }
            val warnings = ArrayList<String>()
            var defPort = 1194
            var defTcp = false
            data class R(val host: String, val port: Int?, val tcp: Boolean?)
            val rs = ArrayList<R>()
            var cipher = "BF-CBC"
            var dataCiphers = emptyList<String>()
            var auth = "SHA1"
            var keyDir: Int? = null
            var aup = false
            var comp: String? = null
            var tunMtu: Int? = null
            var tlsMin: String? = null
            var caFile: String? = null
            fun protoTcp(p: String) = p.lowercase().startsWith("tcp")
            for (l in lines) {
                val a = splitArgs(l)
                if (a.isEmpty()) continue
                val v = a.getOrNull(1)
                when (a[0].lowercase()) {
                    "remote" -> if (v != null) rs += R(v, a.getOrNull(2)?.toIntOrNull(), a.getOrNull(3)?.let { protoTcp(it) })
                    "proto" -> if (v != null) defTcp = protoTcp(v)
                    "port", "rport" -> v?.toIntOrNull()?.let { defPort = it }
                    "cipher" -> if (v != null) cipher = v.uppercase()
                    "data-ciphers", "ncp-ciphers" -> if (v != null) dataCiphers = v.split(':').map { it.trim().uppercase() }.filter { it.isNotEmpty() }
                    "auth" -> if (v != null) auth = v.uppercase()
                    "key-direction" -> keyDir = v?.toIntOrNull()
                    "auth-user-pass" -> aup = true
                    "comp-lzo" -> comp = "lzo"
                    "compress" -> comp = when (v?.lowercase()) { null, "" -> "stub"; "stub", "stub-v2", "lz4", "lz4-v2", "lzo" -> v.lowercase(); else -> "stub" }
                    "tun-mtu" -> tunMtu = v?.toIntOrNull()
                    "tls-version-min" -> tlsMin = v
                    "dev" -> if (v != null && v.lowercase().startsWith("tap")) throw IllegalArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'")
                    "dev-type" -> if (v?.lowercase() == "tap") throw IllegalArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'")
                    "secret" -> throw IllegalArgumentException("Static-key (non-TLS) OpenVPN profiles are not supported")
                    "tls-auth" -> { if (v != null && v != "[inline]") warnings += "tls-auth refers to an external file ($v) – paste it inline as <tls-auth>"; a.getOrNull(2)?.toIntOrNull()?.let { keyDir = it } }
                    "tls-crypt" -> if (v != null && v != "[inline]") warnings += "tls-crypt refers to an external file ($v) – paste it inline as <tls-crypt>"
                    "tls-crypt-v2" -> throw IllegalArgumentException("tls-crypt-v2 is not supported")
                    "ca" -> if (v != null && v != "[inline]") caFile = v
                    "fragment" -> warnings += "'fragment' is ignored"
                    "http-proxy", "socks-proxy" -> warnings += "'${a[0]}' in the profile is ignored – use the app's upstream proxy setting"
                }
            }
            if (rs.isEmpty()) throw IllegalArgumentException("No 'remote' line in the profile")
            if (blocks.containsKey("tls-crypt-v2")) throw IllegalArgumentException("tls-crypt-v2 is not supported")
            if (caFile != null && !blocks.containsKey("ca")) warnings += "CA refers to an external file ($caFile) – the server certificate cannot be verified"
            val remotes = rs.map { OvpnRemote(it.host, it.port ?: defPort, it.tcp ?: defTcp) }.distinct()
            val key = blocks["key"]
            if (key != null && key.contains("ENCRYPTED")) throw IllegalArgumentException("Password-protected private keys are not supported – export the key without a passphrase")
            val ciphers = (dataCiphers + cipher).map { if (it == "CHACHA20POLY1305") "CHACHA20-POLY1305" else it }.distinct()
            if (ciphers.none { it in SUPPORTED_CIPHERS }) throw IllegalArgumentException("Unsupported cipher: ${ciphers.joinToString()} (supported: ${SUPPORTED_CIPHERS.joinToString()})")
            if (auth !in SUPPORTED_AUTH && auth != "NONE") throw IllegalArgumentException("Unsupported auth digest $auth")
            val inline = blocks["auth-user-pass"]?.lines()?.map { it.trim() }?.filter { it.isNotEmpty() }
            return OvpnProfile(
                remotes = remotes, cipher = cipher, dataCiphers = ciphers.filter { it in SUPPORTED_CIPHERS }, auth = auth,
                ca = blocks["ca"], cert = blocks["cert"], key = key,
                tlsAuth = blocks["tls-auth"]?.let { staticKey(it) }, keyDirection = keyDir,
                tlsCrypt = blocks["tls-crypt"]?.let { staticKey(it) },
                authUserPass = aup || inline != null, inlineUser = inline?.getOrNull(0), inlinePass = inline?.getOrNull(1),
                compression = comp, tunMtu = tunMtu, tlsVersionMin = tlsMin, warnings = warnings,
            )
        }

        /** Parses an "OpenVPN Static key V1" block (hex) into its 256 bytes. */
        fun staticKey(block: String): ByteArray {
            val hex = block.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("-----") && !it.startsWith("#") }.joinToString("")
            if (hex.length < 512 || !hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) throw IllegalArgumentException("Invalid OpenVPN static key")
            return ByteArray(256) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }

        private fun splitArgs(l: String): List<String> {
            val out = ArrayList<String>(); val sb = StringBuilder(); var q: Char? = null
            for (c in l) {
                when {
                    q != null -> if (c == q) q = null else sb.append(c)
                    c == '"' || c == '\'' -> q = c
                    c.isWhitespace() -> if (sb.isNotEmpty()) { out += sb.toString(); sb.setLength(0) }
                    else -> sb.append(c)
                }
            }
            if (sb.isNotEmpty()) out += sb.toString()
            return out
        }
    }
}
