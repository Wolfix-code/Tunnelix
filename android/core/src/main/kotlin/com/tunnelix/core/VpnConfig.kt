package com.tunnelix.core

enum class SslVersion(val label: String, val javaNames: List<String>) {
    AUTO("Auto (TLS 1.2 / 1.3)", listOf("TLSv1.3", "TLSv1.2")),
    TLS10("TLS 1.0", listOf("TLSv1")),
    TLS11("TLS 1.1", listOf("TLSv1.1")),
    TLS12("TLS 1.2", listOf("TLSv1.2")),
    TLS13("TLS 1.3", listOf("TLSv1.3"));
}

enum class AuthMethod(val label: String) {
    AUTO("Auto (MS-CHAPv2 / PAP / CHAP)"), MSCHAPV2("MS-CHAPv2"), PAP("PAP"), CHAP_MD5("CHAP-MD5")
}

data class VpnConfig(
    val host: String,
    val port: Int = 443,
    val username: String = "vpn",
    val password: String = "vpn",
    val sniEnabled: Boolean = false,
    val sniList: List<String> = emptyList(),
    val verifyCert: Boolean = false,
    /** Server IP known from the VPN Gate list – used when DNS for [host] fails or is poisoned (e.g. Iranian DNS). */
    val fallbackIp: String = "",
    val sslVersion: SslVersion = SslVersion.AUTO,
    val authMethod: AuthMethod = AuthMethod.AUTO,
    val proxyEnabled: Boolean = false,
    val proxyHost: String = "",
    val proxyPort: Int = 8080,
    val proxyUser: String = "",
    val proxyPass: String = "",
    val mru: Int = 1500,
    val mtu: Int = 1500,
    val ipv4: Boolean = true,
    val ipv6: Boolean = false,
    val customDnsEnabled: Boolean = false,
    val dnsServers: List<String> = emptyList(),
    val connectTimeoutMs: Int = 15000,
    /** L2TP/IPsec pre-shared key (VPN Gate: "vpn"). */
    val l2tpPsk: String = "vpn",
) {
    /** The list of SNI values to try in order. `null` means "use the server host name". */
    fun sniCandidates(): List<String?> =
        if (sniEnabled && sniList.isNotEmpty()) sniList else listOf(null)
}

interface VpnLogger {
    fun log(level: Char, msg: String)
    fun i(m: String) = log('I', m)
    fun w(m: String) = log('W', m)
    fun e(m: String) = log('E', m)
    fun d(m: String) = log('D', m)
}

/** Parses "host:port", "http://host:port/", "[v6]:port", markdown-ish leftovers, etc. */
object AddressParser {
    fun parse(input: String, defaultPort: Int = 443): Pair<String, Int>? {
        var s = input.trim().trim('*', '[', ']', '(', ')', '<', '>', '"', '\'', ' ')
        // markdown link "[text](url)" -> take text part
        Regex("^\\[?([^\\]]+)\\]\\(.*\\)$").find(input.trim().trim('*'))?.let { s = it.groupValues[1].trim('*', ' ') }
        s = s.replace(Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://"), "")
        s = s.substringBefore('/').substringBefore('?').substringBefore('#')
        if (s.contains('@')) s = s.substringAfterLast('@')
        if (s.isEmpty()) return null
        if (s.startsWith("[")) { // [ipv6]:port
            val end = s.indexOf(']')
            if (end < 0) return null
            val h = s.substring(1, end)
            val p = s.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            return if (p in 1..65535) h to p else null
        }
        val colons = s.count { it == ':' }
        if (colons == 1) {
            val h = s.substringBefore(':'); val p = s.substringAfter(':').toIntOrNull() ?: return null
            if (h.isEmpty() || p !in 1..65535) return null
            return h to p
        }
        return s to defaultPort // hostname, IPv4 or bare IPv6
    }
}
