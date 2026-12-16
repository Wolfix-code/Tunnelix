package com.tunnelix.core

import java.net.Inet6Address
import java.net.InetAddress
import java.net.URLDecoder
import java.net.URLEncoder

// =====================================================================================================
// v2.3: WireGuard configuration – wg-quick .conf files (also AmneziaWG keys), wireguard:// share links
// (v2rayN / Hiddify / sing-box style, incl. the WARP "reserved" bytes and Hiddify's wnoise options).
// Same format and rules as the desktop's WireGuard.cs.
// =====================================================================================================

class WgConfig {
    var name = ""
    // [Interface]
    var privateKey = ""
    var addresses = mutableListOf<String>()
    var dns = mutableListOf<String>()
    /** 0 = automatic (1280 – safe on mobile networks and for WARP). */
    var mtu = 0
    // [Peer] (the first one – a client tunnel has one server)
    var publicKey = ""
    var presharedKey = ""
    var endpoint = ""
    var allowedIps = mutableListOf("0.0.0.0/0", "::/0")
    var keepalive = 0
    /** Cloudflare WARP's three "reserved" bytes (client id); null = 0,0,0. */
    var reserved: ByteArray? = null
    // AmneziaWG
    var jc = 0; var jmin = 0; var jmax = 0
    var s1 = 0; var s2 = 0
    var h1 = 0L; var h2 = 0L; var h3 = 0L; var h4 = 0L
    /** AmneziaWG 1.5 "special junk" packets I1–I5 (<b 0x..> <r n> <rc n> <rd n> <t> <c>). */
    var i = arrayOfNulls<String>(5)
    // Hiddify-style noise before every handshake
    var noiseMode = ""; var noiseCount = ""; var noiseSize = ""; var noiseDelay = ""

    val effectiveMtu: Int get() = if (mtu in 576..9000) mtu else DEFAULT_MTU
    /** True when the packet format is AmneziaWG's (needs an AmneziaWG server). */
    val isAmnezia: Boolean get() = s1 > 0 || s2 > 0 || (h1 or h2 or h3 or h4) != 0L
    val hasJunk: Boolean get() = jc > 0 || i.any { !it.isNullOrBlank() } || noiseMode.isNotEmpty() || noiseCount.isNotEmpty()
    val host: String get() = splitEndpoint(endpoint).first
    val port: Int get() = splitEndpoint(endpoint).second

    fun clone(): WgConfig = WgConfig().also { c ->
        c.name = name; c.privateKey = privateKey; c.addresses = addresses.toMutableList(); c.dns = dns.toMutableList(); c.mtu = mtu
        c.publicKey = publicKey; c.presharedKey = presharedKey; c.endpoint = endpoint; c.allowedIps = allowedIps.toMutableList()
        c.keepalive = keepalive; c.reserved = reserved?.copyOf()
        c.jc = jc; c.jmin = jmin; c.jmax = jmax; c.s1 = s1; c.s2 = s2; c.h1 = h1; c.h2 = h2; c.h3 = h3; c.h4 = h4; c.i = i.copyOf()
        c.noiseMode = noiseMode; c.noiseCount = noiseCount; c.noiseSize = noiseSize; c.noiseDelay = noiseDelay
    }

    /** Null when usable, otherwise the reason (English, shown in the editor). */
    fun validate(): String? {
        if (!isKey(privateKey)) return "The private key is missing or not a WireGuard key (44 characters base64)."
        if (!isKey(publicKey)) return "The peer's public key is missing or invalid."
        if (presharedKey.isNotEmpty() && !isKey(presharedKey)) return "The preshared key is invalid."
        val (h, p) = splitEndpoint(endpoint)
        if (h.isEmpty() || p !in 1..65535) return "The endpoint must look like host:port (for example 162.159.192.1:2408)."
        if (addresses.isEmpty()) return "At least one interface address is needed (for example 172.16.0.2/32)."
        for (a in addresses) if (cidr(a) == null) return "\"$a\" is not an address (use 10.0.0.2/32 or fd00::2/128)."
        for (a in allowedIps) if (cidr(a) == null) return "Allowed IPs: \"$a\" is not a network."
        if (reserved != null && reserved!!.size != 3) return "Reserved needs exactly three numbers (0–255)."
        if (jc !in 0..128 || (jc > 0 && (jmin < 0 || jmax < jmin || jmax > 1280))) return "AmneziaWG junk: Jc 0–128 and 0 ≤ Jmin ≤ Jmax ≤ 1280."
        if (s1 !in 0..1280 || s2 !in 0..1280) return "AmneziaWG S1 / S2 must be 0–1280."
        if (isAmnezia && s1 + 56 == s2) return "AmneziaWG: S1 + 56 must not equal S2."
        val hs = listOf(h1, h2, h3, h4).filter { it != 0L }
        if (hs.isNotEmpty() && hs.size < 4) return "AmneziaWG: set all of H1–H4 or none."
        if (hs.distinct().size != hs.size) return "AmneziaWG: H1–H4 must be different."
        return null
    }

    // ------------------------------------------------------------------ output

    /** wg-quick .conf. [extras] adds AmneziaWG / reserved / noise keys (the official app rejects them). */
    fun toConf(extras: Boolean = true): String {
        val sb = StringBuilder()
        if (name.isNotEmpty()) sb.append("# Name = ").append(name).append('\n')
        sb.append("[Interface]\n")
        sb.append("PrivateKey = ").append(privateKey).append('\n')
        if (addresses.isNotEmpty()) sb.append("Address = ").append(addresses.joinToString(", ")).append('\n')
        if (dns.isNotEmpty()) sb.append("DNS = ").append(dns.joinToString(", ")).append('\n')
        if (mtu > 0) sb.append("MTU = ").append(mtu).append('\n')
        if (extras) {
            if (jc > 0) sb.append("Jc = $jc\nJmin = $jmin\nJmax = $jmax\n")
            if (s1 > 0) sb.append("S1 = $s1\n")
            if (s2 > 0) sb.append("S2 = $s2\n")
            if ((h1 or h2 or h3 or h4) != 0L) sb.append("H1 = $h1\nH2 = $h2\nH3 = $h3\nH4 = $h4\n")
            for (k in 0 until 5) if (!i[k].isNullOrBlank()) sb.append("I${k + 1} = ${i[k]}\n")
            if (noiseMode.isNotEmpty()) sb.append("Noise = ").append(noiseMode).append('\n')
            if (noiseCount.isNotEmpty()) sb.append("NoiseCount = ").append(noiseCount).append('\n')
            if (noiseSize.isNotEmpty()) sb.append("NoiseSize = ").append(noiseSize).append('\n')
            if (noiseDelay.isNotEmpty()) sb.append("NoiseDelay = ").append(noiseDelay).append('\n')
        }
        sb.append("\n[Peer]\n")
        sb.append("PublicKey = ").append(publicKey).append('\n')
        if (presharedKey.isNotEmpty()) sb.append("PresharedKey = ").append(presharedKey).append('\n')
        sb.append("AllowedIPs = ").append((if (allowedIps.isNotEmpty()) allowedIps else listOf("0.0.0.0/0", "::/0")).joinToString(", ")).append('\n')
        sb.append("Endpoint = ").append(endpoint).append('\n')
        if (keepalive > 0) sb.append("PersistentKeepalive = ").append(keepalive).append('\n')
        if (extras && reserved != null) sb.append("Reserved = ").append(reserved!!.joinToString(", ") { (it.toInt() and 0xff).toString() }).append('\n')
        return sb.toString()
    }

    fun toLink(): String {
        val p = mutableListOf("publickey=" + enc(publicKey))
        if (addresses.isNotEmpty()) p += "address=" + enc(addresses.joinToString(","))
        if (presharedKey.isNotEmpty()) p += "presharedkey=" + enc(presharedKey)
        reserved?.let { r -> p += "reserved=" + enc(r.joinToString(",") { (it.toInt() and 0xff).toString() }) }
        if (mtu > 0) p += "mtu=$mtu"
        if (dns.isNotEmpty()) p += "dns=" + enc(dns.joinToString(","))
        if (keepalive > 0) p += "keepalive=$keepalive"
        val allowed = allowedIps.sorted()
        if (!(allowed.size == 2 && allowed[0] == "0.0.0.0/0" && allowed[1] == "::/0") && allowed.isNotEmpty()) p += "allowedips=" + enc(allowedIps.joinToString(","))
        if (noiseMode.isNotEmpty()) p += "wnoise=" + enc(noiseMode)
        if (noiseCount.isNotEmpty()) p += "wnoisecount=" + enc(noiseCount)
        if (noiseDelay.isNotEmpty()) p += "wnoisedelay=" + enc(noiseDelay)
        if (noiseSize.isNotEmpty()) p += "wpayloadsize=" + enc(noiseSize)
        if (jc > 0) { p += "jc=$jc"; p += "jmin=$jmin"; p += "jmax=$jmax" }
        if (s1 > 0) p += "s1=$s1"
        if (s2 > 0) p += "s2=$s2"
        if ((h1 or h2 or h3 or h4) != 0L) { p += "h1=$h1"; p += "h2=$h2"; p += "h3=$h3"; p += "h4=$h4" }
        for (k in 0 until 5) if (!i[k].isNullOrBlank()) p += "i${k + 1}=" + enc(i[k]!!)
        return "wireguard://${enc(privateKey)}@$endpoint?${p.joinToString("&")}" + (if (name.isNotEmpty()) "#" + enc(name) else "")
    }

    /** Same server and keys (used to skip duplicates on import). */
    val dedupKey: String get() = "${publicKey.trim()}|${endpoint.trim().lowercase()}|${privateKey.trim()}"

    companion object {
        const val DEFAULT_MTU = 1280
        /** The public key of Cloudflare WARP's WireGuard endpoints. */
        const val WARP_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

        fun splitEndpoint(epIn: String?): Pair<String, Int> {
            val ep = (epIn ?: "").trim()
            if (ep.startsWith("[")) {
                val e = ep.indexOf(']')
                if (e > 0) return ep.substring(1, e) to (ep.substring(e + 1).trimStart(':').toIntOrNull() ?: 51820)
            }
            val c = ep.lastIndexOf(':')
            if (c > 0 && ep.indexOf(':') == c) ep.substring(c + 1).toIntOrNull()?.let { return ep.substring(0, c) to it }
            return ep to 51820
        }
        fun joinEndpoint(host: String, port: Int) = (if (host.contains(':')) "[$host]" else host) + ":" + port

        fun isKey(k: String?): Boolean = try { B64.decode((k ?: "").trim()).size == 32 } catch (_: Exception) { false }
        fun key(k: String): ByteArray = B64.decode(k.trim())

        /** IP literal → address (never a DNS lookup); null for anything else. */
        fun literal(s: String): InetAddress? = if (isIpLiteral(s)) runCatching { InetAddress.getByName(s) }.getOrNull() else null

        /** "10.0.0.2/32" → (address, prefix); a bare address gets /32 or /128. Null when invalid. */
        fun cidr(sIn: String?): Pair<InetAddress, Int>? {
            val s = (sIn ?: "").trim()
            val slash = s.indexOf('/')
            val ip = literal(if (slash >= 0) s.substring(0, slash) else s) ?: return null
            val max = if (ip is Inet6Address) 128 else 32
            if (slash < 0) return ip to max
            val bits = s.substring(slash + 1).toIntOrNull() ?: return null
            return if (bits in 0..max) ip to bits else null
        }

        private val LINK_RX = Regex("""(?:wireguard|wg)://[^\s"'<>]+""", RegexOption.IGNORE_CASE)
        private val IFACE_RX = Regex("""(?=^\s*\[Interface])""", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))
        private val NAME_RX = Regex("""^\s*#\s*Name\s*=""", RegexOption.IGNORE_CASE)

        /** Every config in [text]: wireguard:// links, or one or more [Interface] blocks (.conf). */
        private val GLUED_RX = Regex("(?<=\\S)(?=(?:wireguard|wg)://)", RegexOption.IGNORE_CASE)

        fun parseMany(textIn: String?, errors: MutableList<String>? = null): List<WgConfig> {
            val list = mutableListOf<WgConfig>()
            val text = textIn ?: ""
            if (text.contains("[Interface]", ignoreCase = true)) {
                var carry = ""      // a "# Name = …" line written just above [Interface] belongs to the next block
                for (b in IFACE_RX.split(text)) {
                    if (!b.contains("[Interface]", ignoreCase = true)) { carry = b; continue }
                    val nameLine = carry.split('\n').lastOrNull { NAME_RX.containsMatchIn(it) } ?: ""
                    carry = ""
                    try { list += parseConf(nameLine + "\n" + b) } catch (e: Exception) { errors?.add(e.message ?: e.toString()) }
                }
                return list
            }
            var body = text
            if (!LINK_RX.containsMatchIn(body)) tryBase64(body.trim())?.let { if (LINK_RX.containsMatchIn(it)) body = it }   // base64 subscription
            // two links glued together ("…#Name1wireguard://…", e.g. lists joined without a newline)
            body = GLUED_RX.replace(body, "\n")
            for (m in LINK_RX.findAll(body)) {
                try { list += parseLink(m.value) } catch (e: Exception) { errors?.add(e.message ?: e.toString()) }
            }
            return list
        }

        private fun tryBase64(s: String): String? {
            if (s.length < 16 || s.contains(' ')) return null
            return try { String(B64.decode(s.replace("\r", "").replace("\n", "")), Charsets.UTF_8) } catch (_: Exception) { null }
        }

        private fun splitList(v: String) = v.split(',', ' ', ';', '\t').map { it.trim() }.filter { it.isNotEmpty() }

        private fun withPrefix(aIn: String): String {
            val a = aIn.trim()
            if (a.contains('/')) return a
            val ip = literal(a) ?: return a
            return a + if (ip is Inet6Address) "/128" else "/32"
        }

        private fun dec(s: String): String = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }
        private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

        private fun parseReserved(vIn: String): ByteArray? {
            val v = dec(vIn.trim())
            if (v.isEmpty()) return null
            val parts = v.split(',', ' ', '-').filter { it.isNotEmpty() }
            if (parts.size == 3 && parts.all { (it.toIntOrNull() ?: -1) in 0..255 }) {
                val r = ByteArray(3) { parts[it].toInt().toByte() }
                return if (r.all { it.toInt() == 0 }) null else r
            }
            try { val b = B64.decode(v); if (b.size == 3) return if (b.all { it.toInt() == 0 }) null else b } catch (_: Exception) { }
            throw IllegalArgumentException("reserved \"$v\" is not three bytes")
        }

        private fun parseH(v: String): Long = v.trim().split('-')[0].toLongOrNull()?.takeIf { it in 0..0xffffffffL } ?: 0L   // AWG 2 ranges "a-b": the first value

        /** Shared by .conf and link keys of the [Interface] side. True when handled. */
        private fun common(c: WgConfig, k: String, v: String): Boolean {
            when (k) {
                "jc" -> c.jc = v.toIntOrNull() ?: 0
                "jmin" -> c.jmin = v.toIntOrNull() ?: 0
                "jmax" -> c.jmax = v.toIntOrNull() ?: 0
                "s1" -> c.s1 = v.toIntOrNull() ?: 0
                "s2" -> c.s2 = v.toIntOrNull() ?: 0
                "h1" -> c.h1 = parseH(v)
                "h2" -> c.h2 = parseH(v)
                "h3" -> c.h3 = parseH(v)
                "h4" -> c.h4 = parseH(v)
                "i1", "i2", "i3", "i4", "i5" -> c.i[k[1] - '1'] = v
                "reserved" -> c.reserved = parseReserved(v)
                "noise", "wnoise" -> c.noiseMode = v
                "noisecount", "wnoisecount" -> c.noiseCount = v
                "noisesize", "wpayloadsize" -> c.noiseSize = v
                "noisedelay", "wnoisedelay" -> c.noiseDelay = v
                else -> return false
            }
            return true
        }

        /** One wg-quick / AmneziaWG .conf. Unknown keys are ignored. */
        fun parseConf(text: String): WgConfig {
            val c = WgConfig().apply { allowedIps = mutableListOf() }
            var section = ""; var peerSeen = false
            for (raw in text.split('\n')) {
                var line = raw.trim()
                if (line.startsWith("#") && line.contains('=') && line.trimStart('#', ' ').startsWith("Name", ignoreCase = true)) {
                    c.name = line.substring(line.indexOf('=') + 1).trim(); continue
                }
                val hash = line.indexOf('#'); if (hash >= 0) line = line.substring(0, hash).trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[")) {
                    section = line.trim('[', ']').trim().lowercase()
                    if (section == "peer") { if (peerSeen) section = "skip"; peerSeen = true }
                    continue
                }
                val eq = line.indexOf('=')
                if (eq < 0) continue
                val k = line.substring(0, eq).trim().lowercase(); val v = line.substring(eq + 1).trim()
                if (section == "interface") {
                    when (k) {
                        "privatekey" -> c.privateKey = v
                        "address" -> c.addresses.addAll(splitList(v).map(::withPrefix))
                        "dns" -> c.dns.addAll(splitList(v))
                        "mtu" -> c.mtu = v.toIntOrNull() ?: 0
                        else -> common(c, k, v)
                    }
                } else if (section == "peer") {
                    when (k) {
                        "publickey" -> c.publicKey = v
                        "presharedkey" -> c.presharedKey = v
                        "endpoint" -> c.endpoint = v
                        "allowedips" -> c.allowedIps.addAll(splitList(v).map(::withPrefix))
                        "persistentkeepalive" -> c.keepalive = v.toIntOrNull() ?: 0
                        "reserved" -> c.reserved = parseReserved(v)
                    }
                }
            }
            if (c.allowedIps.isEmpty()) c.allowedIps = mutableListOf("0.0.0.0/0", "::/0")
            if (c.privateKey.isEmpty() && c.publicKey.isEmpty()) throw IllegalArgumentException("no WireGuard keys in this file")
            if (c.name.isEmpty()) c.name = defaultName(c)
            return c
        }

        /** wireguard://PRIVATEKEY@host:port?publickey=…&address=…&reserved=…&mtu=…#name (and the usual aliases). */
        fun parseLink(link: String): WgConfig {
            var s = link.trim()
            val scheme = s.indexOf("://")
            if (scheme < 0) throw IllegalArgumentException("not a wireguard:// link")
            s = s.substring(scheme + 3)
            var name = ""
            val frag = s.indexOf('#')
            if (frag >= 0) { name = (try { URLDecoder.decode(s.substring(frag + 1), "UTF-8") } catch (_: Exception) { s.substring(frag + 1) }).trim(); s = s.substring(0, frag) }
            var query = ""
            val q = s.indexOf('?')
            if (q >= 0) { query = s.substring(q + 1); s = s.substring(0, q) }
            s = s.trimEnd('/')
            val at = s.lastIndexOf('@')
            val c = WgConfig().apply { allowedIps = mutableListOf() }
            if (at >= 0) { c.privateKey = dec(s.substring(0, at)); s = s.substring(at + 1) }
            c.endpoint = s
            for (kv in query.split('&').filter { it.isNotEmpty() }) {
                val eq = kv.indexOf('=')
                val k = (if (eq < 0) kv else kv.substring(0, eq)).lowercase().replace("-", "_")
                val v = if (eq < 0) "" else dec(kv.substring(eq + 1))
                when (k) {
                    "publickey", "public_key", "peer_public_key", "pubkey", "peerpublickey" -> c.publicKey = v
                    "privatekey", "private_key", "secretkey", "secret_key" -> c.privateKey = v
                    "presharedkey", "pre_shared_key", "preshared_key", "psk" -> c.presharedKey = v
                    "address", "addresses", "ip", "local_address", "localaddress" -> c.addresses.addAll(splitList(v).map(::withPrefix))
                    "dns" -> c.dns.addAll(splitList(v))
                    "mtu" -> c.mtu = v.toIntOrNull() ?: 0
                    "allowedips", "allowed_ips" -> c.allowedIps.addAll(splitList(v).map(::withPrefix))
                    "keepalive", "persistentkeepalive", "persistent_keepalive" -> c.keepalive = v.toIntOrNull() ?: 0
                    else -> common(c, k, v)
                }
            }
            if (c.allowedIps.isEmpty()) c.allowedIps = mutableListOf("0.0.0.0/0", "::/0")
            if (c.addresses.isEmpty()) c.addresses.add("172.16.0.2/32")     // the address WARP and most free configs use
            if (!isKey(c.publicKey)) throw IllegalArgumentException("link without the server's public key")
            c.name = name.ifEmpty { defaultName(c) }
            return c
        }

        fun defaultName(c: WgConfig): String = (if (c.publicKey.trim() == WARP_PUBLIC_KEY) "WARP " else "WireGuard ") + c.endpoint
    }
}
