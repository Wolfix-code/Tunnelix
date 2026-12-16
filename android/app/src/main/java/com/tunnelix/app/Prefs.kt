package com.tunnelix.app

import android.content.Context
import android.content.SharedPreferences
import com.tunnelix.core.AuthMethod
import com.tunnelix.core.SslVersion
import com.tunnelix.core.VpnConfig
import com.tunnelix.core.isIpLiteral

/** All persistent state of the app (settings + server list). */
class Prefs(ctx: Context) {
    private val sp: SharedPreferences = ctx.applicationContext.getSharedPreferences("sstp_settings", Context.MODE_PRIVATE)

    // ---- v2.3: encrypted DNS (DoH / DoT) for server names – see DohResolver
    var dohMode by str("dohMode", "AUTO")
    var dohServers by str("dohServers", DohResolver.DEFAULTS.joinToString("\n"))
    var dohSstp by bool("dohSstp", true)
    var dohL2tp by bool("dohL2tp", true)
    var dohOvpn by bool("dohOvpn", true)
    var dohV2 by bool("dohV2", true)
    var dohWg by bool("dohWg", true)

    /** Hands the DoH settings to [DohResolver] and plugs it into the protocol clients (cheap – call after changes). */
    fun applyDoh() {
        DohResolver.configure(DohResolver.modeOf(dohMode), dohServers.split('\n', ',', ' ', '\t').map { it.trim() }.filter { it.isNotEmpty() },
            dohSstp, dohL2tp, dohOvpn, dohV2, dohWg)
        com.tunnelix.core.HostResolver.hook = { h, proto -> DohResolver.resolve(h, proto, ipv6 = true) }
    }

    init { applyDoh() }

    var sniEnabled by bool("sniEnabled", false)
    var sniList by str("sniList", "")
    var verifyCert by bool("verifyCert", false)
    var sslVersion by str("sslVersion", SslVersion.AUTO.name)
    var authMethod by str("authMethod", AuthMethod.AUTO.name)
    var proxyEnabled by bool("proxyEnabled", false)
    var proxyHost by str("proxyHost", "")
    var proxyPort by int("proxyPort", 8080)
    var proxyUser by str("proxyUser", "")
    var proxyPass by str("proxyPass", "")
    var fetchUseProxy by bool("fetchUseProxy", false)
    var mru by int("mru", 1500)
    var mtu by int("mtu", 1400)
    var ipv4 by bool("ipv4", true)
    var ipv6 by bool("ipv6", false)
    var customDnsEnabled by bool("customDns", false)
    var dnsList by str("dnsList", "1.1.1.1, 8.8.8.8")
    var trafficNotification by bool("trafficNotif", true)
    var autoReconnect by bool("autoReconnect", true)
    /** v1.4: after an unexpected drop, block the internet until the tunnel is back or the user disconnects. */
    var killSwitch by bool("killSwitch", false)
    var wakeLock by bool("wakeLock", false)
    var fetchUrl by str("fetchUrl", "https://www.vpngate.net/en/")
    var fetchUseIp by bool("fetchUseIp", false)
    var fetchSort by int("fetchSort", 0)
    var selectedServerId by str("selected", "")

    /** "vpn" = system-wide VpnService tunnel, "proxy" = local SOCKS5/HTTP proxy only (no VPN). */
    var connMode by str("connMode", "vpn")
    var localProxyPort by int("localProxyPort", 10808)
    var localProxyLan by bool("localProxyLan", false)
    /** Per-app routing (VPN mode): "all", "allow" (only the selected apps use the VPN) or "block" (selected apps bypass it). */
    var appFilterMode by str("appFilterMode", "all")
    var appFilterList by str("appFilterList", "")
    var appShowSystem by bool("appShowSystem", false)
    /** Saved mirror sites: one "url\tlocation" per line. */
    var mirrorList by str("mirrorList", "")
    var mirrorsUpdated by long("mirrorsUpdated", 0L)
    /** Discover: show only servers on port 443 (some networks slow down / block other ports). */
    var only443 by bool("only443", false)

    // ---- direct (bypass) list
    var bypassEnabled by bool("bypassEnabled", false)
    var bypassList by str("bypassList", "")
    /** Built-in preset: all .ir domains and Iranian IP ranges go direct. */
    var bypassIran by bool("bypassIran", false)
    fun bypassRules(): com.tunnelix.core.BypassRules =
        if (!bypassEnabled) com.tunnelix.core.BypassRules.EMPTY else com.tunnelix.core.BypassRules.parse(bypassList, bypassIran)

    // ---- LAN-shared proxy credentials (v1.5.4: optional – other devices log in only when localProxyAuth is on)
    var localProxyAuth by bool("localProxyAuth", true)
    var localProxyUser by str("localProxyUser", "tunnelix")
    var localProxyPass by str("localProxyPass", "")
    /** The login other LAN devices must use, or null when sharing or the login is off. */
    fun lanLogin(): com.tunnelix.core.ProxyAuth? =
        if (localProxyLan && localProxyAuth) com.tunnelix.core.ProxyAuth(localProxyUser.trim().ifEmpty { "tunnelix" }, ensureProxyPass()) else null

    fun ensureProxyPass(): String {
        if (localProxyPass.isBlank()) {
            val abc = "abcdefghijkmnpqrstuvwxyz23456789"; val r = java.security.SecureRandom()
            localProxyPass = (1..12).map { abc[r.nextInt(abc.length)] }.joinToString("")
        }
        return localProxyPass
    }

    // ---- SNI: never reveal *.opengw.net (VPN Gate) in the unencrypted TLS SNI
    var hideGateSni by bool("hideGateSni", true)
    var coverSni by str("coverSni", "www.microsoft.com")

    val proxyMode get() = connMode == "proxy"

    // ---- v1.4: V2Ray (Xray-core) — kept apart from the SSTP settings above
    /** Which server family the Home / Discover pages show and the power button connects: "sstp" or "v2". */
    var homeTab by str("homeTab", "sstp")
    var discoverTab by str("discoverTab", "sstp")
    var v2Fragment by bool("v2Fragment", false)
    var v2FragLengths by str("v2FragLengths", "100-200")
    var v2FragDelays by str("v2FragDelays", "10-20")
    var v2Mux by bool("v2Mux", false)
    var v2MuxConcurrency by int("v2MuxConc", 8)
    var v2Fingerprint by str("v2Fp", "chrome")
    var v2ForceFingerprint by bool("v2ForceFp", false)
    var v2Dns by str("v2Dns", "https://1.1.1.1/dns-query, 8.8.8.8")
    var v2Failover by bool("v2Failover", true)
    var v2TestUrl by str("v2TestUrl", "http://www.gstatic.com/generate_204")
    var v2TestParallel by int("v2TestParallel", 16)
    var v2SubHours by int("v2SubHours", 12)
    /** Home · V2Ray: "" = all servers, "-" = servers added by hand, otherwise a subscription id. */
    var v2SubFilter by str("v2SubFilter", "")
    /** Update check: "Later" hides the update prompt until this time (ms). */
    var updateSnoozeUntil by long("updateSnoozeUntil", 0L)
    var v2Sort by int("v2Sort", -1)
    var v2IPv6 by bool("v2IPv6", false)

    fun v2TestUrlOrDefault() = v2TestUrl.trim().takeIf { it.startsWith("http://") || it.startsWith("https://") } ?: "http://www.gstatic.com/generate_204"

    fun xrayOptions(tun: Boolean): com.tunnelix.core.XrayOptions {
        val rules = bypassRules()
        return com.tunnelix.core.XrayOptions(
            tun = tun, androidTun = true, mtu = mtu.coerceIn(576, 4000),
            proxyPort = localProxyPort.coerceIn(1024, 65535), proxyLan = localProxyLan,
            proxyUser = lanLogin()?.user ?: "",
            proxyPass = lanLogin()?.pass ?: "",
            bypassDomains = rules.domainList, bypassCidrs = rules.cidrStrings(),
            fragment = v2Fragment, fragmentLengths = v2FragLengths.trim().ifEmpty { "100-200" }, fragmentDelays = v2FragDelays.trim().ifEmpty { "10-20" },
            mux = v2Mux, muxConcurrency = v2MuxConcurrency.coerceIn(1, 128),
            fingerprint = v2Fingerprint.trim().ifEmpty { "chrome" }, forceFingerprint = v2ForceFingerprint,
            dns = splitList(v2Dns.replace(' ', ',')).filter { d -> d.startsWith("https://") || d.startsWith("tls://") || d.startsWith("quic+local://") || isIpLiteral(d) },
            ipv6 = v2IPv6,
            // v1.5: shared settings that also apply to V2Ray
            sni = if (sniEnabled) splitList(sniList).firstOrNull() ?: "" else "",
            tlsVersion = when (sslVersion) { "TLS12" -> "1.2"; "TLS13" -> "1.3"; else -> "" },
            upstreamHost = if (proxyEnabled) proxyHost.trim() else "", upstreamPort = if (proxyEnabled) proxyPort else 0,
            upstreamUser = if (proxyEnabled) proxyUser else "", upstreamPass = if (proxyEnabled) proxyPass else "",
        )
    }
    fun appFilterSet(): Set<String> = appFilterList.split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    fun setAppFilterSet(v: Set<String>) { appFilterList = v.sorted().joinToString(",") }

    fun mirrors(): List<com.tunnelix.core.VpnGateMirror> = mirrorList.lines().filter { it.isNotBlank() }.map {
        com.tunnelix.core.VpnGateMirror(it.substringBefore('\t').trim(), it.substringAfter('\t', "").trim())
    }
    /** Merges freshly fetched mirrors in front of the known ones (newest first, max 40). */
    fun saveMirrors(fresh: List<com.tunnelix.core.VpnGateMirror>) {
        val merged = LinkedHashMap<String, com.tunnelix.core.VpnGateMirror>()
        (fresh + mirrors()).forEach { merged.putIfAbsent(it.url.trimEnd('/'), it) }
        mirrorList = merged.values.take(40).joinToString("\n") { "${it.url}\t${it.location}" }
        mirrorsUpdated = System.currentTimeMillis()
    }

    /** "system", "dark" or "light" */
    var theme by str("theme", "system")

    /** v1.5: the protocol of the classic (non-V2Ray) home tab: sstp / l2tp / ovpn. */
    val classicProto get() = homeTab.takeIf { it == PROTO_L2TP || it == PROTO_OVPN || it == PROTO_WG } ?: PROTO_SSTP
    fun selectedIdFor(proto: String): String = if (proto == PROTO_SSTP) selectedServerId else sp.getString("selected_$proto", "") ?: ""
    fun setSelected(proto: String, id: String) { if (proto == PROTO_SSTP) selectedServerId = id else sp.edit().putString("selected_$proto", id).apply() }
    fun selectedFor(proto: String): ServerEntry? = Store.get(selectedIdFor(proto))?.takeIf { it.protocol == proto } ?: Store.of(proto).firstOrNull()
    fun selectedServer(): ServerEntry? = selectedFor(classicProto)

    // v1.5: lifetime traffic of the app (all protocols)
    var lifetimeRx by long("lifetimeRx", 0L)
    var lifetimeTx by long("lifetimeTx", 0L)
    var lifetimeSince by long("lifetimeSince", 0L)

    fun splitList(s: String) = s.split(',', ';', '\n', ' ').map { it.trim() }.filter { it.isNotEmpty() }

    fun buildConfig(s: ServerEntry): VpnConfig {
        if (sniEnabled && splitList(sniList).isNotEmpty()) return buildConfigInner(s, true, splitList(sniList))
        // The name that would appear in the TLS SNI: the host, or the VPN Gate hostname for servers imported by IP.
        val visible = if (isIpLiteral(s.host)) s.sniHint else s.host
        if (hideGateSni && !verifyCert && visible.lowercase().trimEnd('.').endsWith("opengw.net"))
            return buildConfigInner(s, true, listOf(coverSni.trim().ifEmpty { "www.microsoft.com" }))
        val useHint = s.sniHint.isNotBlank() && isIpLiteral(s.host)
        return buildConfigInner(s, if (useHint) true else sniEnabled, if (useHint) listOf(s.sniHint) else splitList(sniList))
    }

    private fun buildConfigInner(s: ServerEntry, sniOn: Boolean, snis: List<String>) = VpnConfig(
        host = s.host, port = s.port, username = s.username, password = s.password,
        sniEnabled = sniOn, sniList = snis, verifyCert = verifyCert,
        sslVersion = runCatching { SslVersion.valueOf(sslVersion) }.getOrDefault(SslVersion.AUTO),
        authMethod = runCatching { AuthMethod.valueOf(authMethod) }.getOrDefault(AuthMethod.AUTO),
        proxyEnabled = proxyEnabled, proxyHost = proxyHost.trim(), proxyPort = proxyPort, proxyUser = proxyUser, proxyPass = proxyPass,
        mru = mru.coerceIn(576, 4000), mtu = mtu.coerceIn(576, 4000), ipv4 = ipv4, ipv6 = ipv6,
        customDnsEnabled = customDnsEnabled, dnsServers = splitList(dnsList),
        fallbackIp = s.fallbackIp, l2tpPsk = s.psk.ifEmpty { "vpn" },
    )

    // --- tiny property delegates -------------------------------------------------
    private fun bool(k: String, d: Boolean) = object : kotlin.properties.ReadWriteProperty<Any?, Boolean> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = sp.getBoolean(k, d)
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: Boolean) { sp.edit().putBoolean(k, value).apply() }
    }
    private fun str(k: String, d: String) = object : kotlin.properties.ReadWriteProperty<Any?, String> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = sp.getString(k, d) ?: d
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: String) { sp.edit().putString(k, value).apply() }
    }
    private fun long(k: String, d: Long) = object : kotlin.properties.ReadWriteProperty<Any?, Long> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = sp.getLong(k, d)
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: Long) { sp.edit().putLong(k, value).apply() }
    }
    private fun int(k: String, d: Int) = object : kotlin.properties.ReadWriteProperty<Any?, Int> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = sp.getInt(k, d)
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: Int) { sp.edit().putInt(k, value).apply() }
    }
}
