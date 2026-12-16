package com.tunnelix.app

import com.tunnelix.core.IpTunnel
import com.tunnelix.core.L2tpClient
import com.tunnelix.core.OpenVpnClient
import com.tunnelix.core.OvpnProfile
import com.tunnelix.core.SocketProtector
import com.tunnelix.core.SstpClient
import com.tunnelix.core.VpnLogger
import java.io.IOException
import javax.net.ssl.HostnameVerifier

/** v1.5: builds the tunnel client for a saved server (SSTP, L2TP/IPsec, OpenVPN; v2.3: WireGuard). */
object Tunnels {
    fun create(prefs: Prefs, s: ServerEntry, log: VpnLogger, protector: SocketProtector,
               hostnameVerifier: HostnameVerifier? = null, timeoutMs: Int? = null): IpTunnel {
        var cfg = prefs.buildConfig(s)
        if (timeoutMs != null) cfg = cfg.copy(connectTimeoutMs = timeoutMs)
        return when (s.protocol) {
            PROTO_L2TP -> L2tpClient(cfg, log, protector)
            PROTO_WG -> {
                val wg = Store.wgConfig(s.id) ?: throw IOException("The WireGuard config of this server is missing – import it again")
                com.tunnelix.core.WireGuardClient(wg, log, protector).apply {
                    resolver = { h -> DohResolver.resolveOne(h, "wg") }
                    if (cfg.customDnsEnabled) customDns = cfg.dnsServers.mapNotNull { d -> com.tunnelix.core.WgConfig.literal(d.trim()) }
                    if (timeoutMs != null) connectTimeoutMs = timeoutMs
                }
            }
            PROTO_OVPN -> {
                val text = Store.readProfile(s.id) ?: throw IOException("The OpenVPN profile of this server is missing – import it again")
                OpenVpnClient(OvpnProfile.parse(text), cfg, log, protector, "android")
            }
            else -> SstpClient(cfg, log, protect = { protector.protect(it) }, hostnameVerifier = hostnameVerifier)
        }
    }
}
