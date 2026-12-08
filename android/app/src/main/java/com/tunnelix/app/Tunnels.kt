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

/** v1.5: builds the tunnel client for a saved server (SSTP, L2TP/IPsec or OpenVPN). */
object Tunnels {
    fun create(prefs: Prefs, s: ServerEntry, log: VpnLogger, protector: SocketProtector,
               hostnameVerifier: HostnameVerifier? = null, timeoutMs: Int? = null): IpTunnel {
        var cfg = prefs.buildConfig(s)
        if (timeoutMs != null) cfg = cfg.copy(connectTimeoutMs = timeoutMs)
        return when (s.protocol) {
            PROTO_L2TP -> L2tpClient(cfg, log, protector)
            PROTO_OVPN -> {
                val text = Store.readProfile(s.id) ?: throw IOException("The OpenVPN profile of this server is missing – import it again")
                OpenVpnClient(OvpnProfile.parse(text), cfg, log, protector, "android")
            }
            else -> SstpClient(cfg, log, protect = { protector.protect(it) }, hostnameVerifier = hostnameVerifier)
        }
    }
}
