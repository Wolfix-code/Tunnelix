package com.tunnelix.app

import android.util.Base64
import java.net.Authenticator
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy

/**
 * v1.5.3: the app's own downloads (VPN Gate lists, subscriptions) go through the tunnel while connected.
 * VPN mode SSTP/L2TP/OpenVPN: already inside the tunnel. V2Ray VPN mode: the app is outside its own VPN (the in-process
 * Xray must not loop), so it uses a local Xray inbound with a random login. Proxy mode: the local proxy.
 * Server tests (ping / real delay) stay direct on purpose – they must show whether a server works from this network.
 */
data class AppProxy(val port: Int, val user: String, val pass: String)

object AppNet {
    @Volatile var current: AppProxy? = null
        set(v) { field = v; if (v != null) install() }

    @Volatile private var installed = false

    /** HTTP proxy + Basic header value (null = direct) for the running tunnel. */
    fun proxy(): Pair<Proxy?, String?> {
        val p = current ?: return null to null
        if (VpnHub.state != VpnState.CONNECTED) return null to null
        val auth = if (p.user.isNotEmpty()) Base64.encodeToString("${p.user}:${p.pass}".toByteArray(), Base64.NO_WRAP) else null
        return Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", p.port)) to auth
    }

    /** Answers a 407 challenge from the local proxy (HTTPS CONNECT) – only for 127.0.0.1 and the current port. */
    private fun install() {
        if (installed) return
        installed = true
        try {
            Authenticator.setDefault(object : Authenticator() {
                override fun getPasswordAuthentication(): PasswordAuthentication? {
                    val p = current ?: return null
                    if (requestorType != RequestorType.PROXY || requestingPort != p.port || p.user.isEmpty()) return null
                    val h = requestingHost ?: requestingSite?.hostAddress ?: return null
                    if (h != "127.0.0.1" && h != "localhost") return null
                    return PasswordAuthentication(p.user, p.pass.toCharArray())
                }
            })
        } catch (_: Exception) { }
    }
}
