package com.tunnelix.app

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.tunnelix.core.BypassRules
import java.io.FileInputStream
import java.io.IOException

/**
 * A VPN interface that swallows all internet traffic: local network ranges are left out of the routes (LAN stays
 * reachable), bypass rules are NOT applied (they are blocked too), this app is outside the VPN so it can still reach
 * the (new) server. Packets are read and dropped.
 *
 * Used by the kill switch (v1.4) and, since v1.5.3, while switching servers: it replaces the old tunnel before that
 * one is torn down and is itself replaced by the new tunnel – so there is no moment in which apps use the normal network.
 */
internal fun VpnService.establishBlockTun(prefs: Prefs, session: String): ParcelFileDescriptor {
    val b = this.Builder().setSession(session).setMtu(1400)
    b.addAddress("10.255.255.254", 32)
    val lan = BypassRules.parse("10.0.0.0/8\n127.0.0.0/8\n169.254.0.0/16\n172.16.0.0/12\n192.168.0.0/16\n224.0.0.0/3")
    val routes = lan.complementCidrs()
    for ((v, p) in routes) if (p > 0 || v == 0L) b.addRoute(BypassRules.ipString(v), p)
    try { b.addAddress("fd74:756e:6e6c::1", 128); b.addRoute("2000::", 3) } catch (e: Exception) { VpnHub.d("Block interface: IPv6 block not possible (${e.message})") }
    val filter = prefs.appFilterMode
    val apps = prefs.appFilterSet() - packageName
    var allow = false
    if (filter == "allow" && apps.isNotEmpty()) {
        for (p in apps) try { b.addAllowedApplication(p); allow = true } catch (_: Exception) {}
    }
    if (!allow) {
        if (filter == "block") for (p in apps) try { b.addDisallowedApplication(p) } catch (_: Exception) {}
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
    }
    if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
    b.setBlocking(true)
    val pfd = b.establish() ?: throw IOException("VPN permission was revoked")
    Thread({
        val inp = FileInputStream(pfd.fileDescriptor); val buf = ByteArray(32767)
        try { while (true) { if (inp.read(buf) < 0) break } } catch (_: Exception) { }
    }, "block-drain").apply { isDaemon = true }.start()
    VpnHub.d("Block interface up (${routes.size} routes, LAN excluded)")
    return pfd
}

/** True when the running session (either service) carries traffic through a VPN interface that a switch must cover. */
internal fun switchNeedsGuard(prefs: Prefs): Boolean =
    !prefs.proxyMode && (VpnHub.state == VpnState.CONNECTED || VpnHub.killSwitchActive)
