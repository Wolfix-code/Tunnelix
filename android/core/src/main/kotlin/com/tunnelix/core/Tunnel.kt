package com.tunnelix.core

import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/** A connected IP tunnel (SSTP, L2TP/IPsec or OpenVPN). All three clients expose exactly this surface. */
interface IpTunnel {
    /** Called on the reader thread for every IP packet received from the tunnel. */
    var packetSink: ((ByteArray, Int, Int) -> Unit)?
    /** Called once when an *established* session ends (reason, isError). */
    var onClosed: ((String, Boolean) -> Unit)?
    /** False when VpnService.protect() failed for the transport socket. */
    val socketProtected: Boolean
    val rxBytes: AtomicLong
    val txBytes: AtomicLong
    val isClosed: Boolean
    /** Blocks until the tunnel is ready (or throws). */
    fun connect(): NegotiatedInfo
    fun disconnect()
    /** Sends one IP packet (IPv4 or IPv6) into the tunnel. Must be called from a single thread. */
    fun sendIpPacket(buf: ByteArray, off: Int, len: Int)
}

/**
 * v2.3: how the protocol clients turn a server name into addresses. The app plugs in its encrypted-DNS resolver
 * ([hook] gets host and protocol: "sstp", "l2tp", "ovpn"); without a hook the system DNS is used.
 */
object HostResolver {
    @Volatile var hook: ((String, String) -> List<java.net.InetAddress>)? = null

    fun resolve(host: String, protocol: String): Array<java.net.InetAddress> {
        val h = host.trim().removePrefix("[").removeSuffix("]")
        if (isIpLiteral(h)) return arrayOf(java.net.InetAddress.getByName(h))
        val f = hook ?: return java.net.InetAddress.getAllByName(h)
        return f(h, protocol).toTypedArray().ifEmpty { throw java.net.UnknownHostException(h) }
    }
}

/** Keeps transport sockets out of the VPN interface (Android VpnService.protect). */
interface SocketProtector {
    fun protect(s: Socket): Boolean
    fun protect(s: DatagramSocket): Boolean

    companion object {
        val NONE = object : SocketProtector {
            override fun protect(s: Socket) = true
            override fun protect(s: DatagramSocket) = true
        }
    }
}

/** TCP MSS clamping for packets entering a tunnel (like OpenVPN's mssfix) – avoids stalls from oversized segments. */
object Mss {
    /** Lowers the MSS option of an outgoing TCP SYN in place so that segments fit in [mtu]. */
    fun clamp(b: ByteArray, off: Int, len: Int, mtu: Int) {
        if (len < 20) return
        val ver = (b[off].toInt() ushr 4) and 0xF
        val ipHdr: Int; val proto: Int
        if (ver == 4) {
            ipHdr = (b[off].toInt() and 0x0F) * 4; proto = b[off + 9].toInt() and 0xFF
            if (((b[off + 6].toInt() and 0x1F) or b[off + 7].toInt()) != 0) return // fragment
        } else if (ver == 6) { ipHdr = 40; proto = b[off + 6].toInt() and 0xFF } else return
        if (proto != 6 || len < ipHdr + 20) return
        val t = off + ipHdr
        if ((b[t + 13].toInt() and 0x02) == 0) return // not SYN
        val maxMss = mtu - ipHdr - 20
        val dataOff = ((b[t + 12].toInt() ushr 4) and 0xF) * 4
        var o = t + 20
        val end = minOf(t + dataOff, off + len)
        while (o < end) {
            val kind = b[o].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) { o++; continue }
            if (o + 1 >= end) break
            val l = b[o + 1].toInt() and 0xFF
            if (l < 2) break
            if (kind == 2 && l == 4 && o + 3 < end) {
                val mss = ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)
                if (mss > maxMss && maxMss > 500) {
                    // incremental checksum update (RFC 1624)
                    var sum = (((b[t + 16].toInt() and 0xFF) shl 8) or (b[t + 17].toInt() and 0xFF)).inv() and 0xFFFF
                    sum += mss.inv() and 0xFFFF; sum += maxMss
                    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
                    sum = sum.inv() and 0xFFFF
                    b[o + 2] = (maxMss ushr 8).toByte(); b[o + 3] = maxMss.toByte()
                    b[t + 16] = (sum ushr 8).toByte(); b[t + 17] = sum.toByte()
                }
                return
            }
            o += l
        }
    }
}
