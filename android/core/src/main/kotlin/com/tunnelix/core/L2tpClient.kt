package com.tunnelix.core

import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * L2TP/IPsec client: IKEv1 PSK + ESP-in-UDP ([IpsecTransport]) -> L2TPv2 control connection and session ->
 * PPP (LCP, PAP/CHAP/MS-CHAPv2, IPCP, IPV6CP). The PPP engine is the same as the SSTP client's (without crypto binding).
 */
class L2tpClient(
    private val cfg: VpnConfig,
    private val log: VpnLogger,
    private val protector: SocketProtector = SocketProtector.NONE,
) : IpTunnel {
    @Volatile override var packetSink: ((ByteArray, Int, Int) -> Unit)? = null
    @Volatile override var onClosed: ((String, Boolean) -> Unit)? = null
    override val socketProtected get() = ipsec.socketProtected
    override val rxBytes = AtomicLong()
    override val txBytes = AtomicLong()

    private val ipsec = IpsecTransport(cfg.host, cfg.l2tpPsk, log, protector, cfg.connectTimeoutMs)

    // L2TP state
    private val rndL = SecureRandom()
    private val ourTunnel = 1 + rndL.nextInt(65534)
    private val ourSession = 1 + rndL.nextInt(65534)
    @Volatile private var peerTunnel = 0
    @Volatile private var peerSession = 0
    private var ns = 0
    private var nr = 0
    private class Ctl(val ns: Int, val msg: ByteArray) { var sentAt = 0L; var tries = 0 }
    private val unacked = ArrayList<Ctl>()
    private var l2tpState = "SCCRQ"

    override val isClosed get() = closed.get()

    override fun connect(): NegotiatedInfo {
        log.i("Connecting to ${cfg.host} with L2TP/IPsec (auth=${cfg.authMethod.label})")
        try {
            ipsec.onL2tp = { b, o, l -> onL2tpPacket(b, o, l) }
            ipsec.onFail = { r -> exec.execute { fail(r) } }
            ipsec.connect()
        } catch (e: Exception) {
            closed.set(true); exec.shutdownNow(); ipsec.close()
            throw IOException(e.message ?: e.javaClass.simpleName, e)
        }
        exec.execute { safe { sendSccrq() } }
        exec.scheduleWithFixedDelay({ safe { retransmit() } }, 500, 500, TimeUnit.MILLISECONDS)
        exec.schedule({ if (!established && !closed.get()) fail("L2TP/PPP negotiation timed out (phase=$phase, l2tp=$l2tpState)") },
            (cfg.connectTimeoutMs + 30000).toLong(), TimeUnit.MILLISECONDS)
        ready.await()
        if (!established) throw IOException(failure ?: "Cancelled")
        return info!!
    }

    override fun disconnect() = close("Disconnected by user", false)

    override fun sendIpPacket(buf: ByteArray, off: Int, len: Int) {
        if (len <= 0 || !established || closed.get()) return
        val ver = (buf[off].toInt() ushr 4) and 0xF
        val proto = when {
            ver == 4 && v4 == Ncp.UP -> PROTO_IPV4
            ver == 6 && v6 == Ncp.UP -> PROTO_IPV6
            else -> return
        }
        if (len > 4000) return
        Mss.clamp(buf, off, len, minOf(cfg.mtu, peerMru))
        val f = ByteArray(10 + len)
        f[0] = 0x00; f[1] = 0x02; put16(f, 2, peerTunnel); put16(f, 4, peerSession)
        f[6] = 0xFF.toByte(); f[7] = 0x03; put16(f, 8, proto)
        System.arraycopy(buf, off, f, 10, len)
        ipsec.sendL2tp(f, 0, f.size)
        txBytes.addAndGet(len.toLong())
    }

    /** PPP frame (starting with FF 03) -> L2TP data message. */
    private fun sendPppFrame(p: ByteArray, off: Int, len: Int) {
        val f = ByteArray(6 + len)
        f[0] = 0x00; f[1] = 0x02; put16(f, 2, peerTunnel); put16(f, 4, peerSession)
        System.arraycopy(p, off, f, 6, len)
        ipsec.sendL2tp(f, 0, f.size)
    }

    // ------------------------------------------------------------------ L2TP control

    private fun avp(type: Int, v: ByteArray, mandatory: Boolean = true): ByteArray {
        val b = ByteArray(6 + v.size)
        put16(b, 0, (if (mandatory) 0x8000 else 0) or (6 + v.size)); put16(b, 2, 0); put16(b, 4, type)
        System.arraycopy(v, 0, b, 6, v.size); return b
    }
    private fun b16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun b32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun sendCtl(msgType: Int, avps: ByteArray, sessionId: Int = 0) {
        val body = avp(0, b16(msgType)) + avps
        val m = ByteArray(12 + body.size)
        put16(m, 0, 0xC802); put16(m, 2, m.size); put16(m, 4, peerTunnel); put16(m, 6, sessionId)
        put16(m, 8, ns); put16(m, 10, nr)
        System.arraycopy(body, 0, m, 12, body.size)
        val c = Ctl(ns, m); c.sentAt = System.currentTimeMillis(); c.tries = 1
        unacked += c
        ns = (ns + 1) and 0xFFFF
        ipsec.sendL2tp(m, 0, m.size)
    }

    private fun sendZlb() {
        val m = ByteArray(12)
        put16(m, 0, 0xC802); put16(m, 2, 12); put16(m, 4, peerTunnel); put16(m, 6, peerSession)
        put16(m, 8, ns); put16(m, 10, nr)
        ipsec.sendL2tp(m, 0, m.size)
    }

    private fun retransmit() {
        if (closed.get()) return
        val now = System.currentTimeMillis()
        for (c in unacked.toList()) {
            if (now - c.sentAt < 1000L * minOf(8, 1 shl (c.tries - 1))) continue
            if (c.tries >= 6) { fail(if (l2tpState == "SCCRQ") "No L2TP answer from the server (IPsec is up – the server may not accept L2TP)" else "L2TP control channel timed out"); return }
            c.tries++; c.sentAt = now
            put16(c.msg, 10, nr)
            ipsec.sendL2tp(c.msg, 0, c.msg.size)
        }
    }

    private fun sendSccrq() {
        sendCtl(1, avp(2, b16(0x0100)) + avp(7, "tunnelix".toByteArray()) + avp(3, b32(3)) + avp(4, b32(0), false) +
            avp(9, b16(ourTunnel)) + avp(10, b16(8), false) + avp(8, "Tunnelix".toByteArray(), false))
        l2tpState = "SCCRQ"
        log.d("L2TP: SCCRQ sent (tunnel $ourTunnel)")
    }

    private fun onL2tpPacket(b: ByteArray, o: Int, l: Int) {
        if (l < 6) return
        val flags = u16(b, o)
        if ((flags and 0x8000) == 0) { // data
            var p = o + 2
            if ((flags and 0x4000) != 0) p += 2
            p += 4 // tunnel + session
            if ((flags and 0x0800) != 0) p += 4
            if ((flags and 0x0200) != 0) { if (p + 2 > o + l) return; p += 2 + u16(b, p) }
            if (p >= o + l) return
            lastRx = System.currentTimeMillis()
            handlePppFrame(b, p, o + l - p)
            return
        }
        if (l < 12) return
        val copy = b.copyOfRange(o, o + l)
        exec.execute { safe { onControl(copy) } }
    }

    private fun handlePppFrame(b: ByteArray, start: Int, len: Int) {
        var off = start
        val end = start + len
        if (len >= 2 && b[off] == 0xFF.toByte() && b[off + 1] == 0x03.toByte()) off += 2
        if (off >= end) return
        val proto: Int
        if ((b[off].toInt() and 1) == 1) { proto = b[off].toInt() and 0xFF; off += 1 }
        else { if (off + 2 > end) return; proto = u16(b, off); off += 2 }
        val n = end - off
        when (proto) {
            PROTO_IPV4, PROTO_IPV6 -> {
                if (!established) return
                rxBytes.addAndGet(n.toLong())
                try { packetSink?.invoke(b, off, n) } catch (e: Exception) { log.w("Tunnel write error: ${e.message}") }
            }
            else -> {
                val data = b.copyOfRange(off, end)
                exec.execute { safe { handlePppControl(proto, data) } }
            }
        }
    }

    private fun onControl(m: ByteArray) {
        if (closed.get()) return
        val len = minOf(u16(m, 2), m.size)
        val pns = u16(m, 8); val pnr = u16(m, 10)
        // acknowledge our messages (pnr = next Ns the peer expects)
        unacked.removeAll { ((pnr - it.ns - 1) and 0xFFFF) < 0x8000 }
        lastRx = System.currentTimeMillis()
        if (len <= 12) return // ZLB
        if (pns != nr) { sendZlb(); return } // duplicate / out of order: re-ack
        nr = (nr + 1) and 0xFFFF
        val avps = HashMap<Int, ByteArray>()
        var o = 12
        while (o + 6 <= len) {
            val al = u16(m, o) and 0x3FF
            if (al < 6 || o + al > len) break
            if (u16(m, o + 2) == 0) avps[u16(m, o + 4)] = m.copyOfRange(o + 6, o + al)
            o += al
        }
        val type = avps[0]?.let { u16(it, 0) } ?: -1
        when (type) {
            2 -> { // SCCRP
                peerTunnel = avps[9]?.let { u16(it, 0) } ?: 0
                log.i("L2TP: tunnel up (local $ourTunnel, peer $peerTunnel)")
                sendCtl(3, ByteArray(0))
                sendCtl(10, avp(14, b16(ourSession)) + avp(15, b32(1 + rndL.nextInt(1000000))))
                l2tpState = "ICRQ"
            }
            11 -> { // ICRP
                peerSession = avps[14]?.let { u16(it, 0) } ?: 0
                sendCtl(12, avp(24, b32(100000000)) + avp(19, b32(1)), peerSession)
                l2tpState = "SESSION"
                log.i("L2TP: session up (local $ourSession, peer $peerSession); starting PPP")
                phase = "LCP"
                sendLcpConfReq()
            }
            6 -> sendZlb() // HELLO
            4 -> { sendZlb(); fail("The server closed the L2TP tunnel (StopCCN${resultText(avps[1])})") }
            14 -> { sendZlb(); fail("The server closed the L2TP session (CDN${resultText(avps[1])})") }
            else -> sendZlb()
        }
        if (unacked.isEmpty() || type == 6) {} // ack piggybacks on the next message otherwise
    }

    private fun resultText(v: ByteArray?): String {
        if (v == null || v.size < 2) return ""
        val msg = if (v.size > 4) ": " + String(v, 4, v.size - 4, Charsets.UTF_8).trim() else ""
        return " result ${u16(v, 0)}$msg"
    }

    private inline fun safe(block: () -> Unit) {
        try { block() } catch (e: Exception) { fail("Internal error: ${e.javaClass.simpleName}: ${e.message}") }
    }

    private companion object {
        const val PROTO_LCP = 0xC021; const val PROTO_PAP = 0xC023; const val PROTO_CHAP = 0xC223
        const val PROTO_IPCP = 0x8021; const val PROTO_IPV6CP = 0x8057
        const val PROTO_IPV4 = 0x0021; const val PROTO_IPV6 = 0x0057
        const val RETRY_MS = 3000L; const val MAX_RETRIES = 10
    }

    private enum class Auth { NONE, PAP, MSCHAPV2, CHAP_MD5 }
    private enum class Ncp { PENDING, UP, FAILED }

    private val rnd = SecureRandom()
    private val exec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "l2tp-ctl").apply { isDaemon = true }
    }
    private val closed = AtomicBoolean(false)
    private val ready = CountDownLatch(1)
    @Volatile private var established = false
    @Volatile private var failure: String? = null
    @Volatile private var lastRx = System.currentTimeMillis()


    private var hlak = ByteArray(32)

    // LCP
    private var phase = "L2TP"
    private var lcpId = 0
    private var lcpOurAcked = false
    private var lcpTheirAcked = false
    private var lcpRetries = 0
    private var ourMru = cfg.mru
    private var sendMru = true
    private var magic = rnd.nextInt()
    private var sendMagic = true
    private var peerMru = 1500
    private var auth = Auth.NONE
    private var authNakCount = 0
    private var echoId = 0

    // auth
    private var papId = 0
    private var papRetries = 0
    private var mschapPeerChallenge = ByteArray(16)
    private var mschapAuthChallenge = ByteArray(16)
    private var mschapNtResponse = ByteArray(24)

    // IPCP
    private var ipcpId = 0
    private var ipcpOurAcked = false
    private var ipcpTheirAcked = false
    private var ipcpRetries = 0
    private var ourIp = ByteArray(4)
    private var dns1 = ByteArray(4); private var reqDns1 = true
    private var dns2 = ByteArray(4); private var reqDns2 = true
    private var remoteIp: ByteArray? = null
    @Volatile private var v4 = Ncp.PENDING

    // IPV6CP
    private var ip6cpId = 0
    private var ip6OurAcked = false
    private var ip6TheirAcked = false
    private var ip6Retries = 0
    private var ourIfId = randomIfId()
    private var sendIfId = true
    @Volatile private var v6 = Ncp.PENDING

    private var info: NegotiatedInfo? = null

    // ------------------------------------------------------------------ PPP framing

    private fun sendPpp(proto: Int, code: Int, id: Int, data: ByteArray) {
        val p = ByteArray(4 + 4 + data.size)
        p[0] = 0xFF.toByte(); p[1] = 0x03; put16(p, 2, proto)
        p[4] = code.toByte(); p[5] = id.toByte(); put16(p, 6, 4 + data.size)
        System.arraycopy(data, 0, p, 8, data.size)
        sendPppFrame(p, 0, p.size)
    }

    private fun opts(vararg o: Pair<Int, ByteArray>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((t, v) in o) { out.write(t); out.write(2 + v.size); out.write(v) }
        return out.toByteArray()
    }

    private fun parseOpts(d: ByteArray): List<Pair<Int, ByteArray>>? {
        val out = ArrayList<Pair<Int, ByteArray>>()
        var o = 0
        while (o + 2 <= d.size) {
            val t = d[o].toInt() and 0xFF; val l = d[o + 1].toInt() and 0xFF
            if (l < 2 || o + l > d.size) return null
            out += t to d.copyOfRange(o + 2, o + l); o += l
        }
        return out
    }

    private fun handlePppControl(proto: Int, d: ByteArray) {
        if (closed.get()) return
        if (d.size < 4) return
        val code = d[0].toInt() and 0xFF
        val id = d[1].toInt() and 0xFF
        val len = u16(d, 2).coerceAtMost(d.size)
        if (len < 4) return
        val data = d.copyOfRange(4, len)
        when (proto) {
            PROTO_LCP -> handleLcp(code, id, data)
            PROTO_PAP -> handlePap(code, data)
            PROTO_CHAP -> handleChap(code, id, data)
            // NCP packets that arrive before authentication finished are ignored (the peer retransmits).
            PROTO_IPCP -> if (!cfg.ipv4) protoReject(proto, d) else if (phase == "NETWORK") handleIpcp(code, id, data)
            PROTO_IPV6CP -> if (!cfg.ipv6) protoReject(proto, d) else if (phase == "NETWORK") handleIpv6cp(code, id, data)
            else -> { log.d("PPP: rejecting protocol 0x%04x".format(proto)); protoReject(proto, d) }
        }
    }

    private fun protoReject(proto: Int, d: ByteArray) {
        if (phase == "LCP" || phase == "L2TP") return
        val body = ByteArray(2 + minOf(d.size, 1000))
        put16(body, 0, proto); System.arraycopy(d, 0, body, 2, body.size - 2)
        sendPpp(PROTO_LCP, 8, ++lcpId and 0xFF, body)
    }

    // ------------------------------------------------------------------ LCP

    private fun sendLcpConfReq() {
        lcpId = (lcpId + 1) and 0xFF
        val list = ArrayList<Pair<Int, ByteArray>>()
        if (sendMru) list += 1 to be16(ourMru)
        if (sendMagic) list += 5 to be32(magic)
        sendPpp(PROTO_LCP, 1, lcpId, opts(*list.toTypedArray()))
        val myId = lcpId
        exec.schedule({
            if (!closed.get() && !lcpOurAcked && myId == lcpId) {
                if (++lcpRetries >= MAX_RETRIES) fail("LCP negotiation timed out") else sendLcpConfReq()
            }
        }, RETRY_MS, TimeUnit.MILLISECONDS)
    }

    private fun preferredAuthOption(): ByteArray {
        val order = when (cfg.authMethod) {
            AuthMethod.AUTO -> listOf(Auth.MSCHAPV2, Auth.PAP, Auth.CHAP_MD5)
            AuthMethod.MSCHAPV2 -> listOf(Auth.MSCHAPV2)
            AuthMethod.PAP -> listOf(Auth.PAP)
            AuthMethod.CHAP_MD5 -> listOf(Auth.CHAP_MD5)
        }
        return when (order[authNakCount++ % order.size]) {
            Auth.PAP -> be16(PROTO_PAP)
            Auth.CHAP_MD5 -> be16(PROTO_CHAP) + byteArrayOf(5)
            else -> be16(PROTO_CHAP) + byteArrayOf(0x81.toByte())
        }
    }

    private fun authAllowed(a: Auth) = cfg.authMethod == AuthMethod.AUTO || cfg.authMethod.name == a.name

    private fun handleLcp(code: Int, id: Int, data: ByteArray) {
        when (code) {
            1 -> {
                val o = parseOpts(data) ?: return
                val rej = ArrayList<Pair<Int, ByteArray>>(); val nak = ArrayList<Pair<Int, ByteArray>>()
                var reqAuth = Auth.NONE
                for ((t, v) in o) when (t) {
                    1 -> if (v.size == 2) peerMru = u16(v, 0) else rej += t to v
                    3 -> {
                        val ap = if (v.size >= 2) u16(v, 0) else 0
                        val a = when {
                            ap == PROTO_PAP -> Auth.PAP
                            ap == PROTO_CHAP && v.size >= 3 && (v[2].toInt() and 0xFF) == 0x81 -> Auth.MSCHAPV2
                            ap == PROTO_CHAP && v.size >= 3 && v[2].toInt() == 5 -> Auth.CHAP_MD5
                            else -> null
                        }
                        if (a != null && authAllowed(a)) reqAuth = a else nak += 3 to preferredAuthOption()
                    }
                    5 -> {}
                    7, 8 -> {}
                    else -> rej += t to v
                }
                when {
                    rej.isNotEmpty() -> sendPpp(PROTO_LCP, 4, id, opts(*rej.toTypedArray()))
                    nak.isNotEmpty() -> sendPpp(PROTO_LCP, 3, id, opts(*nak.toTypedArray()))
                    else -> {
                        sendPpp(PROTO_LCP, 2, id, data)
                        if (!lcpTheirAcked) log.d("LCP: accepted server options (auth=$reqAuth, peer MRU=$peerMru)")
                        auth = reqAuth; lcpTheirAcked = true; checkLcpOpen()
                    }
                }
            }
            2 -> if (id == lcpId) { lcpOurAcked = true; checkLcpOpen() }
            3 -> if (id == lcpId) {
                parseOpts(data)?.forEach { (t, v) ->
                    if (t == 1 && v.size == 2) ourMru = u16(v, 0)
                    if (t == 5) magic = rnd.nextInt()
                }
                log.d("LCP: server NAKed our options (MRU now $ourMru)")
                sendLcpConfReq()
            }
            4 -> if (id == lcpId) {
                parseOpts(data)?.forEach { (t, _) -> if (t == 1) sendMru = false; if (t == 5) sendMagic = false }
                sendLcpConfReq()
            }
            5 -> {
                sendPpp(PROTO_LCP, 6, id, ByteArray(0))
                fail(if (phase == "LCP" && authNakCount > 0) "Server terminated the PPP link: it does not accept authentication '${cfg.authMethod.label}'. Try 'Auto'."
                     else "Server terminated the PPP link")
            }
            6 -> {}
            7 -> log.w("LCP: Code-Reject received")
            8 -> {
                if (data.size >= 2) {
                    val p = u16(data, 0)
                    log.w("LCP: server rejected protocol 0x%04x".format(p))
                    if (p == PROTO_IPV6CP) { v6 = Ncp.FAILED; checkNetworkUp(false) }
                    if (p == PROTO_IPCP) { v4 = Ncp.FAILED; checkNetworkUp(false) }
                }
            }
            9 -> {
                val rest = if (data.size > 4) data.copyOfRange(4, data.size) else ByteArray(0)
                sendPpp(PROTO_LCP, 10, id, be32(if (sendMagic) magic else 0) + rest)
            }
            10, 11 -> {}
        }
    }

    private fun checkLcpOpen() {
        if (phase != "LCP" || !lcpOurAcked || !lcpTheirAcked) return
        phase = "AUTH"
        log.i("LCP opened (MRU=$ourMru, peer MRU=$peerMru). Authenticating with $auth as '${cfg.username}'")
        when (auth) {
            Auth.NONE -> onAuthSuccess()
            Auth.PAP -> sendPap()
            else -> {} // wait for CHAP challenge from the server
        }
        exec.schedule({ if (phase == "AUTH" && !closed.get()) fail("Authentication timed out") }, 20, TimeUnit.SECONDS)
    }

    // ------------------------------------------------------------------ authentication

    private fun sendPap() {
        papId = (papId + 1) and 0xFF
        val u = cfg.username.toByteArray(Charsets.UTF_8); val pw = cfg.password.toByteArray(Charsets.UTF_8)
        sendPpp(PROTO_PAP, 1, papId, byteArrayOf(u.size.toByte()) + u + byteArrayOf(pw.size.toByte()) + pw)
        val my = papId
        exec.schedule({
            if (phase == "AUTH" && my == papId && !closed.get()) { if (++papRetries < 5) sendPap() }
        }, RETRY_MS, TimeUnit.MILLISECONDS)
    }

    private fun handlePap(code: Int, data: ByteArray) {
        if (phase != "AUTH") return
        val msg = if (data.isNotEmpty()) String(data, 1, minOf(data[0].toInt() and 0xFF, data.size - 1), Charsets.UTF_8) else ""
        when (code) {
            2 -> { log.i("PAP authentication succeeded $msg".trim()); onAuthSuccess() }
            3 -> fail("Authentication failed (PAP) $msg".trim())
        }
    }

    private fun handleChap(code: Int, id: Int, data: ByteArray) {
        when (code) {
            1 -> {
                if (phase != "AUTH" || data.isEmpty()) return
                val vs = data[0].toInt() and 0xFF
                if (data.size < 1 + vs) return
                val chal = data.copyOfRange(1, 1 + vs)
                val user = cfg.username.toByteArray(Charsets.UTF_8)
                if (auth == Auth.CHAP_MD5) {
                    val md = MessageDigest.getInstance("MD5")
                    md.update(id.toByte()); md.update(cfg.password.toByteArray(Charsets.UTF_8)); md.update(chal)
                    sendPpp(PROTO_CHAP, 2, id, byteArrayOf(16) + md.digest() + user)
                    log.d("CHAP-MD5: response sent")
                } else {
                    if (vs != 16) { fail("Invalid MS-CHAPv2 challenge length $vs"); return }
                    mschapAuthChallenge = chal
                    rnd.nextBytes(mschapPeerChallenge)
                    mschapNtResponse = MsChapV2.ntResponse(chal, mschapPeerChallenge, cfg.username, cfg.password)
                    val value = mschapPeerChallenge + ByteArray(8) + mschapNtResponse + byteArrayOf(0)
                    sendPpp(PROTO_CHAP, 2, id, byteArrayOf(49) + value + user)
                    log.d("MS-CHAPv2: response sent")
                }
            }
            3 -> {
                if (phase != "AUTH") return
                val msg = String(data, Charsets.UTF_8)
                if (auth == Auth.MSCHAPV2) {
                    val expected = MsChapV2.authenticatorResponse(cfg.password, mschapNtResponse, mschapPeerChallenge, mschapAuthChallenge, cfg.username)
                    val got = Regex("S=([0-9A-Fa-f]{40})").find(msg)?.value
                    if (got == null) log.w("MS-CHAPv2: server did not send an authenticator response")
                    else if (!got.equals(expected, ignoreCase = true)) { fail("MS-CHAPv2: server authenticator mismatch (possible MITM)"); return }
                    hlak = MsChapV2.hlak(cfg.password, mschapNtResponse)
                }
                log.i("$auth authentication succeeded")
                onAuthSuccess()
            }
            4 -> fail("Authentication failed: ${String(data, Charsets.UTF_8).trim()}")
        }
    }

    private fun onAuthSuccess() {
        if (phase != "AUTH") return
        phase = "NETWORK"
        if (cfg.ipv4) sendIpcpConfReq() else v4 = Ncp.FAILED
        if (cfg.ipv6) sendIpv6cpConfReq() else v6 = Ncp.FAILED
        exec.schedule({ if (!established && !closed.get()) checkNetworkUp(true) }, 12, TimeUnit.SECONDS)
    }

    // ------------------------------------------------------------------ IPCP

    private fun sendIpcpConfReq() {
        ipcpId = (ipcpId + 1) and 0xFF
        val l = arrayListOf(3 to ourIp)
        if (reqDns1) l += 129 to dns1
        if (reqDns2) l += 131 to dns2
        sendPpp(PROTO_IPCP, 1, ipcpId, opts(*l.toTypedArray()))
        val my = ipcpId
        exec.schedule({
            if (!closed.get() && !ipcpOurAcked && my == ipcpId && v4 == Ncp.PENDING) {
                if (++ipcpRetries >= MAX_RETRIES) { v4 = Ncp.FAILED; checkNetworkUp(false) } else sendIpcpConfReq()
            }
        }, RETRY_MS, TimeUnit.MILLISECONDS)
    }

    private fun handleIpcp(code: Int, id: Int, data: ByteArray) {
        when (code) {
            1 -> {
                val o = parseOpts(data) ?: return
                val rej = o.filter { it.first != 3 || it.second.size != 4 }
                if (rej.isNotEmpty()) { sendPpp(PROTO_IPCP, 4, id, opts(*rej.toTypedArray())); return }
                o.firstOrNull { it.first == 3 }?.let { remoteIp = it.second }
                sendPpp(PROTO_IPCP, 2, id, data)
                ipcpTheirAcked = true; checkIpcp()
            }
            2 -> if (id == ipcpId) { ipcpOurAcked = true; checkIpcp() }
            3 -> if (id == ipcpId) {
                parseOpts(data)?.forEach { (t, v) ->
                    if (v.size == 4) when (t) { 3 -> ourIp = v; 129 -> dns1 = v; 131 -> dns2 = v }
                }
                sendIpcpConfReq()
            }
            4 -> if (id == ipcpId) {
                parseOpts(data)?.forEach { (t, _) ->
                    when (t) { 129 -> reqDns1 = false; 131 -> reqDns2 = false; 3 -> { fail("Server rejected IP address negotiation"); return } }
                }
                sendIpcpConfReq()
            }
            5 -> { sendPpp(PROTO_IPCP, 6, id, ByteArray(0)); if (v4 == Ncp.UP) fail("Server closed IPCP") else v4 = Ncp.FAILED; checkNetworkUp(false) }
        }
    }

    private fun checkIpcp() {
        if (ipcpOurAcked && ipcpTheirAcked && v4 == Ncp.PENDING) {
            v4 = Ncp.UP
            log.i("IPCP up: local ${ipStr(ourIp)}, remote ${remoteIp?.let { ipStr(it) } ?: "?"}, DNS ${ipStr(dns1)} ${ipStr(dns2)}")
            checkNetworkUp(false)
        }
    }

    // ------------------------------------------------------------------ IPV6CP

    private fun randomIfId(): ByteArray { val b = ByteArray(8); rnd.nextBytes(b); b[0] = (b[0].toInt() and 0xFD).toByte(); return b }

    private fun sendIpv6cpConfReq() {
        ip6cpId = (ip6cpId + 1) and 0xFF
        sendPpp(PROTO_IPV6CP, 1, ip6cpId, if (sendIfId) opts(1 to ourIfId) else ByteArray(0))
        val my = ip6cpId
        exec.schedule({
            if (!closed.get() && !ip6OurAcked && my == ip6cpId && v6 == Ncp.PENDING) {
                if (++ip6Retries >= MAX_RETRIES) { v6 = Ncp.FAILED; checkNetworkUp(false) } else sendIpv6cpConfReq()
            }
        }, RETRY_MS, TimeUnit.MILLISECONDS)
    }

    private fun handleIpv6cp(code: Int, id: Int, data: ByteArray) {
        when (code) {
            1 -> {
                val o = parseOpts(data) ?: return
                val rej = o.filter { it.first != 1 || it.second.size != 8 }
                if (rej.isNotEmpty()) { sendPpp(PROTO_IPV6CP, 4, id, opts(*rej.toTypedArray())); return }
                val theirs = o.firstOrNull { it.first == 1 }?.second
                if (theirs != null && (theirs.contentEquals(ourIfId) || theirs.all { it.toInt() == 0 })) {
                    sendPpp(PROTO_IPV6CP, 3, id, opts(1 to randomIfId())); return
                }
                sendPpp(PROTO_IPV6CP, 2, id, data)
                ip6TheirAcked = true; checkIpv6cp()
            }
            2 -> if (id == ip6cpId) { ip6OurAcked = true; checkIpv6cp() }
            3 -> if (id == ip6cpId) {
                parseOpts(data)?.forEach { (t, v) -> if (t == 1 && v.size == 8) ourIfId = v }
                sendIpv6cpConfReq()
            }
            4 -> if (id == ip6cpId) { sendIfId = false; sendIpv6cpConfReq() }
            5 -> { sendPpp(PROTO_IPV6CP, 6, id, ByteArray(0)); if (v6 == Ncp.UP) log.w("Server closed IPV6CP"); v6 = Ncp.FAILED; checkNetworkUp(false) }
        }
    }

    private fun checkIpv6cp() {
        if (ip6OurAcked && ip6TheirAcked && v6 == Ncp.PENDING) {
            v6 = Ncp.UP
            log.i("IPV6CP up: link-local ${linkLocal().hostAddress}")
            checkNetworkUp(false)
        }
    }

    private fun linkLocal(): Inet6Address =
        InetAddress.getByAddress(byteArrayOf(0xFE.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0) + ourIfId) as Inet6Address

    // ------------------------------------------------------------------ network up

    private fun checkNetworkUp(timeout: Boolean) {
        if (established || closed.get() || phase != "NETWORK") return
        if (timeout) {
            if (v4 == Ncp.PENDING) { v4 = Ncp.FAILED; log.w("IPCP did not complete in time") }
            if (v6 == Ncp.PENDING) { v6 = Ncp.FAILED; log.w("IPV6CP did not complete in time") }
        }
        if (v4 == Ncp.PENDING || v6 == Ncp.PENDING) return
        if (v4 != Ncp.UP && v6 != Ncp.UP) { fail("No IP protocol could be negotiated (IPv4=${cfg.ipv4}, IPv6=${cfg.ipv6})"); return }
        if (cfg.ipv6 && v6 != Ncp.UP) log.w("IPv6 is not available on this server; continuing with IPv4 only")

        val dns = ArrayList<InetAddress>()
        if (cfg.customDnsEnabled) {
            for (s in cfg.dnsServers) {
                val t = s.trim()
                if (isIpLiteral(t)) try { dns += InetAddress.getByName(t) } catch (_: Exception) {}
                else if (t.isNotEmpty()) log.w("Ignoring invalid DNS server '$t'")
            }
        }
        if (dns.isEmpty()) {
            if (cfg.customDnsEnabled) log.w("Custom DNS list is empty/invalid; using server DNS")
            for (d in listOf(dns1, dns2)) if (d.any { it.toInt() != 0 }) dns += InetAddress.getByAddress(d)
        }
        if (dns.isEmpty()) { log.w("Server provided no DNS; falling back to 8.8.8.8 / 1.1.1.1"); dns += InetAddress.getByName("8.8.8.8"); dns += InetAddress.getByName("1.1.1.1") }

        val mtu = minOf(cfg.mtu, peerMru).coerceIn(576, 4000)
        info = NegotiatedInfo(
            localIPv4 = if (v4 == Ncp.UP) InetAddress.getByAddress(ourIp) as Inet4Address else null,
            remoteIPv4 = if (v4 == Ncp.UP) remoteIp?.let { InetAddress.getByAddress(it) as Inet4Address } else null,
            localIPv6 = if (v6 == Ncp.UP) linkLocal() else null,
            dnsServers = dns, mtu = mtu, serverAddress = ipsec.serverAddress, sni = null,
            tlsProtocol = "L2TP/IPsec", cipherSuite = ipsec.description, auth = auth.name,
        )
        established = true
        lastRx = System.currentTimeMillis()
        exec.scheduleWithFixedDelay({ keepAlive() }, 10, 10, TimeUnit.SECONDS)
        log.i("Tunnel is up. MTU=$mtu DNS=${dns.joinToString { it.hostAddress ?: "" }}")
        ready.countDown()
    }

    private fun keepAlive() {
        if (closed.get()) return
        val idle = System.currentTimeMillis() - lastRx
        if (idle > 60000) { fail("Server is not responding (no data for ${idle / 1000}s)"); return }
        if (idle > 15000) {
            echoId = (echoId + 1) and 0xFF
            sendPpp(PROTO_LCP, 9, echoId, be32(if (sendMagic) magic else 0))
        }
    }

    // ------------------------------------------------------------------ shutdown

    private fun fail(reason: String) = close(reason, true)

    private fun close(reason: String, error: Boolean) {
        if (!closed.compareAndSet(false, true)) return
        if (!error) {
            try {
                if (phase != "L2TP") sendPpp(PROTO_LCP, 5, ++lcpId and 0xFF, ByteArray(0))
                if (peerSession != 0) sendCtl(14, avp(1, b16(3)) , peerSession)
                if (peerTunnel != 0) sendCtl(4, avp(1, b16(1)) + avp(9, b16(ourTunnel)))
            } catch (_: Exception) {}
        }
        if (error) { failure = reason; log.e(reason) } else log.i(reason)
        try { ipsec.close() } catch (_: Exception) {}
        exec.shutdownNow()
        val was = established
        ready.countDown()
        if (was) try { onClosed?.invoke(reason, error) } catch (_: Exception) {}
    }

    // ------------------------------------------------------------------ helpers

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte() }
    private fun be16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun be32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun ipStr(b: ByteArray) = b.joinToString(".") { (it.toInt() and 0xFF).toString() }
}
