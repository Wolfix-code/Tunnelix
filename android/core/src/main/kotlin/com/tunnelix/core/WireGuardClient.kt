package com.tunnelix.core

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// =====================================================================================================
// v2.3: WireGuard client (protocol version 1, Noise_IKpsk2) as an IpTunnel like SSTP / L2TP / OpenVPN,
// so VPN mode, proxy mode, kill switch and reconnects work the same. Extras for filtered networks:
// Cloudflare WARP "reserved" bytes, AmneziaWG (Jc/Jmin/Jmax, S1/S2, H1–H4, I1–I5) and Hiddify-style noise.
// Same protocol code as the desktop's WireGuardClient.cs.
// =====================================================================================================

internal fun nowMs(): Long = System.nanoTime() / 1_000_000
private fun rd32(b: ByteArray, o: Int): Long = le32(b, o).toLong() and 0xffffffffL
private fun be16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

/** Transport keys of one handshake. */
internal class WgKeys(val localIndex: Long, val remoteIndex: Long, send: ByteArray, recv: ByteArray) {
    val send = WgAead(send)
    val recv = WgAead(recv)
    val created = nowMs()
    val sendCounter = AtomicLong(-1)
    private val bits = LongArray(W / 64)
    private var maxCtr = 0L
    private var any = false
    val age: Long get() = nowMs() - created

    /** True the first time a counter is seen (and it is inside the 2048-packet window). */
    @Synchronized fun accept(c: Long): Boolean {
        if (c < 0 || c >= WireGuardClient.REJECT_AFTER_MESSAGES) return false
        if (!any || c > maxCtr) {
            val from = if (any) maxCtr + 1 else 0
            if (c - from >= W) bits.fill(0)
            else { var i = from; while (i < c) { bits[((i % W) / 64).toInt()] = bits[((i % W) / 64).toInt()] and (1L shl (i % 64).toInt()).inv(); i++ } }
            maxCtr = c; any = true
            bits[((c % W) / 64).toInt()] = bits[((c % W) / 64).toInt()] or (1L shl (c % 64).toInt())
            return true
        }
        if (maxCtr - c >= W) return false
        val w = ((c % W) / 64).toInt(); val m = 1L shl (c % 64).toInt()
        if (bits[w] and m != 0L) return false
        bits[w] = bits[w] or m
        return true
    }

    private companion object { const val W = 2048 }
}

/** The initiator side of the WireGuard handshake + the packet framing (shared by the client and the probe). */
class WgHandshaker(private val cfg: WgConfig) {
    private val sPriv = WgConfig.key(cfg.privateKey)
    private val sPub = X25519.publicKey(sPriv)
    private val peerPub = WgConfig.key(cfg.publicKey)
    private val psk = if (cfg.presharedKey.isNotEmpty()) WgConfig.key(cfg.presharedKey) else ByteArray(32)
    private val ss = X25519.dh(sPriv, peerPub)
    private val hPeer = Blake2s.hash(H0, peerPub)
    private val mac1Key = Blake2s.hash("mac1----".toByteArray(), peerPub)
    private val cookieKey = Blake2s.hash("cookie--".toByteArray(), peerPub)
    private val hasH = (cfg.h1 or cfg.h2 or cfg.h3 or cfg.h4) != 0L
    private val t1 = if (hasH) cfg.h1 else 1L
    private val t2 = if (hasH) cfg.h2 else 2L
    private val t3 = if (hasH) cfg.h3 else 3L
    private val t4 = if (hasH) cfg.h4 else 4L
    private var cookie: ByteArray? = null
    private var cookieAt = 0L
    private var ePriv: ByteArray? = null
    private var ck = ByteArray(0)
    private var hh = ByteArray(0)
    private val lastMac1 = ByteArray(16)
    private var lastTai = 0L
    private var junkCounter = 0
    @Volatile var localIndex = 0L; private set

    val publicKeyBase64: String get() = B64.encode(sPub)

    private fun kdf(key: ByteArray, input: ByteArray, n: Int): Array<ByteArray> {
        val t0 = Blake2s.hmac(key, input)
        var prev = ByteArray(0)
        return Array(n) { i -> Blake2s.hmac(t0, prev, byteArrayOf((i + 1).toByte())).also { prev = it } }
    }

    private fun tai64n(): ByteArray {
        var ns = System.currentTimeMillis() * 1_000_000 + (System.nanoTime() % 1_000_000).let { if (it < 0) it + 1_000_000 else it }
        if (ns <= lastTai) ns = lastTai + 1
        lastTai = ns
        val b = ByteArray(12)
        val sec = 0x400000000000000AL + ns / 1_000_000_000
        for (i in 0 until 8) b[i] = (sec ushr (56 - 8 * i)).toByte()
        val nano = (ns % 1_000_000_000).toInt()
        b[8] = (nano ushr 24).toByte(); b[9] = (nano ushr 16).toByte(); b[10] = (nano ushr 8).toByte(); b[11] = nano.toByte()
        return b
    }

    /** Message type field: one byte (+3 reserved) normally, a 32-bit magic with AmneziaWG H1–H4. */
    private fun writeType(b: ByteArray, off: Int, t: Long) {
        if (hasH) putLe32(b, off, t.toInt()) else { b[off] = t.toByte(); b[off + 1] = 0; b[off + 2] = 0; b[off + 3] = 0 }
    }
    /** WARP's client id in the reserved bytes – written after the MACs (the server ignores them there). */
    fun applyReserved(b: ByteArray, off: Int) {
        val r = cfg.reserved
        if (!hasH && r != null && r.size == 3) { b[off + 1] = r[0]; b[off + 2] = r[1]; b[off + 3] = r[2] }
    }
    fun writeDataHeader(b: ByteArray, receiver: Long, counter: Long) {
        writeType(b, 0, t4); applyReserved(b, 0)
        putLe32(b, 4, receiver.toInt()); putLe64(b, 8, counter)
    }

    /** A fresh handshake initiation (with the S1 junk prefix when set). */
    @Synchronized fun initiation(): ByteArray {
        localIndex = rd32(rnd(4), 0)
        val e = X25519.newPrivateKey(); ePriv = e
        val ePub = X25519.publicKey(e)
        var c = kdf(C0, ePub, 1)[0]
        var h = Blake2s.hash(hPeer, ePub)
        var k = kdf(c, X25519.dh(e, peerPub), 2); c = k[0]
        val encStatic = WgAead(k[1]).seal(0, sPub, h)
        h = Blake2s.hash(h, encStatic)
        k = kdf(c, ss, 2); c = k[0]
        val encTs = WgAead(k[1]).seal(0, tai64n(), h)
        h = Blake2s.hash(h, encTs)
        ck = c; hh = h

        val m = ByteArray(INIT_SIZE)
        writeType(m, 0, t1)
        putLe32(m, 4, localIndex.toInt())
        System.arraycopy(ePub, 0, m, 8, 32); System.arraycopy(encStatic, 0, m, 40, 48); System.arraycopy(encTs, 0, m, 88, 28)
        val mac1 = Blake2s.mac(mac1Key, m, 0, 116)
        System.arraycopy(mac1, 0, m, 116, 16); System.arraycopy(mac1, 0, lastMac1, 0, 16)
        cookie?.let { if (nowMs() - cookieAt < 120_000) System.arraycopy(Blake2s.mac(it, m, 0, 132), 0, m, 132, 16) }
        applyReserved(m, 0)
        if (cfg.s1 <= 0) return m
        val p = ByteArray(cfg.s1 + INIT_SIZE)
        wgRandom.nextBytes(p); System.arraycopy(m, 0, p, cfg.s1, INIT_SIZE)
        return p
    }

    private fun type(b: ByteArray, o: Int): Long = if (hasH) rd32(b, o) else (b[o].toLong() and 0xff)

    /** Logical type of a received datagram (2 response, 3 cookie, 4 data, 0 other) and where the message starts (packed: type | off shl 8). */
    fun classify(b: ByteArray, len: Int): Int {
        if (cfg.s2 > 0 && len == cfg.s2 + RESP_SIZE && type(b, cfg.s2) == t2) return 2 or (cfg.s2 shl 8)
        if (len < 4) return 0
        val t = type(b, 0)
        if (t == t4 && len >= DATA_MIN) return 4
        if (t == t2 && len == RESP_SIZE && cfg.s2 == 0) return 2
        if (t == t3 && len == COOKIE_SIZE) return 3
        return 0
    }

    /** Completes the handshake from a response; null when it is not ours or does not authenticate. */
    @Synchronized internal fun consumeResponse(b: ByteArray, off: Int): WgKeys? {
        val e = ePriv ?: return null
        if (rd32(b, off + 8) != localIndex) return null
        return try {
            val remote = rd32(b, off + 4)
            val eR = b.copyOfRange(off + 12, off + 44)
            val encNothing = b.copyOfRange(off + 44, off + 60)
            var c = kdf(ck, eR, 1)[0]
            var h = Blake2s.hash(hh, eR)
            c = kdf(c, X25519.dh(e, eR), 1)[0]
            c = kdf(c, X25519.dh(sPriv, eR), 1)[0]
            val k3 = kdf(c, psk, 3); c = k3[0]
            h = Blake2s.hash(h, k3[1])
            if (WgAead(k3[2]).open(0, encNothing, h) == null) return null
            val tk = kdf(c, ByteArray(0), 2)
            ePriv = null
            WgKeys(localIndex, remote, tk[0], tk[1])
        } catch (_: java.security.GeneralSecurityException) { null }
    }

    /** Stores the cookie of a cookie reply (the server is under load); the next initiation carries mac2. */
    @Synchronized fun consumeCookie(b: ByteArray): Boolean {
        if (rd32(b, 4) != localIndex) return false
        val c = WgAead.xOpen(cookieKey, b, 8, b, 32, 32, lastMac1) ?: return false
        cookie = c; cookieAt = nowMs()
        return true
    }

    // ------------------------------------------------------------------ junk before a handshake

    /** Packets to send before each initiation: AmneziaWG I1–I5, Jc junk, then Hiddify noise (data, delay ms). */
    fun junk(): List<Pair<ByteArray, Int>> {
        val o = mutableListOf<Pair<ByteArray, Int>>()
        for (spec in cfg.i) if (!spec.isNullOrBlank()) { val p = tagged(spec); if (p.isNotEmpty()) o += p to 0 }
        if (cfg.jc > 0 && cfg.jmax > 0)
            repeat(cfg.jc) { o += rnd(maxOf(1, cfg.jmin + wgRandom.nextInt(cfg.jmax - cfg.jmin + 1))) to 0 }
        if (cfg.noiseMode.isNotEmpty() || cfg.noiseCount.isNotEmpty()) {
            val mode = cfg.noiseMode.trim().lowercase()
            val count = range(cfg.noiseCount, 3, 5, 1, 50)
            repeat(count) {
                val size = range(cfg.noiseSize, 20, 80, 1, 1200)
                val p: ByteArray = when {
                    mode == "quic" -> rnd(maxOf(size, 24)).also {   // looks like a QUIC v1 long-header Initial packet
                        it[0] = (0xC0 or (it[0].toInt() and 0x0F)).toByte(); it[1] = 0; it[2] = 0; it[3] = 0; it[4] = 1; it[5] = 8
                    }
                    mode.startsWith("<") -> tagged(cfg.noiseMode)
                    mode.startsWith("hex:") -> hex(mode.substring(4)) ?: rnd(size)
                    else -> rnd(size)
                }
                o += p to range(cfg.noiseDelay, 1, 5, 0, 1000)
            }
        }
        return o
    }

    private fun hex(s: String): ByteArray? {
        val t = s.replace(" ", "")
        if (t.length % 2 != 0 || !t.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
        return ByteArray(t.length / 2) { t.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    /** AmneziaWG 1.5 / Xray noise tags: <b 0x..> bytes, <r n> random, <rc n> letters, <rd n> digits, <t> time, <c> counter. */
    private fun tagged(spec: String): ByteArray {
        val o = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < spec.length) {
            val s = spec.indexOf('<', i); if (s < 0) break
            val e = spec.indexOf('>', s); if (e < 0) break
            val tag = spec.substring(s + 1, e).trim(); i = e + 1
            val sp = tag.indexOf(' ')
            val name = (if (sp < 0) tag else tag.substring(0, sp)).lowercase()
            val arg = if (sp < 0) "" else tag.substring(sp + 1).trim()
            when (name) {
                "b" -> hex(if (arg.startsWith("0x", true)) arg.substring(2) else arg)?.let { o.write(it) }
                "r" -> o.write(rnd(range(arg, 8, 8, 0, 1400)))
                "rc" -> repeat(range(arg, 8, 8, 0, 1400)) { o.write(LETTERS[wgRandom.nextInt(52)].code) }
                "rd" -> repeat(range(arg, 8, 8, 0, 1400)) { o.write('0'.code + wgRandom.nextInt(10)) }
                "t" -> { val v = (System.currentTimeMillis() / 1000).toInt(); o.write(byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())) }
                "c" -> { val v = ++junkCounter; o.write(byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())) }
                "n" -> o.write(rnd(8))
            }
        }
        return o.toByteArray()
    }

    companion object {
        private val C0 = Blake2s.hash("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray())
        private val H0 = Blake2s.hash(C0, "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray())
        private const val LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        const val INIT_SIZE = 148
        const val RESP_SIZE = 92
        const val COOKIE_SIZE = 64
        const val DATA_MIN = 32

        /** "5" or "2-5" → a random value in the range (or the defaults). */
        fun range(sIn: String?, dLo: Int, dHi: Int, min: Int, max: Int): Int {
            val s = (sIn ?: "").trim()
            var lo = dLo; var hi = dHi
            if (s.isNotEmpty()) {
                val parts = s.split('-', limit = 2).map { it.trim() }
                parts[0].toIntOrNull()?.let { a -> lo = a; hi = parts.getOrNull(1)?.toIntOrNull() ?: a }
            }
            lo = lo.coerceIn(min, max); hi = hi.coerceIn(lo, max)
            return if (lo == hi) lo else lo + wgRandom.nextInt(hi - lo + 1)
        }
    }
}

class WireGuardClient(
    private val cfg: WgConfig,
    private val log: VpnLogger,
    private val protector: SocketProtector = SocketProtector.NONE,
) : IpTunnel {
    @Volatile override var packetSink: ((ByteArray, Int, Int) -> Unit)? = null
    @Volatile override var onClosed: ((String, Boolean) -> Unit)? = null
    @Volatile override var socketProtected = true; private set
    override val rxBytes = AtomicLong()
    override val txBytes = AtomicLong()
    private val closed = AtomicBoolean(false)
    override val isClosed get() = closed.get()

    var connectTimeoutMs = 15000
    /** Resolves the endpoint host (DoH-aware resolver from the app); null = system DNS. */
    var resolver: ((String) -> InetAddress)? = null
    /** Used instead of the configured endpoint (scanner / chosen WARP endpoint). */
    var endpointOverride: InetSocketAddress? = null

    private val hs: WgHandshaker
    private val mtu: Int
    @Volatile private var sock: DatagramSocket? = null
    @Volatile private var remote: InetSocketAddress? = null
    private val keyLock = Any()
    private val sendLock = Any()
    @Volatile private var current: WgKeys? = null
    @Volatile private var previous: WgKeys? = null
    @Volatile private var lastSent = 0L
    @Volatile private var lastDataRecv = 0L
    private val firstUnanswered = AtomicLong(0)
    private val handshakeStarted = AtomicLong(0)
    @Volatile private var lastHandshakeTry = 0L
    @Volatile private var established = false
    private val handshakeDone = CountDownLatch(1)
    private val sendBuf = ByteArray(65600)
    private val plainBuf = ByteArray(65600)

    init {
        cfg.validate()?.let { throw IllegalArgumentException(it) }
        hs = WgHandshaker(cfg)
        mtu = cfg.effectiveMtu
    }

    override fun connect(): NegotiatedInfo {
        val ep = endpointOverride ?: resolveEndpoint(cfg, resolver)
        remote = ep
        val s = DatagramSocket()
        sock = s
        socketProtected = protector.protect(s)
        if (!socketProtected) log.w("WireGuard: could not keep the UDP socket out of the VPN")
        runCatching { s.receiveBufferSize = 1 shl 20; s.sendBufferSize = 1 shl 20 }
        s.connect(ep)
        val extras = mutableListOf<String>()
        cfg.reserved?.let { r -> extras += "reserved " + r.joinToString(",") { (it.toInt() and 0xff).toString() } }
        if (cfg.isAmnezia) extras += "AmneziaWG"
        if (cfg.hasJunk) extras += "noise"
        log.i("WireGuard: handshake with ${show(ep)}" + (if (extras.isNotEmpty()) " (" + extras.joinToString(", ") + ")" else "") + " …")
        Thread(::readLoop, "wg-read").apply { isDaemon = true }.start()
        val t0 = nowMs()
        handshakeStarted.set(t0)
        try {
            while (true) {
                sendHandshake()
                val el = nowMs() - t0
                val wait = minOf(if (el < 4000) 2500L else REKEY_TIMEOUT_MS, maxOf(1L, connectTimeoutMs - el))
                if (handshakeDone.await(wait, TimeUnit.MILLISECONDS)) break
                if (isClosed) throw IOException("WireGuard: the connection was closed")
                if (nowMs() - t0 >= connectTimeoutMs)
                    throw java.util.concurrent.TimeoutException("No WireGuard handshake reply from ${show(ep)} in ${connectTimeoutMs / 1000} s – the server is offline, the keys are wrong, or UDP to it is blocked" +
                        (if (cfg.hasJunk || cfg.isAmnezia) "" else ". On filtered networks try the anti-filter noise options."))
            }
            if (isClosed) throw IOException("WireGuard: the connection was closed")
        } catch (e: Exception) {
            shutdown("handshake failed", true, quiet = true)
            throw e
        }
        established = true
        val ms = nowMs() - t0
        Thread(::timerLoop, "wg-timer").apply { isDaemon = true }.start()
        log.i("WireGuard: connected in $ms ms (ChaCha20-Poly1305, ${WgAead.implementation})")
        return NegotiatedInfo(
            localIPv4 = addr<Inet4Address>(),
            remoteIPv4 = null,
            localIPv6 = addr<Inet6Address>(),
            dnsServers = cfg.dns.mapNotNull { WgConfig.literal(it) },
            mtu = mtu,
            serverAddress = ep.address,
            sni = null,
            tlsProtocol = if (cfg.isAmnezia) "AmneziaWG" else "WireGuard",
            cipherSuite = "ChaCha20-Poly1305",
            auth = "WireGuard (Curve25519)",
        )
    }

    private inline fun <reified T : InetAddress> addr(): T? =
        cfg.addresses.firstNotNullOfOrNull { WgConfig.cidr(it)?.first as? T }

    override fun disconnect() = shutdown("Disconnected by user", false)
    fun abort(reason: String) = shutdown(reason, true)

    private fun shutdown(reason: String, error: Boolean, quiet: Boolean = false) {
        if (!closed.compareAndSet(false, true)) return
        if (!quiet) { if (error) log.e(reason) else log.i(reason) }
        runCatching { sock?.close() }
        synchronized(keyLock) { current = null; previous = null }
        handshakeDone.countDown()
        if (established) runCatching { onClosed?.invoke(reason, error) }
    }

    // ------------------------------------------------------------------ sending

    private fun send(b: ByteArray, len: Int) {
        val s = sock ?: return
        try { s.send(DatagramPacket(b, 0, len)) } catch (e: IOException) { if (!isClosed) log.d("WireGuard send: ${e.message}") }
    }

    private fun sendHandshake() {
        if (isClosed) return
        lastHandshakeTry = nowMs()
        try {
            for ((data, delay) in hs.junk()) {
                send(data, data.size)
                if (delay > 0) Thread.sleep(delay.toLong())
            }
            val init = hs.initiation()
            send(init, init.size)
        } catch (e: InterruptedException) { Thread.currentThread().interrupt() } catch (e: Exception) { log.w("WireGuard handshake: ${e.message}") }
    }

    private fun triggerHandshake() {
        if (!handshakeStarted.compareAndSet(0, nowMs())) return
        sendHandshake()
    }

    override fun sendIpPacket(buf: ByteArray, off: Int, len: Int) {
        if (isClosed || len <= 0) return
        val k = current
        if (k == null || k.age >= REJECT_AFTER_MS || k.sendCounter.get() >= REJECT_AFTER_MESSAGES - 1) { triggerHandshake(); return }
        if (k.age >= REKEY_AFTER_MS) triggerHandshake()
        Mss.clamp(buf, off, len, mtu)
        sendData(k, buf, off, len)
        txBytes.addAndGet(len.toLong())
        firstUnanswered.compareAndSet(0, nowMs())
    }

    private fun sendData(k: WgKeys, buf: ByteArray, off: Int, len: Int) {
        synchronized(sendLock) {
            val padded = minOf((len + 15) and 15.inv(), maxOf(len, mtu))
            System.arraycopy(buf, off, plainBuf, 0, len)
            if (padded > len) java.util.Arrays.fill(plainBuf, len, padded, 0)
            val ctr = k.sendCounter.incrementAndGet()
            hs.writeDataHeader(sendBuf, k.remoteIndex, ctr)
            k.send.seal(ctr, plainBuf, 0, padded, null, sendBuf, 16)
            send(sendBuf, 32 + padded)
            lastSent = nowMs()
        }
    }

    private fun sendKeepalive() {
        val k = current ?: return
        if (k.age >= REJECT_AFTER_MS) return
        sendData(k, ByteArray(0), 0, 0)
    }

    // ------------------------------------------------------------------ receiving

    private fun readLoop() {
        val buf = ByteArray(65600)
        val plain = ByteArray(65600)
        val pkt = DatagramPacket(buf, buf.size)
        while (!isClosed) {
            val n: Int
            try {
                pkt.setData(buf, 0, buf.size)
                sock!!.receive(pkt); n = pkt.length
            } catch (_: PortUnreachableException) { continue } catch (_: SocketTimeoutException) { continue } catch (e: Exception) {
                if (!isClosed) shutdown("WireGuard: socket closed – ${e.message}", true)
                return
            }
            try {
                val c = hs.classify(buf, n)
                when (c and 0xff) {
                    2 -> hs.consumeResponse(buf, c ushr 8)?.let { install(it) }
                    3 -> if (hs.consumeCookie(buf)) { log.d("WireGuard: cookie reply (server under load) – retrying"); lastHandshakeTry = 0 }
                    4 -> data(buf, n, plain)
                }
            } catch (e: Exception) { if (!isClosed) log.d("WireGuard packet: ${e.message}") }
        }
    }

    private fun install(k: WgKeys) {
        synchronized(keyLock) { previous = current; current = k }
        handshakeStarted.set(0)
        // the responder may only send once it got our first transport packet → confirm the session right away
        sendData(k, ByteArray(0), 0, 0)
        if (established) log.d("WireGuard: new session keys")
        handshakeDone.countDown()
    }

    private fun data(b: ByteArray, n: Int, plain: ByteArray) {
        val idx = rd32(b, 4)
        val ctr = le64(b, 8)
        val k = synchronized(keyLock) { if (current?.localIndex == idx) current else if (previous?.localIndex == idx) previous else null } ?: return
        if (k.age >= REJECT_AFTER_MS * 3) return
        val clen = n - 16
        if (!k.recv.open(ctr, b, 16, clen, null, plain, 0)) return
        if (!k.accept(ctr)) return
        val now = nowMs()
        firstUnanswered.set(0)
        val plen = clen - 16
        if (plen == 0) return                       // keepalive
        lastDataRecv = now
        val ver = (plain[0].toInt() and 0xff) ushr 4
        val len = when {
            ver == 4 && plen >= 20 -> be16(plain, 2)
            ver == 6 && plen >= 40 -> be16(plain, 4) + 40
            else -> return
        }
        if (len > plen || len < 20) return
        rxBytes.addAndGet(len.toLong())
        val out = plain.copyOf(len)
        try { packetSink?.invoke(out, 0, len) } catch (e: Exception) { log.w("Tunnel write error: ${e.message}") }
    }

    // ------------------------------------------------------------------ timers

    private fun timerLoop() {
        while (!isClosed) {
            try { Thread.sleep(250) } catch (_: InterruptedException) { return }
            if (isClosed) return
            val now = nowMs()
            val started = handshakeStarted.get()
            if (started != 0L) {
                if (now - started > REKEY_ATTEMPT_MS) { shutdown("WireGuard: no handshake reply from ${remote?.let(::show)} for ${REKEY_ATTEMPT_MS / 1000} s – connection lost", true); return }
                if (now - lastHandshakeTry >= REKEY_TIMEOUT_MS) sendHandshake()
            }
            val k = current ?: continue
            val sent = lastSent; val dataRecv = lastDataRecv
            // initiator re-keys after 2 minutes of use
            if (k.age >= REKEY_AFTER_MS && started == 0L && now - sent < KEEPALIVE_MS) triggerHandshake()
            // keys too old to use at all
            if (k.age >= REJECT_AFTER_MS && started == 0L) triggerHandshake()
            // sent data but heard nothing for 15 s → the server may have lost our session
            val fu = firstUnanswered.get()
            if (fu != 0L && now - fu > KEEPALIVE_MS + REKEY_TIMEOUT_MS) { firstUnanswered.set(0); triggerHandshake() }
            // passive keepalive: got data, sent nothing for 10 s
            if (dataRecv > sent && now - dataRecv >= KEEPALIVE_MS) sendKeepalive()
            // persistent keepalive from the config
            else if (cfg.keepalive > 0 && now - sent >= cfg.keepalive * 1000L) sendKeepalive()
        }
    }

    companion object {
        const val REJECT_AFTER_MESSAGES = (1L shl 60) - (1L shl 13) - 1
        private const val REKEY_AFTER_MS = 120_000L
        private const val REJECT_AFTER_MS = 180_000L
        private const val REKEY_ATTEMPT_MS = 90_000L
        private const val REKEY_TIMEOUT_MS = 5_000L
        private const val KEEPALIVE_MS = 10_000L

        private fun show(ep: InetSocketAddress) = WgConfig.joinEndpoint(ep.address?.hostAddress ?: ep.hostString, ep.port)

        fun resolveEndpoint(cfg: WgConfig, resolver: ((String) -> InetAddress)?): InetSocketAddress {
            val (host, port) = WgConfig.splitEndpoint(cfg.endpoint)
            WgConfig.literal(host)?.let { return InetSocketAddress(it, port) }
            resolver?.let { return InetSocketAddress(it(host), port) }
            val all = HostResolver.resolve(host, "wg")
            return InetSocketAddress(all.firstOrNull { it is Inet4Address } ?: all.first(), port)
        }

        /**
         * Handshake test (WireGuard's "real delay"): a real initiation, ms until a valid, authenticated response.
         * Proves the server is reachable over UDP *and* accepts these keys. Blocking; throws on timeout.
         */
        fun probe(cfg: WgConfig, ep: InetSocketAddress, timeoutMs: Int = 5000, protector: SocketProtector = SocketProtector.NONE, cancelled: () -> Boolean = { false }): Int =
            try { probeOnce(cfg, ep, timeoutMs, protector, cancelled) } catch (_: PortUnreachableException) { throw IOException("port closed (ICMP unreachable)") }

        private fun probeOnce(cfg: WgConfig, ep: InetSocketAddress, timeoutMs: Int, protector: SocketProtector, cancelled: () -> Boolean): Int {
            val hs = WgHandshaker(cfg)
            DatagramSocket().use { s ->
                protector.protect(s)
                s.connect(ep)
                val buf = ByteArray(2048)
                val pkt = DatagramPacket(buf, buf.size)
                val deadline = nowMs() + timeoutMs
                var sentAt = 0L
                fun sendInit() {
                    for ((data, delay) in hs.junk()) { s.send(DatagramPacket(data, data.size)); if (delay > 0) Thread.sleep(delay.toLong()) }
                    val init = hs.initiation()
                    sentAt = nowMs()
                    s.send(DatagramPacket(init, init.size))
                }
                sendInit()
                var resent = 0
                var stepEnd = nowMs() + maxOf(1000, timeoutMs / 2)
                while (true) {
                    if (cancelled()) throw InterruptedException("cancelled")
                    val now = nowMs()
                    if (now >= deadline) throw java.util.concurrent.TimeoutException("no handshake reply")
                    if (now >= stepEnd && resent < 1) { resent++; sendInit(); stepEnd = deadline }
                    s.soTimeout = maxOf(1L, minOf(250L, minOf(deadline, stepEnd.coerceAtLeast(now + 1)) - now)).toInt()
                    try { pkt.setData(buf, 0, buf.size); s.receive(pkt) } catch (_: SocketTimeoutException) { continue }
                    val c = hs.classify(buf, pkt.length)
                    if (c and 0xff == 3 && hs.consumeCookie(buf) && resent++ < 2) { sendInit(); continue }
                    if (c and 0xff == 2 && hs.consumeResponse(buf, c ushr 8) != null) return maxOf(1, (nowMs() - sentAt).toInt())
                }
            }
        }
    }
}
