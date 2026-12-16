package com.tunnelix.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.TreeMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException

/**
 * Built-in OpenVPN 2.x client (TLS mode, `dev tun`): UDP or TCP transport (TCP optionally through an HTTP proxy),
 * reliable control channel with optional tls-auth / tls-crypt, TLS via SSLEngine, key-method 2, PUSH_REQUEST,
 * data channel AES-CBC+HMAC / AES-GCM / ChaCha20-Poly1305 (P_DATA_V1 and V2 with peer-id), pings,
 * compression framing (no compression is ever sent) and key renegotiation.
 */
class OpenVpnClient(
    private val profile: OvpnProfile,
    private val cfg: VpnConfig,
    private val log: VpnLogger,
    private val protector: SocketProtector = SocketProtector.NONE,
    private val platform: String = "android",
) : IpTunnel {
    @Volatile override var packetSink: ((ByteArray, Int, Int) -> Unit)? = null
    @Volatile override var onClosed: ((String, Boolean) -> Unit)? = null
    @Volatile override var socketProtected = true; private set
    override val rxBytes = AtomicLong()
    override val txBytes = AtomicLong()
    private val closed = AtomicBoolean(false)
    override val isClosed get() = closed.get()
    @Volatile private var session: Session? = null
    /** v1.5.1: VPN Gate profiles have "#auth-user-pass" commented out, yet many servers reject an empty login and accept
     *  vpn / vpn – so the login is always sent when there is one; on AUTH_FAILED the other choice is tried once. */
    @Volatile var sendCredentials: Boolean = profile.authUserPass || cfg.username.isNotEmpty()

    override fun connect(): NegotiatedInfo {
        var last: Exception? = null
        for (r in profile.remotes) {
            // v1.5.1: VPN Gate (SoftEther) answers AUTH_FAILED now and then (busy, or an earlier session still held).
            // Retry the same server on a fresh socket: once with the other login choice, then after growing pauses.
            val waits = longArrayOf(1500, 4000, 8000, 12000)
            var attempt = 1
            while (attempt <= waits.size + 1) {
                if (closed.get()) throw IOException("Cancelled")
                val s = Session(r)
                session = s
                try { return s.run() } catch (e: Exception) {
                    last = e
                    s.close(e.message ?: "failed", true, quiet = true)
                    val authFail = (e.message ?: "").startsWith("OpenVPN authentication failed")
                    if (authFail && attempt <= waits.size && !closed.get()) {
                        if (attempt <= 2 && !profile.authUserPass) sendCredentials = !sendCredentials
                        val wait = waits[attempt - 1]
                        log.w("OpenVPN: the server rejected the login – retrying in ${"%.1f".format(java.util.Locale.US, wait / 1000.0)} s" +
                            if (profile.authUserPass) "" else if (sendCredentials) " (with username / password)" else " (without username / password)")
                        try { Thread.sleep(wait) } catch (_: InterruptedException) { throw IOException("Cancelled") }
                        attempt++
                        continue
                    }
                    if (profile.remotes.size > 1) log.w("OpenVPN: $r failed: ${e.message}")
                    break
                }
            }
        }
        closed.set(true)
        var msg = last?.message ?: "OpenVPN connection failed"
        if (msg.startsWith("OpenVPN authentication failed") && !profile.authUserPass)
            msg = "OpenVPN: the server kept rejecting the login (AUTH_FAILED) – it may be full or still holding an earlier session; try again in a minute or pick another server"
        throw IOException(msg, last)
    }

    override fun disconnect() {
        if (closed.getAndSet(true)) { session?.close("Disconnected by user", false); return }
        session?.close("Disconnected by user", false)
    }

    override fun sendIpPacket(buf: ByteArray, off: Int, len: Int) { session?.sendData(buf, off, len) }

    companion object {
        const val P_HARD_RESET_SERVER_V1 = 2; const val P_SOFT_RESET = 3; const val P_CONTROL = 4; const val P_ACK = 5
        const val P_DATA_V1 = 6; const val P_HARD_RESET_CLIENT_V2 = 7; const val P_HARD_RESET_SERVER_V2 = 8; const val P_DATA_V2 = 9
        /** OCC magic + OCC_EXIT (6): OpenVPN explicit-exit-notify. */
        private val OCC_EXIT = byteArrayOf(0x28, 0x7f, 0x34, 0x6b, 0xd4.toByte(), 0xef.toByte(), 0x7a, 0x81.toByte(), 0x2d, 0x56, 0xb8.toByte(), 0xd3.toByte(), 0xaf.toByte(), 0xc5.toByte(), 0x45, 0x9c.toByte(), 6)
        private val PING = byteArrayOf(0x2a, 0x18, 0x7b, 0xf3.toByte(), 0x64, 0x1e, 0xb4.toByte(), 0xcb.toByte(), 0x07, 0xed.toByte(), 0x2d, 0x0a, 0x98.toByte(), 0x1f, 0xc7.toByte(), 0x48)
        private val rnd = SecureRandom()

        fun ciphersAvailable(): List<String> = OvpnProfile.SUPPORTED_CIPHERS.filter { c ->
            if (c != "CHACHA20-POLY1305") true else runCatching { Cipher.getInstance("ChaCha20-Poly1305") }.isSuccess
        }

        /**
         * Liveness check without downloading a profile: sends P_CONTROL_HARD_RESET_CLIENT_V2 and waits for the server's
         * reset reply. Returns the round-trip time in ms; throws when nothing answers. [profile] adds tls-auth/tls-crypt.
         */
        fun probe(host: String, port: Int, tcp: Boolean, timeoutMs: Int = 5000, profile: OvpnProfile? = null,
                  protector: SocketProtector = SocketProtector.NONE): Int {
            val wrap = profile?.let { TlsWrapper.of(it) }
            val sid = ByteArray(8).also { rnd.nextBytes(it) }
            val plain = byteArrayOf((P_HARD_RESET_CLIENT_V2 shl 3).toByte()) + sid + byteArrayOf(0, 0, 0, 0, 0)
            val pkt = wrap?.wrap(plain) ?: plain
            val addr = HostResolver.resolve(host, "ovpn").let { a -> a.firstOrNull { it is Inet4Address } ?: a.first() }
            val t0 = System.nanoTime()
            fun check(r: ByteArray): Int {
                val p = wrap?.unwrap(r) ?: r
                val op = (p[0].toInt() and 0xFF) ushr 3
                if (op != P_HARD_RESET_SERVER_V2 && op != P_HARD_RESET_SERVER_V1) throw IOException("Unexpected reply (opcode $op)")
                return ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
            }
            if (tcp) {
                Socket().use { s ->
                    s.soTimeout = timeoutMs; protector.protect(s)
                    s.connect(InetSocketAddress(addr, port), timeoutMs)
                    s.getOutputStream().write(byteArrayOf((pkt.size ushr 8).toByte(), pkt.size.toByte()) + pkt)
                    val inp = DataInputStream(s.getInputStream())
                    val n = inp.readUnsignedShort()
                    val r = ByteArray(n); inp.readFully(r)
                    return check(r)
                }
            }
            DatagramSocket().use { s ->
                protector.protect(s)
                s.soTimeout = timeoutMs / 2
                val buf = ByteArray(2048)
                repeat(2) {
                    s.send(DatagramPacket(pkt, pkt.size, addr, port))
                    try {
                        val dp = DatagramPacket(buf, buf.size); s.receive(dp)
                        return check(buf.copyOf(dp.length))
                    } catch (_: java.net.SocketTimeoutException) {}
                }
            }
            throw IOException("No answer")
        }

        /** TLS 1.0 PRF (P_MD5 xor P_SHA1) used by OpenVPN's key-method 2 key expansion. */
        fun prf(secret: ByteArray, label: String, seed: ByteArray, len: Int): ByteArray {
            val half = (secret.size + 1) / 2
            val s1 = secret.copyOfRange(0, half); val s2 = secret.copyOfRange(secret.size - half, secret.size)
            val ls = label.toByteArray(Charsets.US_ASCII) + seed
            val a = pHash("HmacMD5", s1, ls, len); val b = pHash("HmacSHA1", s2, ls, len)
            return ByteArray(len) { (a[it].toInt() xor b[it].toInt()).toByte() }
        }

        private fun pHash(alg: String, secret: ByteArray, seed: ByteArray, len: Int): ByteArray {
            val mac = Mac.getInstance(alg); mac.init(SecretKeySpec(secret, alg))
            val out = ByteArrayOutputStream()
            var a = seed
            while (out.size() < len) {
                a = mac.doFinal(a)
                mac.update(a); mac.update(seed); out.write(mac.doFinal())
            }
            return out.toByteArray().copyOf(len)
        }

        internal fun hmacAlg(auth: String) = when (auth.uppercase()) {
            "MD5" -> "HmacMD5"; "SHA256" -> "HmacSHA256"; "SHA384" -> "HmacSHA384"; "SHA512" -> "HmacSHA512"; else -> "HmacSHA1"
        }
        internal fun hmacLen(auth: String) = when (auth.uppercase()) {
            "MD5" -> 16; "SHA256" -> 32; "SHA384" -> 48; "SHA512" -> 64; else -> 20
        }
    }

    // =============================================================== control-channel wrapping (tls-auth / tls-crypt)

    internal class TlsWrapper private constructor(
        private val crypt: Boolean, private val alg: String, private val hlen: Int,
        private val outHmac: ByteArray, private val inHmac: ByteArray, private val outKey: ByteArray?, private val inKey: ByteArray?,
    ) {
        private var pid = 0
        private fun mac(key: ByteArray, vararg parts: ByteArray): ByteArray {
            val m = Mac.getInstance(alg); m.init(SecretKeySpec(key, alg)); parts.forEach { m.update(it) }; return m.doFinal()
        }
        private fun ctr(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/CTR/NoPadding"); c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv.copyOf(16)))
            return c.doFinal(data)
        }

        @Synchronized fun wrap(p: ByteArray): ByteArray {
            val hdr = p.copyOfRange(0, 9); val rest = p.copyOfRange(9, p.size)
            pid++
            val t = (System.currentTimeMillis() / 1000).toInt()
            val pt = byteArrayOf((pid ushr 24).toByte(), (pid ushr 16).toByte(), (pid ushr 8).toByte(), pid.toByte(),
                (t ushr 24).toByte(), (t ushr 16).toByte(), (t ushr 8).toByte(), t.toByte())
            return if (!crypt) {
                val h = mac(outHmac, pt, hdr, rest)
                hdr + h + pt + rest
            } else {
                val tag = mac(outHmac, hdr, pt, rest)
                hdr + pt + tag + ctr(outKey!!, tag, rest)
            }
        }

        fun unwrap(p: ByteArray): ByteArray? {
            try {
                if (p.size < 9 + 8 + hlen) return null
                val hdr = p.copyOfRange(0, 9)
                return if (!crypt) {
                    val h = p.copyOfRange(9, 9 + hlen); val pt = p.copyOfRange(9 + hlen, 17 + hlen); val rest = p.copyOfRange(17 + hlen, p.size)
                    if (!MessageDigest.isEqual(h, mac(inHmac, pt, hdr, rest))) null else hdr + rest
                } else {
                    val pt = p.copyOfRange(9, 17); val tag = p.copyOfRange(17, 49); val ct = p.copyOfRange(49, p.size)
                    val rest = ctr(inKey!!, tag, ct)
                    if (!MessageDigest.isEqual(tag, mac(inHmac, hdr, pt, rest))) null else hdr + rest
                }
            } catch (_: Exception) { return null }
        }

        companion object {
            fun of(pr: OvpnProfile): TlsWrapper? {
                pr.tlsCrypt?.let { k ->
                    // client = KEY_DIRECTION_INVERSE: send with key[1], receive with key[0]
                    return TlsWrapper(true, "HmacSHA256", 32, k.copyOfRange(192, 224), k.copyOfRange(64, 96), k.copyOfRange(128, 160), k.copyOfRange(0, 32))
                }
                val k = pr.tlsAuth ?: return null
                val alg = hmacAlg(pr.auth); val hl = hmacLen(pr.auth)
                val (o, i) = when (pr.keyDirection) { 1 -> 192 to 64; 0 -> 64 to 192; else -> 64 to 64 }
                return TlsWrapper(false, alg, hl, k.copyOfRange(o, o + hl), k.copyOfRange(i, i + hl), null, null)
            }
        }
    }

    // =============================================================== TLS over the control channel

    private class TlsPump(val engine: SSLEngine) {
        private var netIn: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize * 2)
        private var appIn: ByteBuffer = ByteBuffer.allocate(engine.session.applicationBufferSize + 64)
        private val pendingApp = ArrayDeque<ByteBuffer>()
        val netOut = ByteArrayOutputStream()
        val plain = ByteArrayOutputStream()
        var handshakeDone = false

        fun start() { engine.beginHandshake(); pump() }
        fun feed(b: ByteArray) {
            if (netIn.remaining() < b.size) {
                val n = ByteBuffer.allocate(netIn.position() + b.size + engine.session.packetBufferSize)
                netIn.flip(); n.put(netIn); netIn = n
            }
            netIn.put(b); pump()
        }
        fun write(b: ByteArray) { pendingApp.addLast(ByteBuffer.wrap(b)); pump() }

        private fun pump() {
            var guard = 0
            while (guard++ < 1000) {
                val hs = engine.handshakeStatus
                val progress = when {
                    hs == SSLEngineResult.HandshakeStatus.NEED_TASK -> { while (true) { val t = engine.delegatedTask ?: break; t.run() }; true }
                    hs == SSLEngineResult.HandshakeStatus.NEED_WRAP -> { wrap(ByteBuffer.allocate(0)); true }
                    hs == SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> unwrap()
                    hs == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING || hs == SSLEngineResult.HandshakeStatus.FINISHED -> {
                        var p = false
                        if (pendingApp.isNotEmpty()) {
                            val b = pendingApp.first(); wrap(b); if (!b.hasRemaining()) pendingApp.removeFirst(); p = true
                        }
                        if (netIn.position() > 0 && unwrap()) p = true
                        p
                    }
                    else -> unwrap() // NEED_UNWRAP_AGAIN (Java 9+)
                }
                if (!progress) break
            }
        }

        private fun wrap(src: ByteBuffer) {
            val out = ByteBuffer.allocate(engine.session.packetBufferSize + 256)
            val r = engine.wrap(src, out)
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) handshakeDone = true
            out.flip(); netOut.write(out.array(), 0, out.limit())
            if (r.status == SSLEngineResult.Status.CLOSED) throw SSLException("TLS session closed")
        }

        private fun unwrap(): Boolean {
            if (netIn.position() == 0) return false
            netIn.flip()
            val r = try { engine.unwrap(netIn, appIn) } finally { netIn.compact() }
            when (r.status) {
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> return false
                SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                    val n = ByteBuffer.allocate(appIn.capacity() * 2); appIn.flip(); n.put(appIn); appIn = n; return true
                }
                SSLEngineResult.Status.CLOSED -> throw SSLException("TLS closed by the server")
                else -> {}
            }
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) handshakeDone = true
            if (appIn.position() > 0) { appIn.flip(); plain.write(appIn.array(), 0, appIn.limit()); appIn.clear() }
            return r.bytesConsumed() > 0 || r.bytesProduced() > 0
        }
    }

    // =============================================================== data channel keys

    private class DataKey(val keyId: Int, val cipherName: String, auth: String, kb: ByteArray, @Volatile var peerId: Int) {
        val aead = cipherName.endsWith("GCM") || cipherName == "CHACHA20-POLY1305"
        private val chacha = cipherName == "CHACHA20-POLY1305"
        private val keyLen = when { chacha -> 32; cipherName.startsWith("AES-128") -> 16; cipherName.startsWith("AES-192") -> 24; else -> 32 }
        private val hAlg = hmacAlg(auth); private val hLen = hmacLen(auth)
        private val encKey = SecretKeySpec(kb.copyOfRange(0, keyLen), if (chacha) "ChaCha20" else "AES")
        private val decKey = SecretKeySpec(kb.copyOfRange(128, 128 + keyLen), if (chacha) "ChaCha20" else "AES")
        private val encIv = kb.copyOfRange(64, 72); private val decIv = kb.copyOfRange(192, 200)
        private val encMac: Mac? = if (aead) null else Mac.getInstance(hAlg).also { it.init(SecretKeySpec(kb.copyOfRange(64, 64 + hLen), hAlg)) }
        private val decMac: Mac? = if (aead) null else Mac.getInstance(hAlg).also { it.init(SecretKeySpec(kb.copyOfRange(192, 192 + hLen), hAlg)) }
        private val trans = if (chacha) "ChaCha20-Poly1305" else if (aead) "AES/GCM/NoPadding" else "AES/CBC/PKCS5Padding"
        private val enc: Cipher = Cipher.getInstance(trans)
        private val dec: Cipher = Cipher.getInstance(trans)
        private var pid = 0L
        val createdAt = System.currentTimeMillis()

        private fun header(): ByteArray = if (peerId >= 0) byteArrayOf(((P_DATA_V2 shl 3) or keyId).toByte(), (peerId ushr 16).toByte(), (peerId ushr 8).toByte(), peerId.toByte())
            else byteArrayOf(((P_DATA_V1 shl 3) or keyId).toByte())

        @Synchronized fun encrypt(data: ByteArray, off: Int, len: Int): ByteArray {
            val p = ++pid
            val pidB = byteArrayOf((p ushr 24).toByte(), (p ushr 16).toByte(), (p ushr 8).toByte(), p.toByte())
            val hdr = header()
            if (aead) {
                val nonce = pidB + encIv
                if (chacha) enc.init(Cipher.ENCRYPT_MODE, encKey, IvParameterSpec(nonce)) else enc.init(Cipher.ENCRYPT_MODE, encKey, GCMParameterSpec(128, nonce))
                if (peerId >= 0) enc.updateAAD(hdr)
                enc.updateAAD(pidB)
                val ctTag = enc.doFinal(data, off, len)
                val ctLen = ctTag.size - 16
                val out = ByteArray(hdr.size + 4 + ctTag.size)
                System.arraycopy(hdr, 0, out, 0, hdr.size); System.arraycopy(pidB, 0, out, hdr.size, 4)
                System.arraycopy(ctTag, ctLen, out, hdr.size + 4, 16)
                System.arraycopy(ctTag, 0, out, hdr.size + 20, ctLen)
                return out
            }
            val iv = ByteArray(16).also { rnd.nextBytes(it) }
            enc.init(Cipher.ENCRYPT_MODE, encKey, IvParameterSpec(iv))
            val pt = ByteArray(4 + len); System.arraycopy(pidB, 0, pt, 0, 4); System.arraycopy(data, off, pt, 4, len)
            val ct = enc.doFinal(pt)
            encMac!!.update(iv); encMac.update(ct)
            val h = encMac.doFinal()
            return hdr + h + iv + ct
        }

        /** Returns the plaintext payload (without packet-id) or null when authentication fails. */
        @Synchronized fun decrypt(p: ByteArray, len: Int): ByteArray? = try {
            val op = (p[0].toInt() and 0xFF) ushr 3
            val h = if (op == P_DATA_V2) 4 else 1
            if (aead) {
                if (len < h + 20) null else {
                    val nonce = p.copyOfRange(h, h + 4) + decIv
                    if (chacha) dec.init(Cipher.DECRYPT_MODE, decKey, IvParameterSpec(nonce)) else dec.init(Cipher.DECRYPT_MODE, decKey, GCMParameterSpec(128, nonce))
                    if (op == P_DATA_V2) dec.updateAAD(p, 0, 4)
                    dec.updateAAD(p, h, 4)
                    val ctLen = len - h - 20
                    val buf = ByteArray(ctLen + 16)
                    System.arraycopy(p, h + 20, buf, 0, ctLen); System.arraycopy(p, h + 4, buf, ctLen, 16)
                    dec.doFinal(buf)
                }
            } else {
                if (len < h + hLen + 16 + 16) null else {
                    decMac!!.update(p, h + hLen, len - h - hLen)
                    val mac = decMac.doFinal()
                    var diff = 0
                    for (i in 0 until hLen) diff = diff or (mac[i].toInt() xor p[h + i].toInt())
                    if (diff != 0) null else {
                        dec.init(Cipher.DECRYPT_MODE, decKey, IvParameterSpec(p, h + hLen, 16))
                        val pt = dec.doFinal(p, h + hLen + 16, len - h - hLen - 16)
                        if (pt.size < 4) null else pt.copyOfRange(4, pt.size)
                    }
                }
            }
        } catch (_: Exception) { null }
    }

    // =============================================================== one connection attempt to one remote

    private inner class Session(val remote: OvpnRemote) {
        private val exec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "ovpn-ctl").apply { isDaemon = true } }
        private val done = AtomicBoolean(false)
        private val ready = CountDownLatch(1)
        @Volatile private var established = false
        @Volatile private var failure: String? = null
        private var udp: DatagramSocket? = null
        private var tcp: Socket? = null
        private var tcpOut: OutputStream? = null
        private val writeLock = Any()
        private var serverAddr: InetAddress? = null
        private val wrapper = TlsWrapper.of(profile)
        private val localSid = ByteArray(8).also { rnd.nextBytes(it) }
        private var remoteSid: ByteArray? = null
        private val keys = HashMap<Int, KeyState>()
        private var nextKeyId = 1
        @Volatile private var current: DataKey? = null
        @Volatile private var previous: DataKey? = null
        private var cipher = (profile.dataCiphers.firstOrNull { it in ciphersAvailable() } ?: profile.cipher)
        @Volatile private var compression: String? = profile.compression
        private var peerId = -1
        private var pingSec = 10; private var pingRestartSec = 60
        @Volatile private var lastRx = System.currentTimeMillis()
        @Volatile private var lastTx = System.currentTimeMillis()
        private var pushParts = ArrayList<String>()
        private var pushTries = 0
        private var info: NegotiatedInfo? = null
        private var tlsDesc = ""
        private var renegAt = 0L
        private var warnedComp = false
        private var keyHandshakeStart = 0L

        private inner class Out(val op: Int, val payload: ByteArray) { var sentAt = 0L; var tries = 0; var timeout = 2000L }

        private inner class KeyState(val id: Int) {
            var sendPid = 0
            val unacked = TreeMap<Int, Out>()
            var recvNext = 0
            val recvBuf = TreeMap<Int, Pair<Int, ByteArray>>()
            val toAck = ArrayList<Int>()
            var tls: TlsPump? = null
            var ourResetAcked = false
            var peerResetSeen = false
            var keySent = false
            var keyDone = false
            var keyBlock: ByteArray? = null
            val preMaster = ByteArray(48).also { rnd.nextBytes(it) }
            val cr1 = ByteArray(32).also { rnd.nextBytes(it) }
            val cr2 = ByteArray(32).also { rnd.nextBytes(it) }
            var plainPos = 0
            val started = System.currentTimeMillis()
        }

        fun run(): NegotiatedInfo {
            log.i("OpenVPN: connecting to $remote (cipher ${profile.dataCiphers.joinToString("/").ifEmpty { profile.cipher }}, auth ${profile.auth}${if (profile.tlsCrypt != null) ", tls-crypt" else if (profile.tlsAuth != null) ", tls-auth" else ""})")
            openTransport()
            Thread(::readLoop, "ovpn-rx").apply { isDaemon = true }.start()
            exec.execute { safe {
                val ks = KeyState(0); keys[0] = ks
                sendCtl(ks, P_HARD_RESET_CLIENT_V2, ByteArray(0))
                keyHandshakeStart = System.currentTimeMillis()
            } }
            exec.scheduleWithFixedDelay({ safe { timers() } }, 300, 300, TimeUnit.MILLISECONDS)
            exec.schedule({ if (!established && !done.get()) fail(if (remoteSid == null) "No answer from the OpenVPN server at $remote" else "OpenVPN negotiation timed out") },
                (if (remote.tcp) cfg.connectTimeoutMs + 25000 else 30000).toLong(), TimeUnit.MILLISECONDS)
            exec.schedule({ if (remoteSid == null && !done.get()) fail("No answer from the OpenVPN server at $remote") }, 12, TimeUnit.SECONDS)
            ready.await()
            if (!established) throw IOException(failure ?: "Cancelled")
            return info!!
        }

        // ------------------------------------------------------------ transport

        private fun openTransport() {
            val timeout = cfg.connectTimeoutMs
            if (remote.tcp) {
                val s = Socket(); tcp = s
                s.tcpNoDelay = true; s.soTimeout = timeout; s.keepAlive = true
                socketProtected = try { protector.protect(s) } catch (e: Exception) { false }
                if (cfg.proxyEnabled && cfg.proxyHost.isNotBlank()) {
                    val pa = resolve(cfg.proxyHost)
                    log.i("OpenVPN: connecting through HTTP proxy ${cfg.proxyHost}:${cfg.proxyPort}")
                    s.connect(InetSocketAddress(pa, cfg.proxyPort), timeout)
                    serverAddr = pa
                    httpConnect(s)
                } else {
                    val a = resolve(remote.host); serverAddr = a
                    s.connect(InetSocketAddress(a, remote.port), timeout)
                }
                s.soTimeout = 0
                tcpOut = s.getOutputStream()
                log.d("OpenVPN: TCP connected ${s.localSocketAddress} -> ${s.remoteSocketAddress}")
            } else {
                if (cfg.proxyEnabled && cfg.proxyHost.isNotBlank()) log.w("OpenVPN over UDP cannot use the HTTP proxy – connecting directly")
                val a = resolve(remote.host); serverAddr = a
                // a fresh local port per attempt: SoftEther binds a UDP session to address:port and ignores the exit notice
                val s = DatagramSocket(); udp = s
                socketProtected = try { protector.protect(s) } catch (e: Exception) { false }
                s.connect(a, remote.port)
                s.receiveBufferSize = 1 shl 20; s.sendBufferSize = 1 shl 20
                log.d("OpenVPN: UDP socket ${s.localSocketAddress} -> ${a.hostAddress}:${remote.port}")
            }
            if (!socketProtected) log.w("Could not protect the OpenVPN socket from VPN routing")
        }

        private fun resolve(h: String): InetAddress {
            val all = HostResolver.resolve(h, "ovpn")
            return all.firstOrNull { it is Inet4Address } ?: all.first()
        }

        private fun httpConnect(s: Socket) {
            val target = (if (remote.host.contains(':')) "[${remote.host}]" else remote.host) + ":${remote.port}"
            val sb = StringBuilder("CONNECT $target HTTP/1.1\r\nHost: $target\r\nUser-Agent: Tunnelix\r\n")
            if (cfg.proxyUser.isNotEmpty()) sb.append("Proxy-Authorization: Basic ").append(base64("${cfg.proxyUser}:${cfg.proxyPass}".toByteArray())).append("\r\n")
            sb.append("\r\n")
            s.getOutputStream().write(sb.toString().toByteArray(Charsets.ISO_8859_1))
            val ins = s.getInputStream(); val head = StringBuilder(); var st = 0
            while (st < 4 && head.length < 16384) {
                val c = ins.read(); if (c < 0) throw IOException("Proxy closed the connection")
                head.append(c.toChar())
                st = when { c == 13 && (st == 0 || st == 2) -> st + 1; c == 10 && (st == 1 || st == 3) -> st + 1; else -> 0 }
            }
            val status = head.lineSequence().first()
            if (!Regex("^HTTP/\\d(\\.\\d)? 200").containsMatchIn(status)) throw IOException("Proxy refused CONNECT: $status")
        }

        private fun sendRaw(p: ByteArray) {
            try {
                if (udp != null) udp!!.send(DatagramPacket(p, p.size))
                else synchronized(writeLock) {
                    val o = tcpOut ?: return
                    val f = ByteArray(p.size + 2); f[0] = (p.size ushr 8).toByte(); f[1] = p.size.toByte()
                    System.arraycopy(p, 0, f, 2, p.size); o.write(f); o.flush()
                }
                lastTx = System.currentTimeMillis()
            } catch (e: IOException) {
                if (!done.get()) exec.execute { fail("Send failed: ${e.message}") }
            }
        }

        private fun readLoop() {
            try {
                if (udp != null) {
                    val buf = ByteArray(65536)
                    val dp = DatagramPacket(buf, buf.size)
                    while (!done.get()) {
                        dp.setData(buf); udp!!.receive(dp)
                        onPacket(buf, dp.length)
                    }
                } else {
                    val inp = DataInputStream(BufferedInputStream(tcp!!.getInputStream(), 65536))
                    val buf = ByteArray(65536)
                    while (!done.get()) {
                        val n = inp.readUnsignedShort()
                        inp.readFully(buf, 0, n)
                        onPacket(buf, n)
                    }
                }
            } catch (e: Exception) {
                if (!done.get()) exec.execute { fail("Connection lost: ${e.message ?: e.javaClass.simpleName}") }
            }
        }

        private fun onPacket(buf: ByteArray, n: Int) {
            if (n < 1) return
            val op = (buf[0].toInt() and 0xFF) ushr 3
            lastRx = System.currentTimeMillis()
            if (op == P_DATA_V1 || op == P_DATA_V2) { onData(buf, n); return }
            val copy = buf.copyOf(n)
            exec.execute { safe { onControl(copy) } }
        }

        // ------------------------------------------------------------ data channel

        private fun onData(buf: ByteArray, n: Int) {
            val kid = buf[0].toInt() and 7
            val k = current?.takeIf { it.keyId == kid } ?: previous?.takeIf { it.keyId == kid } ?: return
            var pt = k.decrypt(buf, n) ?: return
            pt = uncompress(pt) ?: return
            if (pt.size == 16 && pt.contentEquals(PING)) return
            if (!established || pt.isEmpty()) return
            rxBytes.addAndGet(pt.size.toLong())
            try { packetSink?.invoke(pt, 0, pt.size) } catch (e: Exception) { log.w("Tunnel write error: ${e.message}") }
        }

        private fun uncompress(p: ByteArray): ByteArray? {
            val c = compression ?: return p
            if (p.isEmpty()) return p
            val b0 = p[0].toInt() and 0xFF
            when (c) {
                "lzo" -> return when (b0) { 0xFA -> p.copyOfRange(1, p.size); else -> compressedDrop(b0) }
                "stub-v2", "lz4-v2" -> return if (b0 == 0x50) { if (p.size > 1 && p[1].toInt() == 0) p.copyOfRange(2, p.size) else compressedDrop(b0) } else p
                else -> return when (b0) {
                    0xFB -> if (p.size == 1) ByteArray(0) else byteArrayOf(p[p.size - 1]) + p.copyOfRange(1, p.size - 1)
                    0xFA -> p.copyOfRange(1, p.size)
                    0x66, 0x69 -> compressedDrop(b0)
                    else -> p
                }
            }
        }

        private fun compressedDrop(b: Int): ByteArray? {
            if (!warnedComp) { warnedComp = true; log.w("OpenVPN: the server sent a compressed packet (0x%02x) – compression is not supported; set 'compress' off on the server".format(b)) }
            return null
        }

        private fun frame(b: ByteArray, off: Int, len: Int): Triple<ByteArray, Int, Int> {
            return when (compression) {
                null -> Triple(b, off, len)
                "lzo" -> Triple(byteArrayOf(0xFA.toByte()) + b.copyOfRange(off, off + len), 0, len + 1)
                "stub-v2", "lz4-v2" -> if (len > 0 && b[off].toInt() == 0x50) Triple(byteArrayOf(0x50, 0) + b.copyOfRange(off, off + len), 0, len + 2) else Triple(b, off, len)
                else -> {
                    if (len == 0) return Triple(byteArrayOf(0xFB.toByte()), 0, 1)
                    val o = ByteArray(len + 1); o[0] = 0xFB.toByte()
                    System.arraycopy(b, off + 1, o, 1, len - 1); o[len] = b[off]
                    Triple(o, 0, len + 1)
                }
            }
        }

        fun sendData(buf: ByteArray, off: Int, len: Int) {
            if (!established || done.get() || len <= 0) return
            val ver = (buf[off].toInt() ushr 4) and 0xF
            if ((ver == 4 && info?.localIPv4 == null) || (ver == 6 && info?.localIPv6 == null)) return
            val k = current ?: return
            Mss.clamp(buf, off, len, info!!.mtu)
            val (b, o, l) = frame(buf, off, len)
            sendRaw(k.encrypt(b, o, l))
            txBytes.addAndGet(len.toLong())
        }

        /** UDP has no "connection closed" – tell the server we're leaving (servers that support it free the session). */
        private fun sendExitNotify() {
            try {
                val k = current ?: return
                if (udp == null) return
                val (b, o, l) = frame(OCC_EXIT, 0, OCC_EXIT.size)
                repeat(2) { sendRaw(k.encrypt(b, o, l)) }
            } catch (_: Exception) {}
        }

        private fun sendPing() {
            val k = current ?: return
            val (b, o, l) = frame(PING, 0, PING.size)
            sendRaw(k.encrypt(b, o, l))
        }

        // ------------------------------------------------------------ control channel

        private fun u32(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)
        private fun be32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

        private fun buildCtl(ks: KeyState, op: Int, pid: Int?, payload: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write((op shl 3) or ks.id)
            out.write(localSid)
            val acks = ArrayList<Int>()
            while (ks.toAck.isNotEmpty() && acks.size < 8) acks += ks.toAck.removeAt(0)
            out.write(acks.size)
            for (a in acks) out.write(be32(a))
            if (acks.isNotEmpty()) out.write(remoteSid ?: ByteArray(8))
            if (pid != null) out.write(be32(pid))
            out.write(payload)
            val p = out.toByteArray()
            return wrapper?.wrap(p) ?: p
        }

        private fun sendCtl(ks: KeyState, op: Int, payload: ByteArray) {
            val pid = ks.sendPid++
            val o = Out(op, payload)
            ks.unacked[pid] = o
            o.sentAt = System.currentTimeMillis(); o.tries = 1
            sendRaw(buildCtl(ks, op, pid, payload))
        }

        private fun flushAcks(ks: KeyState) {
            while (ks.toAck.isNotEmpty()) sendRaw(buildCtl(ks, P_ACK, null, ByteArray(0)))
        }

        private fun sendTls(ks: KeyState) {
            val t = ks.tls ?: return
            if (t.netOut.size() == 0) return
            val data = t.netOut.toByteArray(); t.netOut.reset()
            var o = 0
            val max = if (remote.tcp) 1300 else 1100
            while (o < data.size) {
                val n = minOf(max, data.size - o)
                sendCtl(ks, P_CONTROL, data.copyOfRange(o, o + n)); o += n
            }
        }

        private fun onControl(raw: ByteArray) {
            if (done.get()) return
            val p = (if (wrapper != null) wrapper.unwrap(raw) else raw) ?: return
            if (p.size < 10) return
            val op = (p[0].toInt() and 0xFF) ushr 3
            val kid = p[0].toInt() and 7
            val sid = p.copyOfRange(1, 9)
            if (remoteSid == null) {
                if (op != P_HARD_RESET_SERVER_V2 && op != P_HARD_RESET_SERVER_V1) return
                remoteSid = sid
                log.i("OpenVPN: server answered (${System.currentTimeMillis() - keyHandshakeStart} ms); starting TLS")
            } else if (!sid.contentEquals(remoteSid!!)) return
            var o = 9
            val n = p[o++].toInt() and 0xFF
            if (p.size < o + n * 4) return
            val acks = IntArray(n) { u32(p, o + it * 4) }; o += n * 4
            if (n > 0) o += 8
            var ks = keys[kid]
            if (ks == null && op == P_SOFT_RESET) {
                log.i("OpenVPN: server started key renegotiation (key $kid)")
                ks = KeyState(kid); keys[kid] = ks
                sendCtl(ks, P_SOFT_RESET, ByteArray(0))
            }
            if (ks == null) return
            for (a in acks) {
                ks.unacked.remove(a)
                if (a == 0) { ks.ourResetAcked = true }
            }
            if (op == P_ACK) { maybeStartTls(ks); return }
            if (p.size < o + 4) return
            val mpid = u32(p, o); o += 4
            val payload = p.copyOfRange(o, p.size)
            ks.toAck += mpid
            if (mpid >= ks.recvNext && !ks.recvBuf.containsKey(mpid)) ks.recvBuf[mpid] = op to payload
            while (true) {
                val e = ks.recvBuf.remove(ks.recvNext) ?: break
                ks.recvNext++
                handleOrdered(ks, e.first, e.second)
                if (done.get()) return
            }
            maybeStartTls(ks)
            flushAcks(ks)
        }

        private fun handleOrdered(ks: KeyState, op: Int, payload: ByteArray) {
            when (op) {
                P_HARD_RESET_SERVER_V2, P_HARD_RESET_SERVER_V1, P_SOFT_RESET -> ks.peerResetSeen = true
                P_CONTROL -> {
                    val t = ks.tls ?: return
                    t.feed(payload)
                    afterTls(ks)
                }
            }
        }

        private fun maybeStartTls(ks: KeyState) {
            if (ks.tls != null || !ks.ourResetAcked || !ks.peerResetSeen) return
            val ctx = Pem.sslContext(profile.ca, profile.cert, profile.key, cfg.verifyCert, if (ks.id == 0) log else null)
            val sni = if (remote.tcp && cfg.sniEnabled) cfg.sniList.firstOrNull { it.isNotBlank() } else null
            val e = if (sni != null) ctx.createSSLEngine(sni, remote.port) else ctx.createSSLEngine()
            e.useClientMode = true
            val supported = e.supportedProtocols.toSet()
            var wanted = cfg.sslVersion.javaNames.filter { it in supported }
            if (profile.tlsVersionMin == "1.2") wanted = wanted.filter { it != "TLSv1" && it != "TLSv1.1" }
            if (wanted.isNotEmpty()) e.enabledProtocols = wanted.toTypedArray()
            if (sni != null && !isIpLiteral(sni)) { val prm = e.sslParameters; prm.serverNames = listOf(SNIHostName(sni)); e.sslParameters = prm }
            val t = TlsPump(e)
            ks.tls = t
            t.start()
            sendTls(ks)
        }

        private fun afterTls(ks: KeyState) {
            val t = ks.tls ?: return
            sendTls(ks)
            if (t.handshakeDone && !ks.keySent) {
                ks.keySent = true
                if (ks.id == 0) {
                    tlsDesc = "${t.engine.session.protocol} ${t.engine.session.cipherSuite}"
                    log.i("OpenVPN: TLS established ($tlsDesc)")
                }
                t.write(keyMethod2(ks))
                sendTls(ks)
            }
            val buf = t.plain.toByteArray()
            var pos = ks.plainPos
            if (!ks.keyDone) {
                // server key-method-2: 4 zero bytes, method 2, random1[32], random2[32], options string
                if (buf.size - pos < 71) return
                if (buf[pos + 4].toInt() != 2) { fail("OpenVPN: unexpected key method ${buf[pos + 4]}"); return }
                val olen = ((buf[pos + 69].toInt() and 0xFF) shl 8) or (buf[pos + 70].toInt() and 0xFF)
                if (buf.size - pos < 71 + olen) return
                val sr1 = buf.copyOfRange(pos + 5, pos + 37); val sr2 = buf.copyOfRange(pos + 37, pos + 69)
                val opts = String(buf, pos + 71, maxOf(0, olen - 1), Charsets.UTF_8)
                pos += 71 + olen
                // tolerate optional empty user/pass strings
                ks.plainPos = pos
                val master = prf(ks.preMaster, "OpenVPN master secret", ks.cr1 + sr1, 48)
                ks.keyBlock = prf(master, "OpenVPN key expansion", ks.cr2 + sr2 + localSid + remoteSid!!, 256)
                ks.keyDone = true
                if (ks.id == 0) {
                    log.d("OpenVPN: server options: $opts")
                    sendPushRequest()
                } else activateKey(ks)
            }
            // control messages (NUL-terminated text)
            while (true) {
                var end = -1
                for (i in pos until buf.size) if (buf[i].toInt() == 0) { end = i; break }
                if (end < 0) break
                val msg = String(buf, pos, end - pos, Charsets.UTF_8)
                pos = end + 1
                ks.plainPos = pos
                if (msg.isNotEmpty()) onMessage(msg)
                if (done.get()) return
            }
            if (pos > 65536) { // compact
                val rest = buf.copyOfRange(pos, buf.size); t.plain.reset(); t.plain.write(rest); ks.plainPos = 0
            }
        }

        private fun keyMethod2(ks: KeyState): ByteArray {
            val o = ByteArrayOutputStream()
            fun str(s: String?) {
                if (s == null) { o.write(0); o.write(0); return }
                val b = s.toByteArray(Charsets.UTF_8)
                o.write((b.size + 1) ushr 8); o.write(b.size + 1); o.write(b); o.write(0)
            }
            o.write(ByteArray(4)); o.write(2)
            o.write(ks.preMaster); o.write(ks.cr1); o.write(ks.cr2)
            val keysize = when { cipher.startsWith("AES-128") -> 128; cipher.startsWith("AES-192") -> 192; else -> 256 }
            str("V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto ${if (remote.tcp) "TCPv4_CLIENT" else "UDPv4"},${if (cipher.endsWith("CBC")) "cipher $cipher,auth ${profile.auth},keysize $keysize," else ""}key-method 2,tls-client")
            if (sendCredentials) {
                str(profile.inlineUser ?: cfg.username); str(profile.inlinePass ?: cfg.password)
            } else { str(null); str(null) }
            val ciphers = (profile.dataCiphers + ciphersAvailable()).distinct().filter { it in ciphersAvailable() }
            str("IV_VER=2.6.12\nIV_PLAT=$platform\nIV_PROTO=2\nIV_NCP=2\nIV_CIPHERS=${ciphers.joinToString(":")}\nIV_MTU=1600\nIV_TCPNL=1\n" +
                (if (profile.compression != null) "IV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n" else "") + "IV_GUI_VER=Tunnelix\n")
            return o.toByteArray()
        }

        private fun sendPushRequest() {
            if (established || done.get()) return
            val ks = keys[0] ?: return
            if (pushTries++ > 20) { fail("OpenVPN: the server did not send its configuration (PUSH_REPLY)"); return }
            ks.tls?.write("PUSH_REQUEST".toByteArray() + byteArrayOf(0))
            sendTls(ks)
            exec.schedule({ safe { if (!established && pushParts.isEmpty()) sendPushRequest() } }, 2, TimeUnit.SECONDS)
        }

        private fun onMessage(msg: String) {
            when {
                msg.startsWith("PUSH_REPLY") -> {
                    val body = msg.removePrefix("PUSH_REPLY").trimStart(',')
                    val parts = body.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    pushParts.addAll(parts)
                    val cont = parts.firstOrNull { it.startsWith("push-continuation") }?.substringAfter(' ')?.trim()
                    if (cont == "2") return
                    if (!established) applyPush()
                }
                msg.startsWith("AUTH_FAILED") -> {
                    val r = msg.removePrefix("AUTH_FAILED").trimStart(',', ' ')
                    log.w("OpenVPN: the server answered AUTH_FAILED" + (if (r.isNotEmpty()) ": $r" else ""))
                    close("OpenVPN authentication failed" + (if (r.isNotEmpty()) ": $r" else " (check the username/password)"), true, quiet = true)
                }
                msg.startsWith("RESTART") -> fail("The OpenVPN server asked to reconnect (${msg.removePrefix("RESTART").trimStart(',')})")
                msg.startsWith("HALT") -> fail("The OpenVPN server shut the session down (${msg.removePrefix("HALT").trimStart(',')})")
                msg.startsWith("AUTH_PENDING") || msg.startsWith("INFO") -> log.i("OpenVPN: $msg")
                else -> log.d("OpenVPN: control message '$msg'")
            }
        }

        private fun applyPush() {
            var ip4: String? = null; var mask: String? = null; var peer: String? = null; var topology = "net30"
            var ip6: String? = null; var gw: String? = null
            val dns = ArrayList<String>()
            var tunMtu = profile.tunMtu ?: 1500
            for (o in pushParts) {
                val a = o.split(Regex("\\s+"))
                when (a[0]) {
                    "ifconfig" -> { ip4 = a.getOrNull(1); peer = a.getOrNull(2) }
                    "ifconfig-ipv6" -> ip6 = a.getOrNull(1)
                    "topology" -> topology = a.getOrNull(1) ?: topology
                    "route-gateway" -> gw = a.getOrNull(1)
                    "dhcp-option" -> if ((a.getOrNull(1) == "DNS" || a.getOrNull(1) == "DNS6") && a.size > 2) dns += a[2]
                    "peer-id" -> peerId = a.getOrNull(1)?.toIntOrNull() ?: -1
                    "cipher" -> a.getOrNull(1)?.uppercase()?.let { if (it in ciphersAvailable()) cipher = it else log.w("OpenVPN: server pushed unsupported cipher $it") }
                    "ping" -> pingSec = a.getOrNull(1)?.toIntOrNull()?.coerceIn(1, 120) ?: pingSec
                    "ping-restart" -> pingRestartSec = a.getOrNull(1)?.toIntOrNull()?.coerceIn(10, 600) ?: pingRestartSec
                    "tun-mtu" -> tunMtu = a.getOrNull(1)?.toIntOrNull() ?: tunMtu
                    "comp-lzo" -> compression = "lzo"
                    "compress" -> compression = a.getOrNull(1)?.lowercase() ?: "stub"
                }
            }
            if (topology == "subnet") { mask = peer; peer = gw }
            if (ip4 == null && ip6 == null) { fail("OpenVPN: the server assigned no IP address (PUSH_REPLY had no ifconfig)"); return }
            if (!cipher.endsWith("GCM") && cipher != "CHACHA20-POLY1305" && !cipher.endsWith("CBC")) { fail("OpenVPN: unsupported data cipher $cipher"); return }
            val ks = keys[0]!!
            val k = DataKey(0, cipher, profile.auth, ks.keyBlock!!, peerId)
            current = k
            val v4 = if (cfg.ipv4 || ip6 == null) ip4?.let { runCatching { InetAddress.getByName(it) as Inet4Address }.getOrNull() } else null
            val v6 = if (cfg.ipv6) ip6?.substringBefore('/')?.let { runCatching { InetAddress.getByName(it) as Inet6Address }.getOrNull() } else null
            if (v4 == null && v6 == null) { fail("OpenVPN: no usable IP address (IPv4=${cfg.ipv4}, IPv6=${cfg.ipv6})"); return }
            if (cfg.ipv6 && ip6 == null) log.w("IPv6 is not available on this server; continuing with IPv4 only")
            val dnsList = ArrayList<InetAddress>()
            if (cfg.customDnsEnabled) cfg.dnsServers.map { it.trim() }.filter { isIpLiteral(it) }.forEach { runCatching { dnsList += InetAddress.getByName(it) } }
            if (dnsList.isEmpty()) dns.forEach { d -> runCatching { dnsList += InetAddress.getByName(d) } }
            if (dnsList.isEmpty()) { log.w("Server provided no DNS; falling back to 8.8.8.8 / 1.1.1.1"); dnsList += InetAddress.getByName("8.8.8.8"); dnsList += InetAddress.getByName("1.1.1.1") }
            val mtu = minOf(cfg.mtu, tunMtu).coerceIn(576, 1500)
            info = NegotiatedInfo(
                localIPv4 = v4,
                remoteIPv4 = peer?.let { runCatching { InetAddress.getByName(it) as? Inet4Address }.getOrNull() },
                localIPv6 = v6, dnsServers = dnsList, mtu = mtu, serverAddress = serverAddr, sni = null,
                tlsProtocol = "OpenVPN ${if (remote.tcp) "TCP" else "UDP"}", cipherSuite = cipher,
                auth = if (profile.authUserPass) "certificate + password" else if (profile.hasClientCert) "certificate" else "TLS",
            )
            log.i("OpenVPN: configured – ip ${ip4 ?: "-"}${if (ip6 != null) " / $ip6" else ""}, cipher $cipher${if (cipher.endsWith("CBC")) "+" + profile.auth else ""}, " +
                "peer-id $peerId, ping $pingSec/$pingRestartSec s${if (compression != null) ", compression framing '$compression'" else ""}")
            established = true
            lastRx = System.currentTimeMillis()
            renegAt = System.currentTimeMillis() + 3500_000L
            log.i("Tunnel is up. MTU=$mtu DNS=${dnsList.joinToString { it.hostAddress ?: "" }}")
            ready.countDown()
        }

        private fun activateKey(ks: KeyState) {
            val k = DataKey(ks.id, cipher, profile.auth, ks.keyBlock!!, peerId)
            previous = current; current = k
            renegAt = System.currentTimeMillis() + 3500_000L
            log.i("OpenVPN: new data-channel key ${ks.id} active")
            // forget key states older than the previous one
            keys.keys.filter { it != ks.id && it != previous?.keyId }.forEach { keys.remove(it) }
        }

        private fun timers() {
            if (done.get()) return
            val now = System.currentTimeMillis()
            for (ks in keys.values.toList()) {
                for ((pid, o) in ks.unacked) {
                    if (now - o.sentAt < o.timeout) continue
                    if (o.tries >= 10) { if (!established) fail(if (remoteSid == null) "No answer from the OpenVPN server at $remote" else "OpenVPN control channel timed out") else if (ks.id == current?.keyId) fail("OpenVPN control channel timed out"); return }
                    o.tries++; o.sentAt = now; o.timeout = minOf(o.timeout * 2, 8000)
                    sendRaw(buildCtl(ks, o.op, pid, o.payload))
                }
                if (ks.id != 0 && !ks.keyDone && now - ks.started > 60000) { log.w("OpenVPN: renegotiation of key ${ks.id} timed out"); keys.remove(ks.id) }
            }
            if (!established) return
            if (now - lastTx >= pingSec * 1000L) sendPing()
            if (now - lastRx > pingRestartSec * 1000L) { fail("Server is not responding (no data for ${(now - lastRx) / 1000}s)"); return }
            previous?.let { if (now - (current?.createdAt ?: now) > 60000) previous = null }
            if (renegAt in 1..now && keys.size <= 2) {
                renegAt = 0
                val kid = nextKeyId; nextKeyId = if (nextKeyId >= 7) 1 else nextKeyId + 1
                if (keys.containsKey(kid)) return
                log.i("OpenVPN: renegotiating data-channel keys (key $kid)")
                val ks = KeyState(kid); keys[kid] = ks
                sendCtl(ks, P_SOFT_RESET, ByteArray(0))
            }
        }

        private inline fun safe(block: () -> Unit) {
            try { block() } catch (e: Exception) { fail("OpenVPN: ${e.javaClass.simpleName}: ${e.message}") }
        }

        private fun fail(reason: String) = close(reason, true)

        fun close(reason: String, error: Boolean, quiet: Boolean = false) {
            if (established && !done.get()) sendExitNotify()
            if (!done.compareAndSet(false, true)) return
            if (error) { failure = reason; if (!quiet) log.e(reason) } else log.i(reason)
            try { udp?.close() } catch (_: Exception) {}
            try { tcp?.close() } catch (_: Exception) {}
            exec.shutdownNow()
            val was = established
            ready.countDown()
            if (was) { closed.set(true); try { onClosed?.invoke(reason, error) } catch (_: Exception) {} }
        }
    }
}
