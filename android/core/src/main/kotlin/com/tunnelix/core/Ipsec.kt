package com.tunnelix.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * IKEv1 (Main Mode, pre-shared key) + ESP in UDP (NAT-T, RFC 3947/3948), transport mode, carrying L2TP (UDP 1701).
 * NAT traversal is always forced (a fake local NAT-D hash) because apps cannot send raw ESP packets.
 */
class IpsecTransport(
    private val host: String,
    private val psk: String,
    private val log: VpnLogger,
    private val protector: SocketProtector,
    private val timeoutMs: Int = 15000,
) {
    /** Receives the L2TP payload of every inbound ESP packet (reader thread). */
    @Volatile var onL2tp: ((ByteArray, Int, Int) -> Unit)? = null
    /** Called once when the IPsec layer dies after it was established. */
    @Volatile var onFail: ((String) -> Unit)? = null
    var serverAddress: InetAddress? = null; private set
    var socketProtected = true; private set
    var description = ""; private set

    private val rnd = SecureRandom()
    private val closed = AtomicBoolean(false)
    private lateinit var sock: DatagramSocket
    private lateinit var server: InetAddress
    private lateinit var localIp: InetAddress
    private var floated = false
    private var rfc = false
    private var draft = false

    // phase 1
    private val icky = ByteArray(8).also { rnd.nextBytes(it) }
    private var rcky = ByteArray(8)
    private var encAlg = 7; private var encKeyLen = 16; private var hashAlg = 2; private var group = 2
    private lateinit var skeyid: ByteArray
    private lateinit var skeyidD: ByteArray
    private lateinit var skeyidA: ByteArray
    private lateinit var encKey: ByteArray
    private var p1Iv = ByteArray(16)
    private val bs get() = if (encAlg == 5) 8 else 16

    // ESP
    private class EspSa(val spi: Int, val cipher: String, val encKey: ByteArray, val authAlg: String, val authKey: ByteArray, val icvLen: Int, val bs: Int) {
        val keySpec = SecretKeySpec(encKey, if (cipher == "DESede") "DESede" else "AES")
        val c: Cipher = Cipher.getInstance("$cipher/CBC/NoPadding")
        val mac: Mac = Mac.getInstance(authAlg).also { it.init(SecretKeySpec(authKey, authAlg)) }
        var seq = 0
        val created = System.currentTimeMillis()
    }
    @Volatile private var outSa: EspSa? = null
    private val inSas = java.util.concurrent.ConcurrentHashMap<Int, EspSa>()
    private val ikeQueue = LinkedBlockingQueue<ByteArray>()
    private var lifetimeSec = 3600
    private var qmLastReply: ByteArray? = null
    private var qmLastMsg3: ByteArray? = null

    // ------------------------------------------------------------------ public

    fun connect() {
        val all = HostResolver.resolve(host, "l2tp")
        server = all.firstOrNull { it is Inet4Address } ?: throw IOException("L2TP/IPsec needs an IPv4 server address")
        serverAddress = server
        localIp = DatagramSocket().use { s -> s.connect(server, 500); s.localAddress }.let { if (it.isAnyLocalAddress) InetAddress.getByName("10.0.0.2") else it }
        sock = DatagramSocket()
        socketProtected = try { protector.protect(sock) } catch (_: Exception) { false }
        sock.receiveBufferSize = 1 shl 20; sock.sendBufferSize = 1 shl 20
        log.i("IPsec: IKEv1 main mode with ${server.hostAddress} (pre-shared key)")
        mainMode()
        val (i, o) = quickMode()
        inSas[i.spi] = i; outSa = o
        description = "IPsec ESP ${if (o.cipher == "DESede") "3DES" else "AES-${o.encKey.size * 8}"}/${o.authAlg.removePrefix("Hmac")} · IKE ${encName()}/${hashName()}/MODP${groupBits()}"
        log.i("IPsec: ESP SA up (in 0x%08x, out 0x%08x) – %s".format(i.spi, o.spi, description))
        sock.soTimeout = 0
        Thread(::readLoop, "ipsec-rx").apply { isDaemon = true }.start()
        Thread(::housekeeping, "ipsec-ka").apply { isDaemon = true }.start()
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        try { sendDelete() } catch (_: Exception) {}
        try { sock.close() } catch (_: Exception) {}
    }

    val isClosed get() = closed.get()

    /** Sends one L2TP packet inside ESP (transport mode, UDP 1701 -> 1701). */
    fun sendL2tp(data: ByteArray, off: Int, len: Int) {
        val sa = outSa ?: return
        val plainLen = 8 + len
        val padLen = (sa.bs - ((plainLen + 2) % sa.bs)) % sa.bs
        val pt = ByteArray(plainLen + padLen + 2)
        pt[0] = (1701 ushr 8).toByte(); pt[1] = 1701.toByte(); pt[2] = (1701 ushr 8).toByte(); pt[3] = 1701.toByte()
        pt[4] = (plainLen ushr 8).toByte(); pt[5] = plainLen.toByte()
        System.arraycopy(data, off, pt, 8, len)
        for (i in 0 until padLen) pt[plainLen + i] = (i + 1).toByte()
        pt[pt.size - 2] = padLen.toByte(); pt[pt.size - 1] = 17
        val out: ByteArray
        synchronized(sa) {
            val iv = ByteArray(sa.bs).also { rnd.nextBytes(it) }
            sa.c.init(Cipher.ENCRYPT_MODE, sa.keySpec, IvParameterSpec(iv))
            val ct = sa.c.doFinal(pt)
            out = ByteArray(8 + iv.size + ct.size + sa.icvLen)
            put32(out, 0, sa.spi); put32(out, 4, ++sa.seq)
            System.arraycopy(iv, 0, out, 8, iv.size); System.arraycopy(ct, 0, out, 8 + iv.size, ct.size)
            sa.mac.update(out, 0, 8 + iv.size + ct.size)
            System.arraycopy(sa.mac.doFinal(), 0, out, 8 + iv.size + ct.size, sa.icvLen)
        }
        try { sock.send(DatagramPacket(out, out.size, server, 4500)) } catch (e: IOException) { if (!closed.get()) fail("IPsec send failed: ${e.message}") }
    }

    // ------------------------------------------------------------------ IKE primitives

    private fun encName() = if (encAlg == 5) "3DES" else "AES-${encKeyLen * 8}"
    private fun hashName() = when (hashAlg) { 1 -> "MD5"; 4 -> "SHA256"; 5 -> "SHA384"; 6 -> "SHA512"; else -> "SHA1" }
    private fun groupBits() = when (group) { 1 -> 768; 2 -> 1024; 5 -> 1536; 14 -> 2048; else -> 0 }
    private fun hmacName() = "Hmac" + hashName()
    private fun digestName() = when (hashAlg) { 1 -> "MD5"; 4 -> "SHA-256"; 5 -> "SHA-384"; 6 -> "SHA-512"; else -> "SHA-1" }

    private fun prf(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val m = Mac.getInstance(hmacName()); m.init(SecretKeySpec(key, hmacName())); parts.forEach { m.update(it) }; return m.doFinal()
    }
    private fun hash(vararg parts: ByteArray): ByteArray { val d = MessageDigest.getInstance(digestName()); parts.forEach { d.update(it) }; return d.digest() }

    private fun put32(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 24).toByte(); b[o + 1] = (v ushr 16).toByte(); b[o + 2] = (v ushr 8).toByte(); b[o + 3] = v.toByte() }
    private fun be32(v: Int) = ByteArray(4).also { put32(it, 0, v) }
    private fun be16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun tv(type: Int, v: Int) = be16(0x8000 or type) + be16(v)
    private fun tlv(type: Int, v: ByteArray) = be16(type) + be16(v.size) + v
    private fun payload(np: Int, body: ByteArray) = byteArrayOf(np.toByte(), 0) + be16(4 + body.size) + body

    private fun header(np: Int, exch: Int, flags: Int, mid: Int, totalLen: Int): ByteArray =
        icky + rcky + byteArrayOf(np.toByte(), 0x10, exch.toByte(), flags.toByte()) + be32(mid) + be32(totalLen)

    private class Pl(val type: Int, val body: ByteArray)

    private fun parsePayloads(first: Int, b: ByteArray, start: Int): List<Pl> {
        val out = ArrayList<Pl>()
        var np = first; var o = start
        while (np != 0 && o + 4 <= b.size) {
            val len = u16(b, o + 2)
            if (len < 4 || o + len > b.size) break
            out += Pl(np, b.copyOfRange(o + 4, o + len))
            np = b[o].toInt() and 0xFF; o += len
        }
        return out
    }

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val alg = if (encAlg == 5) "DESede" else "AES"
        val c = Cipher.getInstance("$alg/CBC/NoPadding"); c.init(mode, SecretKeySpec(key, alg), IvParameterSpec(iv)); return c.doFinal(data)
    }

    /** Encrypts an IKE body (payloads) with [iv]; returns ciphertext (zero padding to the block size). */
    private fun encryptBody(plain: ByteArray, iv: ByteArray): ByteArray {
        val pad = (bs - plain.size % bs) % bs
        return cipher(Cipher.ENCRYPT_MODE, encKey, iv, plain + ByteArray(pad))
    }

    private fun sendIke(msg: ByteArray) {
        val data = if (floated) ByteArray(4) + msg else msg
        sock.send(DatagramPacket(data, data.size, server, if (floated) 4500 else 500))
    }

    /** Waits for an IKE message with our cookie (and [mid] when not null). Returns the message without the non-ESP marker. */
    private fun recvIke(until: Long, mid: Int?): ByteArray? {
        val buf = ByteArray(8192)
        while (true) {
            val left = until - System.currentTimeMillis()
            if (left <= 0) return null
            sock.soTimeout = left.toInt().coerceAtLeast(1)
            val dp = DatagramPacket(buf, buf.size)
            try { sock.receive(dp) } catch (_: SocketTimeoutException) { return null }
            var d = buf.copyOf(dp.length)
            if (dp.port == 4500) { if (d.size < 4 || u32(d, 0) != 0) continue; d = d.copyOfRange(4, d.size) }
            if (d.size < 28 || !d.copyOfRange(0, 8).contentEquals(icky)) continue
            if (mid != null && u32(d, 20) != mid) {
                if (d[18].toInt() == 5) handleInformational(d)
                continue
            }
            return d
        }
    }

    private fun exchange(msg: ByteArray, mid: Int?, what: String): ByteArray {
        val deadline = System.currentTimeMillis() + timeoutMs
        var wait = 2500L
        while (System.currentTimeMillis() < deadline) {
            sendIke(msg)
            val r = recvIke(minOf(deadline, System.currentTimeMillis() + wait), mid)
            if (r != null) {
                if (r[18].toInt() == 5 && mid == 0) {
                    val err = notifyText(r)
                    if (err != null) throw IOException("IPsec: server refused $what ($err)")
                    continue
                }
                return r
            }
            wait = minOf(wait * 2, 6000)
        }
        throw IOException(if (what == "main mode 1") "IPsec: no answer from ${server.hostAddress} on UDP 500 (L2TP/IPsec blocked or server offline)" else "IPsec: $what timed out")
    }

    private fun notifyText(m: ByteArray): String? {
        if ((m[19].toInt() and 1) != 0) return "encrypted notification"
        val pls = parsePayloads(m[16].toInt() and 0xFF, m, 28)
        val n = pls.firstOrNull { it.type == 11 } ?: return null
        if (n.body.size < 8) return null
        val type = u16(n.body, 6)
        return when (type) {
            14 -> "NO-PROPOSAL-CHOSEN"; 24 -> "AUTHENTICATION-FAILED (wrong pre-shared key?)"; 18 -> "INVALID-ID-INFORMATION"
            16 -> "PAYLOAD-MALFORMED"; else -> "notify $type"
        }
    }

    // ------------------------------------------------------------------ main mode

    private val vidRfc = hex("4a131c81070358455c5728f20e95452f")
    private val vidDraft02 = hex("cd60464335df21f87cfdb2fc68b6a448")
    private val vidDraft02n = hex("90cb80913ebb696e086381b5ec427b1f")
    private val vidDraft03 = hex("7d9419a65310ca6f2c179d9215529d56")
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun p1Transforms(): List<IntArray> = listOf(
        intArrayOf(7, 256, 4, 14), intArrayOf(7, 128, 2, 14), intArrayOf(7, 256, 2, 2), intArrayOf(7, 128, 2, 2),
        intArrayOf(7, 128, 2, 5), intArrayOf(5, 0, 2, 2), intArrayOf(7, 128, 1, 2), intArrayOf(5, 0, 1, 2),
    )

    private fun mainMode() {
        // MM1: SA + VIDs
        val ts = p1Transforms()
        val trans = ByteArrayOutputStream()
        ts.forEachIndexed { i, t ->
            var attrs = tv(1, t[0]) + tv(2, t[2]) + tv(3, 1) + tv(4, t[3]) + tv(11, 1) + tlv(12, be32(28800))
            if (t[1] > 0) attrs += tv(14, t[1])
            val body = byteArrayOf((i + 1).toByte(), 1, 0, 0) + attrs
            trans.write(payload(if (i == ts.size - 1) 0 else 3, body))
        }
        val prop = byteArrayOf(1, 1, 0, ts.size.toByte()) + trans.toByteArray()
        val saBody = be32(1) + be32(1) + payload(0, prop)
        val vids = listOf(vidRfc, vidDraft03, vidDraft02n, vidDraft02)
        val pb = ByteArrayOutputStream()
        pb.write(payload(13, saBody))
        vids.forEachIndexed { i, v -> pb.write(payload(if (i == vids.size - 1) 0 else 13, v)) }
        val b1 = pb.toByteArray()
        val m2 = exchange(header(1, 2, 0, 0, 28 + b1.size) + b1, 0, "main mode 1")
        rcky = m2.copyOfRange(8, 16)
        val pl2 = parsePayloads(m2[16].toInt() and 0xFF, m2, 28)
        val sa2 = pl2.firstOrNull { it.type == 1 } ?: throw IOException("IPsec: no SA in the server's reply")
        parseChosenP1(sa2.body)
        for (v in pl2.filter { it.type == 13 }) {
            if (v.body.contentEquals(vidRfc)) rfc = true
            if (v.body.contentEquals(vidDraft02) || v.body.contentEquals(vidDraft02n) || v.body.contentEquals(vidDraft03)) draft = true
        }
        if (!rfc && !draft) log.w("IPsec: the server did not announce NAT traversal – trying anyway")
        log.d("IPsec: IKE proposal accepted: ${encName()}, ${hashName()}, MODP${groupBits()}, NAT-T ${if (rfc) "RFC 3947" else if (draft) "draft" else "?"}")

        // MM3: KE, Ni, NAT-D x2
        val p = dhPrime(group)
        val glen = (p.bitLength() + 7) / 8
        val x = BigInteger(256, rnd).setBit(255)
        val gx = pad(BigInteger.valueOf(2).modPow(x, p).toByteArray(), glen)
        val ni = ByteArray(32).also { rnd.nextBytes(it) }
        val natdType = if (rfc || !draft) 20 else 130
        val natdRemote = hash(icky, rcky, server.address, be16(500))
        val natdLocal = ByteArray(natdRemote.size).also { rnd.nextBytes(it) } // fake: forces UDP encapsulation
        val b3 = payload(10, gx) + payload(natdType, ni) + payload(natdType, natdRemote) + payload(0, natdLocal)
        val m4 = exchange(header(4, 2, 0, 0, 28 + b3.size) + b3, 0, "main mode 3")
        val pl4 = parsePayloads(m4[16].toInt() and 0xFF, m4, 28)
        val gy = pl4.firstOrNull { it.type == 4 }?.body ?: throw IOException("IPsec: no key exchange in the server's reply")
        val nr = pl4.firstOrNull { it.type == 10 }?.body ?: throw IOException("IPsec: no nonce in the server's reply")
        val gxy = pad(BigInteger(1, gy).modPow(x, p).toByteArray(), glen)

        skeyid = prf(psk.toByteArray(Charsets.UTF_8), ni, nr)
        skeyidD = prf(skeyid, gxy, icky, rcky, byteArrayOf(0))
        skeyidA = prf(skeyid, skeyidD, gxy, icky, rcky, byteArrayOf(1))
        val skeyidE = prf(skeyid, skeyidA, gxy, icky, rcky, byteArrayOf(2))
        val need = if (encAlg == 5) 24 else encKeyLen
        encKey = if (skeyidE.size >= need) skeyidE.copyOf(need) else {
            val out = ByteArrayOutputStream(); var k = prf(skeyidE, byteArrayOf(0)); out.write(k)
            while (out.size() < need) { k = prf(skeyidE, k); out.write(k) }
            out.toByteArray().copyOf(need)
        }
        var iv = hash(gx, gy).copyOf(bs)

        // MM5 (encrypted, float to 4500): IDii, HASH_I
        floated = true
        val idBody = byteArrayOf(1, 17) + be16(500) + localIp.address
        val hashI = prf(skeyid, gx, gy, icky, rcky, saBody, idBody)
        val plain5 = payload(8, idBody) + payload(0, hashI)
        val ct5 = encryptBody(plain5, iv)
        iv = ct5.copyOfRange(ct5.size - bs, ct5.size)
        val m6 = exchange(header(5, 2, 1, 0, 28 + ct5.size) + ct5, 0, "authentication (main mode 5)")
        if ((m6[19].toInt() and 1) == 0) throw IOException("IPsec: server sent an unencrypted reply to the authentication")
        val ct6 = m6.copyOfRange(28, m6.size)
        if (ct6.isEmpty() || ct6.size % bs != 0) throw IOException("IPsec: malformed authentication reply")
        val pt6 = cipher(Cipher.DECRYPT_MODE, encKey, iv, ct6)
        p1Iv = ct6.copyOfRange(ct6.size - bs, ct6.size)
        val pl6 = parsePayloads(m6[16].toInt() and 0xFF, pt6, 0)
        val idr = pl6.firstOrNull { it.type == 5 }?.body
        val hr = pl6.firstOrNull { it.type == 8 }?.body
        if (idr == null || hr == null) throw IOException("IPsec: authentication failed – wrong pre-shared key? (unreadable reply)")
        val expect = prf(skeyid, gy, gx, rcky, icky, saBody, idr)
        if (!MessageDigest.isEqual(expect, hr)) throw IOException("IPsec: server authentication failed – wrong pre-shared key")
        log.i("IPsec: IKE SA established (${encName()}/${hashName()}/MODP${groupBits()})")
    }

    private fun parseChosenP1(sa: ByteArray) {
        // DOI(4) SIT(4) Proposal payload -> Transform payload -> attributes
        if (sa.size < 8 + 8 + 8) throw IOException("IPsec: malformed SA")
        val t = 8 + 8 // proposal header (4 generic + 4 body)
        var o = t + 4 + 4 // transform generic header + transform#,id,reserved
        val end = t + u16(sa, t + 2)
        encKeyLen = 16
        while (o + 4 <= minOf(end, sa.size)) {
            val type = u16(sa, o)
            if (type and 0x8000 != 0) {
                val v = u16(sa, o + 2)
                when (type and 0x7FFF) { 1 -> encAlg = v; 2 -> hashAlg = v; 4 -> group = v; 14 -> encKeyLen = v / 8 }
                o += 4
            } else {
                val l = u16(sa, o + 2)
                if ((type == 12) && l == 4) lifetimeSec = u32(sa, o + 4)
                o += 4 + l
            }
        }
        if (encAlg == 5) encKeyLen = 24
    }

    private fun pad(b: ByteArray, n: Int): ByteArray = when {
        b.size == n -> b
        b.size > n -> b.copyOfRange(b.size - n, b.size)
        else -> ByteArray(n - b.size) + b
    }

    private fun dhPrime(g: Int): BigInteger {
        val h1024 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
        val h1536 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
        val h2048 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
        return BigInteger(when (g) { 5 -> h1536; 14 -> h2048; else -> h1024 }, 16)
    }

    // ------------------------------------------------------------------ quick mode

    private fun qmIv(mid: Int) = hash(p1Iv, be32(mid)).copyOf(bs)

    private fun quickMode(): Pair<EspSa, EspSa> {
        var mid = rnd.nextInt(); while (mid == 0) mid = rnd.nextInt()
        var spiIn = rnd.nextInt(); while (spiIn ushr 8 == 0) spiIn = rnd.nextInt()
        val ni = ByteArray(16).also { rnd.nextBytes(it) }
        val encap = if (rfc || !draft) 4 else 61444
        // transform: id, keylen, auth alg
        val ts = listOf(intArrayOf(12, 128, 2), intArrayOf(12, 256, 2), intArrayOf(12, 128, 5), intArrayOf(12, 256, 5), intArrayOf(3, 0, 2), intArrayOf(12, 128, 1))
        val trans = ByteArrayOutputStream()
        ts.forEachIndexed { i, t ->
            var attrs = tv(1, 1) + tlv(2, be32(3600)) + tv(4, encap) + tv(5, t[2])
            if (t[1] > 0) attrs += tv(6, t[1])
            trans.write(payload(if (i == ts.size - 1) 0 else 3, byteArrayOf((i + 1).toByte(), t[0].toByte(), 0, 0) + attrs))
        }
        val prop = byteArrayOf(1, 3, 4, ts.size.toByte()) + be32(spiIn) + trans.toByteArray()
        val saBody = be32(1) + be32(1) + payload(0, prop)
        val idci = byteArrayOf(1, 17) + be16(1701) + localIp.address
        val idcr = byteArrayOf(1, 17) + be16(1701) + server.address
        val oaType = if (rfc || !draft) 21 else 131
        val oaBody = { a: InetAddress -> byteArrayOf(1, 0, 0, 0) + a.address }
        val rest = payload(10, saBody) + payload(5, ni) + payload(5, idci) + payload(oaType, idcr) + payload(oaType, oaBody(localIp)) + payload(0, oaBody(server))
        val h1 = prf(skeyidA, be32(mid), rest)
        val plain = payload(1, h1) + rest
        val ct1 = encryptBody(plain, qmIv(mid))
        val msg1 = header(8, 32, 1, mid, 28 + ct1.size) + ct1
        val r = if (outSa == null) exchange(msg1, mid, "quick mode") else run {
            // rekey while the reader thread owns the socket: replies arrive through ikeQueue
            ikeQueue.clear()
            var got: ByteArray? = null
            for (i in 0 until 5) {
                sendIke(msg1)
                val until = System.currentTimeMillis() + 3000
                while (got == null && System.currentTimeMillis() < until) {
                    val m = ikeQueue.poll(until - System.currentTimeMillis(), TimeUnit.MILLISECONDS) ?: break
                    if (u32(m, 20) == mid && m[18].toInt() == 32) got = m
                }
                if (got != null) break
            }
            got ?: throw IOException("IPsec: rekey timed out")
        }
        val ct2 = r.copyOfRange(28, r.size)
        if (ct2.isEmpty() || ct2.size % bs != 0) throw IOException("IPsec: malformed quick mode reply")
        val pt2 = cipher(Cipher.DECRYPT_MODE, encKey, ct1.copyOfRange(ct1.size - bs, ct1.size), ct2)
        val pls = parsePayloads(r[16].toInt() and 0xFF, pt2, 0)
        val h2 = pls.firstOrNull { it.type == 8 }?.body ?: throw IOException("IPsec: quick mode reply without hash")
        val sa = pls.firstOrNull { it.type == 1 }?.body ?: throw IOException("IPsec: quick mode reply without SA (proposal rejected?)")
        val nr = pls.firstOrNull { it.type == 10 }?.body ?: throw IOException("IPsec: quick mode reply without nonce")
        val hashLen = 4 + h2.size
        var endOfPayloads = 0
        run { var np = r[16].toInt() and 0xFF; var o = 0; while (np != 0 && o + 4 <= pt2.size) { val l = u16(pt2, o + 2); if (l < 4) break; np = pt2[o].toInt() and 0xFF; o += l }; endOfPayloads = o }
        val expect = prf(skeyidA, be32(mid), ni, pt2.copyOfRange(hashLen, endOfPayloads))
        if (!MessageDigest.isEqual(expect, h2)) throw IOException("IPsec: quick mode hash mismatch")
        // chosen proposal: SPI + transform attributes
        val p = 8
        val spiSize = sa[p + 4 + 2].toInt() and 0xFF
        val spiOut = u32(sa, p + 8)
        var o = p + 8 + spiSize
        val tId = sa[o + 4 + 1].toInt() and 0xFF
        val tEnd = o + u16(sa, o + 2)
        o += 8
        var keyLen = 128; var auth = 2
        while (o + 4 <= minOf(tEnd, sa.size)) {
            val type = u16(sa, o)
            if (type and 0x8000 != 0) {
                val v = u16(sa, o + 2)
                when (type and 0x7FFF) { 5 -> auth = v; 6 -> keyLen = v; 4 -> {} }
                o += 4
            } else { val l = u16(sa, o + 2); if (type == 2 && l == 4) lifetimeSec = u32(sa, o + 4).coerceAtLeast(120); o += 4 + l }
        }
        if (spiSize != 4) throw IOException("IPsec: unexpected SPI size $spiSize")
        // QM3
        val h3 = prf(skeyidA, byteArrayOf(0), be32(mid), ni, nr)
        val ct3 = encryptBody(payload(0, h3), ct2.copyOfRange(ct2.size - bs, ct2.size))
        val msg3 = header(8, 32, 1, mid, 28 + ct3.size) + ct3
        sendIke(msg3)
        qmLastReply = r; qmLastMsg3 = msg3
        val cipherName = if (tId == 3) "DESede" else "AES"
        val ekLen = if (tId == 3) 24 else keyLen / 8
        val (aAlg, akLen, icv) = when (auth) { 1 -> Triple("HmacMD5", 16, 12); 5 -> Triple("HmacSHA256", 32, 16); else -> Triple("HmacSHA1", 20, 12) }
        fun keymat(spi: Int): ByteArray {
            val need = ekLen + akLen
            val seed = byteArrayOf(3) + be32(spi) + ni + nr
            val out = ByteArrayOutputStream(); var k = prf(skeyidD, seed); out.write(k)
            while (out.size() < need) { k = prf(skeyidD, k, seed); out.write(k) }
            return out.toByteArray()
        }
        val ki = keymat(spiIn); val ko = keymat(spiOut)
        val bsz = if (tId == 3) 8 else 16
        val inSa = EspSa(spiIn, cipherName, ki.copyOf(ekLen), aAlg, ki.copyOfRange(ekLen, ekLen + akLen), icv, bsz)
        val outSa = EspSa(spiOut, cipherName, ko.copyOf(ekLen), aAlg, ko.copyOfRange(ekLen, ekLen + akLen), icv, bsz)
        return inSa to outSa
    }

    // ------------------------------------------------------------------ runtime

    private fun readLoop() {
        val buf = ByteArray(65536)
        val dp = DatagramPacket(buf, buf.size)
        try {
            while (!closed.get()) {
                dp.setData(buf); sock.receive(dp)
                val n = dp.length
                if (n == 1 && buf[0] == 0xFF.toByte()) continue // NAT keepalive
                if (n >= 4 && u32(buf, 0) == 0) { // IKE
                    val m = buf.copyOfRange(4, n)
                    if (m.size >= 28 && m.copyOfRange(0, 8).contentEquals(icky)) onIke(m)
                    continue
                }
                if (dp.port == 500) continue
                espIn(buf, n)
            }
        } catch (e: Exception) {
            if (!closed.get()) fail("IPsec connection lost: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun espIn(b: ByteArray, n: Int) {
        if (n < 8 + 16 + 12) return
        val sa = inSas[u32(b, 0)] ?: return
        val pt: ByteArray
        synchronized(sa) {
            sa.mac.update(b, 0, n - sa.icvLen)
            val mac = sa.mac.doFinal()
            var diff = 0
            for (i in 0 until sa.icvLen) diff = diff or (mac[i].toInt() xor b[n - sa.icvLen + i].toInt())
            if (diff != 0) return
            val ctLen = n - 8 - sa.bs - sa.icvLen
            if (ctLen <= 0 || ctLen % sa.bs != 0) return
            sa.c.init(Cipher.DECRYPT_MODE, sa.keySpec, IvParameterSpec(b, 8, sa.bs))
            pt = sa.c.doFinal(b, 8 + sa.bs, ctLen)
        }
        val padLen = pt[pt.size - 2].toInt() and 0xFF
        val nh = pt[pt.size - 1].toInt() and 0xFF
        val end = pt.size - 2 - padLen
        if (nh != 17 || end < 8) return
        try { onL2tp?.invoke(pt, 8, end - 8) } catch (e: Exception) { log.w("L2TP handler error: ${e.message}") }
    }

    private fun onIke(m: ByteArray) {
        when (m[18].toInt() and 0xFF) {
            5 -> handleInformational(m)
            32 -> {
                val last = qmLastReply
                if (last != null && m.contentEquals(last)) { qmLastMsg3?.let { sendIke(it) }; return }
                ikeQueue.offer(m)
            }
            else -> ikeQueue.offer(m)
        }
    }

    private fun handleInformational(m: ByteArray) {
        if ((m[19].toInt() and 1) == 0 || !::encKey.isInitialized) return
        try {
            val mid = u32(m, 20)
            val ct = m.copyOfRange(28, m.size)
            if (ct.isEmpty() || ct.size % bs != 0) return
            val pt = cipher(Cipher.DECRYPT_MODE, encKey, qmIv(mid), ct)
            val pls = parsePayloads(m[16].toInt() and 0xFF, pt, 0)
            for (p in pls) {
                if (p.type == 11 && p.body.size >= 8) {
                    val type = u16(p.body, 6)
                    if (type == 36136) { // R-U-THERE
                        val spiSize = p.body[5].toInt() and 0xFF
                        val seq = p.body.copyOfRange(8 + spiSize, minOf(p.body.size, 12 + spiSize))
                        val body = be32(1) + byteArrayOf(1, 16) + be16(36137) + icky + rcky + seq
                        sendInformational(payload(0, body), 11)
                    }
                } else if (p.type == 12 && p.body.size >= 12) {
                    val proto = p.body[4].toInt() and 0xFF
                    if (proto == 1) fail("The server closed the IPsec session (IKE SA deleted)")
                    else if (proto == 3) {
                        val spi = u32(p.body, 8)
                        if (outSa?.spi == spi || inSas.containsKey(spi)) log.w("IPsec: the server deleted an ESP SA (0x%08x)".format(spi))
                    }
                }
            }
        } catch (_: Exception) {}
    }

    private fun sendInformational(payloads: ByteArray, firstType: Int) {
        var mid = rnd.nextInt(); while (mid == 0) mid = rnd.nextInt()
        val h = prf(skeyidA, be32(mid), payloads)
        val plain = payload(firstType, h) + payloads
        val ct = encryptBody(plain, qmIv(mid))
        sendIke(header(8, 5, 1, mid, 28 + ct.size) + ct)
    }

    private fun sendDelete() {
        if (!::encKey.isInitialized) return
        outSa?.let { sa ->
            sendInformational(payload(0, be32(1) + byteArrayOf(3, 4) + be16(1) + be32(inSas.keys.firstOrNull() ?: sa.spi)), 12)
        }
        sendInformational(payload(0, be32(1) + byteArrayOf(1, 16) + be16(1) + icky + rcky), 12)
    }

    private fun housekeeping() {
        var lastKa = System.currentTimeMillis()
        var rekeyAt = System.currentTimeMillis() + (lifetimeSec * 850L).coerceAtLeast(60_000)
        while (!closed.get()) {
            try { Thread.sleep(1000) } catch (_: InterruptedException) { return }
            val now = System.currentTimeMillis()
            if (now - lastKa >= 20000) {
                lastKa = now
                try { sock.send(DatagramPacket(byteArrayOf(0xFF.toByte()), 1, server, 4500)) } catch (_: Exception) {}
            }
            if (now >= rekeyAt) {
                rekeyAt = Long.MAX_VALUE
                try {
                    log.i("IPsec: rekeying the ESP SA")
                    val (i, o) = quickMode()
                    val oldIn = inSas.keys.toList()
                    inSas[i.spi] = i; outSa = o
                    rekeyAt = System.currentTimeMillis() + (lifetimeSec * 850L).coerceAtLeast(60_000)
                    Thread {
                        try { Thread.sleep(30000) } catch (_: InterruptedException) {}
                        oldIn.forEach { inSas.remove(it) }
                    }.apply { isDaemon = true }.start()
                    log.i("IPsec: new ESP SA (in 0x%08x, out 0x%08x)".format(i.spi, o.spi))
                } catch (e: Exception) { log.w("IPsec: rekey failed (${e.message}) – the server may drop the session when the old SA expires") }
            }
        }
    }

    private fun fail(reason: String) {
        if (closed.get()) return
        close()
        try { onFail?.invoke(reason) } catch (_: Exception) {}
    }

    companion object {
        /** Liveness probe: sends an IKE main-mode proposal to UDP 500 and measures the reply. */
        fun probe(host: String, timeoutMs: Int = 4000, protector: SocketProtector = SocketProtector.NONE): Int {
            val addr = HostResolver.resolve(host, "l2tp").firstOrNull { it is Inet4Address } ?: throw IOException("No IPv4 address")
            val t = IpsecTransport(host, "probe", object : VpnLogger { override fun log(level: Char, msg: String) {} }, protector, timeoutMs)
            return t.probeOnce(addr, timeoutMs)
        }
    }

    private fun probeOnce(addr: InetAddress, timeoutMs: Int): Int {
        server = addr
        DatagramSocket().use { s ->
            protector.protect(s)
            val attrs = tv(1, 7) + tv(14, 128) + tv(2, 2) + tv(3, 1) + tv(4, 2) + tv(11, 1) + tlv(12, be32(28800))
            val prop = byteArrayOf(1, 1, 0, 1) + payload(0, byteArrayOf(1, 1, 0, 0) + attrs)
            val sa = be32(1) + be32(1) + payload(0, prop)
            val b = payload(0, sa)
            val msg = header(1, 2, 0, 0, 28 + b.size) + b
            s.soTimeout = timeoutMs / 2
            val t0 = System.nanoTime()
            val buf = ByteArray(4096)
            repeat(2) {
                s.send(DatagramPacket(msg, msg.size, addr, 500))
                try {
                    val dp = DatagramPacket(buf, buf.size); s.receive(dp)
                    if (dp.length >= 28 && buf.copyOfRange(0, 8).contentEquals(icky)) return ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                } catch (_: SocketTimeoutException) {}
            }
        }
        throw IOException("No answer on UDP 500")
    }
}
