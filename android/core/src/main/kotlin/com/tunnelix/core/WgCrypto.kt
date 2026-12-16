package com.tunnelix.core

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// =====================================================================================================
// v2.3: the primitives WireGuard needs (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) in plain Kotlin, so every
// Android version (minSdk 24) behaves the same: X25519, BLAKE2s (+ keyed MAC and HMAC), ChaCha20-Poly1305
// and XChaCha20-Poly1305. ChaCha20-Poly1305 uses the platform cipher where it exists (Android 9+), else ours.
// Same algorithms as the desktop's WgCrypto.cs.
// =====================================================================================================

internal val wgRandom = SecureRandom()
internal fun rnd(n: Int) = ByteArray(n).also { wgRandom.nextBytes(it) }
internal fun le32(b: ByteArray, o: Int) = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8) or ((b[o + 2].toInt() and 0xff) shl 16) or ((b[o + 3].toInt() and 0xff) shl 24)
internal fun putLe32(b: ByteArray, o: Int, v: Int) { b[o] = v.toByte(); b[o + 1] = (v ushr 8).toByte(); b[o + 2] = (v ushr 16).toByte(); b[o + 3] = (v ushr 24).toByte() }
internal fun putLe64(b: ByteArray, o: Int, v: Long) { for (i in 0 until 8) b[o + i] = (v ushr (8 * i)).toByte() }
internal fun le64(b: ByteArray, o: Int): Long { var v = 0L; for (i in 7 downTo 0) v = (v shl 8) or (b[o + i].toLong() and 0xff); return v }

/** Curve25519 Diffie-Hellman (RFC 7748). Field arithmetic after TweetNaCl (public domain): 16 limbs of 16 bits. */
object X25519 {
    private val K121665 = longArrayOf(0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    private val BASE = ByteArray(32).also { it[0] = 9 }

    /** New random private key (clamped, like `wg genkey`). */
    fun newPrivateKey(): ByteArray = rnd(32).also { it[0] = (it[0].toInt() and 248).toByte(); it[31] = ((it[31].toInt() and 127) or 64).toByte() }

    fun publicKey(priv: ByteArray): ByteArray = scalarMult(priv, BASE)

    /** Shared secret; throws when the result is all zero (low-order point – invalid peer key). */
    fun dh(priv: ByteArray, pub: ByteArray): ByteArray {
        val s = scalarMult(priv, pub)
        var acc = 0; for (b in s) acc = acc or b.toInt()
        if (acc == 0) throw java.security.GeneralSecurityException("invalid public key")
        return s
    }

    fun scalarMult(n: ByteArray, p: ByteArray): ByteArray {
        val z = n.copyOf(32)
        z[31] = ((n[31].toInt() and 127) or 64).toByte(); z[0] = (z[0].toInt() and 248).toByte()
        val x = LongArray(16); unpack(x, p)
        val a = LongArray(16); val b = x.copyOf(); val c = LongArray(16); val d = LongArray(16); val e = LongArray(16); val f = LongArray(16)
        a[0] = 1; d[0] = 1
        for (i in 254 downTo 0) {
            val r = ((z[i ushr 3].toInt() ushr (i and 7)) and 1).toLong()
            sel(a, b, r); sel(c, d, r)
            add(e, a, c); sub(a, a, c); add(c, b, d); sub(b, b, d)
            mul(d, e, e); mul(f, a, a); mul(a, c, a); mul(c, b, e)
            add(e, a, c); sub(a, a, c); mul(b, a, a); sub(c, d, f)
            mul(a, c, K121665); add(a, a, d); mul(c, c, a); mul(a, d, f)
            mul(d, b, x); mul(b, e, e)
            sel(a, b, r); sel(c, d, r)
        }
        inv(c, c); mul(a, a, c)
        return ByteArray(32).also { pack(it, a) }
    }

    private fun car(o: LongArray) {
        for (i in 0 until 16) {
            o[i] += 1L shl 16
            val c = o[i] shr 16
            if (i < 15) o[i + 1] += c - 1 else o[0] += 38 * (c - 1)
            o[i] -= c shl 16
        }
    }
    private fun sel(p: LongArray, q: LongArray, b: Long) {
        val c = (b - 1).inv()
        for (i in 0 until 16) { val t = c and (p[i] xor q[i]); p[i] = p[i] xor t; q[i] = q[i] xor t }
    }
    private fun pack(o: ByteArray, n: LongArray) {
        val m = LongArray(16); val t = n.copyOf()
        car(t); car(t); car(t)
        for (j in 0 until 2) {
            m[0] = t[0] - 0xffed
            for (i in 1 until 15) { m[i] = t[i] - 0xffff - ((m[i - 1] shr 16) and 1); m[i - 1] = m[i - 1] and 0xffff }
            m[15] = t[15] - 0x7fff - ((m[14] shr 16) and 1)
            val b = (m[15] shr 16) and 1
            m[14] = m[14] and 0xffff
            sel(t, m, 1 - b)
        }
        for (i in 0 until 16) { o[2 * i] = t[i].toByte(); o[2 * i + 1] = (t[i] shr 8).toByte() }
    }
    private fun unpack(o: LongArray, n: ByteArray) {
        for (i in 0 until 16) o[i] = (n[2 * i].toLong() and 0xff) + ((n[2 * i + 1].toLong() and 0xff) shl 8)
        o[15] = o[15] and 0x7fff
    }
    private fun add(o: LongArray, a: LongArray, b: LongArray) { for (i in 0 until 16) o[i] = a[i] + b[i] }
    private fun sub(o: LongArray, a: LongArray, b: LongArray) { for (i in 0 until 16) o[i] = a[i] - b[i] }
    private fun mul(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0 until 16) { val ai = a[i]; for (j in 0 until 16) t[i + j] += ai * b[j] }
        for (i in 0 until 15) t[i] += 38 * t[i + 16]
        for (i in 0 until 16) o[i] = t[i]
        car(o); car(o)
    }
    private fun inv(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 253 downTo 0) { mul(c, c, c); if (a != 2 && a != 4) mul(c, c, i) }
        System.arraycopy(c, 0, o, 0, 16)
    }
}

/** BLAKE2s (RFC 7693) with 1–32 byte output and an optional key (≤ 32 bytes). */
class Blake2s(private val outLen: Int = 32, key: ByteArray? = null) {
    private val h = IntArray(8)
    private val buf = ByteArray(64)
    private val m = IntArray(16)
    private val v = IntArray(16)
    private var bufLen = 0
    private var t = 0L

    init {
        val kl = key?.size ?: 0
        require(outLen in 1..32 && kl <= 32) { "BLAKE2s parameters" }
        System.arraycopy(IV, 0, h, 0, 8)
        h[0] = h[0] xor 0x01010000 xor (kl shl 8) xor outLen
        if (kl > 0) { System.arraycopy(key!!, 0, buf, 0, kl); bufLen = 64 }
    }

    fun update(data: ByteArray, off: Int = 0, len: Int = data.size - off): Blake2s {
        var o = off; var l = len
        while (l > 0) {
            if (bufLen == 64) { t += 64; compress(false); bufLen = 0 }
            val n = minOf(64 - bufLen, l)
            System.arraycopy(data, o, buf, bufLen, n)
            bufLen += n; o += n; l -= n
        }
        return this
    }

    fun final(): ByteArray {
        t += bufLen
        java.util.Arrays.fill(buf, bufLen, 64, 0)
        compress(true)
        val o = ByteArray(32)
        for (i in 0 until 8) putLe32(o, i * 4, h[i])
        return if (outLen == 32) o else o.copyOf(outLen)
    }

    private fun compress(last: Boolean) {
        for (i in 0 until 16) m[i] = le32(buf, i * 4)
        for (i in 0 until 8) { v[i] = h[i]; v[i + 8] = IV[i] }
        v[12] = v[12] xor t.toInt(); v[13] = v[13] xor (t ushr 32).toInt()
        if (last) v[14] = v[14].inv()
        for (r in 0 until 10) {
            val s = SIGMA[r]
            g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }

    private fun g(a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
        v[a] = v[a] + v[b] + x; v[d] = Integer.rotateRight(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]; v[b] = Integer.rotateRight(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + y; v[d] = Integer.rotateRight(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]; v[b] = Integer.rotateRight(v[b] xor v[c], 7)
    }

    companion object {
        private val IV = intArrayOf(0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(), 0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19)
        private val SIGMA = arrayOf(
            intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15), intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
            intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4), intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
            intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13), intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
            intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11), intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
            intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5), intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
        )

        fun hash(vararg parts: ByteArray): ByteArray { val b = Blake2s(); for (p in parts) b.update(p); return b.final() }
        /** Keyed BLAKE2s-128 (WireGuard's MAC). */
        fun mac(key: ByteArray, data: ByteArray, off: Int = 0, len: Int = data.size): ByteArray = Blake2s(16, key).update(data, off, len).final()

        fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
            val k = ByteArray(64)
            val kk = if (key.size > 64) hash(key) else key
            System.arraycopy(kk, 0, k, 0, kk.size)
            val ipad = ByteArray(64) { (k[it].toInt() xor 0x36).toByte() }
            val opad = ByteArray(64) { (k[it].toInt() xor 0x5c).toByte() }
            val inner = Blake2s().update(ipad)
            for (p in parts) inner.update(p)
            return Blake2s().update(opad).update(inner.final()).final()
        }
    }
}

/** ChaCha20-Poly1305 (RFC 8439) with WireGuard's nonce (4 zero bytes + 64-bit little-endian counter). */
class WgAead(k: ByteArray) {
    private val key = IntArray(8) { le32(k, it * 4) }
    private val spec = SecretKeySpec(k.copyOf(), "ChaCha20")
    private val enc: Cipher? = transform?.let { t -> runCatching { Cipher.getInstance(t) }.getOrNull() }
    private val dec: Cipher? = transform?.let { t -> runCatching { Cipher.getInstance(t) }.getOrNull() }
    private val nonce = ByteArray(12)

    init { require(k.size == 32) { "key must be 32 bytes" } }

    /** Encrypts plain[pOff, pOff+len) into dst[dOff …] (+16 tag). Not thread-safe – one instance per direction. */
    fun seal(counter: Long, plain: ByteArray, pOff: Int, len: Int, ad: ByteArray?, dst: ByteArray, dOff: Int) {
        nonce.fill(0); putLe64(nonce, 4, counter)
        if (enc != null) {
            enc.init(Cipher.ENCRYPT_MODE, spec, IvParameterSpec(nonce))
            if (ad != null && ad.isNotEmpty()) enc.updateAAD(ad)
            enc.doFinal(plain, pOff, len, dst, dOff)
            return
        }
        ChaChaMan.seal(key, nonce, plain, pOff, len, ad ?: EMPTY, dst, dOff)
    }

    /** Decrypts cipher[cOff, cOff+len) (incl. tag) into dst[dOff …]; false when the tag does not match. */
    fun open(counter: Long, cipher: ByteArray, cOff: Int, len: Int, ad: ByteArray?, dst: ByteArray, dOff: Int): Boolean {
        if (len < 16) return false
        nonce.fill(0); putLe64(nonce, 4, counter)
        if (dec != null) {
            return try {
                dec.init(Cipher.DECRYPT_MODE, spec, IvParameterSpec(nonce))
                if (ad != null && ad.isNotEmpty()) dec.updateAAD(ad)
                dec.doFinal(cipher, cOff, len, dst, dOff); true
            } catch (_: javax.crypto.AEADBadTagException) { false } catch (_: java.security.GeneralSecurityException) { false }
        }
        return ChaChaMan.open(key, nonce, cipher, cOff, len, ad ?: EMPTY, dst, dOff)
    }

    fun seal(counter: Long, plain: ByteArray, ad: ByteArray?): ByteArray = ByteArray(plain.size + 16).also { seal(counter, plain, 0, plain.size, ad, it, 0) }
    fun open(counter: Long, cipher: ByteArray, ad: ByteArray?): ByteArray? {
        if (cipher.size < 16) return null
        val o = ByteArray(cipher.size - 16)
        return if (open(counter, cipher, 0, cipher.size, ad, o, 0)) o else null
    }

    companion object {
        private val EMPTY = ByteArray(0)
        /** The platform cipher (Android 9+ / Java 11+ name it differently) – used only when it gives exactly our managed result. */
        private val transform: String? = listOf("ChaCha20/Poly1305/NoPadding", "ChaCha20-Poly1305").firstOrNull { works(it) }

        private fun works(t: String): Boolean = runCatching {
            val k = ByteArray(32) { it.toByte() }; val n = ByteArray(12).also { putLe64(it, 4, 7) }
            val pt = ByteArray(37) { (it * 3).toByte() }; val ad = byteArrayOf(1, 2, 3)
            val c = Cipher.getInstance(t)
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(n)); c.updateAAD(ad)
            val a = c.doFinal(pt)
            val b = ByteArray(pt.size + 16); ChaChaMan.seal(IntArray(8) { le32(k, it * 4) }, n, pt, 0, pt.size, ad, b, 0)
            MessageDigest.isEqual(a, b)
        }.getOrDefault(false)
        val implementation: String get() = if (transform != null) "system" else "managed"

        /** XChaCha20-Poly1305 (24-byte nonce) – only for WireGuard cookie replies. */
        fun xOpen(k: ByteArray, nonce24: ByteArray, nOff: Int, cipher: ByteArray, cOff: Int, len: Int, ad: ByteArray): ByteArray? {
            if (len < 16) return null
            val sub = ChaChaMan.hChaCha20(k, nonce24, nOff)
            val n = ByteArray(12); System.arraycopy(nonce24, nOff + 16, n, 4, 8)
            val o = ByteArray(len - 16)
            return if (ChaChaMan.open(IntArray(8) { le32(sub, it * 4) }, n, cipher, cOff, len, ad, o, 0)) o else null
        }
    }
}

/** Managed ChaCha20 + Poly1305 (poly1305-donna, 26-bit limbs). */
internal object ChaChaMan {
    private fun block(key: IntArray, counter: Int, nonce: ByteArray, o: IntArray) {
        var x0 = 0x61707865; var x1 = 0x3320646e; var x2 = 0x79622d32; var x3 = 0x6b206574
        var x4 = key[0]; var x5 = key[1]; var x6 = key[2]; var x7 = key[3]; var x8 = key[4]; var x9 = key[5]; var x10 = key[6]; var x11 = key[7]
        var x12 = counter; var x13 = le32(nonce, 0); var x14 = le32(nonce, 4); var x15 = le32(nonce, 8)
        val j12 = x12; val j13 = x13; val j14 = x14; val j15 = x15
        for (i in 0 until 10) {
            x0 += x4; x12 = Integer.rotateLeft(x12 xor x0, 16); x8 += x12; x4 = Integer.rotateLeft(x4 xor x8, 12); x0 += x4; x12 = Integer.rotateLeft(x12 xor x0, 8); x8 += x12; x4 = Integer.rotateLeft(x4 xor x8, 7)
            x1 += x5; x13 = Integer.rotateLeft(x13 xor x1, 16); x9 += x13; x5 = Integer.rotateLeft(x5 xor x9, 12); x1 += x5; x13 = Integer.rotateLeft(x13 xor x1, 8); x9 += x13; x5 = Integer.rotateLeft(x5 xor x9, 7)
            x2 += x6; x14 = Integer.rotateLeft(x14 xor x2, 16); x10 += x14; x6 = Integer.rotateLeft(x6 xor x10, 12); x2 += x6; x14 = Integer.rotateLeft(x14 xor x2, 8); x10 += x14; x6 = Integer.rotateLeft(x6 xor x10, 7)
            x3 += x7; x15 = Integer.rotateLeft(x15 xor x3, 16); x11 += x15; x7 = Integer.rotateLeft(x7 xor x11, 12); x3 += x7; x15 = Integer.rotateLeft(x15 xor x3, 8); x11 += x15; x7 = Integer.rotateLeft(x7 xor x11, 7)
            x0 += x5; x15 = Integer.rotateLeft(x15 xor x0, 16); x10 += x15; x5 = Integer.rotateLeft(x5 xor x10, 12); x0 += x5; x15 = Integer.rotateLeft(x15 xor x0, 8); x10 += x15; x5 = Integer.rotateLeft(x5 xor x10, 7)
            x1 += x6; x12 = Integer.rotateLeft(x12 xor x1, 16); x11 += x12; x6 = Integer.rotateLeft(x6 xor x11, 12); x1 += x6; x12 = Integer.rotateLeft(x12 xor x1, 8); x11 += x12; x6 = Integer.rotateLeft(x6 xor x11, 7)
            x2 += x7; x13 = Integer.rotateLeft(x13 xor x2, 16); x8 += x13; x7 = Integer.rotateLeft(x7 xor x8, 12); x2 += x7; x13 = Integer.rotateLeft(x13 xor x2, 8); x8 += x13; x7 = Integer.rotateLeft(x7 xor x8, 7)
            x3 += x4; x14 = Integer.rotateLeft(x14 xor x3, 16); x9 += x14; x4 = Integer.rotateLeft(x4 xor x9, 12); x3 += x4; x14 = Integer.rotateLeft(x14 xor x3, 8); x9 += x14; x4 = Integer.rotateLeft(x4 xor x9, 7)
        }
        o[0] = x0 + 0x61707865; o[1] = x1 + 0x3320646e; o[2] = x2 + 0x79622d32; o[3] = x3 + 0x6b206574
        o[4] = x4 + key[0]; o[5] = x5 + key[1]; o[6] = x6 + key[2]; o[7] = x7 + key[3]; o[8] = x8 + key[4]; o[9] = x9 + key[5]; o[10] = x10 + key[6]; o[11] = x11 + key[7]
        o[12] = x12 + j12; o[13] = x13 + j13; o[14] = x14 + j14; o[15] = x15 + j15
    }

    private fun xor(key: IntArray, nonce: ByteArray, counter0: Int, src: ByteArray, sOff: Int, len: Int, dst: ByteArray, dOff: Int) {
        val ks = IntArray(16); val kb = ByteArray(64)
        var off = 0; var counter = counter0
        while (off < len) {
            block(key, counter++, nonce, ks)
            for (i in 0 until 16) putLe32(kb, i * 4, ks[i])
            val n = minOf(64, len - off)
            for (i in 0 until n) dst[dOff + off + i] = (src[sOff + off + i].toInt() xor kb[i].toInt()).toByte()
            off += n
        }
    }

    private fun polyKey(key: IntArray, nonce: ByteArray): ByteArray {
        val ks = IntArray(16); block(key, 0, nonce, ks)
        return ByteArray(32).also { for (i in 0 until 8) putLe32(it, i * 4, ks[i]) }
    }

    fun seal(key: IntArray, nonce: ByteArray, plain: ByteArray, pOff: Int, len: Int, ad: ByteArray, dst: ByteArray, dOff: Int) {
        val pk = polyKey(key, nonce)
        xor(key, nonce, 1, plain, pOff, len, dst, dOff)
        tag(pk, ad, dst, dOff, len, dst, dOff + len)
    }

    fun open(key: IntArray, nonce: ByteArray, cipher: ByteArray, cOff: Int, len: Int, ad: ByteArray, dst: ByteArray, dOff: Int): Boolean {
        val n = len - 16
        val pk = polyKey(key, nonce)
        val t = ByteArray(16)
        tag(pk, ad, cipher, cOff, n, t, 0)
        var diff = 0
        for (i in 0 until 16) diff = diff or (t[i].toInt() xor cipher[cOff + n + i].toInt())
        if (diff != 0) return false
        xor(key, nonce, 1, cipher, cOff, n, dst, dOff)
        return true
    }

    fun hChaCha20(k: ByteArray, n: ByteArray, nOff: Int): ByteArray {
        val x = IntArray(16)
        x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574
        for (i in 0 until 8) x[4 + i] = le32(k, i * 4)
        for (i in 0 until 4) x[12 + i] = le32(n, nOff + i * 4)
        fun q(a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 16); x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 8); x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 7)
        }
        for (r in 0 until 10) { q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15); q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14) }
        val o = ByteArray(32)
        for (i in 0 until 4) putLe32(o, i * 4, x[i])
        for (i in 0 until 4) putLe32(o, 16 + i * 4, x[12 + i])
        return o
    }

    // ---- Poly1305 over (ad | pad16 | ct | pad16 | len(ad) | len(ct)); limbs held in Longs (values < 2^32)
    private const val M = 0x3ffffffL
    private const val U = 0xffffffffL

    private fun tag(key: ByteArray, ad: ByteArray, ct: ByteArray, ctOff: Int, ctLen: Int, out: ByteArray, oOff: Int) {
        val r0 = le32(key, 0).toLong() and U and M
        val r1 = ((le32(key, 3).toLong() and U) ushr 2) and 0x3ffff03L
        val r2 = ((le32(key, 6).toLong() and U) ushr 4) and 0x3ffc0ffL
        val r3 = ((le32(key, 9).toLong() and U) ushr 6) and 0x3f03fffL
        val r4 = ((le32(key, 12).toLong() and U) ushr 8) and 0x00fffffL
        val s1 = r1 * 5; val s2 = r2 * 5; val s3 = r3 * 5; val s4 = r4 * 5
        val h = LongArray(5)
        val blk = ByteArray(16)
        fun blocks(m: ByteArray, off: Int, len: Int) {
            var o = off; var l = len
            while (l > 0) {
                val src: ByteArray; val so: Int
                if (l >= 16) { src = m; so = o } else { blk.fill(0); System.arraycopy(m, o, blk, 0, l); src = blk; so = 0 }
                h[0] += (le32(src, so).toLong() and U) and M
                h[1] += ((le32(src, so + 3).toLong() and U) ushr 2) and M
                h[2] += ((le32(src, so + 6).toLong() and U) ushr 4) and M
                h[3] += ((le32(src, so + 9).toLong() and U) ushr 6) and M
                h[4] += ((le32(src, so + 12).toLong() and U) ushr 8) or (1L shl 24)
                val d0 = h[0] * r0 + h[1] * s4 + h[2] * s3 + h[3] * s2 + h[4] * s1
                var d1 = h[0] * r1 + h[1] * r0 + h[2] * s4 + h[3] * s3 + h[4] * s2
                var d2 = h[0] * r2 + h[1] * r1 + h[2] * r0 + h[3] * s4 + h[4] * s3
                var d3 = h[0] * r3 + h[1] * r2 + h[2] * r1 + h[3] * r0 + h[4] * s4
                var d4 = h[0] * r4 + h[1] * r3 + h[2] * r2 + h[3] * r1 + h[4] * r0
                var c = d0 ushr 26; h[0] = d0 and M
                d1 += c; c = d1 ushr 26; h[1] = d1 and M
                d2 += c; c = d2 ushr 26; h[2] = d2 and M
                d3 += c; c = d3 ushr 26; h[3] = d3 and M
                d4 += c; c = d4 ushr 26; h[4] = d4 and M
                h[0] += c * 5; c = h[0] ushr 26; h[0] = h[0] and M; h[1] += c
                o += 16; l -= 16
            }
        }
        blocks(ad, 0, ad.size)            // partial blocks are zero padded (AEAD) and keep the high bit
        blocks(ct, ctOff, ctLen)
        val lens = ByteArray(16); putLe64(lens, 0, ad.size.toLong()); putLe64(lens, 8, ctLen.toLong())
        blocks(lens, 0, 16)

        var h0 = h[0]; var h1 = h[1]; var h2 = h[2]; var h3 = h[3]; var h4 = h[4]
        var c = h1 ushr 26; h1 = h1 and M
        h2 += c; c = h2 ushr 26; h2 = h2 and M
        h3 += c; c = h3 ushr 26; h3 = h3 and M
        h4 += c; c = h4 ushr 26; h4 = h4 and M
        h0 += c * 5; c = h0 ushr 26; h0 = h0 and M
        h1 += c
        var g0 = h0 + 5; c = g0 ushr 26; g0 = g0 and M
        var g1 = h1 + c; c = g1 ushr 26; g1 = g1 and M
        var g2 = h2 + c; c = g2 ushr 26; g2 = g2 and M
        var g3 = h3 + c; c = g3 ushr 26; g3 = g3 and M
        val g4 = h4 + c - (1L shl 26)
        val mask = g4 shr 63                     // −1 when h < p (keep h), 0 otherwise (take g)
        h0 = (h0 and mask) or (g0 and mask.inv()); h1 = (h1 and mask) or (g1 and mask.inv())
        h2 = (h2 and mask) or (g2 and mask.inv()); h3 = (h3 and mask) or (g3 and mask.inv())
        h4 = (h4 and mask) or (g4 and mask.inv())
        h0 = (h0 or (h1 shl 26)) and U; h1 = ((h1 ushr 6) or (h2 shl 20)) and U
        h2 = ((h2 ushr 12) or (h3 shl 14)) and U; h3 = ((h3 ushr 18) or (h4 shl 8)) and U
        var f = h0 + (le32(key, 16).toLong() and U); putLe32(out, oOff, f.toInt())
        f = h1 + (le32(key, 20).toLong() and U) + (f ushr 32); putLe32(out, oOff + 4, f.toInt())
        f = h2 + (le32(key, 24).toLong() and U) + (f ushr 32); putLe32(out, oOff + 8, f.toInt())
        f = h3 + (le32(key, 28).toLong() and U) + (f ushr 32); putLe32(out, oOff + 12, f.toInt())
    }
}
