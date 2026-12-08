package com.tunnelix.core

import java.security.MessageDigest

/** Pure-Kotlin MD4 (RFC 1320). Android does not ship an MD4 provider, so we implement it. */
object Md4 {
    private fun rotl(x: Int, s: Int) = (x shl s) or (x ushr (32 - s))

    fun digest(input: ByteArray): ByteArray {
        val bitLen = input.size.toLong() * 8
        val padLen = ((56 - (input.size + 1) % 64) + 64) % 64
        val msg = ByteArray(input.size + 1 + padLen + 8)
        System.arraycopy(input, 0, msg, 0, input.size)
        msg[input.size] = 0x80.toByte()
        for (i in 0 until 8) msg[msg.size - 8 + i] = (bitLen ushr (8 * i)).toByte()

        val h = intArrayOf(0x67452301, 0xefcdab89.toInt(), 0x98badcfe.toInt(), 0x10325476)
        val x = IntArray(16)
        val r2 = intArrayOf(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        val r3 = intArrayOf(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        val s1 = intArrayOf(3, 7, 11, 19); val s2 = intArrayOf(3, 5, 9, 13); val s3 = intArrayOf(3, 9, 11, 15)
        for (blk in 0 until msg.size / 64) {
            for (i in 0 until 16) {
                val o = blk * 64 + i * 4
                x[i] = (msg[o].toInt() and 0xff) or ((msg[o + 1].toInt() and 0xff) shl 8) or
                        ((msg[o + 2].toInt() and 0xff) shl 16) or ((msg[o + 3].toInt() and 0xff) shl 24)
            }
            val s = h.copyOf()
            for (i in 0 until 16) {
                val t = (4 - (i and 3)) and 3
                val b = s[(t + 1) and 3]; val c = s[(t + 2) and 3]; val d = s[(t + 3) and 3]
                s[t] = rotl(s[t] + ((b and c) or (b.inv() and d)) + x[i], s1[i and 3])
            }
            for (i in 0 until 16) {
                val t = (4 - (i and 3)) and 3
                val b = s[(t + 1) and 3]; val c = s[(t + 2) and 3]; val d = s[(t + 3) and 3]
                s[t] = rotl(s[t] + ((b and c) or (b and d) or (c and d)) + x[r2[i]] + 0x5A827999, s2[i and 3])
            }
            for (i in 0 until 16) {
                val t = (4 - (i and 3)) and 3
                val b = s[(t + 1) and 3]; val c = s[(t + 2) and 3]; val d = s[(t + 3) and 3]
                s[t] = rotl(s[t] + (b xor c xor d) + x[r3[i]] + 0x6ED9EBA1, s3[i and 3])
            }
            for (i in 0 until 4) h[i] += s[i]
        }
        val out = ByteArray(16)
        for (i in 0 until 4) for (j in 0 until 4) out[i * 4 + j] = (h[i] ushr (8 * j)).toByte()
        return out
    }
}

/** Minimal single-block DES (ECB, encrypt only) used by MS-CHAPv2. */
object Des {
    private val IP = intArrayOf(58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
        57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7)
    private val FP = intArrayOf(40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
        36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25)
    private val E = intArrayOf(32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,
        24,25,26,27,28,29,28,29,30,31,32,1)
    private val P = intArrayOf(16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25)
    private val PC1 = intArrayOf(57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
        63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4)
    private val PC2 = intArrayOf(14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
        41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32)
    private val SHIFTS = intArrayOf(1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1)
    private val S = arrayOf(
        intArrayOf(14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13),
        intArrayOf(15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9),
        intArrayOf(10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12),
        intArrayOf(7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14),
        intArrayOf(2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3),
        intArrayOf(12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13),
        intArrayOf(4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12),
        intArrayOf(13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11))

    private fun permute(input: Long, inBits: Int, table: IntArray): Long {
        var out = 0L
        for (p in table) out = (out shl 1) or ((input ushr (inBits - p)) and 1L)
        return out
    }

    private fun toLong(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[off + i].toLong() and 0xff)
        return v
    }

    fun encryptBlock(key8: ByteArray, block8: ByteArray): ByteArray {
        val k56 = permute(toLong(key8, 0), 64, PC1)
        var c = (k56 ushr 28) and 0xFFFFFFF
        var d = k56 and 0xFFFFFFF
        val sub = LongArray(16)
        for (i in 0 until 16) {
            repeat(SHIFTS[i]) {
                c = ((c shl 1) or (c ushr 27)) and 0xFFFFFFF
                d = ((d shl 1) or (d ushr 27)) and 0xFFFFFFF
            }
            sub[i] = permute((c shl 28) or d, 56, PC2)
        }
        val ip = permute(toLong(block8, 0), 64, IP)
        var l = (ip ushr 32) and 0xFFFFFFFFL
        var r = ip and 0xFFFFFFFFL
        for (i in 0 until 16) {
            val x = permute(r, 32, E) xor sub[i]
            var sOut = 0L
            for (j in 0 until 8) {
                val b = ((x ushr (42 - 6 * j)) and 0x3F).toInt()
                val row = ((b and 0x20) ushr 4) or (b and 1)
                val col = (b ushr 1) and 0xF
                sOut = (sOut shl 4) or S[j][row * 16 + col].toLong()
            }
            val f = permute(sOut, 32, P)
            val nr = l xor f
            l = r; r = nr
        }
        val out = permute((r shl 32) or l, 64, FP)
        return ByteArray(8) { (out ushr (56 - 8 * it)).toByte() }
    }

    /** Expands a 7-byte key into an 8-byte DES key (parity bits left as zero, they are ignored). */
    fun expandKey(k7: ByteArray, off: Int): ByteArray {
        val b = ByteArray(7) { k7[off + it] }
        val k = ByteArray(8)
        fun u(i: Int) = b[i].toInt() and 0xff
        k[0] = (u(0) and 0xFE).toByte()
        for (i in 1..6) k[i] = (((u(i - 1) shl (8 - i)) or (u(i) ushr i)) and 0xFE).toByte()
        k[7] = ((u(6) shl 1) and 0xFE).toByte()
        return k
    }
}

/** MS-CHAPv2 (RFC 2759) + MPPE key derivation (RFC 3079) + SSTP HLAK. */
object MsChapV2 {
    private fun sha1(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-1"); parts.forEach { md.update(it) }; return md.digest()
    }

    fun ntPasswordHash(password: String): ByteArray = Md4.digest(password.toByteArray(Charsets.UTF_16LE))

    fun challengeHash(peerChallenge: ByteArray, authChallenge: ByteArray, user: String): ByteArray =
        sha1(peerChallenge, authChallenge, user.toByteArray(Charsets.UTF_8)).copyOf(8)

    fun challengeResponse(challenge8: ByteArray, pwHash: ByteArray): ByteArray {
        val z = pwHash.copyOf(21)
        val out = ByteArray(24)
        for (i in 0 until 3) System.arraycopy(Des.encryptBlock(Des.expandKey(z, i * 7), challenge8), 0, out, i * 8, 8)
        return out
    }

    fun ntResponse(authChallenge: ByteArray, peerChallenge: ByteArray, user: String, password: String): ByteArray =
        challengeResponse(challengeHash(peerChallenge, authChallenge, user), ntPasswordHash(password))

    fun authenticatorResponse(password: String, ntResponse: ByteArray, peerChallenge: ByteArray,
                              authChallenge: ByteArray, user: String): String {
        val magic1 = "Magic server to client signing constant".toByteArray(Charsets.US_ASCII)
        val magic2 = "Pad to make it do more than one iteration".toByteArray(Charsets.US_ASCII)
        val hh = Md4.digest(ntPasswordHash(password))
        val d1 = sha1(hh, ntResponse, magic1)
        val d2 = sha1(d1, challengeHash(peerChallenge, authChallenge, user), magic2)
        return "S=" + d2.joinToString("") { "%02X".format(it.toInt() and 0xff) }
    }

    fun masterKey(password: String, ntResponse: ByteArray): ByteArray {
        val hh = Md4.digest(ntPasswordHash(password))
        return sha1(hh, ntResponse, "This is the MPPE Master Key".toByteArray(Charsets.US_ASCII)).copyOf(16)
    }

    private val PAD1 = ByteArray(40)
    private val PAD2 = ByteArray(40) { 0xF2.toByte() }
    private val MAGIC2 = "On the client side, this is the send key; on the server side, it is the receive key.".toByteArray(Charsets.US_ASCII)
    private val MAGIC3 = "On the client side, this is the receive key; on the server side, it is the send key.".toByteArray(Charsets.US_ASCII)

    fun clientSendKey(mk: ByteArray) = sha1(mk, PAD1, MAGIC2, PAD2).copyOf(16)
    fun clientRecvKey(mk: ByteArray) = sha1(mk, PAD1, MAGIC3, PAD2).copyOf(16)

    /** SSTP Higher-Layer Authentication Key: client MasterSendKey || client MasterReceiveKey. */
    fun hlak(password: String, ntResponse: ByteArray): ByteArray {
        val mk = masterKey(password, ntResponse)
        return clientSendKey(mk) + clientRecvKey(mk)
    }
}

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }
fun String.unhex(): ByteArray = replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
