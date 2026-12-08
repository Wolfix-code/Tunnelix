package com.tunnelix.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** PEM helpers for OpenVPN profiles (inline <ca>, <cert>, <key>). */
object Pem {
    fun blocks(pem: String, type: String? = null): List<Pair<String, ByteArray>> {
        val out = ArrayList<Pair<String, ByteArray>>()
        val re = Regex("-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]*?)-----END \\1-----")
        for (m in re.findAll(pem)) {
            val t = m.groupValues[1]
            if (type != null && t != type) continue
            val body = m.groupValues[2].lines().map { it.trim() }.filter { it.isNotEmpty() && !it.contains(':') }.joinToString("")
            out += t to B64.decode(body)
        }
        return out
    }

    fun certificates(pem: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        return blocks(pem, "CERTIFICATE").map { cf.generateCertificate(ByteArrayInputStream(it.second)) as X509Certificate }
    }

    fun privateKey(pem: String): PrivateKey {
        val (type, der) = blocks(pem).firstOrNull { it.first.endsWith("PRIVATE KEY") } ?: throw IllegalArgumentException("No private key in <key>")
        val pkcs8 = when (type) {
            "PRIVATE KEY" -> der
            "RSA PRIVATE KEY" -> wrapPkcs8(byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x01) + byteArrayOf(0x05, 0x00), der)
            "EC PRIVATE KEY" -> {
                val curve = ecCurveOid(der) ?: throw IllegalArgumentException("EC key without curve parameters")
                wrapPkcs8(byteArrayOf(0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01) + curve, der)
            }
            else -> throw IllegalArgumentException("Unsupported key type '$type' (encrypted keys are not supported)")
        }
        for (alg in listOf("RSA", "EC", "Ed25519")) {
            try { return KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(pkcs8)) } catch (_: Exception) {}
        }
        throw IllegalArgumentException("Cannot read the private key")
    }

    /** SSL context for an OpenVPN control channel: optional client certificate + CA check (or trust-all). */
    fun sslContext(ca: String?, cert: String?, key: String?, verify: Boolean, log: VpnLogger?): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        val kms = if (cert != null && key != null) {
            val chain = certificates(cert)
            if (chain.isEmpty()) throw IllegalArgumentException("<cert> contains no certificate")
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()); ks.load(null, null)
            ks.setKeyEntry("client", privateKey(key), CharArray(0), chain.toTypedArray())
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); kmf.init(ks, CharArray(0))
            kmf.keyManagers
        } else null
        val cas = ca?.let { runCatching { certificates(it) }.getOrDefault(emptyList()) } ?: emptyList()
        val tms: Array<TrustManager> = if (verify && cas.isNotEmpty()) {
            val ts = KeyStore.getInstance(KeyStore.getDefaultType()); ts.load(null, null)
            cas.forEachIndexed { i, c -> ts.setCertificateEntry("ca$i", c) }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tmf.init(ts)
            tmf.trustManagers
        } else {
            if (verify) log?.w("OpenVPN: the profile has no <ca> – the server certificate cannot be verified")
            arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
            })
        }
        ctx.init(kms, tms, SecureRandom())
        return ctx
    }

    private fun derLen(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        n < 0x10000 -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
        else -> byteArrayOf(0x83.toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    }
    private fun tlv(tag: Int, v: ByteArray) = byteArrayOf(tag.toByte()) + derLen(v.size) + v

    private fun wrapPkcs8(algBody: ByteArray, keyDer: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x02, 0x01, 0x00))
        out.write(tlv(0x30, algBody))
        out.write(tlv(0x04, keyDer))
        return tlv(0x30, out.toByteArray())
    }

    /** Finds the namedCurve OID inside an SEC1 ECPrivateKey ([0] parameters). */
    private fun ecCurveOid(der: ByteArray): ByteArray? {
        var i = 0
        while (i < der.size - 2) {
            if ((der[i].toInt() and 0xFF) == 0xA0 && der[i + 2].toInt() == 0x06) {
                val l = der[i + 3].toInt() and 0xFF
                if (i + 4 + l <= der.size) return der.copyOfRange(i + 2, i + 4 + l)
            }
            i++
        }
        return null
    }
}
