package com.tunnelix.core

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.zip.GZIPInputStream

/**
 * v1.5.3: offline IP → country lookup for server flags. Replaces the plain-HTTP ip-api.com requests, which told a
 * third party (and anyone on the path) every server address in the list. Data: DB-IP "IP to Country Lite"
 * (CC BY 4.0, https://db-ip.com), shared/geo-country.bin.gz built by tools/make-geo.py. Loaded on first use (~5 MB RAM).
 */
object GeoDb {
    const val ATTRIBUTION = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0"

    private class Data(
        val cc: Array<String>, val v4: IntArray, val v4c: ByteArray, val v6: LongArray, val v6c: ByteArray, val date: Int,
    )

    private val data: Data? by lazy { load() }

    /** Build date of the database (yyyymmdd), 0 when it could not be loaded. */
    val date: Int get() = data?.date ?: 0

    private fun load(): Data? = try {
        val raw = (GeoDb::class.java.getResourceAsStream("/geo-country.bin.gz") ?: throw IllegalStateException("missing")).use { res ->
            GZIPInputStream(res).use { gz -> ByteArrayOutputStream(5_000_000).also { gz.copyTo(it) }.toByteArray() }
        }
        val r = Reader(raw)
        require(raw.size > 10 && String(raw, 0, 4, Charsets.US_ASCII) == "TXG1")
        r.p = 4
        val date = r.u32().toInt()
        val n = r.u16()
        val cc = Array(n) { String(charArrayOf(raw[r.p].toInt().toChar(), raw[r.p + 1].toInt().toChar())).also { r.p += 2 } }
        val n4 = r.u32().toInt()
        val v4 = IntArray(n4); val v4c = ByteArray(n4)
        var acc = 0L
        for (i in 0 until n4) { acc += r.varint(); v4[i] = (acc xor 0x80000000L).toInt(); v4c[i] = raw[r.p++] }   // stored sign-flipped for signed binary search
        val n6 = r.u32().toInt()
        val v6 = LongArray(n6); val v6c = ByteArray(n6)
        acc = 0L
        for (i in 0 until n6) { acc += r.varint(); v6[i] = acc xor Long.MIN_VALUE; v6c[i] = raw[r.p++] }
        Data(cc, v4, v4c, v6, v6c, date)
    } catch (_: Throwable) { null }

    private class Reader(val b: ByteArray) {
        var p = 0
        fun u16(): Int { val v = (b[p].toInt() and 0xFF shl 8) or (b[p + 1].toInt() and 0xFF); p += 2; return v }
        fun u32(): Long { var v = 0L; repeat(4) { v = (v shl 8) or (b[p++].toLong() and 0xFF) }; return v }
        fun varint(): Long {
            var v = 0L; var shift = 0
            while (true) { val x = b[p++].toInt() and 0xFF; v = v or ((x and 0x7F).toLong() shl shift); if (x and 0x80 == 0) return v; shift += 7 }
        }
    }

    /** ISO country code (upper case) of [ip], or null (private / unknown / database missing). */
    fun country(ip: InetAddress): String? {
        val d = data ?: return null
        val b = ip.address
        return when {
            ip is Inet4Address || b.size == 4 -> {
                val v = ((b[0].toLong() and 0xFF shl 24) or (b[1].toLong() and 0xFF shl 16) or (b[2].toLong() and 0xFF shl 8) or (b[3].toLong() and 0xFF))
                val i = floor(d.v4, (v xor 0x80000000L).toInt())
                if (i < 0) null else code(d, d.v4c[i])
            }
            ip is Inet6Address && b.size == 16 -> {
                var v = 0L; for (k in 0 until 8) v = (v shl 8) or (b[k].toLong() and 0xFF)
                val i = floor(d.v6, v xor Long.MIN_VALUE)
                if (i < 0) null else code(d, d.v6c[i])
            }
            else -> null
        }
    }

    private fun code(d: Data, idx: Byte): String? = d.cc[idx.toInt() and 0xFF].takeIf { it != "--" && it != "ZZ" }

    private fun floor(a: IntArray, v: Int): Int { val i = java.util.Arrays.binarySearch(a, v); return if (i >= 0) i else -i - 2 }
    private fun floor(a: LongArray, v: Long): Int { val i = java.util.Arrays.binarySearch(a, v); return if (i >= 0) i else -i - 2 }

    /** Country of a host name or IP literal: resolves with the system resolver, then looks up offline. Call off the UI thread. */
    fun countryOfHost(host: String): String? {
        val h = host.trim().trim('[', ']')
        if (h.isEmpty()) return null
        return try {
            InetAddress.getAllByName(h).sortedBy { if (it is Inet4Address) 0 else 1 }.firstNotNullOfOrNull { country(it) }
        } catch (_: Exception) { null }
    }
}
