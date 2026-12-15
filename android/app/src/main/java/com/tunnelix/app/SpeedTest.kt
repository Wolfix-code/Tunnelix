package com.tunnelix.app

import java.io.IOException
import java.io.InterruptedIOException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.Locale

/**
 * v2.2: download speed test. Downloads a large file through a local proxy (the server under test) for up to
 * [MAX_MS] and returns the average rate from the first received byte on, so the connection setup does not count.
 */
object SpeedTest {
    /** Tried in order; the first one that answers is used. */
    val URLS = listOf(
        "https://speed.cloudflare.com/__down?bytes=90000000",   // Cloudflare refuses ≥ 100 MB
        "https://proof.ovh.net/files/100Mb.dat",
    )
    const val MAX_MS = 10_000L
    private const val MIN_BYTES = 32 * 1024

    fun localProxy(port: Int) = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))

    /** Blocking. Returns kbit/s (≥ 1) or throws. */
    fun measure(proxy: Proxy, cancelled: () -> Boolean = { false }, maxMs: Long = MAX_MS): Int {
        var last: Exception? = null
        for (u in URLS) {
            if (cancelled()) throw InterruptedIOException("Cancelled")
            try { return one(u, proxy, cancelled, maxMs) } catch (e: Exception) { last = e }
        }
        throw last ?: IOException("No download address")
    }

    private fun one(url: String, proxy: Proxy, cancelled: () -> Boolean, maxMs: Long): Int {
        val c = URL(url).openConnection(proxy) as HttpURLConnection
        c.connectTimeout = 12000; c.readTimeout = 8000; c.useCaches = false; c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) Tunnelix speed test")
        c.setRequestProperty("Accept-Encoding", "identity")
        try {
            val code = c.responseCode
            if (code !in 200..299) throw IOException("HTTP $code from ${URL(url).host}")
            val ins = c.inputStream
            val buf = ByteArray(64 * 1024)
            var total = 0L
            val t0 = System.nanoTime()
            val end = t0 + maxMs * 1_000_000
            while (System.nanoTime() < end) {
                if (cancelled()) throw InterruptedIOException("Cancelled")
                val n = ins.read(buf)
                if (n < 0) break
                total += n
            }
            val sec = ((System.nanoTime() - t0) / 1e9).coerceAtLeast(0.05)
            if (total < MIN_BYTES) throw IOException("Only $total bytes received")
            return (total * 8 / 1000.0 / sec).toInt().coerceAtLeast(1)
        } finally { runCatching { c.disconnect() } }
    }

    fun format(kbps: Int): String = when {
        kbps >= 100_000 -> String.format(Locale.US, "%.0f Mbps", kbps / 1000.0)
        kbps >= 1000 -> String.format(Locale.US, "%.1f Mbps", kbps / 1000.0)
        else -> "$kbps kbps"
    }
}
