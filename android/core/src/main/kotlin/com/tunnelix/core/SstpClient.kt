package com.tunnelix.core

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** Result of a successful SSTP + PPP negotiation. */
class NegotiatedInfo(
    val localIPv4: Inet4Address?,
    val remoteIPv4: Inet4Address?,
    val localIPv6: Inet6Address?,
    val dnsServers: List<InetAddress>,
    val mtu: Int,
    val serverAddress: InetAddress?,
    val sni: String?,
    val tlsProtocol: String,
    val cipherSuite: String,
    val auth: String,
)

/**
 * A complete MS-SSTP client: TCP (optionally through an HTTP proxy) -> TLS (custom SNI / version) ->
 * HTTP SSTP_DUPLEX_POST -> SSTP control -> PPP (LCP, PAP/CHAP/MS-CHAPv2, IPCP, IPV6CP) with crypto binding.
 *
 * Threading: one reader thread, one single-threaded scheduler that owns all protocol state,
 * and the caller's tunnel-reader thread which calls [sendIpPacket].
 */
class SstpClient(
    private val cfg: VpnConfig,
    private val log: VpnLogger,
    private val protect: (Socket) -> Boolean = { true },
    private val hostnameVerifier: HostnameVerifier? = null,
) : IpTunnel {
    /** Called on the reader thread for every IP packet received from the tunnel. */
    @Volatile override var packetSink: ((ByteArray, Int, Int) -> Unit)? = null
    /** Called once when an *established* session ends (reason, isError). */
    @Volatile override var onClosed: ((String, Boolean) -> Unit)? = null

    /** False when VpnService.protect() failed for the transport socket. */
    @Volatile override var socketProtected = true; private set

    override val rxBytes = AtomicLong()
    override val txBytes = AtomicLong()

    private companion object {
        const val PROTO_LCP = 0xC021; const val PROTO_PAP = 0xC023; const val PROTO_CHAP = 0xC223
        const val PROTO_IPCP = 0x8021; const val PROTO_IPV6CP = 0x8057
        const val PROTO_IPV4 = 0x0021; const val PROTO_IPV6 = 0x0057
        const val MSG_CONNECT_REQ = 1; const val MSG_CONNECT_ACK = 2; const val MSG_CONNECT_NAK = 3
        const val MSG_CONNECTED = 4; const val MSG_ABORT = 5; const val MSG_DISCONNECT = 6
        const val MSG_DISCONNECT_ACK = 7; const val MSG_ECHO_REQ = 8; const val MSG_ECHO_RESP = 9
        const val RETRY_MS = 3000L; const val MAX_RETRIES = 10
    }

    private enum class Auth { NONE, PAP, MSCHAPV2, CHAP_MD5 }
    private enum class Ncp { PENDING, UP, FAILED }

    private val rnd = SecureRandom()
    private val exec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "sstp-ctl").apply { isDaemon = true }
    }
    private val closed = AtomicBoolean(false)
    private val ready = CountDownLatch(1)
    @Volatile private var established = false
    @Volatile private var failure: String? = null
    @Volatile private var lastRx = System.currentTimeMillis()

    private var rawSocket: Socket? = null
    private var ssl: SSLSocket? = null
    private lateinit var input: DataInputStream
    private lateinit var output: OutputStream
    private val writeLock = Any()
    private val txBuf = ByteArray(65536 + 16)
    private var usedSni: String? = null
    private var serverAddr: InetAddress? = null
    private var certDer: ByteArray = ByteArray(0)

    // SSTP crypto binding
    private var cbNonce: ByteArray? = null
    private var cbSha256 = true
    private var hlak = ByteArray(32)

    // LCP
    private var phase = "SSTP"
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

    // ------------------------------------------------------------------ public API

    /** Blocks until the tunnel is ready (or throws). */
    override fun connect(): NegotiatedInfo {
        log.i("Connecting to ${cfg.host}:${cfg.port} (TLS=${cfg.sslVersion.label}, auth=${cfg.authMethod.label})")
        var lastErr: Exception? = null
        for (sni in cfg.sniCandidates()) {
            if (closed.get()) throw IOException("Cancelled")
            try {
                try { openTransport(sni) }
                catch (r: FallbackRetry) {
                    try { rawSocket?.close() } catch (_: Exception) {}
                    forcedAddr = r.addr
                    openTransport(sni)
                }
                httpHandshake()
                lastErr = null
                break
            } catch (e: Exception) {
                lastErr = e
                log.w("Attempt with SNI=${sni ?: "(server host)"} failed: ${e.javaClass.simpleName}: ${e.message}")
                try { ssl?.close() } catch (_: Exception) {}
                try { rawSocket?.close() } catch (_: Exception) {}
            }
        }
        if (lastErr != null) {
            closed.set(true); exec.shutdownNow()
            throw IOException(lastErr.message ?: lastErr.javaClass.simpleName, lastErr)
        }
        ssl!!.soTimeout = 0
        Thread(::readLoop, "sstp-rx").apply { isDaemon = true }.start()
        exec.execute {
            sendControl(MSG_CONNECT_REQ, listOf(1 to byteArrayOf(0, 1))) // Encapsulated protocol = PPP
            log.d("SSTP: Call Connect Request sent")
        }
        exec.schedule({ if (cbNonce == null && !closed.get()) fail("No SSTP Call Connect ACK from server") }, 15, TimeUnit.SECONDS)
        exec.schedule({ if (!established && !closed.get()) fail("PPP negotiation timed out (phase=$phase)") },
            (cfg.connectTimeoutMs + 30000).toLong(), TimeUnit.MILLISECONDS)
        ready.await()
        if (!established) throw IOException(failure ?: "Cancelled")
        return info!!
    }

    override fun disconnect() = close("Disconnected by user", false)

    override val isClosed get() = closed.get()

    /** Sends one IP packet (IPv4 or IPv6) into the tunnel. Must be called from a single thread. */
    override fun sendIpPacket(buf: ByteArray, off: Int, len: Int) {
        if (len <= 0 || !established || closed.get()) return
        Mss.clamp(buf, off, len, minOf(cfg.mtu, peerMru))
        val ver = (buf[off].toInt() ushr 4) and 0xF
        val proto = when {
            ver == 4 && v4 == Ncp.UP -> PROTO_IPV4
            ver == 6 && v6 == Ncp.UP -> PROTO_IPV6
            else -> return
        }
        if (len > 4000) return
        synchronized(writeLock) {
            val total = len + 8
            txBuf[0] = 0x10; txBuf[1] = 0
            txBuf[2] = ((total ushr 8) and 0x0F).toByte(); txBuf[3] = total.toByte()
            txBuf[4] = 0xFF.toByte(); txBuf[5] = 0x03
            txBuf[6] = (proto ushr 8).toByte(); txBuf[7] = proto.toByte()
            System.arraycopy(buf, off, txBuf, 8, len)
            try {
                output.write(txBuf, 0, total)
            } catch (e: IOException) {
                exec.execute { fail("Write failed: ${e.message}") }
                return
            }
        }
        txBytes.addAndGet(len.toLong())
    }

    // ------------------------------------------------------------------ transport

    private class FallbackRetry(val addr: InetAddress) : java.io.IOException("retry with fallback IP")
    @Volatile private var forcedAddr: InetAddress? = null

    /**
     * Resolves the server host. DNS in filtered networks can fail or return fake answers (private ranges, or the
     * 10.10.34.x block page used in Iran) – then the IP from the VPN Gate list is used instead.
     */
    private fun resolveServer(): InetAddress {
        forcedAddr?.let { return it }
        if (isIpLiteral(cfg.host)) return InetAddress.getByName(cfg.host)
        val fb = cfg.fallbackIp.takeIf { it.isNotBlank() }
        val a = try { resolve(cfg.host) } catch (e: Exception) {
            if (fb == null) throw e
            log.w("DNS lookup of ${cfg.host} failed (${e.message}); using the listed IP $fb")
            return InetAddress.getByName(fb)
        }
        if (fb != null && looksFake(a)) {
            log.w("DNS returned ${a.hostAddress} for ${cfg.host} (looks filtered/fake); using the listed IP $fb")
            return InetAddress.getByName(fb)
        }
        return a
    }

    private fun looksFake(a: InetAddress): Boolean {
        if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isSiteLocalAddress || a.isLinkLocalAddress) return true
        val b = a.address
        return a is Inet4Address && (b[0].toInt() and 0xFF) == 10   // 10.10.34.x etc.
    }

    private fun resolve(host: String): InetAddress {
        val all = HostResolver.resolve(host, "sstp")
        return all.firstOrNull { it is Inet4Address } ?: all.first()
    }

    private fun openTransport(sni: String?) {
        val timeout = cfg.connectTimeoutMs
        val raw = Socket()
        rawSocket = raw
        // Setting an option forces the platform to create the underlying file descriptor. On Android,
        // VpnService.protect(Socket) on a socket without an fd throws NullPointerException.
        raw.tcpNoDelay = true
        raw.soTimeout = timeout
        raw.keepAlive = true
        socketProtected = try { protect(raw) } catch (e: Exception) { log.w("protect() failed: ${e.javaClass.simpleName}: ${e.message}"); false }
        if (!socketProtected) log.w("Could not protect the SSTP socket from VPN routing (the app will be excluded from the tunnel instead)")
        if (cfg.proxyEnabled && cfg.proxyHost.isNotBlank()) {
            val paddr = resolve(cfg.proxyHost)
            log.i("Connecting to HTTP proxy ${cfg.proxyHost} (${paddr.hostAddress}):${cfg.proxyPort}")
            raw.connect(InetSocketAddress(paddr, cfg.proxyPort), timeout)
            serverAddr = paddr
            proxyConnect(raw)
        } else {
            val addr = resolveServer()
            log.i("Resolved ${cfg.host} -> ${addr.hostAddress}; opening TCP connection")
            try { raw.connect(InetSocketAddress(addr, cfg.port), timeout) }
            catch (e: java.io.IOException) {
                val fb = cfg.fallbackIp.takeIf { it.isNotBlank() && it != addr.hostAddress }?.let { InetAddress.getByName(it) } ?: throw e
                // the DNS answer may be fake (filtering) – retry the address from the VPN Gate list on a fresh socket
                log.w("TCP connect to ${addr.hostAddress} failed (${e.message}); retrying with the listed IP ${fb.hostAddress}")
                throw FallbackRetry(fb)
            }
            serverAddr = addr
        }
        log.d("TCP connected (${raw.localSocketAddress} -> ${raw.remoteSocketAddress})")

        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, if (cfg.verifyCert) null else trustAll, rnd)
        val sniName = sni ?: cfg.host
        val s = ctx.socketFactory.createSocket(raw, sniName, cfg.port, true) as SSLSocket
        ssl = s
        val supported = s.supportedProtocols.toSet()
        val wanted = cfg.sslVersion.javaNames.filter { it in supported }
        if (wanted.isEmpty()) throw IOException("${cfg.sslVersion.label} is not supported on this device")
        s.enabledProtocols = wanted.toTypedArray()
        val p = s.sslParameters
        p.serverNames = if (isIpLiteral(sniName)) emptyList() else listOf(SNIHostName(sniName))
        if (cfg.verifyCert && hostnameVerifier == null) p.endpointIdentificationAlgorithm = "HTTPS"
        s.sslParameters = p
        log.i("TLS handshake (SNI=${if (isIpLiteral(sniName)) "none" else sniName}, versions=${wanted.joinToString()})")
        s.startHandshake()
        val session = s.session
        if (cfg.verifyCert && hostnameVerifier != null && !hostnameVerifier.verify(sniName, session))
            throw SSLPeerUnverifiedException("Certificate does not match $sniName")
        val cert = session.peerCertificates[0] as X509Certificate
        certDer = cert.encoded
        usedSni = if (isIpLiteral(sniName)) null else sniName
        log.i("TLS established: ${session.protocol}, ${session.cipherSuite}")
        log.d("Server certificate: ${cert.subjectX500Principal.name} (issuer ${cert.issuerX500Principal.name})")
        input = DataInputStream(BufferedInputStream(s.inputStream, 65536))
        output = s.outputStream
    }

    private fun proxyConnect(raw: Socket) {
        val h = if (cfg.host.contains(':')) "[${cfg.host}]" else cfg.host
        val target = "$h:${cfg.port}"
        val sb = StringBuilder("CONNECT $target HTTP/1.1\r\nHost: $target\r\nUser-Agent: Tunnelix/1.5\r\nProxy-Connection: Keep-Alive\r\n")
        if (cfg.proxyUser.isNotEmpty())
            sb.append("Proxy-Authorization: Basic ").append(base64("${cfg.proxyUser}:${cfg.proxyPass}".toByteArray())).append("\r\n")
        sb.append("\r\n")
        raw.getOutputStream().write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        val resp = readHttpHead(raw.getInputStream())
        val status = resp.lineSequence().first()
        log.d("Proxy: $status")
        if (!Regex("^HTTP/\\d(\\.\\d)? 200").containsMatchIn(status)) throw IOException("Proxy refused CONNECT: $status")
    }

    private fun httpHandshake() {
        val corr = UUID.randomUUID().toString().uppercase()
        val req = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
                "Content-Length: 18446744073709551615\r\n" +
                "Host: ${cfg.host}\r\n" +
                "SSTPCORRELATIONID: {$corr}\r\n\r\n"
        output.write(req.toByteArray(Charsets.ISO_8859_1))
        output.flush()
        val resp = readHttpHead(input)
        val status = resp.lineSequence().first()
        log.d("HTTP: $status")
        if (!status.contains(" 200")) throw IOException("SSTP HTTP handshake rejected: $status")
    }

    private fun readHttpHead(ins: InputStream): String {
        val sb = StringBuilder()
        var state = 0
        while (sb.length < 16384) {
            val c = ins.read()
            if (c < 0) throw IOException("Connection closed during HTTP handshake")
            sb.append(c.toChar())
            state = when {
                c == '\r'.code && (state == 0 || state == 2) -> state + 1
                c == '\n'.code && (state == 1 || state == 3) -> state + 1
                else -> 0
            }
            if (state == 4) return sb.toString()
        }
        throw IOException("HTTP header too long")
    }

    // ------------------------------------------------------------------ reading

    private fun readLoop() {
        val hdr = ByteArray(4)
        val buf = ByteArray(8192)
        try {
            while (!closed.get()) {
                input.readFully(hdr)
                val isCtl = (hdr[1].toInt() and 1) == 1
                val len = ((hdr[2].toInt() and 0x0F) shl 8) or (hdr[3].toInt() and 0xFF)
                if (len < 4) throw IOException("Invalid SSTP packet length $len")
                val n = len - 4
                input.readFully(buf, 0, n)
                lastRx = System.currentTimeMillis()
                if (isCtl) {
                    val body = buf.copyOf(n)
                    exec.execute { safe { handleControl(body) } }
                } else handlePppFrame(buf, n)
            }
        } catch (e: Exception) {
            if (!closed.get()) exec.execute { fail("Connection lost: ${e.message ?: e.javaClass.simpleName}") }
        }
    }

    private fun handlePppFrame(buf: ByteArray, len: Int) {
        var off = 0
        if (len >= 2 && buf[0] == 0xFF.toByte() && buf[1] == 0x03.toByte()) off = 2
        if (off >= len) return
        val proto: Int
        if ((buf[off].toInt() and 1) == 1) { proto = buf[off].toInt() and 0xFF; off += 1 }
        else { if (off + 2 > len) return; proto = u16(buf, off); off += 2 }
        val n = len - off
        when (proto) {
            PROTO_IPV4, PROTO_IPV6 -> {
                if (!established) return
                rxBytes.addAndGet(n.toLong())
                try { packetSink?.invoke(buf, off, n) } catch (e: Exception) { log.w("Tunnel write error: ${e.message}") }
            }
            else -> {
                val data = buf.copyOfRange(off, len)
                exec.execute { safe { handlePppControl(proto, data) } }
            }
        }
    }

    private inline fun safe(block: () -> Unit) {
        try { block() } catch (e: Exception) { fail("Internal error: ${e.javaClass.simpleName}: ${e.message}") }
    }

    // ------------------------------------------------------------------ SSTP control

    private fun handleControl(b: ByteArray) {
        if (b.size < 4) return
        val type = u16(b, 0)
        val attrs = parseAttributes(b)
        when (type) {
            MSG_CONNECT_ACK -> {
                val cb = attrs.firstOrNull { it.first == 4 }?.second
                if (cb != null && cb.size >= 36) {
                    val mask = cb[3].toInt() and 0xFF
                    cbSha256 = (mask and 2) != 0
                    cbNonce = cb.copyOfRange(4, 36)
                } else cbNonce = ByteArray(32)
                log.i("SSTP: Call Connect ACK (crypto binding ${if (cbSha256) "SHA-256" else "SHA-1"})")
                phase = "LCP"
                sendLcpConfReq()
            }
            MSG_CONNECT_NAK -> fail("Server rejected SSTP call (Call Connect NAK)${statusText(attrs)}")
            MSG_ABORT -> fail("Server aborted the SSTP call${statusText(attrs)}")
            MSG_DISCONNECT -> {
                sendControl(MSG_DISCONNECT_ACK, emptyList())
                fail("Server disconnected the SSTP call${statusText(attrs)}")
            }
            MSG_DISCONNECT_ACK -> {}
            MSG_ECHO_REQ -> sendControl(MSG_ECHO_RESP, emptyList())
            MSG_ECHO_RESP -> {}
            else -> log.d("SSTP: unknown control message $type")
        }
    }

    private fun statusText(attrs: List<Pair<Int, ByteArray>>): String {
        val st = attrs.firstOrNull { it.first == 2 }?.second ?: return ""
        if (st.size < 8) return ""
        val code = ((st[4].toInt() and 0xFF) shl 24) or ((st[5].toInt() and 0xFF) shl 16) or ((st[6].toInt() and 0xFF) shl 8) or (st[7].toInt() and 0xFF)
        return " (status $code)"
    }

    private fun parseAttributes(b: ByteArray): List<Pair<Int, ByteArray>> {
        val out = ArrayList<Pair<Int, ByteArray>>()
        var count = u16(b, 2)
        var o = 4
        while (count-- > 0 && o + 4 <= b.size) {
            val id = b[o + 1].toInt() and 0xFF
            val len = u16(b, o + 2) and 0x0FFF
            if (len < 4 || o + len > b.size) break
            out += id to b.copyOfRange(o + 4, o + len)
            o += len
        }
        return out
    }

    private fun sendControl(type: Int, attrs: List<Pair<Int, ByteArray>>) {
        val alen = attrs.sumOf { 4 + it.second.size }
        val total = 8 + alen
        val p = ByteArray(total)
        p[0] = 0x10; p[1] = 0x01; put16(p, 2, total and 0x0FFF)
        put16(p, 4, type); put16(p, 6, attrs.size)
        var o = 8
        for ((id, v) in attrs) {
            p[o] = 0; p[o + 1] = id.toByte(); put16(p, o + 2, 4 + v.size)
            System.arraycopy(v, 0, p, o + 4, v.size); o += 4 + v.size
        }
        writeRaw(p)
    }

    private fun sendCallConnected() {
        val nonce = cbNonce ?: ByteArray(32)
        val alg = if (cbSha256) "HmacSHA256" else "HmacSHA1"
        val hlen = if (cbSha256) 32 else 20
        val p = ByteArray(112)
        p[0] = 0x10; p[1] = 0x01; put16(p, 2, 112)
        put16(p, 4, MSG_CONNECTED); put16(p, 6, 1)
        p[8] = 0; p[9] = 3; put16(p, 10, 104)
        p[15] = if (cbSha256) 2 else 1
        System.arraycopy(nonce, 0, p, 16, 32)
        val certHash = MessageDigest.getInstance(if (cbSha256) "SHA-256" else "SHA-1").digest(certDer)
        System.arraycopy(certHash, 0, p, 48, certHash.size)
        val seed = "SSTP inner method derived CMK".toByteArray(Charsets.US_ASCII) + byteArrayOf(hlen.toByte(), 0, 1)
        val m1 = Mac.getInstance(alg); m1.init(SecretKeySpec(hlak, alg))
        val cmk = m1.doFinal(seed)
        val m2 = Mac.getInstance(alg); m2.init(SecretKeySpec(cmk, alg))
        val mac = m2.doFinal(p)
        System.arraycopy(mac, 0, p, 80, mac.size)
        writeRaw(p)
        log.i("SSTP: Call Connected sent (crypto binding)")
    }

    private fun writeRaw(p: ByteArray) {
        synchronized(writeLock) {
            try { output.write(p); output.flush() } catch (e: IOException) {
                if (!closed.get()) exec.execute { fail("Write failed: ${e.message}") }
            }
        }
    }

    // ------------------------------------------------------------------ PPP framing

    private fun sendPpp(proto: Int, code: Int, id: Int, data: ByteArray) {
        val total = 4 + 4 + 4 + data.size
        val p = ByteArray(total)
        p[0] = 0x10; p[1] = 0; put16(p, 2, total and 0x0FFF)
        p[4] = 0xFF.toByte(); p[5] = 0x03; put16(p, 6, proto)
        p[8] = code.toByte(); p[9] = id.toByte(); put16(p, 10, 4 + data.size)
        System.arraycopy(data, 0, p, 12, data.size)
        writeRaw(p)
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
        if (phase == "LCP" || phase == "SSTP") return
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
        sendCallConnected()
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
        val s = ssl!!.session
        info = NegotiatedInfo(
            localIPv4 = if (v4 == Ncp.UP) InetAddress.getByAddress(ourIp) as Inet4Address else null,
            remoteIPv4 = if (v4 == Ncp.UP) remoteIp?.let { InetAddress.getByAddress(it) as Inet4Address } else null,
            localIPv6 = if (v6 == Ncp.UP) linkLocal() else null,
            dnsServers = dns, mtu = mtu, serverAddress = serverAddr, sni = usedSni,
            tlsProtocol = s.protocol, cipherSuite = s.cipherSuite, auth = auth.name,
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
                if (phase != "SSTP") sendPpp(PROTO_LCP, 5, ++lcpId and 0xFF, ByteArray(0))
                sendControl(MSG_DISCONNECT, emptyList())
            } catch (_: Exception) {}
        }
        if (error) { failure = reason; log.e(reason) } else log.i(reason)
        try { ssl?.close() } catch (_: Exception) {}
        try { rawSocket?.close() } catch (_: Exception) {}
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

fun isIpLiteral(s: String): Boolean =
    Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(s) || (s.contains(':') && Regex("^[0-9a-fA-F:.]+$").matches(s))

fun base64(data: ByteArray): String {
    val tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    val sb = StringBuilder()
    var i = 0
    while (i < data.size) {
        val b0 = data[i].toInt() and 0xFF
        val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 0xFF else 0
        val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 0xFF else 0
        sb.append(tbl[b0 ushr 2]); sb.append(tbl[((b0 and 3) shl 4) or (b1 ushr 4)])
        sb.append(if (i + 1 < data.size) tbl[((b1 and 15) shl 2) or (b2 ushr 6)] else '=')
        sb.append(if (i + 2 < data.size) tbl[b2 and 63] else '=')
        i += 3
    }
    return sb.toString()
}
