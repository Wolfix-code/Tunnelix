package com.tunnelix.core

import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * A small user-space IPv4 TCP/UDP stack that runs on top of the PPP tunnel. It is what makes
 * "proxy mode" possible: no TUN device and no system routes, just outgoing TCP connections and
 * DNS queries carried as raw IP packets inside the SSTP session.
 *
 * Implemented: active open (SYN/SYN-ACK), MSS and window scaling, sliding window,
 * slow start and congestion avoidance, fast retransmit, RTO with Karn and Jacobson,
 * out-of-order reassembly, zero-window probing, half-close, RST, and UDP request/response for DNS.
 * Not needed here, so not implemented: listening sockets, IP fragmentation, SACK and timestamps.
 */
class NetStack(
    private val localIp: Inet4Address,
    mtu: Int,
    private val output: (ByteArray, Int, Int) -> Unit,
    private val log: VpnLogger,
) {
    internal val mss = (mtu.coerceIn(576, 1500)) - 40
    private val local = localIp.address
    private val conns = ConcurrentHashMap<Int, TcpConn>()
    private val udpWaiters = ConcurrentHashMap<Int, ArrayBlockingQueue<ByteArray>>()
    private val nextPort = AtomicInteger(20000 + SecureRandom().nextInt(30000))
    private val ipId = AtomicInteger(SecureRandom().nextInt(65536))
    internal val rnd = SecureRandom()
    @Volatile private var closed = false
    private val timer = Thread({ timerLoop() }, "netstack-timer").apply { isDaemon = true; start() }

    val connectionCount get() = conns.size

    // ------------------------------------------------------------------ public API

    /** Opens a TCP connection through the tunnel; blocks until it is established. */
    fun connect(dst: Inet4Address, port: Int, timeoutMs: Int = 15000): TcpConn {
        if (closed) throw IOException("Tunnel is closed")
        val c = TcpConn(this, allocPort(), dst, port)
        conns[c.localPort] = c
        try { c.openBlocking(timeoutMs) } catch (e: IOException) { conns.remove(c.localPort); throw e }
        return c
    }

    /** Sends one UDP datagram and waits for the first reply on the same port. */
    fun udpRequest(dst: Inet4Address, dport: Int, payload: ByteArray, timeoutMs: Int): ByteArray? {
        if (closed) return null
        val lp = allocPort()
        val q = ArrayBlockingQueue<ByteArray>(4)
        udpWaiters[lp] = q
        try {
            sendUdp(lp, dst.address, dport, payload)
            return q.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } finally { udpWaiters.remove(lp) }
    }

    /** Feeds one IP packet received from the tunnel. Called on the SSTP reader thread. */
    fun input(b: ByteArray, off: Int, len: Int) {
        if (closed || len < 20 || (b[off].toInt() ushr 4) != 4) return
        val ihl = (b[off].toInt() and 0x0F) * 4
        val total = minOf(u16(b, off + 2), len)
        if (ihl < 20 || total < ihl) return
        if (u16(b, off + 6) and 0x3FFF != 0) return // fragments are not used by TCP (DF) – drop
        val proto = b[off + 9].toInt() and 0xFF
        val p = off + ihl
        val plen = total - ihl
        when (proto) {
            6 -> {
                if (plen < 20) return
                val sport = u16(b, p); val dport = u16(b, p + 2)
                val c = conns[dport] ?: return
                if (c.remotePort != sport || !sameIp(b, off + 12, c.remoteBytes)) return
                val doff = ((b[p + 12].toInt() ushr 4) and 0xF) * 4
                if (doff < 20 || doff > plen) return
                c.onSegment(
                    flags = b[p + 13].toInt() and 0xFF, seq = s32(b, p + 4), ack = s32(b, p + 8),
                    wnd = u16(b, p + 14), b = b, optOff = p + 20, optLen = doff - 20,
                    dataOff = p + doff, dataLen = plen - doff,
                )
            }
            17 -> {
                if (plen < 8) return
                val dport = u16(b, p + 2)
                val q = udpWaiters[dport] ?: return
                val ulen = minOf(u16(b, p + 4), plen)
                if (ulen >= 8) q.offer(b.copyOfRange(p + 8, p + ulen))
            }
        }
    }

    fun close() {
        if (closed) return
        closed = true
        timer.interrupt()
        conns.values.forEach { it.kill("Tunnel closed") }
        conns.clear()
    }

    // ------------------------------------------------------------------ internals

    internal fun remove(c: TcpConn) { conns.remove(c.localPort, c) }

    private fun allocPort(): Int {
        repeat(65536) {
            val p = 20000 + Math.floorMod(nextPort.getAndIncrement(), 40000)
            if (!conns.containsKey(p) && !udpWaiters.containsKey(p)) return p
        }
        throw IOException("No free local ports")
    }

    private fun timerLoop() {
        while (!closed) {
            try { Thread.sleep(TICK_MS) } catch (_: InterruptedException) { return }
            val now = System.currentTimeMillis()
            for (c in conns.values) try { c.tick(now) } catch (e: Exception) { log.d("netstack tick: ${e.message}") }
        }
    }

    /** Builds an IPv4 + TCP packet and sends it into the tunnel. */
    internal fun sendTcp(c: TcpConn, flags: Int, seq: Int, ack: Int, wnd: Int, opts: ByteArray?, data: ByteArray?, dOff: Int, dLen: Int) {
        if (closed) return
        val optLen = opts?.size ?: 0
        val tcpLen = 20 + optLen + dLen
        val total = 20 + tcpLen
        val pk = ByteArray(total)
        ipHeader(pk, total, 6, c.remoteBytes)
        val t = 20
        put16(pk, t, c.localPort); put16(pk, t + 2, c.remotePort)
        put32(pk, t + 4, seq); put32(pk, t + 8, ack)
        pk[t + 12] = (((20 + optLen) / 4) shl 4).toByte()
        pk[t + 13] = flags.toByte()
        put16(pk, t + 14, wnd)
        if (opts != null) System.arraycopy(opts, 0, pk, t + 20, optLen)
        if (data != null && dLen > 0) System.arraycopy(data, dOff, pk, t + 20 + optLen, dLen)
        put16(pk, t + 16, l4Checksum(pk, t, tcpLen, 6, c.remoteBytes))
        output(pk, 0, total)
    }

    private fun sendUdp(lport: Int, dst: ByteArray, dport: Int, payload: ByteArray) {
        val ulen = 8 + payload.size
        val total = 20 + ulen
        val pk = ByteArray(total)
        ipHeader(pk, total, 17, dst)
        put16(pk, 20, lport); put16(pk, 22, dport); put16(pk, 24, ulen)
        System.arraycopy(payload, 0, pk, 28, payload.size)
        var cs = l4Checksum(pk, 20, ulen, 17, dst); if (cs == 0) cs = 0xFFFF
        put16(pk, 26, cs)
        output(pk, 0, total)
    }

    private fun ipHeader(pk: ByteArray, total: Int, proto: Int, dst: ByteArray) {
        pk[0] = 0x45; put16(pk, 2, total); put16(pk, 4, ipId.incrementAndGet() and 0xFFFF)
        put16(pk, 6, 0x4000); pk[8] = 64; pk[9] = proto.toByte()
        System.arraycopy(local, 0, pk, 12, 4); System.arraycopy(dst, 0, pk, 16, 4)
        put16(pk, 10, checksum(pk, 0, 20, 0))
    }

    private fun l4Checksum(pk: ByteArray, off: Int, len: Int, proto: Int, dst: ByteArray): Int {
        var sum = 0L
        sum += ((local[0].toInt() and 0xFF) shl 8 or (local[1].toInt() and 0xFF)) + ((local[2].toInt() and 0xFF) shl 8 or (local[3].toInt() and 0xFF))
        sum += ((dst[0].toInt() and 0xFF) shl 8 or (dst[1].toInt() and 0xFF)) + ((dst[2].toInt() and 0xFF) shl 8 or (dst[3].toInt() and 0xFF))
        sum += proto + len
        return checksum(pk, off, len, sum)
    }

    internal companion object {
        const val TICK_MS = 20L
        const val FIN = 0x01; const val SYN = 0x02; const val RST = 0x04; const val PSH = 0x08; const val ACK = 0x10

        fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
            var sum = initial
            var i = off
            val end = off + len
            while (i + 1 < end) { sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF); i += 2 }
            if (i < end) sum += (b[i].toInt() and 0xFF) shl 8
            while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
            return (sum.inv() and 0xFFFF).toInt()
        }
        fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
        fun s32(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)
        fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte() }
        fun put32(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 24).toByte(); b[o + 1] = (v ushr 16).toByte(); b[o + 2] = (v ushr 8).toByte(); b[o + 3] = v.toByte() }
        fun sameIp(b: ByteArray, o: Int, ip: ByteArray) = b[o] == ip[0] && b[o + 1] == ip[1] && b[o + 2] == ip[2] && b[o + 3] == ip[3]
        /** Sequence-number comparisons modulo 2^32. */
        fun lt(a: Int, b: Int) = a - b < 0
        fun le(a: Int, b: Int) = a - b <= 0
    }
}

/** Growable ring buffer (grows on demand up to [maxCap], so idle connections stay small). */
internal class ByteQueue(private val maxCap: Int) {
    private var buf = ByteArray(minOf(16 * 1024, maxCap))
    private var head = 0
    var size = 0; private set
    val free get() = maxCap - size

    fun write(src: ByteArray, off: Int, len: Int) {
        require(len <= free)
        ensure(size + len)
        var o = off; var n = len
        var tail = (head + size) % buf.size
        while (n > 0) {
            val c = minOf(n, buf.size - tail)
            System.arraycopy(src, o, buf, tail, c); o += c; n -= c; tail = (tail + c) % buf.size
        }
        size += len
    }
    fun peek(pos: Int, dst: ByteArray, off: Int, len: Int) {
        var p = (head + pos) % buf.size; var o = off; var n = len
        while (n > 0) {
            val c = minOf(n, buf.size - p)
            System.arraycopy(buf, p, dst, o, c); o += c; n -= c; p = (p + c) % buf.size
        }
    }
    fun read(dst: ByteArray, off: Int, len: Int): Int { val n = minOf(len, size); peek(0, dst, off, n); skip(n); return n }
    fun skip(n: Int) {
        val k = minOf(n, size)
        head = (head + k) % buf.size; size -= k
        if (size == 0) { head = 0; if (buf.size > 64 * 1024) buf = ByteArray(16 * 1024) }
    }
    private fun ensure(need: Int) {
        if (need <= buf.size) return
        var nc = buf.size
        while (nc < need) nc *= 2
        nc = minOf(nc, maxCap)
        val nb = ByteArray(nc)
        peek(0, nb, 0, size)
        buf = nb; head = 0
    }
}

/** One client TCP connection carried over the tunnel. Thread-safe; all state lives under [lock]. */
class TcpConn internal constructor(
    private val stack: NetStack,
    val localPort: Int,
    val remote: Inet4Address,
    val remotePort: Int,
) {
    private enum class St { SYN_SENT, ESTABLISHED, CLOSED }
    internal val remoteBytes: ByteArray = remote.address
    private val lock = ReentrantLock()
    private val cond = lock.newCondition()
    private var state = St.SYN_SENT
    private var error: String? = null

    // send side
    private val snd = ByteQueue(SND_BUF)
    private val iss = stack.rnd.nextInt()
    private var sndUna = iss
    private var sndNxt = iss
    private var sndWnd = 0
    private var mss = 536
    private var sndShift = 0
    private var rcvShift = 0
    private var cwnd = 0
    private var ssthresh = Int.MAX_VALUE
    private var dupAcks = 0
    private var recover = 0
    private var inRecovery = false
    private var finQueued = false
    private var finSent = false
    private var finSeq = 0
    private var finAcked = false
    private var rto = 1000L
    private var srtt = -1.0
    private var rttvar = 0.0
    private var rtoAt = 0L
    private var retries = 0
    private var timing = false
    private var timedSeq = 0
    private var timedAt = 0L
    private var persistAt = 0L

    // receive side
    private val rcv = ByteQueue(RCV_BUF)
    private var rcvNxt = 0
    private val ooo = HashMap<Int, ByteArray>()
    private var peerFin = false
    private var ackPending = 0
    private var lastAdvRight = 0
    private var appClosed = false
    private var closeAt = 0L

    private companion object {
        const val SND_BUF = 512 * 1024
        const val RCV_BUF = 1024 * 1024
        const val WSCALE = 5
        const val MAX_OOO = 256
    }

    // ---------------------------------------------------------------- app side

    internal fun openBlocking(timeoutMs: Int) {
        lock.withLock {
            sendSyn()
            val deadline = System.currentTimeMillis() + timeoutMs
            while (state == St.SYN_SENT) {
                val left = deadline - System.currentTimeMillis()
                if (left <= 0) { state = St.CLOSED; error = "Connection timed out"; break }
                cond.await(left, TimeUnit.MILLISECONDS)
            }
            if (state != St.ESTABLISHED) throw IOException(error ?: "Connection failed")
        }
    }

    /** Reads received data; returns -1 at end of stream. */
    fun read(dst: ByteArray, off: Int, len: Int): Int = lock.withLock {
        while (rcv.size == 0) {
            if (peerFin) return -1
            if (state == St.CLOSED) { if (error != null) throw IOException(error) else return -1 }
            cond.await()
        }
        val n = rcv.read(dst, off, len)
        // window update when the window opened up noticeably
        val right = rcvNxt + rcv.free
        if (state == St.ESTABLISHED && !peerFin && right - lastAdvRight >= maxOf(2 * mss, RCV_BUF / 4)) sendAck()
        n
    }

    fun write(src: ByteArray, off: Int, len: Int) {
        var o = off; var n = len
        lock.withLock {
            while (n > 0) {
                while (snd.free == 0 && state == St.ESTABLISHED && !finQueued) cond.await()
                if (state != St.ESTABLISHED) throw IOException(error ?: "Connection closed")
                if (finQueued) throw IOException("Output is shut down")
                val k = minOf(n, snd.free)
                snd.write(src, o, k); o += k; n -= k
                trySend(System.currentTimeMillis())
            }
        }
    }

    /** Half-close: sends FIN once all queued data is out. */
    fun shutdownOutput() = lock.withLock {
        if (state != St.ESTABLISHED || finQueued) return
        finQueued = true
        trySend(System.currentTimeMillis())
    }

    /** Graceful close; unread data is discarded and the connection is torn down after FIN exchange or a timeout. */
    fun close() = lock.withLock {
        if (appClosed) return
        appClosed = true
        rcv.skip(rcv.size); ooo.clear()
        if (state != St.ESTABLISHED) { stack.remove(this); return }
        closeAt = System.currentTimeMillis() + 20000
        if (!finQueued) { finQueued = true; trySend(System.currentTimeMillis()) }
        maybeFinished()
    }

    /** Hard close with RST. */
    fun abort() = lock.withLock {
        if (state == St.ESTABLISHED) stack.sendTcp(this, NetStack.RST or NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0)
        state = St.CLOSED; error = error ?: "Connection aborted"; appClosed = true
        cond.signalAll(); stack.remove(this)
    }

    internal fun kill(reason: String) = lock.withLock {
        state = St.CLOSED; if (error == null) error = reason; cond.signalAll()
    }

    // ---------------------------------------------------------------- network side

    private fun sendSyn() {
        val opts = byteArrayOf(2, 4, (stack.mss ushr 8).toByte(), stack.mss.toByte(), 1, 3, 3, WSCALE.toByte())
        stack.sendTcp(this, NetStack.SYN, iss, 0, minOf(rcv.free, 65535), opts, null, 0, 0)
        sndNxt = iss + 1
        rtoAt = System.currentTimeMillis() + rto
    }

    private fun advWindow(): Int {
        val free = if (appClosed) RCV_BUF else rcv.free
        val w = minOf(free ushr rcvShift, 65535)
        lastAdvRight = rcvNxt + (w shl rcvShift)
        return w
    }

    private fun sendAck() {
        ackPending = 0
        stack.sendTcp(this, NetStack.ACK, sndNxt, rcvNxt, advWindow(), null, null, 0, 0)
    }

    internal fun onSegment(flags: Int, seq: Int, ack: Int, wnd: Int, b: ByteArray, optOff: Int, optLen: Int, dataOff: Int, dataLen: Int) = lock.withLock {
        val now = System.currentTimeMillis()
        if (state == St.CLOSED) return
        if (flags and NetStack.RST != 0) {
            val valid = if (state == St.SYN_SENT) (flags and NetStack.ACK != 0 && ack == sndNxt)
                        else (seq - rcvNxt).let { it >= -1 && it <= RCV_BUF } // be lenient
            if (valid) {
                error = if (state == St.SYN_SENT) "Connection refused" else "Connection reset by peer"
                state = St.CLOSED
                cond.signalAll(); stack.remove(this)
            }
            return
        }
        if (state == St.SYN_SENT) {
            if (flags and (NetStack.SYN or NetStack.ACK) != (NetStack.SYN or NetStack.ACK)) return
            if (ack != iss + 1) { stack.sendTcp(this, NetStack.RST, ack, 0, 0, null, null, 0, 0); return }
            var peerMss = 536; var peerWs = -1
            var i = optOff; val end = optOff + optLen
            while (i < end) {
                val kind = b[i].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) { i++; continue }
                if (i + 1 >= end) break
                val l = b[i + 1].toInt() and 0xFF
                if (l < 2 || i + l > end) break
                if (kind == 2 && l == 4) peerMss = NetStack.u16(b, i + 2)
                if (kind == 3 && l == 3) peerWs = minOf(b[i + 2].toInt() and 0xFF, 14)
                i += l
            }
            mss = minOf(peerMss, stack.mss).coerceAtLeast(64)
            if (peerWs >= 0) { sndShift = peerWs; rcvShift = WSCALE }
            rcvNxt = seq + 1
            sndUna = ack
            sndWnd = wnd // never scaled in a SYN
            cwnd = 10 * mss
            if (timing.not() && rtoAt != 0L && retries == 0) updateRtt(now - (rtoAt - rto))
            rtoAt = 0; retries = 0
            state = St.ESTABLISHED
            sendAck()
            cond.signalAll()
            return
        }
        // ESTABLISHED (possibly half-closed)
        if (flags and NetStack.SYN != 0) { sendAck(); return } // retransmitted SYN-ACK: our ACK got lost
        if (flags and NetStack.ACK != 0) processAck(ack, wnd, dataLen == 0 && flags and NetStack.FIN == 0, now)
        if (dataLen > 0 || flags and NetStack.FIN != 0) processData(seq, b, dataOff, dataLen, flags and NetStack.FIN != 0)
        trySend(now)
        maybeFinished()
    }

    private fun processAck(ack: Int, wnd: Int, pureAck: Boolean, now: Long) {
        val newWnd = wnd shl sndShift
        if (NetStack.lt(sndUna, ack) && NetStack.le(ack, sndNxt)) {
            var acked = ack - sndUna
            if (finSent && ack == finSeq + 1) { finAcked = true; acked -= 1 }
            snd.skip(acked)
            sndUna = ack
            if (timing && NetStack.lt(timedSeq, ack)) { timing = false; updateRtt(now - timedAt) }
            if (inRecovery) {
                if (NetStack.le(recover, ack)) { inRecovery = false; cwnd = ssthresh }
                else retransmitHead() // partial ack (NewReno)
            } else if (cwnd < ssthresh) cwnd += minOf(acked, mss)
            else cwnd += maxOf(1, mss * mss / cwnd)
            cwnd = minOf(cwnd, 4 * 1024 * 1024)
            dupAcks = 0; retries = 0
            rtoAt = if (sndUna == sndNxt) 0 else now + rto
            sndWnd = newWnd
            cond.signalAll()
        } else if (ack == sndUna) {
            if (pureAck && sndUna != sndNxt && newWnd == sndWnd) {
                dupAcks++
                if (dupAcks == 3 && !inRecovery) {
                    val flight = sndNxt - sndUna
                    ssthresh = maxOf(flight / 2, 2 * mss)
                    cwnd = ssthresh + 3 * mss
                    inRecovery = true; recover = sndNxt
                    retransmitHead()
                } else if (dupAcks > 3 && inRecovery) cwnd += mss
            }
            sndWnd = newWnd
            if (newWnd > 0) persistAt = 0
        }
    }

    private fun retransmitHead() {
        val unackedData = minOf(snd.size, if (finSent) finSeq - sndUna else sndNxt - sndUna)
        val n = minOf(mss, unackedData)
        if (n > 0) {
            val tmp = ByteArray(n); snd.peek(0, tmp, 0, n)
            stack.sendTcp(this, NetStack.ACK or NetStack.PSH, sndUna, rcvNxt, advWindow(), null, tmp, 0, n)
        } else if (finSent && !finAcked) {
            stack.sendTcp(this, NetStack.FIN or NetStack.ACK, finSeq, rcvNxt, advWindow(), null, null, 0, 0)
        }
        timing = false
        ackPending = 0
    }

    private fun processData(seqIn: Int, b: ByteArray, offIn: Int, lenIn: Int, finIn: Boolean) {
        var seq = seqIn; var off = offIn; var len = lenIn
        if (peerFin) { sendAck(); return }
        if (NetStack.lt(seq, rcvNxt)) { // (partly) old data
            val skip = rcvNxt - seq
            if (skip >= len && !(finIn && skip == len)) { sendAck(); return }
            seq += minOf(skip, len); off += minOf(skip, len); len -= minOf(skip, len)
        }
        if (seq == rcvNxt) {
            val n = if (appClosed) len else minOf(len, rcv.free)
            if (n > 0) { if (!appClosed) rcv.write(b, off, n); rcvNxt += n }
            var fin = finIn && n == len
            // pull in any queued out-of-order segments
            while (ooo.isNotEmpty()) {
                var progressed = false
                val it = ooo.entries.iterator()
                while (it.hasNext()) {
                    val (s, d) = it.next()
                    val endSeq = s + d.size
                    if (NetStack.le(endSeq, rcvNxt)) { it.remove(); continue }
                    if (NetStack.le(s, rcvNxt)) {
                        val sk = rcvNxt - s
                        val k = if (appClosed) d.size - sk else minOf(d.size - sk, rcv.free)
                        if (k > 0) { if (!appClosed) rcv.write(d, sk, k); rcvNxt += k; progressed = true }
                        it.remove()
                    }
                }
                if (!progressed) break
            }
            if (fin && ooo.isEmpty()) { rcvNxt += 1; peerFin = true }
            if (n > 0 || fin) {
                ackPending++
                if (ackPending >= 2 || fin || ooo.isNotEmpty() || n < len) sendAck()
                cond.signalAll()
            } else sendAck() // window full: tell the peer
        } else if (len > 0) { // future data: keep it and send a duplicate ACK
            if (seq - rcvNxt < RCV_BUF && ooo.size < MAX_OOO && !ooo.containsKey(seq)) ooo[seq] = b.copyOfRange(off, off + len)
            sendAck()
        }
    }

    private fun updateRtt(sample: Long) {
        val r = sample.coerceAtLeast(1).toDouble()
        if (srtt < 0) { srtt = r; rttvar = r / 2 }
        else { rttvar = 0.75 * rttvar + 0.25 * Math.abs(srtt - r); srtt = 0.875 * srtt + 0.125 * r }
        rto = (srtt + maxOf(4 * rttvar, 40.0)).toLong().coerceIn(400, 60000)
    }

    private fun trySend(now: Long) {
        if (state != St.ESTABLISHED) return
        while (true) {
            val inFlight = sndNxt - sndUna
            val unsentOff = if (finSent) snd.size else (sndNxt - sndUna)
            val unsent = snd.size - unsentOff
            if (unsent > 0) {
                val wnd = minOf(cwnd, sndWnd)
                val can = wnd - inFlight
                if (can <= 0) {
                    if (sndWnd == 0 && inFlight == 0 && persistAt == 0L) persistAt = now + rto
                    break
                }
                val n = minOf(unsent, mss, can)
                if (n < mss && n < unsent && inFlight > 0) break // avoid silly-window segments
                val tmp = ByteArray(n)
                snd.peek(unsentOff, tmp, 0, n)
                stack.sendTcp(this, NetStack.ACK or NetStack.PSH, sndNxt, rcvNxt, advWindow(), null, tmp, 0, n)
                ackPending = 0
                if (!timing) { timing = true; timedSeq = sndNxt; timedAt = now }
                sndNxt += n
                if (rtoAt == 0L) rtoAt = now + rto
            } else if (finQueued && !finSent) {
                finSeq = sndNxt
                stack.sendTcp(this, NetStack.FIN or NetStack.ACK, sndNxt, rcvNxt, advWindow(), null, null, 0, 0)
                ackPending = 0
                sndNxt += 1; finSent = true
                if (rtoAt == 0L) rtoAt = now + rto
                break
            } else break
        }
    }

    internal fun tick(now: Long) = lock.withLock {
        when (state) {
            St.CLOSED -> { stack.remove(this); return }
            St.SYN_SENT -> {
                if (rtoAt != 0L && now >= rtoAt) {
                    if (++retries > 5) { state = St.CLOSED; error = "Connection timed out"; cond.signalAll(); stack.remove(this); return }
                    rto = minOf(rto * 2, 16000); sendSyn()
                }
                return
            }
            St.ESTABLISHED -> {}
        }
        if (ackPending > 0) sendAck()
        if (rtoAt != 0L && now >= rtoAt && sndUna != sndNxt) {
            if (++retries > 12) {
                stack.sendTcp(this, NetStack.RST or NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0)
                state = St.CLOSED; error = "Connection timed out (no ACK)"; cond.signalAll(); stack.remove(this); return
            }
            val flight = sndNxt - sndUna
            ssthresh = maxOf(flight / 2, 2 * mss)
            cwnd = mss
            inRecovery = false; dupAcks = 0; timing = false
            sndNxt = sndUna // go back N
            if (finSent && NetStack.le(sndNxt, finSeq)) finSent = false
            rto = minOf(rto * 2, 60000)
            rtoAt = 0
            trySend(now)
            if (rtoAt == 0L) rtoAt = now + rto
        }
        // zero-window probe
        if (persistAt != 0L && now >= persistAt) {
            persistAt = 0
            if (sndWnd == 0 && sndUna == sndNxt && snd.size > 0) {
                val tmp = ByteArray(1); snd.peek(0, tmp, 0, 1)
                stack.sendTcp(this, NetStack.ACK, sndNxt, rcvNxt, advWindow(), null, tmp, 0, 1)
                sndNxt += 1; rtoAt = now + rto
            }
        }
        if (appClosed && closeAt != 0L && now >= closeAt) {
            stack.sendTcp(this, NetStack.RST or NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0)
            state = St.CLOSED; cond.signalAll(); stack.remove(this); return
        }
        maybeFinished()
    }

    private fun maybeFinished() {
        if (state == St.ESTABLISHED && finAcked && peerFin && (appClosed || rcv.size == 0)) {
            if (ackPending > 0) sendAck()
            state = St.CLOSED
            cond.signalAll()
            if (appClosed) stack.remove(this)
        }
    }
}
