using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Tunnelix.Core;

/// <summary>
/// A small user-space IPv4 TCP/UDP stack on top of the PPP tunnel. It is what makes "proxy mode"
/// possible: no TUN adapter and no routes, just outgoing TCP connections and DNS carried inside the
/// SSTP session. This is a direct port of the Kotlin NetStack and behaves identically.
/// </summary>
public sealed class NetStack
{
    internal readonly int Mss;
    readonly byte[] local;
    readonly Action<byte[], int, int> output;
    readonly IVpnLogger log;
    readonly ConcurrentDictionary<int, TcpConn> conns = new();
    readonly ConcurrentDictionary<int, BlockingCollection<byte[]>> udpWaiters = new();
    int nextPort = 20000 + RandomNumberGenerator.GetInt32(30000);
    int ipId = RandomNumberGenerator.GetInt32(65536);
    volatile bool closed;
    readonly Thread timer;

    internal const int TickMs = 20;
    internal const int FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;

    public NetStack(IPAddress localIp, int mtu, Action<byte[], int, int> output, IVpnLogger log)
    {
        local = localIp.GetAddressBytes();
        Mss = Math.Clamp(mtu, 576, 1500) - 40;
        this.output = output; this.log = log;
        timer = new Thread(TimerLoop) { IsBackground = true, Name = "netstack-timer" };
        timer.Start();
    }

    public int ConnectionCount => conns.Count;

    public TcpConn Connect(IPAddress dst, int port, int timeoutMs = 15000)
    {
        if (closed) throw new IOException("Tunnel is closed");
        if (dst.AddressFamily != AddressFamily.InterNetwork) throw new IOException("Only IPv4 targets are supported");
        var c = new TcpConn(this, AllocPort(), dst, port);
        conns[c.LocalPort] = c;
        try { c.OpenBlocking(timeoutMs); }
        catch { conns.TryRemove(c.LocalPort, out _); throw; }
        return c;
    }

    public byte[]? UdpRequest(IPAddress dst, int dport, byte[] payload, int timeoutMs)
    {
        if (closed) return null;
        int lp = AllocPort();
        using var q = new BlockingCollection<byte[]>(4);
        udpWaiters[lp] = q;
        try
        {
            SendUdp(lp, dst.GetAddressBytes(), dport, payload);
            return q.TryTake(out var r, timeoutMs) ? r : null;
        }
        finally { udpWaiters.TryRemove(lp, out _); }
    }

    /// <summary>Feeds one IP packet received from the tunnel (SSTP reader thread).</summary>
    public void Input(byte[] b, int off, int len)
    {
        if (closed || len < 20 || (b[off] >> 4) != 4) return;
        int ihl = (b[off] & 0x0F) * 4;
        int total = Math.Min(U16(b, off + 2), len);
        if (ihl < 20 || total < ihl) return;
        if ((U16(b, off + 6) & 0x3FFF) != 0) return;
        int proto = b[off + 9];
        int p = off + ihl, plen = total - ihl;
        if (proto == 6)
        {
            if (plen < 20) return;
            int sport = U16(b, p), dport = U16(b, p + 2);
            if (!conns.TryGetValue(dport, out var c)) return;
            if (c.RemotePort != sport || !SameIp(b, off + 12, c.RemoteBytes)) return;
            int doff = ((b[p + 12] >> 4) & 0xF) * 4;
            if (doff < 20 || doff > plen) return;
            c.OnSegment(b[p + 13], S32(b, p + 4), S32(b, p + 8), U16(b, p + 14), b, p + 20, doff - 20, p + doff, plen - doff);
        }
        else if (proto == 17)
        {
            if (plen < 8) return;
            int dport = U16(b, p + 2);
            if (!udpWaiters.TryGetValue(dport, out var q)) return;
            int ulen = Math.Min(U16(b, p + 4), plen);
            if (ulen >= 8) { try { q.TryAdd(b.AsSpan(p + 8, ulen - 8).ToArray()); } catch (ObjectDisposedException) { } }
        }
    }

    public void Close()
    {
        if (closed) return;
        closed = true;
        foreach (var c in conns.Values) c.Kill("Tunnel closed");
        conns.Clear();
    }

    internal void Remove(TcpConn c) => conns.TryRemove(new KeyValuePair<int, TcpConn>(c.LocalPort, c));

    int AllocPort()
    {
        for (int i = 0; i < 65536; i++)
        {
            int p = 20000 + (int)((uint)Interlocked.Increment(ref nextPort) % 40000);
            if (!conns.ContainsKey(p) && !udpWaiters.ContainsKey(p)) return p;
        }
        throw new IOException("No free local ports");
    }

    void TimerLoop()
    {
        while (!closed)
        {
            Thread.Sleep(TickMs);
            long now = Environment.TickCount64;
            foreach (var c in conns.Values)
            {
                try { c.Tick(now); } catch (Exception e) { log.D("netstack tick: " + e.Message); }
            }
        }
    }

    internal void SendTcp(TcpConn c, int flags, int seq, int ack, int wnd, byte[]? opts, byte[]? data, int dOff, int dLen)
    {
        if (closed) return;
        int optLen = opts?.Length ?? 0;
        int tcpLen = 20 + optLen + dLen, total = 20 + tcpLen;
        var pk = new byte[total];
        IpHeader(pk, total, 6, c.RemoteBytes);
        const int t = 20;
        Put16(pk, t, c.LocalPort); Put16(pk, t + 2, c.RemotePort);
        Put32(pk, t + 4, seq); Put32(pk, t + 8, ack);
        pk[t + 12] = (byte)(((20 + optLen) / 4) << 4);
        pk[t + 13] = (byte)flags;
        Put16(pk, t + 14, wnd);
        if (opts != null) Buffer.BlockCopy(opts, 0, pk, t + 20, optLen);
        if (data != null && dLen > 0) Buffer.BlockCopy(data, dOff, pk, t + 20 + optLen, dLen);
        Put16(pk, t + 16, L4Checksum(pk, t, tcpLen, 6, c.RemoteBytes));
        output(pk, 0, total);
    }

    void SendUdp(int lport, byte[] dst, int dport, byte[] payload)
    {
        int ulen = 8 + payload.Length, total = 20 + ulen;
        var pk = new byte[total];
        IpHeader(pk, total, 17, dst);
        Put16(pk, 20, lport); Put16(pk, 22, dport); Put16(pk, 24, ulen);
        Buffer.BlockCopy(payload, 0, pk, 28, payload.Length);
        int cs = L4Checksum(pk, 20, ulen, 17, dst); if (cs == 0) cs = 0xFFFF;
        Put16(pk, 26, cs);
        output(pk, 0, total);
    }

    void IpHeader(byte[] pk, int total, int proto, byte[] dst)
    {
        pk[0] = 0x45; Put16(pk, 2, total); Put16(pk, 4, Interlocked.Increment(ref ipId) & 0xFFFF);
        Put16(pk, 6, 0x4000); pk[8] = 64; pk[9] = (byte)proto;
        Buffer.BlockCopy(local, 0, pk, 12, 4); Buffer.BlockCopy(dst, 0, pk, 16, 4);
        Put16(pk, 10, Checksum(pk, 0, 20, 0));
    }

    int L4Checksum(byte[] pk, int off, int len, int proto, byte[] dst)
    {
        long sum = ((local[0] << 8) | local[1]) + ((local[2] << 8) | local[3]) + ((dst[0] << 8) | dst[1]) + ((dst[2] << 8) | dst[3]) + proto + len;
        return Checksum(pk, off, len, sum);
    }

    internal static int Checksum(byte[] b, int off, int len, long initial)
    {
        long sum = initial; int i = off, end = off + len;
        while (i + 1 < end) { sum += (b[i] << 8) | b[i + 1]; i += 2; }
        if (i < end) sum += b[i] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int)(~sum & 0xFFFF);
    }
    internal static int U16(byte[] b, int o) => (b[o] << 8) | b[o + 1];
    internal static int S32(byte[] b, int o) => (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    internal static void Put16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
    internal static void Put32(byte[] b, int o, int v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
    static bool SameIp(byte[] b, int o, byte[] ip) => b[o] == ip[0] && b[o + 1] == ip[1] && b[o + 2] == ip[2] && b[o + 3] == ip[3];
    internal static bool Lt(int a, int b) => unchecked(a - b) < 0;
    internal static bool Le(int a, int b) => unchecked(a - b) <= 0;
}

/// <summary>Growable ring buffer.</summary>
sealed class ByteQueue
{
    readonly int maxCap;
    byte[] buf;
    int head;
    public int Size { get; private set; }
    public int Free => maxCap - Size;
    public ByteQueue(int maxCap) { this.maxCap = maxCap; buf = new byte[Math.Min(16 * 1024, maxCap)]; }

    public void Write(byte[] src, int off, int len)
    {
        if (len > Free) throw new InvalidOperationException("ByteQueue overflow");
        Ensure(Size + len);
        int tail = (head + Size) % buf.Length;
        while (len > 0)
        {
            int c = Math.Min(len, buf.Length - tail);
            Buffer.BlockCopy(src, off, buf, tail, c); off += c; len -= c; tail = (tail + c) % buf.Length;
            Size += c;
        }
    }
    public void Peek(int pos, byte[] dst, int off, int len)
    {
        int p = (head + pos) % buf.Length;
        while (len > 0)
        {
            int c = Math.Min(len, buf.Length - p);
            Buffer.BlockCopy(buf, p, dst, off, c); off += c; len -= c; p = (p + c) % buf.Length;
        }
    }
    public int Read(byte[] dst, int off, int len) { int n = Math.Min(len, Size); Peek(0, dst, off, n); Skip(n); return n; }
    public void Skip(int n)
    {
        int k = Math.Min(n, Size);
        head = (head + k) % buf.Length; Size -= k;
        if (Size == 0) { head = 0; if (buf.Length > 64 * 1024) buf = new byte[16 * 1024]; }
    }
    void Ensure(int need)
    {
        if (need <= buf.Length) return;
        int nc = buf.Length;
        while (nc < need) nc *= 2;
        nc = Math.Min(nc, maxCap);
        var nb = new byte[nc];
        Peek(0, nb, 0, Size);
        buf = nb; head = 0;
    }
}

/// <summary>One client TCP connection carried over the tunnel. Thread-safe.</summary>
public sealed class TcpConn : IProxyConn
{
    enum St { SynSent, Established, Closed }
    const int SndBuf = 512 * 1024, RcvBuf = 1024 * 1024, WScale = 5, MaxOoo = 256;

    readonly NetStack stack;
    public int LocalPort { get; }
    public IPAddress Remote { get; }
    public int RemotePort { get; }
    internal readonly byte[] RemoteBytes;
    readonly object gate = new();
    St state = St.SynSent;
    string? error;

    readonly ByteQueue snd = new(SndBuf);
    readonly int iss = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue);
    int sndUna, sndNxt, sndWnd, mss = 536, sndShift, rcvShift, cwnd, ssthresh = int.MaxValue, dupAcks, recover;
    bool inRecovery, finQueued, finSent, finAcked, timing;
    int finSeq, timedSeq, retries;
    long rto = 1000, rtoAt, timedAt, persistAt;
    double srtt = -1, rttvar;

    readonly ByteQueue rcv = new(RcvBuf);
    int rcvNxt, ackPending, lastAdvRight;
    readonly Dictionary<int, byte[]> ooo = new();
    bool peerFin, appClosed;
    long closeAt;

    internal TcpConn(NetStack stack, int localPort, IPAddress remote, int remotePort)
    {
        this.stack = stack; LocalPort = localPort; Remote = remote; RemotePort = remotePort;
        RemoteBytes = remote.GetAddressBytes();
        sndUna = sndNxt = iss;
    }

    static long Now => Environment.TickCount64;

    internal void OpenBlocking(int timeoutMs)
    {
        lock (gate)
        {
            SendSyn();
            long deadline = Now + timeoutMs;
            while (state == St.SynSent)
            {
                long left = deadline - Now;
                if (left <= 0) { state = St.Closed; error = "Connection timed out"; break; }
                Monitor.Wait(gate, (int)left);
            }
            if (state != St.Established) throw new IOException(error ?? "Connection failed");
        }
    }

    /// <summary>Reads received data; returns 0 at end of stream.</summary>
    public int Read(byte[] dst, int off, int len)
    {
        lock (gate)
        {
            while (rcv.Size == 0)
            {
                if (peerFin) return 0;
                if (state == St.Closed) { if (error != null) throw new IOException(error); return 0; }
                Monitor.Wait(gate);
            }
            int n = rcv.Read(dst, off, len);
            int right = rcvNxt + rcv.Free;
            if (state == St.Established && !peerFin && unchecked(right - lastAdvRight) >= Math.Max(2 * mss, RcvBuf / 4)) SendAck();
            return n;
        }
    }

    public void Write(byte[] src, int off, int len)
    {
        lock (gate)
        {
            while (len > 0)
            {
                while (snd.Free == 0 && state == St.Established && !finQueued) Monitor.Wait(gate);
                if (state != St.Established) throw new IOException(error ?? "Connection closed");
                if (finQueued) throw new IOException("Output is shut down");
                int k = Math.Min(len, snd.Free);
                snd.Write(src, off, k); off += k; len -= k;
                TrySend(Now);
            }
        }
    }

    public void ShutdownOutput()
    {
        lock (gate)
        {
            if (state != St.Established || finQueued) return;
            finQueued = true;
            TrySend(Now);
        }
    }

    public void Close()
    {
        lock (gate)
        {
            if (appClosed) return;
            appClosed = true;
            rcv.Skip(rcv.Size); ooo.Clear();
            if (state != St.Established) { stack.Remove(this); return; }
            closeAt = Now + 20000;
            if (!finQueued) { finQueued = true; TrySend(Now); }
            MaybeFinished();
        }
    }

    public void Abort()
    {
        lock (gate)
        {
            if (state == St.Established) stack.SendTcp(this, NetStack.RST | NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0);
            state = St.Closed; error ??= "Connection aborted"; appClosed = true;
            Monitor.PulseAll(gate); stack.Remove(this);
        }
    }

    internal void Kill(string reason)
    {
        lock (gate) { state = St.Closed; error ??= reason; Monitor.PulseAll(gate); }
    }

    void SendSyn()
    {
        int m = stack.Mss;
        var opts = new byte[] { 2, 4, (byte)(m >> 8), (byte)m, 1, 3, 3, WScale };
        stack.SendTcp(this, NetStack.SYN, iss, 0, Math.Min(rcv.Free, 65535), opts, null, 0, 0);
        sndNxt = unchecked(iss + 1);
        rtoAt = Now + rto;
    }

    int AdvWindow()
    {
        int free = appClosed ? RcvBuf : rcv.Free;
        int w = Math.Min(free >> rcvShift, 65535);
        lastAdvRight = unchecked(rcvNxt + (w << rcvShift));
        return w;
    }

    void SendAck()
    {
        ackPending = 0;
        stack.SendTcp(this, NetStack.ACK, sndNxt, rcvNxt, AdvWindow(), null, null, 0, 0);
    }

    internal void OnSegment(int flags, int seq, int ack, int wnd, byte[] b, int optOff, int optLen, int dataOff, int dataLen)
    {
        lock (gate)
        {
            long now = Now;
            if (state == St.Closed) return;
            if ((flags & NetStack.RST) != 0)
            {
                bool valid = state == St.SynSent
                    ? (flags & NetStack.ACK) != 0 && ack == sndNxt
                    : unchecked(seq - rcvNxt) is >= -1 and <= RcvBuf;
                if (valid)
                {
                    error = state == St.SynSent ? "Connection refused" : "Connection reset by peer";
                    state = St.Closed;
                    Monitor.PulseAll(gate); stack.Remove(this);
                }
                return;
            }
            if (state == St.SynSent)
            {
                if ((flags & (NetStack.SYN | NetStack.ACK)) != (NetStack.SYN | NetStack.ACK)) return;
                if (ack != unchecked(iss + 1)) { stack.SendTcp(this, NetStack.RST, ack, 0, 0, null, null, 0, 0); return; }
                int peerMss = 536, peerWs = -1;
                int i = optOff, end = optOff + optLen;
                while (i < end)
                {
                    int kind = b[i];
                    if (kind == 0) break;
                    if (kind == 1) { i++; continue; }
                    if (i + 1 >= end) break;
                    int l = b[i + 1];
                    if (l < 2 || i + l > end) break;
                    if (kind == 2 && l == 4) peerMss = NetStack.U16(b, i + 2);
                    if (kind == 3 && l == 3) peerWs = Math.Min((int)b[i + 2], 14);
                    i += l;
                }
                mss = Math.Max(Math.Min(peerMss, stack.Mss), 64);
                if (peerWs >= 0) { sndShift = peerWs; rcvShift = WScale; }
                rcvNxt = unchecked(seq + 1);
                sndUna = ack;
                sndWnd = wnd;
                cwnd = 10 * mss;
                if (rtoAt != 0 && retries == 0) UpdateRtt(now - (rtoAt - rto));
                rtoAt = 0; retries = 0;
                state = St.Established;
                SendAck();
                Monitor.PulseAll(gate);
                return;
            }
            if ((flags & NetStack.SYN) != 0) { SendAck(); return; }
            if ((flags & NetStack.ACK) != 0) ProcessAck(ack, wnd, dataLen == 0 && (flags & NetStack.FIN) == 0, now);
            if (dataLen > 0 || (flags & NetStack.FIN) != 0) ProcessData(seq, b, dataOff, dataLen, (flags & NetStack.FIN) != 0);
            TrySend(now);
            MaybeFinished();
        }
    }

    void ProcessAck(int ack, int wnd, bool pureAck, long now)
    {
        int newWnd = wnd << sndShift;
        if (NetStack.Lt(sndUna, ack) && NetStack.Le(ack, sndNxt))
        {
            int acked = unchecked(ack - sndUna);
            if (finSent && ack == unchecked(finSeq + 1)) { finAcked = true; acked -= 1; }
            snd.Skip(acked);
            sndUna = ack;
            if (timing && NetStack.Lt(timedSeq, ack)) { timing = false; UpdateRtt(now - timedAt); }
            if (inRecovery)
            {
                if (NetStack.Le(recover, ack)) { inRecovery = false; cwnd = ssthresh; }
                else RetransmitHead();
            }
            else if (cwnd < ssthresh) cwnd += Math.Min(acked, mss);
            else cwnd += Math.Max(1, mss * mss / cwnd);
            cwnd = Math.Min(cwnd, 4 * 1024 * 1024);
            dupAcks = 0; retries = 0;
            rtoAt = sndUna == sndNxt ? 0 : now + rto;
            sndWnd = newWnd;
            Monitor.PulseAll(gate);
        }
        else if (ack == sndUna)
        {
            if (pureAck && sndUna != sndNxt && newWnd == sndWnd)
            {
                dupAcks++;
                if (dupAcks == 3 && !inRecovery)
                {
                    int flight = unchecked(sndNxt - sndUna);
                    ssthresh = Math.Max(flight / 2, 2 * mss);
                    cwnd = ssthresh + 3 * mss;
                    inRecovery = true; recover = sndNxt;
                    RetransmitHead();
                }
                else if (dupAcks > 3 && inRecovery) cwnd += mss;
            }
            sndWnd = newWnd;
            if (newWnd > 0) persistAt = 0;
        }
    }

    void RetransmitHead()
    {
        int unackedData = Math.Min(snd.Size, finSent ? unchecked(finSeq - sndUna) : unchecked(sndNxt - sndUna));
        int n = Math.Min(mss, unackedData);
        if (n > 0)
        {
            var tmp = new byte[n]; snd.Peek(0, tmp, 0, n);
            stack.SendTcp(this, NetStack.ACK | NetStack.PSH, sndUna, rcvNxt, AdvWindow(), null, tmp, 0, n);
        }
        else if (finSent && !finAcked)
            stack.SendTcp(this, NetStack.FIN | NetStack.ACK, finSeq, rcvNxt, AdvWindow(), null, null, 0, 0);
        timing = false;
        ackPending = 0;
    }

    void ProcessData(int seq, byte[] b, int off, int len, bool finIn)
    {
        if (peerFin) { SendAck(); return; }
        if (NetStack.Lt(seq, rcvNxt))
        {
            int skip = unchecked(rcvNxt - seq);
            if (skip >= len && !(finIn && skip == len)) { SendAck(); return; }
            int k = Math.Min(skip, len);
            seq = unchecked(seq + k); off += k; len -= k;
        }
        if (seq == rcvNxt)
        {
            int n = appClosed ? len : Math.Min(len, rcv.Free);
            if (n > 0) { if (!appClosed) rcv.Write(b, off, n); rcvNxt = unchecked(rcvNxt + n); }
            bool fin = finIn && n == len;
            while (ooo.Count > 0)
            {
                bool progressed = false;
                foreach (var key in ooo.Keys.ToList())
                {
                    var d = ooo[key];
                    int endSeq = unchecked(key + d.Length);
                    if (NetStack.Le(endSeq, rcvNxt)) { ooo.Remove(key); continue; }
                    if (NetStack.Le(key, rcvNxt))
                    {
                        int sk = unchecked(rcvNxt - key);
                        int k = appClosed ? d.Length - sk : Math.Min(d.Length - sk, rcv.Free);
                        if (k > 0) { if (!appClosed) rcv.Write(d, sk, k); rcvNxt = unchecked(rcvNxt + k); progressed = true; }
                        ooo.Remove(key);
                    }
                }
                if (!progressed) break;
            }
            if (fin && ooo.Count == 0) { rcvNxt = unchecked(rcvNxt + 1); peerFin = true; }
            if (n > 0 || fin)
            {
                ackPending++;
                if (ackPending >= 2 || fin || ooo.Count > 0 || n < len) SendAck();
                Monitor.PulseAll(gate);
            }
            else SendAck();
        }
        else if (len > 0)
        {
            if (unchecked(seq - rcvNxt) < RcvBuf && ooo.Count < MaxOoo && !ooo.ContainsKey(seq)) ooo[seq] = b.AsSpan(off, len).ToArray();
            SendAck();
        }
    }

    void UpdateRtt(long sample)
    {
        double r = Math.Max(sample, 1);
        if (srtt < 0) { srtt = r; rttvar = r / 2; }
        else { rttvar = 0.75 * rttvar + 0.25 * Math.Abs(srtt - r); srtt = 0.875 * srtt + 0.125 * r; }
        rto = Math.Clamp((long)(srtt + Math.Max(4 * rttvar, 40.0)), 400, 60000);
    }

    void TrySend(long now)
    {
        if (state != St.Established) return;
        while (true)
        {
            int inFlight = unchecked(sndNxt - sndUna);
            int unsentOff = finSent ? snd.Size : inFlight;
            int unsent = snd.Size - unsentOff;
            if (unsent > 0)
            {
                int wnd = Math.Min(cwnd, sndWnd);
                int can = wnd - inFlight;
                if (can <= 0)
                {
                    if (sndWnd == 0 && inFlight == 0 && persistAt == 0) persistAt = now + rto;
                    break;
                }
                int n = Math.Min(Math.Min(unsent, mss), can);
                if (n < mss && n < unsent && inFlight > 0) break;
                var tmp = new byte[n];
                snd.Peek(unsentOff, tmp, 0, n);
                stack.SendTcp(this, NetStack.ACK | NetStack.PSH, sndNxt, rcvNxt, AdvWindow(), null, tmp, 0, n);
                ackPending = 0;
                if (!timing) { timing = true; timedSeq = sndNxt; timedAt = now; }
                sndNxt = unchecked(sndNxt + n);
                if (rtoAt == 0) rtoAt = now + rto;
            }
            else if (finQueued && !finSent)
            {
                finSeq = sndNxt;
                stack.SendTcp(this, NetStack.FIN | NetStack.ACK, sndNxt, rcvNxt, AdvWindow(), null, null, 0, 0);
                ackPending = 0;
                sndNxt = unchecked(sndNxt + 1); finSent = true;
                if (rtoAt == 0) rtoAt = now + rto;
                break;
            }
            else break;
        }
    }

    internal void Tick(long now)
    {
        lock (gate)
        {
            if (state == St.Closed) { stack.Remove(this); return; }
            if (state == St.SynSent)
            {
                if (rtoAt != 0 && now >= rtoAt)
                {
                    if (++retries > 5) { state = St.Closed; error = "Connection timed out"; Monitor.PulseAll(gate); stack.Remove(this); return; }
                    rto = Math.Min(rto * 2, 16000); SendSyn();
                }
                return;
            }
            if (ackPending > 0) SendAck();
            if (rtoAt != 0 && now >= rtoAt && sndUna != sndNxt)
            {
                if (++retries > 12)
                {
                    stack.SendTcp(this, NetStack.RST | NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0);
                    state = St.Closed; error = "Connection timed out (no ACK)"; Monitor.PulseAll(gate); stack.Remove(this); return;
                }
                int flight = unchecked(sndNxt - sndUna);
                ssthresh = Math.Max(flight / 2, 2 * mss);
                cwnd = mss;
                inRecovery = false; dupAcks = 0; timing = false;
                sndNxt = sndUna;
                if (finSent && NetStack.Le(sndNxt, finSeq)) finSent = false;
                rto = Math.Min(rto * 2, 60000);
                rtoAt = 0;
                TrySend(now);
                if (rtoAt == 0) rtoAt = now + rto;
            }
            if (persistAt != 0 && now >= persistAt)
            {
                persistAt = 0;
                if (sndWnd == 0 && sndUna == sndNxt && snd.Size > 0)
                {
                    var tmp = new byte[1]; snd.Peek(0, tmp, 0, 1);
                    stack.SendTcp(this, NetStack.ACK, sndNxt, rcvNxt, AdvWindow(), null, tmp, 0, 1);
                    sndNxt = unchecked(sndNxt + 1); rtoAt = now + rto;
                }
            }
            if (appClosed && closeAt != 0 && now >= closeAt)
            {
                stack.SendTcp(this, NetStack.RST | NetStack.ACK, sndNxt, rcvNxt, 0, null, null, 0, 0);
                state = St.Closed; Monitor.PulseAll(gate); stack.Remove(this); return;
            }
            MaybeFinished();
        }
    }

    void MaybeFinished()
    {
        if (state == St.Established && finAcked && peerFin && (appClosed || rcv.Size == 0))
        {
            if (ackPending > 0) SendAck();
            state = St.Closed;
            Monitor.PulseAll(gate);
            if (appClosed) stack.Remove(this);
        }
    }
}
