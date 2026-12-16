using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

public sealed class NegotiatedInfo
{
    public IPAddress? LocalIPv4 { get; init; }
    public IPAddress? RemoteIPv4 { get; init; }
    public IPAddress? LocalIPv6 { get; init; }
    public List<IPAddress> DnsServers { get; init; } = new();
    public int Mtu { get; init; }
    public IPAddress? ServerAddress { get; init; }
    public bool ViaProxy { get; init; }
    public string? Sni { get; init; }
    public string TlsProtocol { get; init; } = "";
    public string CipherSuite { get; init; } = "";
    public string Auth { get; init; } = "";
}

/// <summary>
/// MS-SSTP client: TCP (optionally via HTTP proxy) → TLS (custom SNI / version) → SSTP_DUPLEX_POST →
/// SSTP control → PPP (LCP, PAP/CHAP/MS-CHAPv2, IPCP, IPV6CP) with crypto binding.
/// All protocol state is owned by one control thread; a reader thread handles the socket.
/// </summary>
public sealed class SstpClient : IIpTunnel
{
    const int PROTO_LCP = 0xC021, PROTO_PAP = 0xC023, PROTO_CHAP = 0xC223, PROTO_IPCP = 0x8021, PROTO_IPV6CP = 0x8057;
    const int PROTO_IPV4 = 0x0021, PROTO_IPV6 = 0x0057;
    const int MSG_CONNECT_REQ = 1, MSG_CONNECT_ACK = 2, MSG_CONNECT_NAK = 3, MSG_CONNECTED = 4, MSG_ABORT = 5,
              MSG_DISCONNECT = 6, MSG_DISCONNECT_ACK = 7, MSG_ECHO_REQ = 8, MSG_ECHO_RESP = 9;
    const int RETRY_MS = 3000, MAX_RETRIES = 10;

    enum Auth { None, Pap, MsChapV2, ChapMd5 }
    enum Ncp { Pending, Up, Failed }

    readonly VpnConfig cfg;
    readonly IVpnLogger log;

    /// <summary>Called on the reader thread for each IP packet that arrives from the tunnel.</summary>
    public Action<byte[], int, int>? PacketSink { get; set; }
    /// <summary>Called once when an established session ends (reason, isError).</summary>
    public Action<string, bool>? OnClosed { get; set; }

    long rx, tx;
    public long RxBytes => Interlocked.Read(ref rx);
    public long TxBytes => Interlocked.Read(ref tx);

    readonly BlockingCollection<Action> queue = new();
    readonly List<Timer> timers = new();
    readonly ManualResetEventSlim ready = new(false);
    readonly object writeLock = new();
    readonly byte[] txBuf = new byte[65536 + 16];
    int closedFlag;
    volatile bool established;
    volatile string? failure;
    long lastRx = Environment.TickCount64;

    TcpClient? tcp;
    SslStream? ssl;
    string? usedSni;
    IPAddress? serverAddr;
    byte[] certDer = Array.Empty<byte>();

    byte[]? cbNonce;
    bool cbSha256 = true;
    byte[] hlak = new byte[32];

    string phase = "SSTP";
    int lcpId, lcpRetries, ourMru, peerMru = 1500, magic, authNakCount, echoId;
    bool lcpOurAcked, lcpTheirAcked, sendMru = true, sendMagic = true;
    Auth auth = Auth.None;
    int papId, papRetries;
    byte[] msPeer = new byte[16], msAuth = new byte[16], msNt = new byte[24];
    int ipcpId, ipcpRetries;
    bool ipcpOurAcked, ipcpTheirAcked, reqDns1 = true, reqDns2 = true;
    byte[] ourIp = new byte[4], dns1 = new byte[4], dns2 = new byte[4];
    byte[]? remoteIp;
    volatile Ncp v4 = Ncp.Pending, v6 = Ncp.Pending;
    int ip6Id, ip6Retries;
    bool ip6OurAcked, ip6TheirAcked, sendIfId = true;
    byte[] ourIfId;
    NegotiatedInfo? info;

    public SstpClient(VpnConfig cfg, IVpnLogger log)
    {
        this.cfg = cfg; this.log = log;
        ourMru = cfg.Mru;
        magic = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue);
        ourIfId = RandomIfId();
    }

    public bool IsClosed => Volatile.Read(ref closedFlag) != 0;

    // ------------------------------------------------------------------ public API

    public NegotiatedInfo Connect(CancellationToken ct = default)
    {
        log.I($"Connecting to {cfg.Host}:{cfg.Port} (TLS={cfg.SslVersion.Label()}, auth={cfg.AuthMethod.Label()})");
        Exception? lastErr = null;
        foreach (var sni in cfg.SniCandidates())
        {
            if (IsClosed || ct.IsCancellationRequested) throw new IOException("Cancelled");
            try { OpenTransport(sni, ct); HttpHandshake(); lastErr = null; break; }
            catch (Exception e)
            {
                lastErr = e;
                log.W($"Attempt with SNI={sni ?? "(server host)"} failed: {e.GetType().Name}: {Flatten(e)}");
                try { ssl?.Dispose(); } catch { }
                try { tcp?.Dispose(); } catch { }
            }
        }
        if (lastErr != null) { Interlocked.Exchange(ref closedFlag, 1); throw new IOException(Flatten(lastErr), lastErr); }
        tcp!.GetStream().ReadTimeout = Timeout.Infinite;

        new Thread(ControlLoop) { IsBackground = true, Name = "sstp-ctl" }.Start();
        new Thread(ReadLoop) { IsBackground = true, Name = "sstp-rx" }.Start();
        Post(() => { SendControl(MSG_CONNECT_REQ, new List<(int, byte[])> { (1, new byte[] { 0, 1 }) }); log.D("SSTP: Call Connect Request sent"); });
        Schedule(15000, () => { if (cbNonce == null && !IsClosed) Fail("No SSTP Call Connect ACK from server"); });
        Schedule(cfg.ConnectTimeoutMs + 30000, () => { if (!established && !IsClosed) Fail($"PPP negotiation timed out (phase={phase})"); });
        using (ct.Register(() => Close("Cancelled", false))) ready.Wait();
        if (!established) throw new IOException(failure ?? "Cancelled");
        return info!;
    }

    public void Disconnect() => Close("Disconnected by user", false);

    /// <summary>Tears the session down as an error (e.g. after resume from sleep) so the caller reconnects.</summary>
    public void Abort(string reason) => Close(reason, true);

    /// <summary>Sends one IP packet into the tunnel (call from a single thread).</summary>
    public void SendIpPacket(byte[] buf, int off, int len)
    {
        if (len <= 0 || !established || IsClosed) return;
        int ver = (buf[off] >> 4) & 0xF;
        int proto;
        if (ver == 4 && v4 == Ncp.Up) proto = PROTO_IPV4;
        else if (ver == 6 && v6 == Ncp.Up) proto = PROTO_IPV6;
        else return;
        if (len > 4000) return;
        lock (writeLock)
        {
            int total = len + 8;
            txBuf[0] = 0x10; txBuf[1] = 0; txBuf[2] = (byte)((total >> 8) & 0x0F); txBuf[3] = (byte)total;
            txBuf[4] = 0xFF; txBuf[5] = 0x03; txBuf[6] = (byte)(proto >> 8); txBuf[7] = (byte)proto;
            Buffer.BlockCopy(buf, off, txBuf, 8, len);
            try { ssl!.Write(txBuf, 0, total); }
            catch (Exception e) { Post(() => Fail("Write failed: " + e.Message)); return; }
        }
        Interlocked.Add(ref tx, len);
    }

    // ------------------------------------------------------------------ actor

    void ControlLoop()
    {
        try
        {
            foreach (var a in queue.GetConsumingEnumerable())
            {
                try { a(); }
                catch (Exception e) { Fail($"Internal error: {e.GetType().Name}: {e.Message}"); }
            }
        }
        catch (ObjectDisposedException) { }
    }

    void Post(Action a)
    {
        try { if (!queue.IsAddingCompleted) queue.Add(a); } catch (InvalidOperationException) { }
    }

    void Schedule(int ms, Action a)
    {
        lock (timers)
        {
            if (IsClosed) return;
            timers.Add(new Timer(_ => Post(a), null, ms, Timeout.Infinite));
        }
    }

    static string Flatten(Exception e)
    {
        var parts = new List<string>();
        for (var x = e; x != null; x = x.InnerException) if (!parts.Contains(x.Message)) parts.Add(x.Message);
        return string.Join(" → ", parts);
    }

    // ------------------------------------------------------------------ transport

    static IPAddress Resolve(string host)
    {
        if (IPAddress.TryParse(host, out var ip)) return ip;
        var all = HostResolver.Resolve(host, "sstp");
        return all.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? all.First();
    }

    IPAddress? forcedAddr;

    IPAddress? FallbackAddr() => IPAddress.TryParse(cfg.FallbackIp?.Trim(), out var ip) ? ip : null;

    TcpClient Dial(IPAddress addr, int port, int timeout, CancellationToken ct)
    {
        var c = new TcpClient(addr.AddressFamily) { NoDelay = true };
        tcp = c;
        try
        {
            if (!c.ConnectAsync(addr, port, ct).AsTask().Wait(timeout, ct)) throw new IOException("TCP connect timed out");
        }
        catch (AggregateException ae) when (ae.InnerException != null) { c.Dispose(); throw new IOException(ae.InnerException.Message, ae.InnerException); }
        catch { c.Dispose(); throw; }
        return c;
    }

    /// <summary>
    /// Resolves the server. DNS in filtered networks can fail or return fake answers (private ranges such as the
    /// 10.10.34.x block page used in Iran) – then the IP from the VPN Gate list is used instead.
    /// </summary>
    IPAddress ResolveServer()
    {
        if (forcedAddr != null) return forcedAddr;
        if (IPAddress.TryParse(cfg.Host, out var lit)) return lit;
        var fb = FallbackAddr();
        IPAddress a;
        try { a = Resolve(cfg.Host); }
        catch (Exception e) when (fb != null)
        {
            log.W($"DNS lookup of {cfg.Host} failed ({e.Message}); using the listed IP {fb}");
            return fb;
        }
        if (fb != null && LooksFake(a))
        {
            log.W($"DNS returned {a} for {cfg.Host} (looks filtered/fake); using the listed IP {fb}");
            return fb;
        }
        return a;
    }

    static bool LooksFake(IPAddress a)
    {
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.IsIPv6LinkLocal || a.IsIPv6SiteLocal) return true;
        if (a.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = a.GetAddressBytes();
        return b[0] == 10 || b[0] == 0 || b[0] == 127 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    }

    void OpenTransport(string? sni, CancellationToken ct)
    {
        int timeout = cfg.ConnectTimeoutMs;
        IPAddress addr; int port;
        bool proxy = cfg.ProxyEnabled && !string.IsNullOrWhiteSpace(cfg.ProxyHost);
        if (proxy) { addr = Resolve(cfg.ProxyHost); port = cfg.ProxyPort; log.I($"Connecting to HTTP proxy {cfg.ProxyHost} ({addr}):{port}"); }
        else { addr = ResolveServer(); port = cfg.Port; log.I($"Resolved {cfg.Host} -> {addr}; opening TCP connection"); }
        TcpClient c;
        try { c = Dial(addr, port, timeout, ct); }
        catch (Exception e) when (!proxy && !ct.IsCancellationRequested && FallbackAddr() is { } fb && !fb.Equals(addr))
        {
            // The DNS answer may be fake (filtering) – retry with the IP from the VPN Gate list.
            log.W($"TCP connect to {addr} failed ({e.Message}); retrying with the listed IP {fb}");
            addr = fb; forcedAddr = fb;
            c = Dial(addr, port, timeout, ct);
        }
        serverAddr = addr;
        var ns = c.GetStream();
        ns.ReadTimeout = timeout; ns.WriteTimeout = timeout;
        log.D($"TCP connected ({c.Client.LocalEndPoint} -> {c.Client.RemoteEndPoint})");
        if (proxy) ProxyConnect(ns);

        string sniName = sni ?? cfg.Host;
        bool sendSni = !AddressParser.IsIpLiteral(sniName);
        var s = new SslStream(ns, false, (_, _, _, errors) => !cfg.VerifyCert || errors == SslPolicyErrors.None);
        ssl = s;
        var protos = cfg.SslVersion switch
        {
            SslVersionOption.Tls10 => SslProtocols.Tls,
            SslVersionOption.Tls11 => SslProtocols.Tls11,
            SslVersionOption.Tls12 => SslProtocols.Tls12,
            SslVersionOption.Tls13 => SslProtocols.Tls13,
            _ => SslProtocols.None, // let the OS choose the best (TLS 1.2 / 1.3)
        };
        var opts = new SslClientAuthenticationOptions
        {
            TargetHost = sniName,
            EnabledSslProtocols = protos,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };
        log.I($"TLS handshake (SNI={(sendSni ? sniName : "none")}, version={cfg.SslVersion.Label()})");
        var hs = s.AuthenticateAsClientAsync(opts, ct);
        if (!hs.Wait(timeout, ct)) throw new IOException("TLS handshake timed out");
        if (s.RemoteCertificate == null) throw new AuthenticationException("Server sent no certificate");
        using var cert = new X509Certificate2(s.RemoteCertificate);
        certDer = cert.RawData;
        usedSni = sendSni ? sniName : null;
        log.I($"TLS established: {s.SslProtocol}, {s.NegotiatedCipherSuite}");
        log.D($"Server certificate: {cert.Subject} (issuer {cert.Issuer})");
    }

    void ProxyConnect(Stream ns)
    {
        var h = cfg.Host.Contains(':') ? $"[{cfg.Host}]" : cfg.Host;
        var target = $"{h}:{cfg.Port}";
        var sb = new StringBuilder($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Tunnelix/2.0\r\nProxy-Connection: Keep-Alive\r\n");
        if (cfg.ProxyUser.Length > 0)
            sb.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cfg.ProxyUser}:{cfg.ProxyPass}"))).Append("\r\n");
        sb.Append("\r\n");
        var b = Encoding.Latin1.GetBytes(sb.ToString());
        ns.Write(b, 0, b.Length);
        var status = ReadHttpHead(ns).Split('\n')[0].Trim();
        log.D("Proxy: " + status);
        if (!Regex.IsMatch(status, @"^HTTP/\d(\.\d)? 200")) throw new IOException("Proxy refused CONNECT: " + status);
    }

    void HttpHandshake()
    {
        var req = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
                  "Content-Length: 18446744073709551615\r\n" +
                  $"Host: {cfg.Host}\r\n" +
                  $"SSTPCORRELATIONID: {{{Guid.NewGuid().ToString().ToUpperInvariant()}}}\r\n\r\n";
        var b = Encoding.Latin1.GetBytes(req);
        ssl!.Write(b, 0, b.Length); ssl.Flush();
        var status = ReadHttpHead(ssl).Split('\n')[0].Trim();
        log.D("HTTP: " + status);
        if (!status.Contains(" 200")) throw new IOException("SSTP HTTP handshake rejected: " + status);
    }

    static string ReadHttpHead(Stream s)
    {
        var sb = new StringBuilder();
        int state = 0;
        while (sb.Length < 16384)
        {
            int c = s.ReadByte();
            if (c < 0) throw new IOException("Connection closed during HTTP handshake");
            sb.Append((char)c);
            state = (c == '\r' && (state == 0 || state == 2)) ? state + 1 : (c == '\n' && (state == 1 || state == 3)) ? state + 1 : 0;
            if (state == 4) return sb.ToString();
        }
        throw new IOException("HTTP header too long");
    }

    // ------------------------------------------------------------------ reading

    static void ReadFully(Stream s, byte[] b, int off, int n)
    {
        while (n > 0)
        {
            int r = s.Read(b, off, n);
            if (r <= 0) throw new EndOfStreamException("Server closed the connection");
            off += r; n -= r;
        }
    }

    void ReadLoop()
    {
        var hdr = new byte[4];
        var buf = new byte[8192];
        try
        {
            while (!IsClosed)
            {
                ReadFully(ssl!, hdr, 0, 4);
                bool isCtl = (hdr[1] & 1) == 1;
                int len = ((hdr[2] & 0x0F) << 8) | hdr[3];
                if (len < 4) throw new IOException($"Invalid SSTP packet length {len}");
                int n = len - 4;
                ReadFully(ssl!, buf, 0, n);
                Interlocked.Exchange(ref lastRx, Environment.TickCount64);
                if (isCtl) { var body = buf[..n]; Post(() => HandleControl(body)); }
                else HandlePppFrame(buf, n);
            }
        }
        catch (Exception e)
        {
            if (!IsClosed) Post(() => Fail("Connection lost: " + e.Message));
        }
    }

    void HandlePppFrame(byte[] buf, int len)
    {
        int off = 0;
        if (len >= 2 && buf[0] == 0xFF && buf[1] == 0x03) off = 2;
        if (off >= len) return;
        int proto;
        if ((buf[off] & 1) == 1) { proto = buf[off]; off += 1; }
        else { if (off + 2 > len) return; proto = U16(buf, off); off += 2; }
        int n = len - off;
        if (proto == PROTO_IPV4 || proto == PROTO_IPV6)
        {
            if (!established) return;
            Interlocked.Add(ref rx, n);
            try { PacketSink?.Invoke(buf, off, n); } catch (Exception e) { log.W("Tunnel write error: " + e.Message); }
        }
        else
        {
            var data = buf[off..len];
            Post(() => HandlePppControl(proto, data));
        }
    }

    // ------------------------------------------------------------------ SSTP control

    void HandleControl(byte[] b)
    {
        if (b.Length < 4) return;
        int type = U16(b, 0);
        var attrs = ParseAttributes(b);
        switch (type)
        {
            case MSG_CONNECT_ACK:
                var cb = attrs.FirstOrDefault(a => a.id == 4).val;
                if (cb != null && cb.Length >= 36) { cbSha256 = (cb[3] & 2) != 0; cbNonce = cb[4..36]; }
                else cbNonce = new byte[32];
                log.I($"SSTP: Call Connect ACK (crypto binding {(cbSha256 ? "SHA-256" : "SHA-1")})");
                phase = "LCP";
                SendLcpConfReq();
                break;
            case MSG_CONNECT_NAK: Fail("Server rejected SSTP call (Call Connect NAK)" + StatusText(attrs)); break;
            case MSG_ABORT: Fail("Server aborted the SSTP call" + StatusText(attrs)); break;
            case MSG_DISCONNECT:
                SendControl(MSG_DISCONNECT_ACK, new());
                Fail("Server disconnected the SSTP call" + StatusText(attrs));
                break;
            case MSG_DISCONNECT_ACK: break;
            case MSG_ECHO_REQ: SendControl(MSG_ECHO_RESP, new()); break;
            case MSG_ECHO_RESP: break;
            default: log.D($"SSTP: unknown control message {type}"); break;
        }
    }

    static string StatusText(List<(int id, byte[] val)> attrs)
    {
        var st = attrs.FirstOrDefault(a => a.id == 2).val;
        if (st == null || st.Length < 8) return "";
        return $" (status {(st[4] << 24) | (st[5] << 16) | (st[6] << 8) | st[7]})";
    }

    static List<(int id, byte[] val)> ParseAttributes(byte[] b)
    {
        var o = new List<(int, byte[])>();
        int count = U16(b, 2), p = 4;
        while (count-- > 0 && p + 4 <= b.Length)
        {
            int id = b[p + 1], len = U16(b, p + 2) & 0x0FFF;
            if (len < 4 || p + len > b.Length) break;
            o.Add((id, b[(p + 4)..(p + len)]));
            p += len;
        }
        return o;
    }

    void SendControl(int type, List<(int id, byte[] val)> attrs)
    {
        int total = 8 + attrs.Sum(a => 4 + a.val.Length);
        var p = new byte[total];
        p[0] = 0x10; p[1] = 0x01; Put16(p, 2, total & 0x0FFF); Put16(p, 4, type); Put16(p, 6, attrs.Count);
        int o = 8;
        foreach (var (id, v) in attrs)
        {
            p[o + 1] = (byte)id; Put16(p, o + 2, 4 + v.Length);
            Buffer.BlockCopy(v, 0, p, o + 4, v.Length); o += 4 + v.Length;
        }
        WriteRaw(p);
    }

    void SendCallConnected()
    {
        var nonce = cbNonce ?? new byte[32];
        int hlen = cbSha256 ? 32 : 20;
        var p = new byte[112];
        p[0] = 0x10; p[1] = 0x01; Put16(p, 2, 112); Put16(p, 4, MSG_CONNECTED); Put16(p, 6, 1);
        p[9] = 3; Put16(p, 10, 104);
        p[15] = (byte)(cbSha256 ? 2 : 1);
        Buffer.BlockCopy(nonce, 0, p, 16, 32);
        var certHash = cbSha256 ? SHA256.HashData(certDer) : SHA1.HashData(certDer);
        Buffer.BlockCopy(certHash, 0, p, 48, certHash.Length);
        var seed = Encoding.ASCII.GetBytes("SSTP inner method derived CMK").Concat(new byte[] { (byte)hlen, 0, 1 }).ToArray();
        byte[] cmk = cbSha256 ? HMACSHA256.HashData(hlak, seed) : HMACSHA1.HashData(hlak, seed);
        byte[] mac = cbSha256 ? HMACSHA256.HashData(cmk, p) : HMACSHA1.HashData(cmk, p);
        Buffer.BlockCopy(mac, 0, p, 80, mac.Length);
        WriteRaw(p);
        log.I("SSTP: Call Connected sent (crypto binding)");
    }

    void WriteRaw(byte[] p)
    {
        lock (writeLock)
        {
            try { ssl!.Write(p, 0, p.Length); ssl.Flush(); }
            catch (Exception e) { if (!IsClosed) Post(() => Fail("Write failed: " + e.Message)); }
        }
    }

    // ------------------------------------------------------------------ PPP framing

    void SendPpp(int proto, int code, int id, byte[] data)
    {
        int total = 12 + data.Length;
        var p = new byte[total];
        p[0] = 0x10; p[1] = 0; Put16(p, 2, total & 0x0FFF);
        p[4] = 0xFF; p[5] = 0x03; Put16(p, 6, proto);
        p[8] = (byte)code; p[9] = (byte)id; Put16(p, 10, 4 + data.Length);
        Buffer.BlockCopy(data, 0, p, 12, data.Length);
        WriteRaw(p);
    }

    static byte[] Opts(IEnumerable<(int t, byte[] v)> o)
    {
        var ms = new MemoryStream();
        foreach (var (t, v) in o) { ms.WriteByte((byte)t); ms.WriteByte((byte)(2 + v.Length)); ms.Write(v); }
        return ms.ToArray();
    }

    static List<(int t, byte[] v)>? ParseOpts(byte[] d)
    {
        var o = new List<(int, byte[])>();
        int p = 0;
        while (p + 2 <= d.Length)
        {
            int t = d[p], l = d[p + 1];
            if (l < 2 || p + l > d.Length) return null;
            o.Add((t, d[(p + 2)..(p + l)])); p += l;
        }
        return o;
    }

    void HandlePppControl(int proto, byte[] d)
    {
        if (IsClosed || d.Length < 4) return;
        int code = d[0], id = d[1], len = Math.Min(U16(d, 2), d.Length);
        if (len < 4) return;
        var data = d[4..len];
        switch (proto)
        {
            case PROTO_LCP: HandleLcp(code, id, data); break;
            case PROTO_PAP: HandlePap(code, data); break;
            case PROTO_CHAP: HandleChap(code, id, data); break;
            case PROTO_IPCP: if (!cfg.Ipv4) ProtoReject(proto, d); else if (phase == "NETWORK") HandleIpcp(code, id, data); break;
            case PROTO_IPV6CP: if (!cfg.Ipv6) ProtoReject(proto, d); else if (phase == "NETWORK") HandleIpv6cp(code, id, data); break;
            default: log.D($"PPP: rejecting protocol 0x{proto:x4}"); ProtoReject(proto, d); break;
        }
    }

    void ProtoReject(int proto, byte[] d)
    {
        if (phase == "LCP" || phase == "SSTP") return;
        var body = new byte[2 + Math.Min(d.Length, 1000)];
        Put16(body, 0, proto); Buffer.BlockCopy(d, 0, body, 2, body.Length - 2);
        lcpId = (lcpId + 1) & 0xFF;
        SendPpp(PROTO_LCP, 8, lcpId, body);
    }

    // ------------------------------------------------------------------ LCP

    void SendLcpConfReq()
    {
        lcpId = (lcpId + 1) & 0xFF;
        var l = new List<(int, byte[])>();
        if (sendMru) l.Add((1, Be16(ourMru)));
        if (sendMagic) l.Add((5, Be32(magic)));
        SendPpp(PROTO_LCP, 1, lcpId, Opts(l));
        int my = lcpId;
        Schedule(RETRY_MS, () =>
        {
            if (!IsClosed && !lcpOurAcked && my == lcpId)
            { if (++lcpRetries >= MAX_RETRIES) Fail("LCP negotiation timed out"); else SendLcpConfReq(); }
        });
    }

    byte[] PreferredAuthOption()
    {
        Auth[] order = cfg.AuthMethod switch
        {
            AuthMethod.MsChapV2 => new[] { Auth.MsChapV2 },
            AuthMethod.Pap => new[] { Auth.Pap },
            AuthMethod.ChapMd5 => new[] { Auth.ChapMd5 },
            _ => new[] { Auth.MsChapV2, Auth.Pap, Auth.ChapMd5 },
        };
        return order[authNakCount++ % order.Length] switch
        {
            Auth.Pap => Be16(PROTO_PAP),
            Auth.ChapMd5 => Be16(PROTO_CHAP).Concat(new byte[] { 5 }).ToArray(),
            _ => Be16(PROTO_CHAP).Concat(new byte[] { 0x81 }).ToArray(),
        };
    }

    bool AuthAllowed(Auth a) => cfg.AuthMethod == AuthMethod.Auto ||
        (a == Auth.MsChapV2 && cfg.AuthMethod == AuthMethod.MsChapV2) || (a == Auth.Pap && cfg.AuthMethod == AuthMethod.Pap) ||
        (a == Auth.ChapMd5 && cfg.AuthMethod == AuthMethod.ChapMd5);

    void HandleLcp(int code, int id, byte[] data)
    {
        switch (code)
        {
            case 1:
            {
                var o = ParseOpts(data); if (o == null) return;
                var rej = new List<(int, byte[])>(); var nak = new List<(int, byte[])>();
                var req = Auth.None;
                foreach (var (t, v) in o)
                {
                    switch (t)
                    {
                        case 1: if (v.Length == 2) peerMru = U16(v, 0); else rej.Add((t, v)); break;
                        case 3:
                            int ap = v.Length >= 2 ? U16(v, 0) : 0;
                            Auth? a = ap == PROTO_PAP ? Auth.Pap
                                : ap == PROTO_CHAP && v.Length >= 3 && v[2] == 0x81 ? Auth.MsChapV2
                                : ap == PROTO_CHAP && v.Length >= 3 && v[2] == 5 ? Auth.ChapMd5 : null;
                            if (a != null && AuthAllowed(a.Value)) req = a.Value; else nak.Add((3, PreferredAuthOption()));
                            break;
                        case 5: case 7: case 8: break;
                        default: rej.Add((t, v)); break;
                    }
                }
                if (rej.Count > 0) SendPpp(PROTO_LCP, 4, id, Opts(rej));
                else if (nak.Count > 0) SendPpp(PROTO_LCP, 3, id, Opts(nak));
                else
                {
                    SendPpp(PROTO_LCP, 2, id, data);
                    if (!lcpTheirAcked) log.D($"LCP: accepted server options (auth={req}, peer MRU={peerMru})");
                    auth = req; lcpTheirAcked = true; CheckLcpOpen();
                }
                break;
            }
            case 2: if (id == lcpId) { lcpOurAcked = true; CheckLcpOpen(); } break;
            case 3:
                if (id != lcpId) break;
                foreach (var (t, v) in ParseOpts(data) ?? new())
                {
                    if (t == 1 && v.Length == 2) ourMru = U16(v, 0);
                    if (t == 5) magic = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue);
                }
                log.D($"LCP: server NAKed our options (MRU now {ourMru})");
                SendLcpConfReq();
                break;
            case 4:
                if (id != lcpId) break;
                foreach (var (t, _) in ParseOpts(data) ?? new()) { if (t == 1) sendMru = false; if (t == 5) sendMagic = false; }
                SendLcpConfReq();
                break;
            case 5:
                SendPpp(PROTO_LCP, 6, id, Array.Empty<byte>());
                Fail(phase == "LCP" && authNakCount > 0
                    ? $"Server terminated the PPP link: it does not accept authentication '{cfg.AuthMethod.Label()}'. Try 'Auto'."
                    : "Server terminated the PPP link");
                break;
            case 7: log.W("LCP: Code-Reject received"); break;
            case 8:
                if (data.Length >= 2)
                {
                    int p = U16(data, 0);
                    log.W($"LCP: server rejected protocol 0x{p:x4}");
                    if (p == PROTO_IPV6CP) { v6 = Ncp.Failed; CheckNetworkUp(false); }
                    if (p == PROTO_IPCP) { v4 = Ncp.Failed; CheckNetworkUp(false); }
                }
                break;
            case 9:
                var rest = data.Length > 4 ? data[4..] : Array.Empty<byte>();
                SendPpp(PROTO_LCP, 10, id, Be32(sendMagic ? magic : 0).Concat(rest).ToArray());
                break;
        }
    }

    void CheckLcpOpen()
    {
        if (phase != "LCP" || !lcpOurAcked || !lcpTheirAcked) return;
        phase = "AUTH";
        log.I($"LCP opened (MRU={ourMru}, peer MRU={peerMru}). Authenticating with {auth} as '{cfg.Username}'");
        if (auth == Auth.None) OnAuthSuccess();
        else if (auth == Auth.Pap) SendPap();
        Schedule(20000, () => { if (phase == "AUTH" && !IsClosed) Fail("Authentication timed out"); });
    }

    // ------------------------------------------------------------------ authentication

    void SendPap()
    {
        papId = (papId + 1) & 0xFF;
        var u = Encoding.UTF8.GetBytes(cfg.Username); var pw = Encoding.UTF8.GetBytes(cfg.Password);
        var body = new byte[] { (byte)u.Length }.Concat(u).Concat(new[] { (byte)pw.Length }).Concat(pw).ToArray();
        SendPpp(PROTO_PAP, 1, papId, body);
        int my = papId;
        Schedule(RETRY_MS, () => { if (phase == "AUTH" && my == papId && !IsClosed && ++papRetries < 5) SendPap(); });
    }

    void HandlePap(int code, byte[] data)
    {
        if (phase != "AUTH") return;
        var msg = data.Length > 0 ? Encoding.UTF8.GetString(data, 1, Math.Min(data[0], data.Length - 1)) : "";
        if (code == 2) { log.I(("PAP authentication succeeded " + msg).Trim()); OnAuthSuccess(); }
        else if (code == 3) Fail(("Authentication failed (PAP) " + msg).Trim());
    }

    void HandleChap(int code, int id, byte[] data)
    {
        switch (code)
        {
            case 1:
            {
                if (phase != "AUTH" || data.Length == 0) return;
                int vs = data[0];
                if (data.Length < 1 + vs) return;
                var chal = data[1..(1 + vs)];
                var user = Encoding.UTF8.GetBytes(cfg.Username);
                if (auth == Auth.ChapMd5)
                {
                    var input = new[] { (byte)id }.Concat(Encoding.UTF8.GetBytes(cfg.Password)).Concat(chal).ToArray();
                    SendPpp(PROTO_CHAP, 2, id, new byte[] { 16 }.Concat(MD5.HashData(input)).Concat(user).ToArray());
                    log.D("CHAP-MD5: response sent");
                }
                else
                {
                    if (vs != 16) { Fail($"Invalid MS-CHAPv2 challenge length {vs}"); return; }
                    msAuth = chal;
                    msPeer = RandomNumberGenerator.GetBytes(16);
                    msNt = MsChapV2.NtResponse(chal, msPeer, cfg.Username, cfg.Password);
                    var value = msPeer.Concat(new byte[8]).Concat(msNt).Concat(new byte[] { 0 }).ToArray();
                    SendPpp(PROTO_CHAP, 2, id, new byte[] { 49 }.Concat(value).Concat(user).ToArray());
                    log.D("MS-CHAPv2: response sent");
                }
                break;
            }
            case 3:
            {
                if (phase != "AUTH") return;
                var msg = Encoding.UTF8.GetString(data);
                if (auth == Auth.MsChapV2)
                {
                    var expected = MsChapV2.AuthenticatorResponse(cfg.Password, msNt, msPeer, msAuth, cfg.Username);
                    var m = Regex.Match(msg, "S=([0-9A-Fa-f]{40})");
                    if (!m.Success) log.W("MS-CHAPv2: server did not send an authenticator response");
                    else if (!string.Equals(m.Value, expected, StringComparison.OrdinalIgnoreCase)) { Fail("MS-CHAPv2: server authenticator mismatch (possible MITM)"); return; }
                    hlak = MsChapV2.Hlak(cfg.Password, msNt);
                }
                log.I($"{auth} authentication succeeded");
                OnAuthSuccess();
                break;
            }
            case 4: Fail("Authentication failed: " + Encoding.UTF8.GetString(data).Trim()); break;
        }
    }

    void OnAuthSuccess()
    {
        if (phase != "AUTH") return;
        phase = "NETWORK";
        SendCallConnected();
        if (cfg.Ipv4) SendIpcpConfReq(); else v4 = Ncp.Failed;
        if (cfg.Ipv6) SendIpv6cpConfReq(); else v6 = Ncp.Failed;
        Schedule(12000, () => { if (!established && !IsClosed) CheckNetworkUp(true); });
    }

    // ------------------------------------------------------------------ IPCP

    void SendIpcpConfReq()
    {
        ipcpId = (ipcpId + 1) & 0xFF;
        var l = new List<(int, byte[])> { (3, ourIp) };
        if (reqDns1) l.Add((129, dns1));
        if (reqDns2) l.Add((131, dns2));
        SendPpp(PROTO_IPCP, 1, ipcpId, Opts(l));
        int my = ipcpId;
        Schedule(RETRY_MS, () =>
        {
            if (!IsClosed && !ipcpOurAcked && my == ipcpId && v4 == Ncp.Pending)
            { if (++ipcpRetries >= MAX_RETRIES) { v4 = Ncp.Failed; CheckNetworkUp(false); } else SendIpcpConfReq(); }
        });
    }

    void HandleIpcp(int code, int id, byte[] data)
    {
        switch (code)
        {
            case 1:
            {
                var o = ParseOpts(data); if (o == null) return;
                var rej = o.Where(x => x.t != 3 || x.v.Length != 4).ToList();
                if (rej.Count > 0) { SendPpp(PROTO_IPCP, 4, id, Opts(rej)); return; }
                foreach (var x in o) if (x.t == 3) remoteIp = x.v;
                SendPpp(PROTO_IPCP, 2, id, data);
                ipcpTheirAcked = true; CheckIpcp();
                break;
            }
            case 2: if (id == ipcpId) { ipcpOurAcked = true; CheckIpcp(); } break;
            case 3:
                if (id != ipcpId) break;
                foreach (var (t, v) in ParseOpts(data) ?? new())
                    if (v.Length == 4) { if (t == 3) ourIp = v; else if (t == 129) dns1 = v; else if (t == 131) dns2 = v; }
                SendIpcpConfReq();
                break;
            case 4:
                if (id != ipcpId) break;
                foreach (var (t, _) in ParseOpts(data) ?? new())
                {
                    if (t == 129) reqDns1 = false;
                    else if (t == 131) reqDns2 = false;
                    else if (t == 3) { Fail("Server rejected IP address negotiation"); return; }
                }
                SendIpcpConfReq();
                break;
            case 5:
                SendPpp(PROTO_IPCP, 6, id, Array.Empty<byte>());
                if (v4 == Ncp.Up) Fail("Server closed IPCP"); else { v4 = Ncp.Failed; CheckNetworkUp(false); }
                break;
        }
    }

    void CheckIpcp()
    {
        if (ipcpOurAcked && ipcpTheirAcked && v4 == Ncp.Pending)
        {
            v4 = Ncp.Up;
            log.I($"IPCP up: local {new IPAddress(ourIp)}, remote {(remoteIp != null ? new IPAddress(remoteIp).ToString() : "?")}, DNS {new IPAddress(dns1)} {new IPAddress(dns2)}");
            CheckNetworkUp(false);
        }
    }

    // ------------------------------------------------------------------ IPV6CP

    static byte[] RandomIfId() { var b = RandomNumberGenerator.GetBytes(8); b[0] &= 0xFD; return b; }

    void SendIpv6cpConfReq()
    {
        ip6Id = (ip6Id + 1) & 0xFF;
        SendPpp(PROTO_IPV6CP, 1, ip6Id, sendIfId ? Opts(new[] { (1, ourIfId) }) : Array.Empty<byte>());
        int my = ip6Id;
        Schedule(RETRY_MS, () =>
        {
            if (!IsClosed && !ip6OurAcked && my == ip6Id && v6 == Ncp.Pending)
            { if (++ip6Retries >= MAX_RETRIES) { v6 = Ncp.Failed; CheckNetworkUp(false); } else SendIpv6cpConfReq(); }
        });
    }

    void HandleIpv6cp(int code, int id, byte[] data)
    {
        switch (code)
        {
            case 1:
            {
                var o = ParseOpts(data); if (o == null) return;
                var rej = o.Where(x => x.t != 1 || x.v.Length != 8).ToList();
                if (rej.Count > 0) { SendPpp(PROTO_IPV6CP, 4, id, Opts(rej)); return; }
                var theirs = o.FirstOrDefault(x => x.t == 1).v;
                if (theirs != null && (theirs.SequenceEqual(ourIfId) || theirs.All(b => b == 0)))
                { SendPpp(PROTO_IPV6CP, 3, id, Opts(new[] { (1, RandomIfId()) })); return; }
                SendPpp(PROTO_IPV6CP, 2, id, data);
                ip6TheirAcked = true; CheckIpv6cp();
                break;
            }
            case 2: if (id == ip6Id) { ip6OurAcked = true; CheckIpv6cp(); } break;
            case 3:
                if (id != ip6Id) break;
                foreach (var (t, v) in ParseOpts(data) ?? new()) if (t == 1 && v.Length == 8) ourIfId = v;
                SendIpv6cpConfReq();
                break;
            case 4: if (id == ip6Id) { sendIfId = false; SendIpv6cpConfReq(); } break;
            case 5:
                SendPpp(PROTO_IPV6CP, 6, id, Array.Empty<byte>());
                if (v6 == Ncp.Up) log.W("Server closed IPV6CP");
                v6 = Ncp.Failed; CheckNetworkUp(false);
                break;
        }
    }

    void CheckIpv6cp()
    {
        if (ip6OurAcked && ip6TheirAcked && v6 == Ncp.Pending)
        {
            v6 = Ncp.Up;
            log.I($"IPV6CP up: link-local {LinkLocal()}");
            CheckNetworkUp(false);
        }
    }

    IPAddress LinkLocal() => new(new byte[] { 0xFE, 0x80, 0, 0, 0, 0, 0, 0 }.Concat(ourIfId).ToArray());

    // ------------------------------------------------------------------ network up

    void CheckNetworkUp(bool timeout)
    {
        if (established || IsClosed || phase != "NETWORK") return;
        if (timeout)
        {
            if (v4 == Ncp.Pending) { v4 = Ncp.Failed; log.W("IPCP did not complete in time"); }
            if (v6 == Ncp.Pending) { v6 = Ncp.Failed; log.W("IPV6CP did not complete in time"); }
        }
        if (v4 == Ncp.Pending || v6 == Ncp.Pending) return;
        if (v4 != Ncp.Up && v6 != Ncp.Up) { Fail($"No IP protocol could be negotiated (IPv4={cfg.Ipv4}, IPv6={cfg.Ipv6})"); return; }
        if (cfg.Ipv6 && v6 != Ncp.Up) log.W("IPv6 is not available on this server; continuing with IPv4 only");

        var dns = new List<IPAddress>();
        if (cfg.CustomDnsEnabled)
            foreach (var s in cfg.DnsServers)
            {
                var t = s.Trim();
                if (IPAddress.TryParse(t, out var ip)) dns.Add(ip);
                else if (t.Length > 0) log.W($"Ignoring invalid DNS server '{t}'");
            }
        if (dns.Count == 0)
        {
            if (cfg.CustomDnsEnabled) log.W("Custom DNS list is empty/invalid; using server DNS");
            foreach (var d in new[] { dns1, dns2 }) if (d.Any(b => b != 0)) dns.Add(new IPAddress(d));
        }
        if (dns.Count == 0)
        {
            log.W("Server provided no DNS; falling back to 8.8.8.8 / 1.1.1.1");
            dns.Add(IPAddress.Parse("8.8.8.8")); dns.Add(IPAddress.Parse("1.1.1.1"));
        }
        int mtu = Math.Clamp(Math.Min(cfg.Mtu, peerMru), 576, 4000);
        info = new NegotiatedInfo
        {
            LocalIPv4 = v4 == Ncp.Up ? new IPAddress(ourIp) : null,
            RemoteIPv4 = v4 == Ncp.Up && remoteIp != null ? new IPAddress(remoteIp) : null,
            LocalIPv6 = v6 == Ncp.Up ? LinkLocal() : null,
            DnsServers = dns, Mtu = mtu, ServerAddress = serverAddr,
            ViaProxy = cfg.ProxyEnabled && !string.IsNullOrWhiteSpace(cfg.ProxyHost),
            Sni = usedSni, TlsProtocol = ssl!.SslProtocol.ToString(), CipherSuite = ssl.NegotiatedCipherSuite.ToString(),
            Auth = auth.ToString(),
        };
        established = true;
        Interlocked.Exchange(ref lastRx, Environment.TickCount64);
        lock (timers) timers.Add(new Timer(_ => Post(KeepAlive), null, 10000, 10000));
        log.I($"Tunnel is up. MTU={mtu} DNS={string.Join(", ", dns)}");
        ready.Set();
    }

    void KeepAlive()
    {
        if (IsClosed) return;
        long idle = Environment.TickCount64 - Interlocked.Read(ref lastRx);
        if (idle > 60000) { Fail($"Server is not responding (no data for {idle / 1000}s)"); return; }
        if (idle > 15000)
        {
            echoId = (echoId + 1) & 0xFF;
            SendPpp(PROTO_LCP, 9, echoId, Be32(sendMagic ? magic : 0));
        }
    }

    // ------------------------------------------------------------------ shutdown

    void Fail(string reason) => Close(reason, true);

    void Close(string reason, bool error)
    {
        if (Interlocked.Exchange(ref closedFlag, 1) != 0) return;
        if (!error && ssl != null)
        {
            try
            {
                if (phase != "SSTP" && phase != "SSTPX") { lcpId = (lcpId + 1) & 0xFF; SendPpp(PROTO_LCP, 5, lcpId, Array.Empty<byte>()); }
                SendControl(MSG_DISCONNECT, new());
            }
            catch { }
        }
        if (error) { failure = reason; log.E(reason); } else log.I(reason);
        try { ssl?.Dispose(); } catch { }
        try { tcp?.Dispose(); } catch { }
        lock (timers) { foreach (var t in timers) t.Dispose(); timers.Clear(); }
        queue.CompleteAdding();
        bool was = established;
        ready.Set();
        if (was) try { OnClosed?.Invoke(reason, error); } catch { }
    }

    // ------------------------------------------------------------------ helpers

    static int U16(byte[] b, int o) => (b[o] << 8) | b[o + 1];
    static void Put16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
    static byte[] Be16(int v) => new[] { (byte)(v >> 8), (byte)v };
    static byte[] Be32(int v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
}
