using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

/// <summary>
/// L2TP/IPsec client: IKEv1 PSK + ESP-in-UDP (<see cref="IpsecTransport"/>) → L2TPv2 control connection and session →
/// PPP (LCP, PAP/CHAP/MS-CHAPv2, IPCP, IPV6CP). The PPP engine is the same as the SSTP client's (without crypto binding).
/// </summary>
public sealed class L2tpClient : IIpTunnel
{
    const int PROTO_LCP = 0xC021, PROTO_PAP = 0xC023, PROTO_CHAP = 0xC223, PROTO_IPCP = 0x8021, PROTO_IPV6CP = 0x8057;
    const int PROTO_IPV4 = 0x0021, PROTO_IPV6 = 0x0057;
    const int RETRY_MS = 3000, MAX_RETRIES = 10;

    enum Auth { None, Pap, MsChapV2, ChapMd5 }
    enum Ncp { Pending, Up, Failed }

    readonly VpnConfig cfg;
    readonly IVpnLogger log;
    readonly IpsecTransport ipsec;

    public Action<byte[], int, int>? PacketSink { get; set; }
    public Action<string, bool>? OnClosed { get; set; }

    long rx, tx;
    public long RxBytes => Interlocked.Read(ref rx);
    public long TxBytes => Interlocked.Read(ref tx);

    readonly BlockingCollection<Action> queue = new();
    readonly List<Timer> timers = new();
    readonly ManualResetEventSlim ready = new(false);
    int closedFlag;
    volatile bool established;
    volatile string? failure;
    long lastRx = Environment.TickCount64;

    // L2TP state (control thread)
    readonly int ourTunnel = RandomNumberGenerator.GetInt32(1, 65535);
    readonly int ourSession = RandomNumberGenerator.GetInt32(1, 65535);
    volatile int peerTunnel, peerSession;
    int ns, nr;
    sealed class Ctl { public int Ns; public byte[] Msg = Array.Empty<byte>(); public long SentAt; public int Tries; }
    readonly List<Ctl> unacked = new();
    string l2tpState = "SCCRQ";

    string phase = "L2TP";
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

    public L2tpClient(VpnConfig cfg, IVpnLogger log)
    {
        this.cfg = cfg; this.log = log;
        ourMru = cfg.Mru;
        magic = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue);
        ourIfId = RandomIfId();
        ipsec = new IpsecTransport(cfg.Host, string.IsNullOrEmpty(cfg.L2tpPsk) ? "vpn" : cfg.L2tpPsk, log, cfg.ConnectTimeoutMs);
    }

    public bool IsClosed => Volatile.Read(ref closedFlag) != 0;

    public NegotiatedInfo Connect(CancellationToken ct = default)
    {
        log.I($"Connecting to {cfg.Host} with L2TP/IPsec (auth={cfg.AuthMethod.Label()})");
        try
        {
            ipsec.OnL2tp = OnL2tpPacket;
            ipsec.OnFail = r => Post(() => Fail(r));
            using (ct.Register(() => ipsec.Close())) ipsec.Connect();
            if (ct.IsCancellationRequested) throw new IOException("Cancelled");
        }
        catch (Exception e)
        {
            Interlocked.Exchange(ref closedFlag, 1); ipsec.Close();
            throw new IOException(e.Message, e);
        }
        new Thread(ControlLoop) { IsBackground = true, Name = "l2tp-ctl" }.Start();
        Post(SendSccrq);
        lock (timers) timers.Add(new Timer(_ => Post(Retransmit), null, 500, 500));
        Schedule(cfg.ConnectTimeoutMs + 30000, () => { if (!established && !IsClosed) Fail($"L2TP/PPP negotiation timed out (phase={phase}, l2tp={l2tpState})"); });
        using (ct.Register(() => Close("Cancelled", false))) ready.Wait();
        if (!established) throw new IOException(failure ?? "Cancelled");
        return info!;
    }

    public void Disconnect() => Close("Disconnected by user", false);
    public void Abort(string reason) => Close(reason, true);

    public void SendIpPacket(byte[] buf, int off, int len)
    {
        if (len <= 0 || !established || IsClosed) return;
        int ver = (buf[off] >> 4) & 0xF;
        int proto;
        if (ver == 4 && v4 == Ncp.Up) proto = PROTO_IPV4;
        else if (ver == 6 && v6 == Ncp.Up) proto = PROTO_IPV6;
        else return;
        if (len > 4000) return;
        Mss.Clamp(buf, off, len, Math.Min(cfg.Mtu, peerMru));
        var f = new byte[10 + len];
        f[1] = 0x02; Put16(f, 2, peerTunnel); Put16(f, 4, peerSession);
        f[6] = 0xFF; f[7] = 0x03; Put16(f, 8, proto);
        Buffer.BlockCopy(buf, off, f, 10, len);
        ipsec.SendL2tp(f, 0, f.Length);
        Interlocked.Add(ref tx, len);
    }

    /// <summary>PPP frame (starting with FF 03) → L2TP data message.</summary>
    void SendPppFrame(byte[] p)
    {
        var f = new byte[6 + p.Length];
        f[1] = 0x02; Put16(f, 2, peerTunnel); Put16(f, 4, peerSession);
        Buffer.BlockCopy(p, 0, f, 6, p.Length);
        ipsec.SendL2tp(f, 0, f.Length);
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

    // ------------------------------------------------------------------ L2TP control

    static byte[] Avp(int type, byte[] v, bool mandatory = true)
    {
        var b = new byte[6 + v.Length];
        Put16(b, 0, (mandatory ? 0x8000 : 0) | (6 + v.Length)); Put16(b, 4, type);
        Buffer.BlockCopy(v, 0, b, 6, v.Length); return b;
    }
    static byte[] Cat(params byte[][] parts) => parts.SelectMany(x => x).ToArray();

    void SendCtl(int msgType, byte[] avps, int sessionId = 0)
    {
        var body = Cat(Avp(0, Be16(msgType)), avps);
        var m = new byte[12 + body.Length];
        Put16(m, 0, 0xC802); Put16(m, 2, m.Length); Put16(m, 4, peerTunnel); Put16(m, 6, sessionId);
        Put16(m, 8, ns); Put16(m, 10, nr);
        Buffer.BlockCopy(body, 0, m, 12, body.Length);
        unacked.Add(new Ctl { Ns = ns, Msg = m, SentAt = Environment.TickCount64, Tries = 1 });
        ns = (ns + 1) & 0xFFFF;
        ipsec.SendL2tp(m, 0, m.Length);
    }

    void SendZlb()
    {
        var m = new byte[12];
        Put16(m, 0, 0xC802); Put16(m, 2, 12); Put16(m, 4, peerTunnel); Put16(m, 6, peerSession);
        Put16(m, 8, ns); Put16(m, 10, nr);
        ipsec.SendL2tp(m, 0, m.Length);
    }

    void Retransmit()
    {
        if (IsClosed) return;
        long now = Environment.TickCount64;
        foreach (var c in unacked.ToList())
        {
            if (now - c.SentAt < 1000L * Math.Min(8, 1 << (c.Tries - 1))) continue;
            if (c.Tries >= 6)
            {
                Fail(l2tpState == "SCCRQ" ? "No L2TP answer from the server (IPsec is up – the server may not accept L2TP)" : "L2TP control channel timed out");
                return;
            }
            c.Tries++; c.SentAt = now;
            Put16(c.Msg, 10, nr);
            ipsec.SendL2tp(c.Msg, 0, c.Msg.Length);
        }
    }

    void SendSccrq()
    {
        SendCtl(1, Cat(Avp(2, Be16(0x0100)), Avp(7, Encoding.ASCII.GetBytes("tunnelix")), Avp(3, Be32(3)), Avp(4, Be32(0), false),
            Avp(9, Be16(ourTunnel)), Avp(10, Be16(8), false), Avp(8, Encoding.ASCII.GetBytes("Tunnelix"), false)));
        l2tpState = "SCCRQ";
        log.D($"L2TP: SCCRQ sent (tunnel {ourTunnel})");
    }

    void OnL2tpPacket(byte[] b, int o, int l)
    {
        if (l < 6) return;
        int flags = U16(b, o);
        if ((flags & 0x8000) == 0)
        {
            int p = o + 2;
            if ((flags & 0x4000) != 0) p += 2;
            p += 4;
            if ((flags & 0x0800) != 0) p += 4;
            if ((flags & 0x0200) != 0) { if (p + 2 > o + l) return; p += 2 + U16(b, p); }
            if (p >= o + l) return;
            Interlocked.Exchange(ref lastRx, Environment.TickCount64);
            HandlePppFrame(b, p, o + l - p);
            return;
        }
        if (l < 12) return;
        var copy = b[o..(o + l)];
        Post(() => OnControl(copy));
    }

    void HandlePppFrame(byte[] b, int start, int len)
    {
        int off = start, end = start + len;
        if (len >= 2 && b[off] == 0xFF && b[off + 1] == 0x03) off += 2;
        if (off >= end) return;
        int proto;
        if ((b[off] & 1) == 1) { proto = b[off]; off += 1; }
        else { if (off + 2 > end) return; proto = U16(b, off); off += 2; }
        int n = end - off;
        if (proto == PROTO_IPV4 || proto == PROTO_IPV6)
        {
            if (!established) return;
            Interlocked.Add(ref rx, n);
            try { PacketSink?.Invoke(b, off, n); } catch (Exception e) { log.W("Tunnel write error: " + e.Message); }
        }
        else
        {
            var data = b[off..end];
            Post(() => HandlePppControl(proto, data));
        }
    }

    void OnControl(byte[] m)
    {
        if (IsClosed) return;
        int len = Math.Min(U16(m, 2), m.Length);
        int pns = U16(m, 8), pnr = U16(m, 10);
        unacked.RemoveAll(c => ((pnr - c.Ns - 1) & 0xFFFF) < 0x8000);
        Interlocked.Exchange(ref lastRx, Environment.TickCount64);
        if (len <= 12) return;
        if (pns != nr) { SendZlb(); return; }
        nr = (nr + 1) & 0xFFFF;
        var avps = new Dictionary<int, byte[]>();
        int o = 12;
        while (o + 6 <= len)
        {
            int al = U16(m, o) & 0x3FF;
            if (al < 6 || o + al > len) break;
            if (U16(m, o + 2) == 0) avps[U16(m, o + 4)] = m[(o + 6)..(o + al)];
            o += al;
        }
        int type = avps.TryGetValue(0, out var t0) && t0.Length >= 2 ? U16(t0, 0) : -1;
        switch (type)
        {
            case 2:
                peerTunnel = avps.TryGetValue(9, out var pt) && pt.Length >= 2 ? U16(pt, 0) : 0;
                log.I($"L2TP: tunnel up (local {ourTunnel}, peer {peerTunnel})");
                SendCtl(3, Array.Empty<byte>());
                SendCtl(10, Cat(Avp(14, Be16(ourSession)), Avp(15, Be32(RandomNumberGenerator.GetInt32(1, 1000000)))));
                l2tpState = "ICRQ";
                break;
            case 11:
                peerSession = avps.TryGetValue(14, out var ps) && ps.Length >= 2 ? U16(ps, 0) : 0;
                SendCtl(12, Cat(Avp(24, Be32(100000000)), Avp(19, Be32(1))), peerSession);
                l2tpState = "SESSION";
                log.I($"L2TP: session up (local {ourSession}, peer {peerSession}); starting PPP");
                phase = "LCP";
                SendLcpConfReq();
                break;
            case 6: SendZlb(); break;
            case 4: SendZlb(); Fail($"The server closed the L2TP tunnel (StopCCN{ResultText(avps.GetValueOrDefault(1))})"); break;
            case 14: SendZlb(); Fail($"The server closed the L2TP session (CDN{ResultText(avps.GetValueOrDefault(1))})"); break;
            default: SendZlb(); break;
        }
    }

    static string ResultText(byte[]? v)
    {
        if (v == null || v.Length < 2) return "";
        var msg = v.Length > 4 ? ": " + Encoding.UTF8.GetString(v, 4, v.Length - 4).Trim() : "";
        return $" result {U16(v, 0)}{msg}";
    }

    // ------------------------------------------------------------------ PPP framing

    void SendPpp(int proto, int code, int id, byte[] data)
    {
        var p = new byte[8 + data.Length];
        p[0] = 0xFF; p[1] = 0x03; Put16(p, 2, proto);
        p[4] = (byte)code; p[5] = (byte)id; Put16(p, 6, 4 + data.Length);
        Buffer.BlockCopy(data, 0, p, 8, data.Length);
        SendPppFrame(p);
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
        if (phase == "LCP" || phase == "L2TP") return;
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
                    else if (t == 3) { Fail($"Server rejected IP address negotiation (IPCP reject {Convert.ToHexString(data)})"); return; }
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
        int mtu = Math.Clamp(Math.Min(cfg.Mtu, peerMru), 576, 1460);
        info = new NegotiatedInfo
        {
            LocalIPv4 = v4 == Ncp.Up ? new IPAddress(ourIp) : null,
            RemoteIPv4 = v4 == Ncp.Up && remoteIp != null ? new IPAddress(remoteIp) : null,
            LocalIPv6 = v6 == Ncp.Up ? LinkLocal() : null,
            DnsServers = dns, Mtu = mtu, ServerAddress = ipsec.ServerAddress,
            ViaProxy = false, Sni = null, TlsProtocol = "L2TP/IPsec", CipherSuite = ipsec.Description,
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
        if (!error)
        {
            try
            {
                if (phase != "L2TP") { lcpId = (lcpId + 1) & 0xFF; SendPpp(PROTO_LCP, 5, lcpId, Array.Empty<byte>()); }
                if (peerSession != 0) SendCtl(14, Avp(1, Be16(3)), peerSession);
                if (peerTunnel != 0) SendCtl(4, Cat(Avp(1, Be16(1)), Avp(9, Be16(ourTunnel))));
            }
            catch { }
        }
        if (error) { failure = reason; log.E(reason); } else log.I(reason);
        try { ipsec.Close(); } catch { }
        lock (timers) { foreach (var t in timers) t.Dispose(); timers.Clear(); }
        queue.CompleteAdding();
        bool was = established;
        ready.Set();
        if (was) try { OnClosed?.Invoke(reason, error); } catch { }
    }

    static int U16(byte[] b, int o) => (b[o] << 8) | b[o + 1];
    static void Put16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
    static byte[] Be16(int v) => new[] { (byte)(v >> 8), (byte)v };
    static byte[] Be32(int v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
}
