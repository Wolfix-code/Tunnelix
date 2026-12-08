using Tunnelix.Core;

namespace Tunnelix.Desktop.Engine;

/// <summary>
/// v2.0: fills the Requests log for SSTP / L2TP / OpenVPN in VPN (TUN) mode. Those tunnels carry raw IP packets, so –
/// unlike Xray (access log) or proxy mode (ProxyServer) – nothing reports "connections". This watches the packets that
/// already pass between the TUN device and the tunnel (read-only, no copies):
/// <list type="bullet">
/// <item>DNS answers coming back (UDP source port 53) → IP → host-name cache;</item>
/// <item>outgoing TCP SYN → a new connection; its name comes from the TLS ClientHello SNI or the HTTP Host header of
/// the first data packet, else from the DNS cache, else the bare IP;</item>
/// <item>outgoing UDP → one entry per new flow (QUIC, games, …) for 60 s.</item>
/// </list>
/// Only IPv4 (the VPN Gate protocols give no IPv6). Traffic that bypasses the tunnel never reaches the TUN device.
/// </summary>
public sealed class TunSniffer
{
    readonly object gate = new();
    readonly Dictionary<uint, string> names = new();                     // IPv4 → host name (from DNS answers)
    readonly Dictionary<ulong, (long at, uint ip, int port)> pending = new();   // TCP flows waiting for their first data
    readonly Dictionary<ulong, long> udpSeen = new();
    long lastSweep;
    const int PendingMs = 1500, UdpMs = 60_000;

    static long Now => Environment.TickCount64;
    static ulong Key(uint ip, int dport, int sport) => ((ulong)ip << 32) | ((ulong)(ushort)dport << 16) | (ushort)sport;

    // ------------------------------------------------------------------ packets from the PC into the tunnel
    public void Outbound(byte[] b, int o, int l)
    {
        try { OutboundCore(b, o, l); } catch { /* a malformed packet must never break the tunnel */ }
    }

    void OutboundCore(byte[] b, int o, int l)
    {
        if (l < 20 || b[o] >> 4 != 4) return;
        int ihl = (b[o] & 0xF) * 4, total = Math.Min(l, (b[o + 2] << 8) | b[o + 3]);
        if (total < ihl + 8) return;
        if (((b[o + 6] & 0x1F) | b[o + 7]) != 0) return;                       // non-first fragment
        int proto = b[o + 9];
        uint dst = (uint)(b[o + 16] << 24 | b[o + 17] << 16 | b[o + 18] << 8 | b[o + 19]);
        if (Skip(dst)) return;
        int t = o + ihl;
        int sport = (b[t] << 8) | b[t + 1], dport = (b[t + 2] << 8) | b[t + 3];
        long now = Now;
        if (proto == 6 && total >= ihl + 20)
        {
            int flags = b[t + 13], doff = (b[t + 12] >> 4) * 4;
            var key = Key(dst, dport, sport);
            if ((flags & 0x02) != 0 && (flags & 0x10) == 0)                   // SYN (no ACK) = new connection
            {
                lock (gate)
                {
                    if (!pending.ContainsKey(key) && pending.Count < 4000) pending[key] = (now, dst, dport);
                    SweepLocked(now);
                }
                return;
            }
            int pay = t + doff, payLen = o + total - pay;
            if (payLen <= 0) { Sweep(now); return; }
            lock (gate)
            {
                if (pending.Count == 0 || !pending.Remove(key)) { SweepLocked(now); return; }
            }
            var host = Sni(b, pay, payLen) ?? HttpHost(b, pay, payLen);
            Emit(host ?? NameOf(dst), dport, "TCP");
            Sweep(now);
        }
        else if (proto == 17)
        {
            if (dport is 53 or 67 or 5353) { Sweep(now); return; }
            var key = Key(dst, dport, sport);
            bool fresh;
            lock (gate)
            {
                fresh = !udpSeen.TryGetValue(key, out var seen) || now - seen > UdpMs;
                udpSeen[key] = now;
                if (udpSeen.Count > 4000) { foreach (var k in udpSeen.Where(p => now - p.Value > UdpMs).Select(p => p.Key).ToList()) udpSeen.Remove(k); if (udpSeen.Count > 4000) udpSeen.Clear(); }
                SweepLocked(now);
            }
            if (fresh) Emit(NameOf(dst), dport, dport == 443 ? "QUIC" : "UDP");
        }
    }

    static bool Skip(uint ip) =>
        ip >> 28 == 0xE                       // multicast 224/4
        || ip == 0xFFFFFFFF                   // broadcast
        || (ip & 0xFFFF0000) == 0xA9FE0000;   // 169.254/16

    void Sweep(long now) { if (now - lastSweep < 500) return; lock (gate) SweepLocked(now); }

    /// <summary>Connections that sent no data within 1.5 s (or whose first packet we missed) are logged by name / IP.</summary>
    void SweepLocked(long now)
    {
        if (now - lastSweep < 500 || pending.Count == 0) return;
        lastSweep = now;
        var due = pending.Where(p => now - p.Value.at > PendingMs).ToList();
        foreach (var (k, v) in due)
        {
            pending.Remove(k);
            Emit(NameOfLocked(v.ip), v.port, "TCP");
        }
    }

    // ------------------------------------------------------------------ packets from the tunnel to the PC
    public void Inbound(byte[] b, int o, int l)
    {
        try { InboundCore(b, o, l); } catch { }
    }

    void InboundCore(byte[] b, int o, int l)
    {
        if (l < 28 || b[o] >> 4 != 4 || b[o + 9] != 17) return;
        int ihl = (b[o] & 0xF) * 4, total = Math.Min(l, (b[o + 2] << 8) | b[o + 3]);
        int u = o + ihl;
        if (total < ihl + 8 + 12 || ((b[u] << 8) | b[u + 1]) != 53) return;
        ParseDns(b, u + 8, o + total);
    }

    void ParseDns(byte[] b, int d, int end)
    {
        if ((b[d + 2] & 0x80) == 0) return;                                   // not a response
        int qd = (b[d + 4] << 8) | b[d + 5], an = (b[d + 6] << 8) | b[d + 7];
        if (qd != 1 || an == 0) return;
        int p = d + 12;
        var qname = ReadName(b, d, ref p, end);
        if (qname == null) return;
        p += 4;                                                               // qtype + qclass
        List<uint>? ips = null;
        for (int i = 0; i < an && p + 10 <= end; i++)
        {
            if (!SkipName(b, ref p, end) || p + 10 > end) return;
            int type = (b[p] << 8) | b[p + 1], rdlen = (b[p + 8] << 8) | b[p + 9];
            p += 10;
            if (p + rdlen > end) return;
            if (type == 1 && rdlen == 4) (ips ??= new()).Add((uint)(b[p] << 24 | b[p + 1] << 16 | b[p + 2] << 8 | b[p + 3]));
            p += rdlen;
        }
        if (ips == null) return;
        lock (gate)
        {
            if (names.Count > 20000) names.Clear();
            foreach (var ip in ips) names[ip] = qname;
        }
    }

    static string? ReadName(byte[] b, int msg, ref int p, int end)
    {
        var sb = new System.Text.StringBuilder();
        int q = p, jumps = 0; bool jumped = false;
        while (q < end)
        {
            int len = b[q];
            if (len == 0) { q++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                if (q + 1 >= end || ++jumps > 10) return null;
                if (!jumped) { p = q + 2; jumped = true; }
                q = msg + (((len & 0x3F) << 8) | b[q + 1]);
                continue;
            }
            if (q + 1 + len > end || sb.Length > 253) return null;
            if (sb.Length > 0) sb.Append('.');
            for (int i = 0; i < len; i++) sb.Append((char)b[q + 1 + i]);
            q += 1 + len;
        }
        if (!jumped) p = q;
        return sb.Length == 0 ? null : sb.ToString().ToLowerInvariant();
    }

    static bool SkipName(byte[] b, ref int p, int end)
    {
        while (p < end)
        {
            int len = b[p];
            if (len == 0) { p++; return true; }
            if ((len & 0xC0) == 0xC0) { p += 2; return true; }
            p += 1 + len;
        }
        return false;
    }

    // ------------------------------------------------------------------ names
    string NameOf(uint ip) { lock (gate) return NameOfLocked(ip); }
    string NameOfLocked(uint ip) => names.TryGetValue(ip, out var n) ? n : $"{ip >> 24}.{(ip >> 16) & 255}.{(ip >> 8) & 255}.{ip & 255}";

    static void Emit(string host, int port, string proto) =>
        RequestLog.Add(new RequestEntry(DateTime.Now, $"{host}:{port}", proto, RequestAction.Proxied, "tun"));

    /// <summary>Server name of a TLS ClientHello (first TCP segment), or null.</summary>
    public static string? Sni(byte[] b, int p, int len)
    {
        int end = p + len;
        if (len < 48 || b[p] != 0x16 || b[p + 1] != 3 || b[p + 5] != 1) return null;   // handshake / ClientHello
        int q = p + 9 + 2 + 32;                                               // record(5) + hs header(4) + version + random
        if (q >= end) return null;
        q += 1 + b[q];                                                        // session id
        if (q + 2 > end) return null;
        q += 2 + ((b[q] << 8) | b[q + 1]);                                    // cipher suites
        if (q + 1 > end) return null;
        q += 1 + b[q];                                                        // compression
        if (q + 2 > end) return null;
        int extEnd = Math.Min(end, q + 2 + ((b[q] << 8) | b[q + 1]));
        q += 2;
        while (q + 4 <= extEnd)
        {
            int type = (b[q] << 8) | b[q + 1], elen = (b[q + 2] << 8) | b[q + 3];
            q += 4;
            if (type == 0 && q + 5 <= extEnd)
            {
                int nlen = (b[q + 3] << 8) | b[q + 4];
                if (b[q + 2] != 0 || q + 5 + nlen > extEnd || nlen == 0 || nlen > 255) return null;
                return System.Text.Encoding.ASCII.GetString(b, q + 5, nlen).ToLowerInvariant();
            }
            q += elen;
        }
        return null;
    }

    /// <summary>Host header of a plain HTTP request (first TCP segment), or null.</summary>
    public static string? HttpHost(byte[] b, int p, int len)
    {
        if (len < 16) return null;
        var head = System.Text.Encoding.ASCII.GetString(b, p, Math.Min(len, 1500));
        int sp = head.IndexOf(' ');
        if (sp < 3 || sp > 8 || !head.AsSpan(0, sp).ToString().All(char.IsUpper)) return null;
        int h = head.IndexOf("\r\nHost:", StringComparison.OrdinalIgnoreCase);
        if (h < 0) return null;
        int e = head.IndexOf('\r', h + 7);
        if (e < 0) return null;
        var host = head[(h + 7)..e].Trim();
        int colon = host.LastIndexOf(':');
        if (colon > 0 && !host.Contains(']')) host = host[..colon];
        return host.Length is > 0 and < 256 ? host.ToLowerInvariant() : null;
    }
}
