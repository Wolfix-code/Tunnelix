using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

/// <summary>
/// "Direct" (bypass) rules: destinations that must NOT go through the tunnel but use the user's own internet.
/// Accepted forms (one per line, or separated by commas / spaces; <c>#</c> starts a comment):
/// <list type="bullet">
/// <item><c>192.168*</c>, <c>192.168.*</c>, <c>10.10.*</c>, <c>10.*</c> → IPv4 prefix on octet boundaries</item>
/// <item><c>10.0.0.0/8</c> → CIDR, <c>1.2.3.4</c> → single address</item>
/// <item><c>*.ir</c>, <c>.ir</c> → every domain ending in .ir; <c>example.com</c> → it and all sub-domains</item>
/// </list>
/// Same semantics as the Android implementation (Bypass.kt).
/// </summary>
public sealed class BypassRules
{
    readonly uint[] starts, ends;       // sorted, merged, non-overlapping
    readonly string[] domains;          // suffixes, lower case, no leading dot
    public IReadOnlyList<string> Invalid { get; }

    BypassRules(uint[] s, uint[] e, string[] d, List<string> bad) { starts = s; ends = e; domains = d; Invalid = bad; }

    public static readonly BypassRules Empty = new(Array.Empty<uint>(), Array.Empty<uint>(), Array.Empty<string>(), new());

    public bool IsEmpty => starts.Length == 0 && domains.Length == 0;
    public bool HasDomains => domains.Length > 0;
    public bool HasIps => starts.Length > 0;
    public int IpRangeCount => starts.Length;
    public IReadOnlyList<string> Domains => domains;

    public bool MatchIp(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return a.AddressFamily == AddressFamily.InterNetwork && MatchIp(ToUInt(a));
    }

    public bool MatchIp(uint v)
    {
        int lo = 0, hi = starts.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >> 1;
            if (v < starts[mid]) hi = mid - 1;
            else if (v > ends[mid]) lo = mid + 1;
            else return true;
        }
        return false;
    }

    public bool MatchDomain(string hostIn)
    {
        if (domains.Length == 0) return false;
        var h = hostIn.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var d in domains) if (h == d || h.EndsWith("." + d, StringComparison.Ordinal)) return true;
        return false;
    }

    /// <summary>Host may be a domain name or an IPv4 literal.</summary>
    public bool MatchHost(string host) => ParseIpv4(host) is uint ip ? MatchIp(ip) : MatchDomain(host);

    /// <summary>The IP rules as CIDR blocks (network, prefix length) – for the routing table.</summary>
    public List<(uint net, int prefix)> Cidrs()
    {
        var o = new List<(uint, int)>();
        for (int i = 0; i < starts.Length; i++) RangeToCidrs(starts[i], ends[i], o);
        return o;
    }

    // ---- built-in Iran list ------------------------------------------------------------------
    static List<string>? iran;
    /// <summary>Built-in Iran IPv4 list (shared/ir-ipv4.txt, embedded resource "ir-ipv4.txt").</summary>
    public static List<string> IranCidrs
    {
        get
        {
            if (iran != null) return iran;
            var l = new List<string>();
            try
            {
                using var s = typeof(BypassRules).Assembly.GetManifestResourceStream("ir-ipv4.txt");
                if (s != null)
                {
                    using var r = new StreamReader(s);
                    string? line;
                    while ((line = r.ReadLine()) != null) { line = line.Trim(); if (line.Length > 0 && !line.StartsWith('#')) l.Add(line); }
                }
            }
            catch { }
            return iran = l;
        }
    }

    public static BypassRules Parse(string? text, bool iranPreset = false)
    {
        var tokens = new List<string>();
        foreach (var rawLine in (text ?? "").Split('\n'))
        {
            var line = rawLine; int h = line.IndexOf('#'); if (h >= 0) line = line[..h];
            foreach (var t in line.Split(new[] { ',', ';', ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) tokens.Add(t);
        }
        if (iranPreset) { tokens.AddRange(IranCidrs); tokens.Add("*.ir"); tokens.Add("*.xn--mgba3a4f16a"); /* .ایران */ }
        var ranges = new List<(uint s, uint e)>();
        var doms = new List<string>(); var seen = new HashSet<string>();
        var bad = new List<string>();
        foreach (var t in tokens)
        {
            if (ParseRange(t) is { } r) { ranges.Add(r); continue; }
            if (ParseDomain(t) is { } d) { if (seen.Add(d)) doms.Add(d); }
            else bad.Add(t);
        }
        ranges.Sort((a, b) => a.s.CompareTo(b.s));
        var S = new List<uint>(); var E = new List<uint>();
        foreach (var r in ranges)
        {
            if (S.Count > 0 && (ulong)r.s <= (ulong)E[^1] + 1) { if (r.e > E[^1]) E[^1] = r.e; }
            else { S.Add(r.s); E.Add(r.e); }
        }
        return new BypassRules(S.ToArray(), E.ToArray(), doms.ToArray(), bad);
    }

    static readonly Regex PrefixRx = new(@"^\d{1,3}(\.\d{1,3}){0,2}$", RegexOptions.Compiled);
    static readonly Regex DomRx = new(@"^[a-z0-9\-_.]+$", RegexOptions.Compiled);
    static readonly Regex DigitsRx = new(@"^[0-9.]+$", RegexOptions.Compiled);

    /// <summary>IPv4 rule → [start, end] or null when the token is not an IP rule.</summary>
    public static (uint s, uint e)? ParseRange(string tIn)
    {
        var t = tIn.Trim();
        if (t.Contains('/'))
        {
            if (ParseIpv4(t[..t.IndexOf('/')]) is not uint ip) return null;
            if (!int.TryParse(t[(t.IndexOf('/') + 1)..], out int p) || p < 0 || p > 32) return null;
            uint mask = p == 0 ? 0u : uint.MaxValue << (32 - p);
            uint start = ip & mask;
            return (start, start | ~mask);
        }
        if (t.Contains('*') || t.EndsWith('.'))
        {
            var body = t.TrimEnd('*').TrimEnd('.');
            if (!PrefixRx.IsMatch(body)) return null;
            var oct = body.Split('.').Select(int.Parse).ToArray();
            if (oct.Any(o => o > 255)) return null;
            uint start = 0;
            for (int i = 0; i < 4; i++) start = (start << 8) | (uint)(i < oct.Length ? oct[i] : 0);
            int bits = 8 * oct.Length;
            uint mask = uint.MaxValue << (32 - bits);
            return (start, start | ~mask);
        }
        if (ParseIpv4(t) is uint one) return (one, one);
        return null;
    }

    public static string? ParseDomain(string tIn)
    {
        var t = tIn.Trim().ToLowerInvariant();
        if (t.StartsWith("http://")) t = t[7..]; else if (t.StartsWith("https://")) t = t[8..];
        int sl = t.IndexOf('/'); if (sl >= 0) t = t[..sl];
        if (t.StartsWith("*.")) t = t[2..]; else if (t.StartsWith('.')) t = t[1..];
        t = t.TrimEnd('.');
        if (t.Length == 0 || t.Contains('*') || !DomRx.IsMatch(t) || t.StartsWith('-')) return null;
        if (DigitsRx.IsMatch(t)) return null;   // half an IP – not a domain
        return t;
    }

    public static uint? ParseIpv4(string s)
    {
        var p = s.Trim().Split('.');
        if (p.Length != 4) return null;
        uint v = 0;
        foreach (var x in p)
        {
            if (x.Length == 0 || x.Length > 3 || !x.All(char.IsAsciiDigit)) return null;
            int n = int.Parse(x); if (n > 255) return null;
            v = (v << 8) | (uint)n;
        }
        return v;
    }

    public static uint ToUInt(IPAddress a) { var b = a.GetAddressBytes(); return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3]; }
    public static IPAddress ToIp(uint v) => new(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });

    static void RangeToCidrs(uint startIn, uint end, List<(uint, int)> o)
    {
        ulong start = startIn;
        while (start <= end)
        {
            int size = 32;
            while (size > 0)
            {
                ulong block = 1UL << (33 - size);
                if ((start & (block - 1)) != 0) break;
                if (start + block - 1 > end) break;
                size--;
            }
            o.Add(((uint)start, size));
            start += 1UL << (32 - size);
        }
    }
}

/// <summary>Local proxy authentication (SOCKS5 user/password, HTTP Basic).</summary>
public sealed record ProxyAuth(string User, string Pass)
{
    public bool Check(string u, string p) =>
        System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(u), System.Text.Encoding.UTF8.GetBytes(User)) &
        System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(p), System.Text.Encoding.UTF8.GetBytes(Pass));

    /// <summary>True for loopback, RFC 1918, link-local, CGNAT (100.64/10) and IPv6 ULA – who may use a LAN-shared proxy.</summary>
    public static bool IsPrivateClient(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a)) return true;
        var b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork)
            return b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xC0) == 64);
        return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || (b[0] & 0xFE) == 0xFC;
    }
}
