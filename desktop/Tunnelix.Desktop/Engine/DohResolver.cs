using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;

namespace Tunnelix.Desktop.Engine;

/// <summary>When server names are resolved through DNS-over-HTTPS.</summary>
public enum DohMode
{
    /// <summary>Only the system DNS.</summary>
    Off,
    /// <summary>System DNS first; DoH when it fails or returns a private / filtered address (10.10.34.x …).</summary>
    Auto,
    /// <summary>DoH first; the system DNS only when every DoH server fails.</summary>
    Always,
}

/// <summary>
/// v2.3: resolves server names through encrypted DNS (RFC 8484, wire format over HTTPS GET) when the system DNS is
/// poisoned. The DoH servers are given as IP URLs (https://1.1.1.1/dns-query), so no DNS is needed to reach them.
/// Used before tests and connections of every protocol (each has its own switch); the app resolves the name itself
/// and hands the address to the protocol code / Xray. Answers are cached for their TTL (60 s – 30 min).
/// </summary>
public static class DohResolver
{
    public static readonly string[] Defaults =
    {
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "tls://9.9.9.9",                       // Quad9: DNS over TLS (port 853) – same as Android; its DoH needs HTTP/2
        "https://208.67.222.222/dns-query",
        "https://94.140.14.14/dns-query",
        "https://1.0.0.1/dns-query",
        "https://8.8.4.4/dns-query",
    };

    /// <summary>v2.3.1: the provider behind a well-known server address (for the test results), "" when unknown.</summary>
    public static string ProviderName(string server)
    {
        var h = HostOf(server);
        return h switch
        {
            "1.1.1.1" or "1.0.0.1" or "2606:4700:4700::1111" or "2606:4700:4700::1001" or "cloudflare-dns.com" or "one.one.one.one" => "Cloudflare",
            "8.8.8.8" or "8.8.4.4" or "2001:4860:4860::8888" or "2001:4860:4860::8844" or "dns.google" => "Google",
            "9.9.9.9" or "149.112.112.112" or "9.9.9.10" or "9.9.9.11" or "2620:fe::fe" or "2620:fe::9" or "dns.quad9.net" => "Quad9",
            "208.67.222.222" or "208.67.220.220" or "doh.opendns.com" => "OpenDNS",
            "94.140.14.14" or "94.140.15.15" or "dns.adguard-dns.com" => "AdGuard",
            _ => "",
        };
    }

    /// <summary>
    /// v2.3.1 (once): Quad9 via DNS over TLS like on Android – the 2.3.0 desktop default was its DoH address, and lists
    /// without any Quad9 entry get it back after Google.
    /// </summary>
    public static string MigrateQuad9(string list)
    {
        var lines = list.Split(new[] { '\n', '\r', ',', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        if (lines.Count == 0) return string.Join("\n", Defaults);
        for (int i = 0; i < lines.Count; i++)
            if (lines[i].TrimEnd('/').Equals("https://9.9.9.9/dns-query", StringComparison.OrdinalIgnoreCase)) lines[i] = "tls://9.9.9.9";
        if (!lines.Any(l => ProviderName(l) == "Quad9")) lines.Insert(Math.Min(2, lines.Count), "tls://9.9.9.9");
        return string.Join("\n", lines.Distinct(StringComparer.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------ configuration (set from AppSettings)

    public static DohMode Mode { get; private set; } = DohMode.Auto;
    public static IReadOnlyList<string> Servers { get; private set; } = Defaults;
    static bool forSstp = true, forL2tp = true, forOvpn = true, forV2 = true, forWg = true;
    public static IVpnLogger Log { get; set; } = LogHub.Instance;

    /// <summary>Applies the settings. Changing the server list clears the cache.</summary>
    public static void Configure(DohMode mode, IEnumerable<string>? servers, bool sstp, bool l2tp, bool ovpn, bool v2, bool wg = true)
    {
        var list = (servers ?? Array.Empty<string>()).Select(Normalize).Where(s => s.Length > 0).Distinct().ToList();
        if (list.Count == 0) list = Defaults.ToList();
        if (!list.SequenceEqual(Servers)) ClearCache();
        Mode = mode; Servers = list;
        forSstp = sstp; forL2tp = l2tp; forOvpn = ovpn; forV2 = v2; forWg = wg;
    }

    /// <summary>"sstp", "l2tp", "ovpn"/"openvpn", "v2"/"v2ray", "wg"/"wireguard"; anything else (scanner, tools) follows the mode only.</summary>
    public static bool EnabledFor(string proto) => Mode != DohMode.Off && proto.ToLowerInvariant() switch
    {
        "sstp" => forSstp,
        "l2tp" or "ipsec" => forL2tp,
        "ovpn" or "openvpn" => forOvpn,
        "v2" or "v2ray" or "xray" => forV2,
        "wg" or "wireguard" => forWg,
        _ => true,
    };

    public static bool EnabledFor(TunnelProtocol p) => EnabledFor(p switch
    {
        TunnelProtocol.L2tp => "l2tp",
        TunnelProtocol.OpenVpn => "ovpn",
        TunnelProtocol.WireGuard => "wg",
        _ => "sstp",
    });

    /// <summary>"1.1.1.1" or "dns.example/dns-query" → full https URL; "" when it can't be one.</summary>
    public static string Normalize(string s)
    {
        s = (s ?? "").Trim().TrimEnd(',', ';');
        if (s.Length == 0) return "";
        if (s.StartsWith("tls://", StringComparison.OrdinalIgnoreCase))
            return Dot(s) is { } d ? "tls://" + (d.host.Contains(':') ? $"[{d.host}]" : d.host) + (d.port != 853 ? ":" + d.port : "") : "";
        if (!s.Contains("://")) s = "https://" + (s.Contains('/') ? s : (IPAddress.TryParse(s, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{s}]" : s) + "/dns-query");
        return Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Scheme == "https" ? u.ToString() : "";
    }

    // ------------------------------------------------------------------ cache

    sealed record Entry(IPAddress[] Ips, DateTime Expires, string Via);
    static readonly ConcurrentDictionary<string, Entry> cache = new(StringComparer.OrdinalIgnoreCase);

    public static void ClearCache() => cache.Clear();

    static string CacheKey(string host, bool v6) => (v6 ? "6|" : "4|") + host.TrimEnd('.');

    // ------------------------------------------------------------------ resolve (synchronous – the protocol code is synchronous)

    /// <summary>
    /// Resolves <paramref name="host"/> for <paramref name="proto"/> honouring the mode and the per-protocol switch.
    /// IP literals come back unchanged. Throws <see cref="SocketException"/> when nothing answers.
    /// <paramref name="ipv6"/>: also ask for AAAA records (IPv4 addresses always come first).
    /// </summary>
    public static IPAddress[] Resolve(string host, string proto, bool ipv6 = false, CancellationToken ct = default)
    {
        host = (host ?? "").Trim().Trim('[', ']');
        if (IPAddress.TryParse(host, out var lit)) return new[] { lit };
        if (host.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
        if (!EnabledFor(proto)) return SystemResolve(host, ipv6, ct, out _);
        if (TryCache(host, ipv6, out var hit)) return hit;

        if (Mode == DohMode.Always)
        {
            var d = DohResolveBlocking(host, ipv6, ct, out var via);
            if (d.Length > 0) { Log.I($"DoH: {host} → {Fmt(d)} (via {via})"); return d; }
            Log.W($"DoH: no DoH server answered for {host} – falling back to the system DNS");
            return SystemResolve(host, ipv6, ct, out _);
        }

        // Auto: system first, DoH when it fails or looks filtered
        string reason;
        IPAddress[] sys = Array.Empty<IPAddress>();
        try
        {
            sys = SystemResolve(host, ipv6, ct, out _);
            var bad = sys.FirstOrDefault(LooksPoisoned);
            if (sys.Length > 0 && sys.All(LooksPoisoned)) reason = $"system DNS gave {bad} – poisoned";
            else return sys;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e) { reason = "system DNS failed: " + Short(e); }

        var doh = DohResolveBlocking(host, ipv6, ct, out var via2);
        if (doh.Length > 0) { Log.I($"DoH: {host} → {Fmt(doh)} ({reason}; via {via2})"); return doh; }
        if (sys.Length > 0) { Log.W($"DoH: no DoH server answered for {host}; using the system answer {Fmt(sys)}"); return sys; }
        Log.W($"DoH: {host} could not be resolved ({reason}; no DoH server answered)");
        throw new SocketException((int)SocketError.HostNotFound);
    }

    /// <summary>First address of <see cref="Resolve"/> (IPv4 preferred unless <paramref name="ipv6"/>).</summary>
    public static IPAddress ResolveOne(string host, string proto, bool ipv6 = false, CancellationToken ct = default) =>
        Resolve(host, proto, ipv6, ct)[0];

    /// <summary>The address as text, or the host itself when it can't be resolved (callers then fail as before).</summary>
    public static string ResolveText(string host, string proto, bool ipv6 = false)
    {
        try { return ResolveOne(host, proto, ipv6).ToString(); } catch { return host; }
    }

    /// <summary>Cached answer for <paramref name="host"/> (IPv4), or nothing – for quick lookups that must not wait.</summary>
    public static IPAddress[] Cached(string host) =>
        TryCache((host ?? "").Trim().Trim('[', ']'), false, out var a) ? a : Array.Empty<IPAddress>();

    /// <summary>
    /// V2Ray: the app resolves the server name itself and Xray gets the IP. TLS SNI / the Host header keep the name
    /// (REALITY keeps its own SNI). Returns <paramref name="s"/> itself when DoH is off for V2Ray, the address is
    /// already an IP or the name can't be resolved (Xray then tries its own DNS as before).
    /// </summary>
    public static V2Server ForXray(V2Server s)
    {
        var host = s.Host.Trim().Trim('[', ']');
        if (host.Length == 0 || IsLiteral(host) || !EnabledFor("v2")) return s;
        IPAddress ip;
        try { ip = ResolveOne(host, "v2"); }
        catch (Exception e) { Log.Log('D', $"DoH: {host} not resolved for V2Ray ({Short(e)}) – Xray resolves it"); return s; }
        var c = IpScanner.Retarget(s, ip.ToString(), s.Port, asNew: false);
        if (c.Sni.Length == 0 && s.Protocol == "hysteria2") c.Sni = host;
        return c;
    }

    /// <summary>True for an IPv4 / IPv6 literal (optionally in brackets) – nothing to resolve.</summary>
    public static bool IsLiteral(string host) => IPAddress.TryParse((host ?? "").Trim('[', ']'), out _);

    static bool TryCache(string host, bool v6, out IPAddress[] ips)
    {
        if (cache.TryGetValue(CacheKey(host, v6), out var e) && e.Expires > DateTime.UtcNow) { ips = e.Ips; return true; }
        ips = Array.Empty<IPAddress>();
        return false;
    }

    static IPAddress[] SystemResolve(string host, bool ipv6, CancellationToken ct, out int ms)
    {
        var sw = Stopwatch.StartNew();
        var t = Dns.GetHostAddressesAsync(host, ct);
        if (!t.Wait(TimeSpan.FromSeconds(5), ct)) throw new SocketException((int)SocketError.TimedOut);
        ms = (int)sw.ElapsedMilliseconds;
        var all = t.Result.Where(a => a.AddressFamily == AddressFamily.InterNetwork || (ipv6 && a.AddressFamily == AddressFamily.InterNetworkV6)).ToArray();
        if (all.Length == 0) throw new SocketException((int)SocketError.NoData);
        return all.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToArray();
    }

    static IPAddress[] DohResolveBlocking(string host, bool ipv6, CancellationToken ct, out string via)
    {
        try
        {
            var (ips, v) = Task.Run(() => DohResolveAsync(host, ipv6, ct), ct).GetAwaiter().GetResult();
            via = v;
            return ips;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { via = ""; return Array.Empty<IPAddress>(); }
    }

    // ------------------------------------------------------------------ DoH (async)

    /// <summary>
    /// Asks the configured DoH servers (the first two at once, the others 700 ms later) and returns the first
    /// non-empty answer and the server that gave it. Uses and fills the cache.
    /// </summary>
    public static async Task<(IPAddress[] ips, string via)> DohResolveAsync(string host, bool ipv6 = false, CancellationToken ct = default)
    {
        host = host.Trim().Trim('[', ']').TrimEnd('.');
        if (IPAddress.TryParse(host, out var lit)) return (new[] { lit }, "literal");
        if (cache.TryGetValue(CacheKey(host, ipv6), out var e) && e.Expires > DateTime.UtcNow) return (e.Ips, e.Via + ", cached");
        var servers = Servers.ToList();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(9));
        var pending = new List<Task<(IPAddress[] ips, int ttl, string via)>>();
        for (int i = 0; i < servers.Count; i++)
        {
            string srv = servers[i];
            int wait = i < 2 ? 0 : 700;
            pending.Add(Task.Run(async () =>
            {
                if (wait > 0) await Task.Delay(wait, cts.Token).ConfigureAwait(false);
                var (ips, ttl) = await LookupAsync(srv, host, ipv6, cts.Token).ConfigureAwait(false);
                return (ips, ttl, srv);
            }, cts.Token));
        }
        while (pending.Count > 0)
        {
            var done = await Task.WhenAny(pending).ConfigureAwait(false);
            pending.Remove(done);
            if (done.Status != TaskStatus.RanToCompletion || done.Result.ips.Length == 0) continue;
            var (ips, ttl, via) = done.Result;
            var name = HostOf(via);
            cache[CacheKey(host, ipv6)] = new Entry(ips, DateTime.UtcNow.AddSeconds(Math.Clamp(ttl, 60, 1800)), name);
            cts.Cancel();
            return (ips, name);
        }
        ct.ThrowIfCancellationRequested();
        return (Array.Empty<IPAddress>(), "");
    }

    /// <summary>A (and AAAA when asked) through one DoH server. Returns the addresses (IPv4 first) and the smallest TTL.</summary>
    public static async Task<(IPAddress[] ips, int ttl)> LookupAsync(string server, string host, bool ipv6, CancellationToken ct, int timeoutMs = 6000)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var a = QueryAsync(server, host, 1, cts.Token);
        var aaaa = ipv6 ? QueryAsync(server, host, 28, cts.Token) : null;
        var (ips4, ttl4) = await a.ConfigureAwait(false);
        var (ips6, ttl6) = aaaa != null ? await SafeAsync(aaaa).ConfigureAwait(false) : (new List<IPAddress>(), int.MaxValue);
        var all = ips4.Concat(ips6).Where(x => !LooksPoisoned(x)).ToArray();
        return (all, Math.Min(ttl4, ttl6));
    }

    static async Task<(List<IPAddress>, int)> SafeAsync(Task<(List<IPAddress>, int)> t)
    {
        try { return await t.ConfigureAwait(false); } catch { return (new List<IPAddress>(), int.MaxValue); }
    }

    static readonly HttpClient http = MakeHttp();

    static HttpClient MakeHttp()
    {
        var h = new SocketsHttpHandler
        {
            UseProxy = false,                       // never through the system proxy (it may point at our own local proxy)
            ConnectTimeout = TimeSpan.FromSeconds(4),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(50),
            AutomaticDecompression = DecompressionMethods.None,
            MaxConnectionsPerServer = 8,
        };
        // HTTP/2 when the server offers it (some, e.g. Quad9, refuse HTTP/1.1 with 505), otherwise HTTP/1.1
        var c = new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan, DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Tunnelix-DoH/1.0");
        return c;
    }

    /// <summary>"tls://host[:port]" → (host, port); null when malformed.</summary>
    static (string host, int port)? Dot(string s)
    {
        var rest = s[6..].Split('/')[0].Trim();
        if (rest.Length == 0) return null;
        string h, p = "";
        if (rest.StartsWith('[')) { int e = rest.IndexOf(']'); if (e < 0) return null; h = rest[1..e]; p = rest[(e + 1)..].TrimStart(':'); }
        else if (rest.Count(c => c == ':') == 1) { h = rest[..rest.IndexOf(':')]; p = rest[(rest.IndexOf(':') + 1)..]; }
        else h = rest;
        int port = 853;
        if (p.Length > 0 && (!int.TryParse(p, out port) || port < 1 || port > 65535)) return null;
        return h.Length == 0 || h.Contains(' ') ? null : (h, port);
    }

    /// <summary>One RFC 7858 DNS-over-TLS query (2-byte length prefix); the certificate must be valid for the host or IP.</summary>
    static async Task<(List<IPAddress>, int)> QueryDotAsync(string server, string host, ushort type, CancellationToken ct)
    {
        var (h, port) = Dot(server) ?? throw new ArgumentException("bad DNS-over-TLS address");
        var addr = IPAddress.TryParse(h, out var lit) ? lit : (await Dns.GetHostAddressesAsync(h, ct).ConfigureAwait(false))[0];
        using var tcp = new TcpClient(addr.AddressFamily);
        await tcp.ConnectAsync(addr, port, ct).ConfigureAwait(false);
        using var tls = new System.Net.Security.SslStream(tcp.GetStream(), false);
        await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions { TargetHost = h }, ct).ConfigureAwait(false);
        var q = BuildQuery(host, type);
        var msg = new byte[q.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(msg, (ushort)q.Length); q.CopyTo(msg, 2);
        await tls.WriteAsync(msg, ct).ConfigureAwait(false); await tls.FlushAsync(ct).ConfigureAwait(false);
        var len = new byte[2];
        await tls.ReadExactlyAsync(len, ct).ConfigureAwait(false);
        int n = BinaryPrimitives.ReadUInt16BigEndian(len);
        if (n < 12) throw new IOException("short DNS answer");
        var m = new byte[n];
        await tls.ReadExactlyAsync(m, ct).ConfigureAwait(false);
        return ParseAnswer(m, type);
    }

    /// <summary>One query for record type 1 (A) or 28 (AAAA): RFC 8484 GET (https://) or DNS over TLS (tls://). Returns the addresses and the smallest TTL.</summary>
    public static async Task<(List<IPAddress> ips, int ttl)> QueryAsync(string server, string host, ushort type, CancellationToken ct)
    {
        if (server.StartsWith("tls://", StringComparison.OrdinalIgnoreCase)) return await QueryDotAsync(server, host, type, ct).ConfigureAwait(false);
        var q = BuildQuery(host, type);
        var b64 = Convert.ToBase64String(q).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var url = server + (server.Contains('?') ? "&" : "?") + "dns=" + b64;
        // DefaultRequestVersion only covers GetAsync & co. – a hand-made request must ask for HTTP/2 itself
        using var req = new HttpRequestMessage(HttpMethod.Get, url) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"HTTP {(int)resp.StatusCode}" + ((int)resp.StatusCode == 505 ? " – the server needs HTTP/2" : ""));
        var body = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        return ParseAnswer(body, type);
    }

    /// <summary>Test button: resolves <paramref name="testHost"/> through one server. (ok, ms, "1.2.3.4" or the error).</summary>
    public static async Task<(bool ok, int ms, string info)> TestServerAsync(string server, string testHost = "www.google.com", CancellationToken ct = default)
    {
        var url = Normalize(server);
        if (url.Length == 0) return (false, 0, "not an https:// or tls:// address");
        var sw = Stopwatch.StartNew();
        try
        {
            var (ips, _) = await LookupAsync(url, testHost, false, ct).ConfigureAwait(false);
            int ms = (int)sw.ElapsedMilliseconds;
            return ips.Length > 0 ? (true, ms, string.Join(", ", ips.Take(2).Select(i => i.ToString()))) : (false, ms, "empty answer");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return (false, (int)sw.ElapsedMilliseconds, "timed out"); }
        catch (Exception e) { return (false, (int)sw.ElapsedMilliseconds, Short(e)); }
    }

    // ------------------------------------------------------------------ DNS wire format

    static byte[] BuildQuery(string host, ushort type)
    {
        var ms = new MemoryStream();
        // id 0 (RFC 8484 §4.1: cache friendly), flags: RD, 1 question
        ms.Write(new byte[] { 0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 });
        var idn = new IdnMapping();
        string ascii;
        try { ascii = idn.GetAscii(host.TrimEnd('.')); } catch { ascii = host.TrimEnd('.'); }
        foreach (var label in ascii.Split('.'))
        {
            var b = Encoding.ASCII.GetBytes(label);
            if (b.Length is 0 or > 63) throw new ArgumentException("Bad host name: " + host);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0);
        ms.WriteByte((byte)(type >> 8)); ms.WriteByte((byte)type);
        ms.WriteByte(0); ms.WriteByte(1);   // class IN
        return ms.ToArray();
    }

    static (List<IPAddress>, int) ParseAnswer(byte[] m, ushort want)
    {
        var ips = new List<IPAddress>();
        int ttlMin = int.MaxValue;
        if (m.Length < 12) throw new FormatException("short DNS answer");
        int rcode = m[3] & 0x0F;
        if (rcode == 3) return (ips, 300);                      // NXDOMAIN: empty, cache 5 min… (caller treats empty as failure)
        if (rcode != 0) throw new FormatException("DNS error " + rcode);
        int qd = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(4)), an = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(6));
        int p = 12;
        for (int i = 0; i < qd; i++) { p = SkipName(m, p); p += 4; }
        for (int i = 0; i < an && p < m.Length; i++)
        {
            p = SkipName(m, p);
            if (p + 10 > m.Length) break;
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p));
            int ttl = (int)Math.Min(int.MaxValue, BinaryPrimitives.ReadUInt32BigEndian(m.AsSpan(p + 4)));
            int len = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p + 8));
            p += 10;
            if (p + len > m.Length) break;
            if (type == want && ((type == 1 && len == 4) || (type == 28 && len == 16)))
            {
                ips.Add(new IPAddress(m.AsSpan(p, len)));
                ttlMin = Math.Min(ttlMin, ttl);
            }
            p += len;
        }
        return (ips, ttlMin == int.MaxValue ? 300 : ttlMin);
    }

    static int SkipName(byte[] m, int p)
    {
        while (p < m.Length)
        {
            int len = m[p];
            if (len == 0) return p + 1;
            if ((len & 0xC0) == 0xC0) return p + 2;            // compression pointer ends the name
            p += len + 1;
        }
        return p;
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>Addresses a filtered resolver hands out instead of the real one (private, loopback, link-local, 10.10.34.x …).</summary>
    public static bool LooksPoisoned(IPAddress a)
    {
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any)) return true;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6UniqueLocal;
        var b = a.GetAddressBytes();
        return b[0] == 10 || b[0] == 0 || b[0] == 127 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254) || b[0] >= 224;
    }

    static string HostOf(string url) => url.StartsWith("tls://", StringComparison.OrdinalIgnoreCase) ? Dot(url)?.host ?? url : Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : url;
    static string Fmt(IPAddress[] ips) => string.Join(", ", ips.Take(3).Select(i => i.ToString())) + (ips.Length > 3 ? $" (+{ips.Length - 3})" : "");
    static string Short(Exception e)
    {
        while (e.InnerException != null && e is AggregateException or HttpRequestException { InnerException: not null }) e = e.InnerException!;
        var m = e.Message;
        return m.Length > 90 ? m[..90] + "…" : m;
    }
}
