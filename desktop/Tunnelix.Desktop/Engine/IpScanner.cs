using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Tunnelix.Desktop.Engine;

// =====================================================================================================
// v2.3: IP scanner – any ranges (CIDR, start-end, single IPs, IPv6, host names) on any ports.
// Stages, in order: TCP connect → TLS handshake with SNI (or HTTP with Host) → Xray real delay with a
// template config → optional download speed test. Settings, named lists and the last result are kept in
// scanner.json next to settings.json.
// =====================================================================================================

/// <summary>What is sent after the TCP connect.</summary>
public enum ProbeKind
{
    /// <summary>HTTP on the plain-HTTP ports (80, 8080, 8880, 2052, 2082, 2086, 2095), TLS on all others.</summary>
    Auto,
    Tls,
    Http,
    TcpOnly,
    /// <summary>v2.3: a real WireGuard handshake over UDP with a WireGuard config (finds WARP endpoints).</summary>
    WireGuard,
}

public sealed class ScanList
{
    public string Name { get; set; } = "";
    public string Text { get; set; } = "";
}

/// <summary>One live address. Times: -1 not tested, -2 failed.</summary>
public sealed class ScanResult
{
    public string Ip { get; set; } = "";
    public int Port { get; set; }
    public int TcpMs { get; set; } = -1;
    public int TlsMs { get; set; } = -1;
    /// <summary>Lost TCP connects in percent (0–100).</summary>
    public int Loss { get; set; }
    public int DelayMs { get; set; } = -1;
    public int Kbps { get; set; } = -1;
    /// <summary>"TLS", "HTTP 200", "TCP" … – what the second stage did.</summary>
    public string Probe { get; set; } = "";
    public string Note { get; set; } = "";

    [JsonIgnore] public string Endpoint => Ip.Contains(':') ? $"[{Ip}]:{Port}" : $"{Ip}:{Port}";
    /// <summary>Passed the second stage (or TCP when the scan is TCP only).</summary>
    [JsonIgnore] public bool Handshake => TlsMs >= 0 || (TlsMs == -1 && TcpMs >= 0 && Probe == "TCP");
}

public sealed class ScanSettings
{
    public string Targets { get; set; } = "";
    public string Ports { get; set; } = "443, 2053, 2083, 2087, 2096, 8443, 80, 8080";
    /// <summary>Most addresses one scan tests (every address is tried on every port).</summary>
    public int MaxIps { get; set; } = 1000;
    /// <summary>Random addresses taken from every /24 of a range; 0 = every address.</summary>
    public int PerBlock { get; set; } = 2;
    public int Concurrency { get; set; } = 256;
    public int TimeoutMs { get; set; } = 2000;
    /// <summary>Extra TCP connects per live address – used for the loss column.</summary>
    public int Retries { get; set; } = 1;
    public ProbeKind Probe { get; set; } = ProbeKind.Auto;
    public string Sni { get; set; } = "";
    public string HostHeader { get; set; } = "";
    public string HttpPath { get; set; } = "/";
    public bool VerifyCert { get; set; }
    public bool RealDelay { get; set; } = true;
    public int RealDelayTop { get; set; } = 100;
    public bool Speed { get; set; }
    public int SpeedTop { get; set; } = 5;
    /// <summary>V2Ray server used for the real-delay / speed stages and for "Create servers".</summary>
    public string TemplateId { get; set; } = "";
    /// <summary>v2.3: the WireGuard server whose keys are used in WireGuard mode.</summary>
    public string WgServerId { get; set; } = "";
    public List<ScanList> Lists { get; set; } = new();
    /// <summary>Ranges downloaded with "Update from the official list" (preset name → text).</summary>
    public Dictionary<string, string> PresetCache { get; set; } = new();
    public int SortColumn { get; set; } = 3;
    public bool SortDescending { get; set; }

    static string FilePath => Path.Combine(AppSettings.Dir, "scanner.json");
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    public static ScanSettings Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<ScanSettings>(File.ReadAllText(FilePath), Json) ?? new(); }
        catch (Exception e) { LogHub.Instance.W("Could not read scanner.json: " + e.Message); }
        return new();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppSettings.Dir);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
            File.Move(tmp, FilePath, true);
        }
        catch (Exception e) { LogHub.Instance.W("Could not save scanner.json: " + e.Message); }
    }

    public List<int> PortList() => ParsePorts(Ports);

    public static List<int> ParsePorts(string text)
    {
        var list = new List<int>();
        foreach (var t in text.Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var m = Regex.Match(t, @"^(\d{1,5})(?:-(\d{1,5}))?$");
            if (!m.Success) continue;
            int a = int.Parse(m.Groups[1].Value), b = m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : a;
            if (a > b) (a, b) = (b, a);
            for (int p = Math.Max(1, a); p <= Math.Min(65535, b) && list.Count < 64; p++) if (!list.Contains(p)) list.Add(p);
        }
        return list;
    }
}

/// <summary>Saved result of the last scan (scan-last.json).</summary>
public sealed class ScanSnapshot
{
    public DateTime Finished { get; set; }
    public string Summary { get; set; } = "";
    public string TemplateId { get; set; } = "";
    public List<ScanResult> Results { get; set; } = new();

    static string FilePath => Path.Combine(AppSettings.Dir, "scan-last.json");

    public static ScanSnapshot? Load()
    {
        try { return File.Exists(FilePath) ? JsonSerializer.Deserialize<ScanSnapshot>(File.ReadAllText(FilePath)) : null; }
        catch { return null; }
    }

    public void Save()
    {
        try { Directory.CreateDirectory(AppSettings.Dir); File.WriteAllText(FilePath, JsonSerializer.Serialize(this)); }
        catch (Exception e) { LogHub.Instance.W("Could not save the scan result: " + e.Message); }
    }

    public static void Delete() { try { File.Delete(FilePath); } catch { } }
}

// =====================================================================================================
// Presets
// =====================================================================================================

public sealed record ScanPreset(string Name, string Url, string Builtin, string Hint);

public static class ScanPresets
{
    public static readonly ScanPreset[] All =
    {
        new("Cloudflare", "https://www.cloudflare.com/ips-v4",
            "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 " +
            "197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22",
            "Ports 443 2053 2083 2087 2096 8443 (TLS) and 80 8080 8880 2052 2082 2086 2095 (HTTP)"),
        new("Cloudflare IPv6", "https://www.cloudflare.com/ips-v6",
            "2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32",
            "Only useful when your network has IPv6"),
        new("Fastly", "https://api.fastly.com/public-ip-list",
            "23.235.32.0/20 43.249.72.0/22 103.244.50.0/24 103.245.222.0/23 103.245.224.0/24 104.156.80.0/20 140.248.64.0/18 140.248.128.0/17 " +
            "146.75.0.0/17 151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20 167.82.224.0/20 172.111.64.0/18 " +
            "185.31.16.0/22 199.27.72.0/21 199.232.0.0/16",
            "Ports 443 (TLS) and 80 (HTTP)"),
        new("Gcore", "https://api.gcore.com/cdn/public-ip-list",
            "92.223.124.0/24 93.123.17.0/24 92.223.118.0/24 92.223.116.0/24 92.223.107.0/24 85.234.75.0/24 90.84.153.0/24 93.123.11.0/24 " +
            "79.133.108.0/24 92.223.63.0/24",
            "Built-in: the busiest Gcore edge networks – \"Update\" loads the full list"),
        new("CloudFront", "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",
            "13.32.0.0/15 13.35.0.0/16 13.224.0.0/14 13.249.0.0/16 18.64.0.0/14 18.154.0.0/15 18.160.0.0/15 18.164.0.0/15 18.172.0.0/15 " +
            "18.238.0.0/15 18.244.0.0/15 52.84.0.0/15 52.222.128.0/17 54.182.0.0/16 54.192.0.0/16 54.230.0.0/17 54.239.128.0/18 " +
            "54.240.128.0/18 65.8.0.0/16 65.9.0.0/17 99.84.0.0/16 99.86.0.0/16 108.138.0.0/15 108.156.0.0/14 143.204.0.0/16 " +
            "144.220.0.0/16 204.246.164.0/22 205.251.192.0/19 3.160.0.0/14 3.164.0.0/18",
            "Amazon CloudFront edge locations"),
    };

    public static ScanPreset? Find(string name) => All.FirstOrDefault(p => p.Name == name);

    /// <summary>The ranges of a preset: the downloaded copy when there is one, otherwise the built-in list.</summary>
    public static string Text(ScanPreset p, ScanSettings s) => s.PresetCache.TryGetValue(p.Name, out var t) && t.Length > 0 ? t : p.Builtin.Replace(' ', '\n');

    /// <summary>Downloads the official list and keeps every IP / CIDR found in it (JSON, text or HTML).</summary>
    public static async Task<string> FetchAsync(string url, IWebProxy? proxy, CancellationToken ct)
    {
        using var h = new HttpClientHandler { Proxy = proxy, UseProxy = proxy != null };
        using var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(25) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 Tunnelix");
        var body = await c.GetStringAsync(url, ct).ConfigureAwait(false);
        var found = ScanTargets.Extract(body);
        if (found.Count == 0) throw new InvalidDataException("No IP ranges found at " + url);
        return string.Join("\n", found);
    }
}

// =====================================================================================================
// Target parsing and sampling
// =====================================================================================================

public static class ScanTargets
{
    /// <summary>Inclusive address range. IPv4 addresses are stored in the low 32 bits.</summary>
    public readonly record struct Range(bool V6, UInt128 Start, UInt128 End, bool Single)
    {
        public UInt128 Count => End - Start + 1;
    }

    static readonly Regex TokenRx = new(@"(?<![\w:.])(?:\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|-\d{1,3}(?:\.\d{1,3}){3}|-\d{1,3})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?)(?![\w.])", RegexOptions.Compiled);

    /// <summary>Every IP, CIDR and range found anywhere in <paramref name="text"/> (for downloaded lists).</summary>
    public static List<string> Extract(string text)
    {
        var list = new List<string>();
        var seen = new HashSet<string>();
        foreach (Match m in TokenRx.Matches(text))
            if (m.Value.Length >= 7 && m.Value.Any(char.IsDigit) && TryParseToken(m.Value, out _) && seen.Add(m.Value)) list.Add(m.Value);
        return list;
    }

    /// <summary>
    /// Parses one entry per token (whitespace, comma or semicolon separated; "#" starts a comment):
    /// 1.2.3.0/24, 1.2.3.4-1.2.3.90, 1.2.3.4-90, 1.2.3.4, 2606:4700::/32, [2606:4700::1] and host names.
    /// </summary>
    public static List<Range> Parse(string text, out List<string> hosts, out List<string> bad)
    {
        var ranges = new List<Range>();
        hosts = new(); bad = new();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw;
            int hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash];
            foreach (var t0 in line.Split(new[] { ',', ';', ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var t = t0.Trim().Trim('"', '\'');
                if (t.Length == 0) continue;
                if (TryParseToken(t, out var r)) { ranges.Add(r); continue; }
                var h = t.Contains("://") && Uri.TryCreate(t, UriKind.Absolute, out var u) ? u.Host : t;
                if (Regex.IsMatch(h, @"^(?=.{1,253}$)([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$")) hosts.Add(h.TrimEnd('.'));
                else bad.Add(t);
            }
        }
        return ranges;
    }

    public static bool TryParseToken(string t, out Range r)
    {
        r = default;
        t = t.Trim();
        if (t.StartsWith('[') && t.Contains(']')) t = t[1..t.IndexOf(']')];
        // CIDR
        int slash = t.IndexOf('/');
        if (slash > 0)
        {
            var addr = t[..slash];
            if (!(addr.Count(c => c == '.') == 3 || addr.Contains(':'))) return false;
            if (!IPAddress.TryParse(addr, out var ip) || !int.TryParse(t[(slash + 1)..], out var bits)) return false;
            bool v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
            int max = v6 ? 128 : 32;
            if (bits < (v6 ? 8 : 4) || bits > max) return false;   // refuse the whole internet by mistake
            var a = ToNum(ip);
            UInt128 hostMask = bits == max ? UInt128.Zero : (UInt128.One << (max - bits)) - 1;
            r = new Range(v6, a & ~hostMask, (a & ~hostMask) | hostMask, bits == max);
            return true;
        }
        // range
        int dash = t.IndexOf('-');
        if (dash > 0 && !t.Contains(':'))
        {
            if (!IPAddress.TryParse(t[..dash], out var a) || a.AddressFamily != AddressFamily.InterNetwork) return false;
            var right = t[(dash + 1)..];
            IPAddress? b;
            if (byte.TryParse(right, out var last)) { var bytes = a.GetAddressBytes(); bytes[3] = last; b = new IPAddress(bytes); }
            else if (!IPAddress.TryParse(right, out b) || b.AddressFamily != AddressFamily.InterNetwork) return false;
            UInt128 x = ToNum(a), y = ToNum(b);
            if (x > y) (x, y) = (y, x);
            r = new Range(false, x, y, x == y);
            return true;
        }
        if (t.Count(c => c == '.') == 3 || t.Contains(':'))
        {
            if (!IPAddress.TryParse(t, out var ip)) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var n = ToNum(ip);
            r = new Range(ip.AddressFamily == AddressFamily.InterNetworkV6, n, n, true);
            return true;
        }
        return false;
    }

    public static UInt128 ToNum(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        UInt128 v = 0;
        foreach (var x in b) v = (v << 8) | x;
        return v;
    }

    public static IPAddress ToIp(UInt128 v, bool v6)
    {
        var b = new byte[v6 ? 16 : 4];
        for (int i = b.Length - 1; i >= 0; i--) { b[i] = (byte)(v & 0xFF); v >>= 8; }
        return new IPAddress(b);
    }

    /// <summary>Number of addresses in the ranges (saturates at ulong.MaxValue).</summary>
    public static ulong CountAll(IEnumerable<Range> ranges)
    {
        UInt128 n = 0;
        foreach (var r in ranges) { n += r.Count; if (n > ulong.MaxValue) return ulong.MaxValue; }
        return (ulong)n;
    }

    /// <summary>
    /// Picks at most <paramref name="max"/> addresses: every single IP; from IPv4 ranges <paramref name="perBlock"/>
    /// random addresses of randomly chosen /24 blocks (0 = every address, randomly sampled when there are more than
    /// <paramref name="max"/>); from IPv6 ranges random addresses. The result is shuffled.
    /// </summary>
    public static List<IPAddress> Sample(IReadOnlyList<Range> ranges, int max, int perBlock, Random? rnd = null)
    {
        rnd ??= new Random();
        var outSet = new HashSet<(bool, UInt128)>();
        var result = new List<IPAddress>();
        void Add(bool v6, UInt128 n) { if (result.Count < max && outSet.Add((v6, n))) result.Add(ToIp(n, v6)); }

        foreach (var r in ranges.Where(r => r.Single)) Add(r.V6, r.Start);
        var v4 = ranges.Where(r => !r.Single && !r.V6).ToList();
        var v6 = ranges.Where(r => !r.Single && r.V6).ToList();
        int room = max - result.Count;
        if (room <= 0) return Shuffle(result, rnd);
        // share the room between IPv4 and IPv6 by their count of ranges
        int v6Room = v6.Count == 0 ? 0 : v4.Count == 0 ? room : Math.Max(1, room * v6.Count / (v4.Count + v6.Count));
        int v4Room = room - v6Room;

        if (v4.Count > 0 && v4Room > 0)
        {
            if (perBlock <= 0)
            {
                // every address, or a random sample of them
                var total = v4.Aggregate(UInt128.Zero, (s, r) => s + r.Count);
                if (total <= (UInt128)v4Room) foreach (var r in v4) for (var n = r.Start; n <= r.End; n++) Add(false, n);
                else foreach (var idx in DistinctRandom(total, v4Room, rnd)) Add(false, AtIndex(v4, idx, out _));
            }
            else
            {
                // /24 blocks: list (range, block) pairs lazily by index
                var blocks = new List<(Range r, ulong first, ulong count)>();
                ulong totalBlocks = 0;
                foreach (var r in v4)
                {
                    ulong b0 = (ulong)(r.Start >> 8), b1 = (ulong)(r.End >> 8), c = b1 - b0 + 1;
                    blocks.Add((r, totalBlocks, c));
                    totalBlocks += c;
                }
                int want = (int)Math.Min(totalBlocks, (ulong)Math.Ceiling(v4Room / (double)perBlock));
                foreach (var bi in DistinctRandom(totalBlocks, want, rnd))
                {
                    var (r, first, _) = blocks[FindBlock(blocks, (ulong)bi)];
                    UInt128 block = (r.Start >> 8) + (UInt128)((ulong)bi - first);
                    UInt128 lo = UInt128.Max(r.Start, block << 8), hi = UInt128.Min(r.End, (block << 8) | 0xFF);
                    // a whole /24: skip the network and broadcast addresses
                    if (hi - lo == 255) { lo++; hi--; }
                    var size = hi - lo + 1;
                    int take = (int)UInt128.Min((UInt128)perBlock, size);
                    foreach (var off in DistinctRandom(size, take, rnd)) Add(false, lo + off);
                    if (result.Count >= max - v6Room) break;
                }
            }
        }

        if (v6.Count > 0 && v6Room > 0)
        {
            int each = Math.Max(1, v6Room / v6.Count);
            foreach (var r in v6)
                foreach (var off in DistinctRandom(r.Count, (int)UInt128.Min((UInt128)each, r.Count), rnd))
                    Add(true, r.Start + off);
        }
        return Shuffle(result, rnd);
    }

    static int FindBlock(List<(Range r, ulong first, ulong count)> blocks, ulong idx)
    {
        int lo = 0, hi = blocks.Count - 1;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            if (blocks[mid].first <= idx) lo = mid; else hi = mid - 1;
        }
        return lo;
    }

    static UInt128 AtIndex(List<Range> ranges, UInt128 idx, out Range r)
    {
        foreach (var x in ranges)
        {
            if (idx < x.Count) { r = x; return x.Start + idx; }
            idx -= x.Count;
        }
        r = ranges[^1];
        return r.End;
    }

    /// <summary><paramref name="k"/> distinct random numbers in [0, n).</summary>
    static IEnumerable<UInt128> DistinctRandom(UInt128 n, int k, Random rnd)
    {
        if (k <= 0 || n == 0) yield break;
        if ((UInt128)k >= n)
        {
            var all = new List<UInt128>();
            for (UInt128 i = 0; i < n; i++) all.Add(i);
            foreach (var x in Shuffle(all, rnd)) yield return x;
            yield break;
        }
        var seen = new HashSet<UInt128>();
        var buf = new byte[16];
        int guard = k * 20 + 100;
        while (seen.Count < k && guard-- > 0)
        {
            rnd.NextBytes(buf);
            var v = BitConverter.ToUInt64(buf, 0) | ((UInt128)BitConverter.ToUInt64(buf, 8) << 64);
            v %= n;
            if (seen.Add(v)) yield return v;
        }
    }

    static List<T> Shuffle<T>(List<T> list, Random rnd)
    {
        for (int i = list.Count - 1; i > 0; i--) { int j = rnd.Next(i + 1); (list[i], list[j]) = (list[j], list[i]); }
        return list;
    }
}

// =====================================================================================================
// The scanner
// =====================================================================================================

public sealed class IpScanner
{
    /// <summary>Ports on which Auto sends HTTP instead of TLS (the Cloudflare plain-HTTP ports).</summary>
    public static readonly int[] HttpPorts = { 80, 8080, 8880, 2052, 2082, 2086, 2095 };

    readonly List<ScanResult> results = new();
    CancellationTokenSource? cts;
    readonly Stopwatch stageClock = new();
    int total, done, alive, version;

    public bool Running { get; private set; }
    public string Stage { get; private set; } = "";
    public int Total => total;
    public int Done => done;
    public int Alive => alive;
    /// <summary>Changes whenever a result or the progress changes – the page polls it.</summary>
    public int Version => Volatile.Read(ref version);
    public string Summary { get; private set; } = "";
    public DateTime? Finished { get; private set; }
    public V2Server? Template { get; private set; }
    /// <summary>v2.3: the WireGuard config of the last WireGuard-mode scan.</summary>
    public WgConfig? WgTemplate { get; private set; }
    public event Action? Ended;

    static LogHub Log => LogHub.Instance;

    public List<ScanResult> Snapshot() { lock (results) return results.ToList(); }

    /// <summary>Remaining time of the current stage, from its speed so far.</summary>
    public TimeSpan? Eta
    {
        get
        {
            int d = done, t = total;
            if (!Running || d < 3 || t <= d) return null;
            var per = stageClock.Elapsed.TotalSeconds / d;
            return TimeSpan.FromSeconds(per * (t - d));
        }
    }

    public void LoadSnapshot(ScanSnapshot s)
    {
        lock (results) { results.Clear(); results.AddRange(s.Results); }
        Summary = s.Summary; Finished = s.Finished;
        Interlocked.Increment(ref version);
    }

    public void Clear()
    {
        if (Running) return;
        lock (results) results.Clear();
        Summary = ""; Finished = null;
        ScanSnapshot.Delete();
        Interlocked.Increment(ref version);
    }

    public void Stop() { try { cts?.Cancel(); } catch { } }

    /// <summary>
    /// Starts a scan in the background. <paramref name="template"/> enables the real-delay and speed stages;
    /// <paramref name="xray"/> are the test options (bypass, fragment …) and <paramref name="testUrl"/> the real-delay URL.
    /// </summary>
    public void Start(ScanSettings s, string targets, V2Server? template, XrayOptions xray, string testUrl, WgConfig? wg = null)
    {
        if (Running) return;
        Running = true;
        Template = wg != null ? null : template;
        WgTemplate = wg;
        if (wg != null) template = null;
        lock (results) results.Clear();
        Summary = ""; Finished = null;
        total = done = alive = 0;
        var my = cts = new CancellationTokenSource();
        Interlocked.Increment(ref version);
        new Thread(() =>
        {
            var sw = Stopwatch.StartNew();
            try { Run(s, targets, template, xray, testUrl, my.Token, wg).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
            catch (Exception e) { Log.W("Scanner: " + e.Message); Summary = "Stopped: " + e.Message; }
            var list = Snapshot();
            int hs = list.Count(r => r.Handshake), rd = list.Count(r => r.DelayMs > 0);
            if (Summary.Length == 0 || !Summary.StartsWith("Stopped"))
                Summary = (my.IsCancellationRequested ? "Stopped · " : "") + (wg != null ? $"{hs} answered the WireGuard handshake" : $"{list.Count} answered TCP · {hs} passed the handshake") +
                          (template != null && s.RealDelay ? $" · {rd} with real delay" : "") + (wg != null && s.RealDelay ? $" · {rd} pass data" : "") + $" · {Fmt.Duration(sw.Elapsed)}";
            Finished = DateTime.Now;
            Log.I("Scanner finished: " + Summary);
            new ScanSnapshot { Finished = DateTime.Now, Summary = Summary, TemplateId = template?.Id ?? "", Results = list }.Save();
            Running = false; Stage = "";
            Interlocked.Increment(ref version);
            Ended?.Invoke();
        }) { IsBackground = true, Name = "ip-scanner" }.Start();
    }

    void SetStage(string name, int count)
    {
        Stage = name;
        Interlocked.Exchange(ref total, count);
        Interlocked.Exchange(ref done, 0);
        stageClock.Restart();
        Interlocked.Increment(ref version);
    }

    async Task Run(ScanSettings s, string targets, V2Server? template, XrayOptions xray, string testUrl, CancellationToken ct, WgConfig? wg = null)
    {
        // ---- targets
        SetStage("Preparing", 0);
        var ranges = ScanTargets.Parse(targets, out var hosts, out var bad);
        if (bad.Count > 0) Log.W($"Scanner: ignored {bad.Count} invalid entr{(bad.Count == 1 ? "y" : "ies")}: {string.Join(", ", bad.Take(5))}{(bad.Count > 5 ? " …" : "")}");
        foreach (var h in hosts)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var ips = DohResolver.Resolve(h, "scanner", ct: ct);
                foreach (var ip in ips) if (ScanTargets.TryParseToken(ip.ToString(), out var r)) ranges.Add(r);
                Log.I($"Scanner: {h} → {string.Join(", ", ips.Take(4).Select(i => i.ToString()))}");
            }
            catch (Exception e) when (e is not OperationCanceledException) { Log.W($"Scanner: could not resolve {h} – {e.Message}"); }
        }
        if (ranges.Count == 0) throw new InvalidOperationException("nothing to scan – enter IPs, ranges or CIDRs");
        var ports = s.PortList();
        if (ports.Count == 0) throw new InvalidOperationException("enter at least one port");
        var addrs = ScanTargets.Sample(ranges, Math.Clamp(s.MaxIps, 1, 100000), Math.Clamp(s.PerBlock, 0, 256));
        var jobs = addrs.SelectMany(a => ports.Select(p => (a, p))).ToList();
        ulong inRanges = ScanTargets.CountAll(ranges);
        Log.I($"Scanner: {addrs.Count} address(es) of {(inRanges == ulong.MaxValue ? "≫ 10¹⁹" : inRanges.ToString("N0"))} × {ports.Count} port(s) = {jobs.Count} probes · " +
              $"{s.Concurrency} at once · timeout {s.TimeoutMs} ms · {(wg != null ? "WireGuard" : s.Probe)}");
        if (wg != null) { await WireGuardStages(wg, jobs, s, ct).ConfigureAwait(false); return; }

        // ---- stage 1 + 2: TCP, then TLS / HTTP on the same connection
        SetStage("TCP + handshake", jobs.Count);
        int par = Math.Clamp(s.Concurrency, 1, 1024), timeout = Math.Clamp(s.TimeoutMs, 200, 20000), retries = Math.Clamp(s.Retries, 0, 5);
        using (var sem = new SemaphoreSlim(par))
        {
            var tasks = new List<Task>(jobs.Count);
            foreach (var (ip, port) in jobs)
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var r = await ProbeAsync(ip, port, s, timeout, retries, ct).ConfigureAwait(false);
                        if (r != null) { lock (results) results.Add(r); Interlocked.Increment(ref alive); }
                    }
                    catch { }
                    finally { Interlocked.Increment(ref done); Interlocked.Increment(ref version); sem.Release(); }
                }, CancellationToken.None));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        ct.ThrowIfCancellationRequested();
        var passed = Snapshot().Where(r => r.Handshake).OrderBy(r => r.TlsMs >= 0 ? r.TlsMs : r.TcpMs).ThenBy(r => r.Loss).ToList();
        Log.I($"Scanner: {alive} answered TCP, {passed.Count} passed the handshake");

        // ---- stage 3: real delay through Xray with the template
        if (template == null || !s.RealDelay || passed.Count == 0) return;
        var cand = passed.Take(Math.Clamp(s.RealDelayTop, 1, 2000)).ToList();
        var tpl = template.Clone();
        try { if (tpl.Insecure && tpl.PinSha256.Length == 0 && tpl.Security == "tls") CertProbe.Prepare(tpl); } catch { }
        SetStage("Real delay", cand.Count);
        await RealDelayStage(cand, tpl, xray, testUrl, ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        // ---- stage 4: speed
        if (!s.Speed) return;
        var fast = Snapshot().Where(r => r.DelayMs > 0).OrderBy(r => r.DelayMs).Take(Math.Clamp(s.SpeedTop, 1, 50)).ToList();
        if (fast.Count == 0) return;
        SetStage("Speed", fast.Count);
        foreach (var r in fast)
        {
            ct.ThrowIfCancellationRequested();
            int kbps = -2;
            try
            {
                var srv = Retarget(tpl, r.Ip, r.Port, asNew: false);
                int port = FindBase(1);
                using var x = new XrayProcess(XrayConfig.BuildTest(new[] { srv }, port, xray), "scan-speed");
                if (!x.WaitStarted(8000, ct)) throw new IOException(x.FailReason ?? "Xray did not start");
                kbps = SpeedTest.Measure(new WebProxy($"socks5://127.0.0.1:{port}"), ct);
                Log.I($"Scanner speed ✓ {r.Endpoint} – {SpeedTest.Format(kbps)}");
            }
            catch (Exception e) when (!ct.IsCancellationRequested) { Log.D($"Scanner speed ✗ {r.Endpoint} – {e.Message}"); }
            r.Kbps = kbps;
            Interlocked.Increment(ref done); Interlocked.Increment(ref version);
        }
    }

    async Task RealDelayStage(List<ScanResult> cand, V2Server tpl, XrayOptions xray, string url, CancellationToken ct)
    {
        const int batch = 64;
        int okCount = 0;
        for (int b = 0; b < cand.Count; b += batch)
        {
            ct.ThrowIfCancellationRequested();
            var part = cand.Skip(b).Take(batch).ToList();
            var servers = part.Select(r => Retarget(tpl, r.Ip, r.Port, asNew: false)).ToList();
            XrayProcess? x = null;
            int basePort = 0;
            for (int attempt = 0; attempt < 3 && x == null; attempt++)
            {
                basePort = FindBase(servers.Count);
                var p = new XrayProcess(XrayConfig.BuildTest(servers, basePort, xray), "scan");
                if (p.WaitStarted(8000, ct)) x = p;
                else { Log.W("Scanner: Xray did not start – " + (p.FailReason ?? p.LastLines(3)).Trim()); p.Dispose(); }
            }
            if (x == null)
            {
                foreach (var r in part) { r.DelayMs = -2; Interlocked.Increment(ref done); }
                Interlocked.Increment(ref version);
                continue;
            }
            try
            {
                using var sem = new SemaphoreSlim(32);
                await Task.WhenAll(part.Select(async (r, i) =>
                {
                    await sem.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        var (ms, _) = await V2Tester.MeasureAsync(basePort + i, url, ct).ConfigureAwait(false);
                        r.DelayMs = ms < 0 ? -2 : ms;
                        if (ms >= 0) Interlocked.Increment(ref okCount);
                    }
                    finally { Interlocked.Increment(ref done); Interlocked.Increment(ref version); sem.Release(); }
                })).ConfigureAwait(false);
            }
            finally { x.Dispose(); }
        }
        Log.I($"Scanner: real delay {okCount}/{cand.Count} working with {tpl.Name}");
    }

    /// <summary>v2.3: WireGuard mode – a real handshake to every IP:port (UDP), then the optional download test through the tunnel.</summary>
    async Task WireGuardStages(WgConfig wg, List<(IPAddress a, int p)> jobs, ScanSettings s, CancellationToken ct)
    {
        SetStage("WireGuard handshake", jobs.Count);
        // UDP handshakes are cheap but many at once look like a flood to routers / the filter: cap lower than TCP
        int par = Math.Clamp(s.Concurrency, 1, 256), timeout = Math.Clamp(s.TimeoutMs, 500, 20000), retries = Math.Clamp(s.Retries, 0, 5);
        using (var sem = new SemaphoreSlim(par))
        {
            var tasks = new List<Task>(jobs.Count);
            foreach (var (ip, port) in jobs)
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        int best = int.MaxValue, lost = 0, attempts = 1 + retries;
                        for (int i = 0; i < attempts; i++)
                        {
                            try { best = Math.Min(best, await WireGuardClient.ProbeAsync(wg, new IPEndPoint(ip, port), timeout, ct).ConfigureAwait(false)); }
                            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                            catch { lost++; if (best == int.MaxValue) break; }   // no answer on the first try: dead
                        }
                        if (best != int.MaxValue)
                        {
                            var r = new ScanResult { Ip = ip.ToString(), Port = port, TlsMs = best, Probe = "WireGuard", Loss = (int)Math.Round(lost * 100.0 / attempts) };
                            lock (results) results.Add(r);
                            Interlocked.Increment(ref alive);
                        }
                    }
                    catch { }
                    finally { Interlocked.Increment(ref done); Interlocked.Increment(ref version); sem.Release(); }
                }, CancellationToken.None));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        ct.ThrowIfCancellationRequested();
        Log.I($"Scanner: {alive} endpoint(s) answered the WireGuard handshake");
        // v2.3.1: the data check – many networks pass the handshake but drop the data that follows
        if (s.RealDelay)
        {
            var cand = Snapshot().Where(r => r.TlsMs >= 0).OrderBy(r => r.TlsMs).ThenBy(r => r.Loss).Take(Math.Clamp(s.RealDelayTop, 1, 2000)).ToList();
            if (cand.Count > 0)
            {
                SetStage("Data check", cand.Count);
                using var sem = new SemaphoreSlim(Math.Clamp(par / 8, 2, 8));
                var tasks = cand.Select(async r =>
                {
                    await sem.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        var (_, d) = await WireGuardClient.TestAsync(wg, new IPEndPoint(IPAddress.Parse(r.Ip), r.Port), Math.Max(4000, timeout * 2), ct).ConfigureAwait(false);
                        r.DelayMs = d == -1 ? -1 : d > 0 ? d : -2;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                    catch { r.DelayMs = -2; }
                    finally { sem.Release(); Interlocked.Increment(ref done); Interlocked.Increment(ref version); }
                }).ToList();
                try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch (OperationCanceledException) { }
                ct.ThrowIfCancellationRequested();
                int pass = cand.Count(r => r.DelayMs > 0);
                Log.I($"Scanner: {pass} of {cand.Count} endpoint(s) pass data through the tunnel" + (pass == 0 ? " – this network drops WireGuard data to these endpoints" : ""));
            }
        }
        if (!s.Speed) return;
        var fast = Snapshot().Where(r => r.DelayMs != -2).OrderBy(r => r.DelayMs > 0 ? 0 : 1).ThenBy(r => r.TlsMs).ThenBy(r => r.Loss).Take(Math.Clamp(s.SpeedTop, 1, 50)).ToList();
        if (fast.Count == 0) return;
        SetStage("Speed", fast.Count);
        foreach (var r in fast)
        {
            ct.ThrowIfCancellationRequested();
            int kbps = -2;
            try
            {
                var c = new WireGuardClient(wg, new Quiet()) { EndpointOverride = new IPEndPoint(IPAddress.Parse(r.Ip), r.Port), ConnectTimeoutMs = 8000 };
                try
                {
                    var info = c.Connect(ct);
                    kbps = ServerTester.Measure(c, info, ct);
                }
                finally { c.Disconnect(); }
                Log.I($"Scanner speed ✓ {r.Endpoint} – {SpeedTest.Format(kbps)}");
            }
            catch (Exception e) when (!ct.IsCancellationRequested) { Log.D($"Scanner speed ✗ {r.Endpoint} – {e.Message}"); }
            r.Kbps = kbps;
            Interlocked.Increment(ref done); Interlocked.Increment(ref version);
        }
    }

    sealed class Quiet : IVpnLogger { public void Log(char level, string msg) { } }

    /// <summary>TCP connect (+ retries for the loss value) and the TLS / HTTP probe. Null when the address doesn't answer.</summary>
    static async Task<ScanResult?> ProbeAsync(IPAddress ip, int port, ScanSettings s, int timeout, int retries, CancellationToken ct)
    {
        int attempts = 1 + retries, lost = 0, best = int.MaxValue;
        var kind = s.Probe == ProbeKind.Auto ? (HttpPorts.Contains(port) ? ProbeKind.Http : ProbeKind.Tls) : s.Probe;
        ScanResult? r = null;
        for (int i = 0; i < attempts; i++)
        {
            ct.ThrowIfCancellationRequested();
            var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                var sw = Stopwatch.StartNew();
                bool ok;
                using (var t = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    t.CancelAfter(timeout);
                    try { await sock.ConnectAsync(new IPEndPoint(ip, port), t.Token).ConfigureAwait(false); ok = true; }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { ok = false; }
                    catch (SocketException) { ok = false; }
                }
                int ms = (int)Math.Max(1, sw.ElapsedMilliseconds);
                if (!ok)
                {
                    lost++;
                    // nothing answered on the first try: dead (refused / unreachable / timed out) – no more attempts
                    if (r == null) return null;
                    continue;
                }
                best = Math.Min(best, ms);
                if (r == null)
                {
                    r = new ScanResult { Ip = ip.ToString(), Port = port, TcpMs = ms };
                    await HandshakeAsync(sock, r, kind, s, timeout, ct).ConfigureAwait(false);
                }
            }
            finally { sock.Dispose(); }
        }
        if (r == null) return null;
        r.TcpMs = best == int.MaxValue ? r.TcpMs : best;
        r.Loss = (int)Math.Round(lost * 100.0 / attempts);
        return r;
    }

    static async Task HandshakeAsync(Socket sock, ScanResult r, ProbeKind kind, ScanSettings s, int timeout, CancellationToken ct)
    {
        if (kind == ProbeKind.TcpOnly) { r.Probe = "TCP"; return; }
        using var t = CancellationTokenSource.CreateLinkedTokenSource(ct);
        t.CancelAfter(timeout + 1500);
        var sw = Stopwatch.StartNew();
        var net = new NetworkStream(sock, ownsSocket: false);
        try
        {
            if (kind == ProbeKind.Tls)
            {
                r.Probe = "TLS";
                bool certOk = true;
                using var ssl = new SslStream(net, false, (_, _, _, errors) => { certOk = errors == SslPolicyErrors.None; return !s.VerifyCert || certOk; });
                var sni = s.Sni.Trim();
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = sni.Length > 0 ? sni : r.Ip,
                    ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                }, t.Token).ConfigureAwait(false);
                r.TlsMs = (int)Math.Max(1, sw.ElapsedMilliseconds);
                r.Note = (ssl.SslProtocol == SslProtocols.Tls13 ? "TLS 1.3" : "TLS 1.2") + (certOk ? "" : " · cert ✗");
            }
            else
            {
                r.Probe = "HTTP";
                var host = s.HostHeader.Trim().Length > 0 ? s.HostHeader.Trim() : s.Sni.Trim().Length > 0 ? s.Sni.Trim() : r.Ip;
                var path = s.HttpPath.Trim().StartsWith('/') ? s.HttpPath.Trim() : "/";
                var req = Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n");
                await net.WriteAsync(req, t.Token).ConfigureAwait(false);
                var buf = new byte[512];
                int n = 0;
                while (n < 12)
                {
                    int k = await net.ReadAsync(buf.AsMemory(n), t.Token).ConfigureAwait(false);
                    if (k <= 0) break;
                    n += k;
                }
                var head = Encoding.ASCII.GetString(buf, 0, n);
                var m = Regex.Match(head, @"^HTTP/\d(?:\.\d)? (\d{3})");
                if (!m.Success) throw new IOException("no HTTP answer");
                r.TlsMs = (int)Math.Max(1, sw.ElapsedMilliseconds);
                r.Probe = "HTTP " + m.Groups[1].Value;
            }
        }
        catch (Exception e)
        {
            r.TlsMs = -2;
            r.Note = e is OperationCanceledException ? "handshake timed out" : e is AuthenticationException ? "TLS refused" : "reset";
        }
        finally { await net.DisposeAsync().ConfigureAwait(false); }
    }

    static int FindBase(int n)
    {
        var rnd = new Random();
        for (int t = 0; t < 20; t++)
        {
            int b = rnd.Next(21000, 60000 - n);
            if (XrayCore.PortFree(b) && XrayCore.PortFree(b + n - 1) && XrayCore.PortFree(b + n / 2)) return b;
        }
        return 31000 + rnd.Next(0, 2000);
    }

    // ------------------------------------------------------------------ configs

    /// <summary>
    /// Copy of <paramref name="s"/> that connects to <paramref name="ip"/> (and <paramref name="port"/> when &gt; 0)
    /// but keeps the original name in the TLS SNI and the HTTP Host header – XrayConfig would otherwise fall back to
    /// the address (now an IP). REALITY already uses its own SNI. <paramref name="asNew"/>: fresh id, "Name @ IP",
    /// no test results (for "Create servers"). Also used by DoH for V2Ray.
    /// </summary>
    public static V2Server Retarget(V2Server s, string ip, int port, bool asNew)
    {
        var c = s.Clone();
        var orig = s.Host.Trim('[', ']');
        bool named = orig.Length > 0 && !IPAddress.TryParse(orig, out _);
        bool hostNet = c.Network is "ws" or "httpupgrade" or "xhttp" || (c.Network == "tcp" && c.HeaderType == "http");
        if (named)
        {
            if (c.Security == "tls" && c.Sni.Length == 0)
                c.Sni = c.HostHeader.Length > 0 && c.Network is "ws" or "httpupgrade" or "xhttp" ? c.HostHeader.Split(',')[0].Trim() : orig;
            if (hostNet && c.HostHeader.Length == 0) c.HostHeader = orig;
        }
        c.Host = ip.Trim('[', ']');
        if (port > 0) c.Port = port;
        if (asNew)
        {
            c.Id = Guid.NewGuid().ToString("N");
            c.Name = $"{BaseName(s.Name)} @ {c.Host}";
            c.PingMs = -1; c.DelayMs = -1; c.DlKbps = -1; c.TestedAt = null;
        }
        try { c.Link = V2Link.ToLink(c); } catch { c.Link = ""; }
        return c;
    }

    /// <summary>"Name @ 1.2.3.4" → "Name" (so copies of copies don't pile up addresses).</summary>
    public static string BaseName(string name)
    {
        int at = name.LastIndexOf(" @ ", StringComparison.Ordinal);
        return at > 0 ? name[..at] : name;
    }

    // ------------------------------------------------------------------ export

    public static string ToCsv(IEnumerable<ScanResult> list)
    {
        var sb = new StringBuilder("ip,port,tcp_ms,handshake_ms,loss_pct,real_delay_ms,speed_kbps,probe,note\n");
        foreach (var r in list)
            sb.Append(r.Ip).Append(',').Append(r.Port).Append(',').Append(Cell(r.TcpMs)).Append(',').Append(Cell(r.TlsMs)).Append(',')
              .Append(r.Loss).Append(',').Append(Cell(r.DelayMs)).Append(',').Append(Cell(r.Kbps)).Append(',')
              .Append(r.Probe).Append(',').Append(r.Note.Replace(',', ' ')).Append('\n');
        return sb.ToString();
    }

    static string Cell(int v) => v >= 0 ? v.ToString() : v == -2 ? "fail" : "";

    /// <summary>One "ip:port" per line (IPv6 in brackets).</summary>
    public static string ToTxt(IEnumerable<ScanResult> list) => string.Join("\n", list.Select(r => r.Endpoint)) + "\n";

    /// <summary>Sort key of a column: 0 IP, 1 port, 2 TCP, 3 handshake, 4 loss, 5 real delay, 6 speed. Failed / untested last.</summary>
    public static IEnumerable<ScanResult> Sort(IEnumerable<ScanResult> list, int col, bool desc)
    {
        static long Ms(int v) => v >= 0 ? v : long.MaxValue / 2 - v;
        IOrderedEnumerable<ScanResult> o = col switch
        {
            0 => desc ? list.OrderByDescending(r => IpKey(r.Ip)) : list.OrderBy(r => IpKey(r.Ip)),
            1 => desc ? list.OrderByDescending(r => r.Port) : list.OrderBy(r => r.Port),
            2 => desc ? list.OrderByDescending(r => r.TcpMs) : list.OrderBy(r => Ms(r.TcpMs)),
            4 => desc ? list.OrderByDescending(r => r.Loss) : list.OrderBy(r => r.Loss),
            5 => desc ? list.OrderByDescending(r => r.DelayMs) : list.OrderBy(r => Ms(r.DelayMs)),
            6 => list.OrderByDescending(r => desc ? -r.Kbps : r.Kbps),      // fastest first by default
            _ => desc ? list.OrderByDescending(r => r.TlsMs) : list.OrderBy(r => Ms(r.TlsMs)),
        };
        return o.ThenBy(r => Ms(r.DelayMs)).ThenBy(r => Ms(r.TlsMs)).ThenBy(r => Ms(r.TcpMs));
    }

    static UInt128 IpKey(string ip) => IPAddress.TryParse(ip, out var a) ? ScanTargets.ToNum(a) + (a.AddressFamily == AddressFamily.InterNetworkV6 ? ((UInt128)1 << 127) : 0) : 0;
}
