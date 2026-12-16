using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tunnelix.Core;

namespace Tunnelix.Desktop.Engine;

// =====================================================================================================
// Xray-core process host
// =====================================================================================================

/// <summary>Extracts the bundled xray.exe (+ wintun.dll) and runs it as a child process tied to our lifetime.</summary>
public static class XrayCore
{
    public const string Version = "26.11.9";
    static readonly object gate = new();
    /// <summary>Working folder (configs, assets). Windows: the extracted xray.exe lives here too.</summary>
    public static string Dir => OperatingSystem.IsWindows() || Environment.UserName != "root"
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Tunnelix", "xray-" + Version)
        : "/var/lib/tunnelix/xray-" + Version;
    /// <summary>v2.0 Linux: the packages ship the official Xray build next to the app (…/tunnelix/xray).</summary>
    static string? LinuxShipped => new[] { Path.Combine(AppContext.BaseDirectory, "xray"), "/usr/lib/tunnelix/xray" }.FirstOrDefault(File.Exists);
    public static string Exe => OperatingSystem.IsWindows() ? Path.Combine(Dir, "xray.exe") : LinuxShipped ?? Path.Combine(Dir, "xray");
    public static bool Bundled => OperatingSystem.IsWindows()
        ? typeof(XrayCore).Assembly.GetManifestResourceNames().Contains("xray.exe.gz")
        : LinuxShipped != null || typeof(XrayCore).Assembly.GetManifestResourceNames().Contains("xray-linux.gz");

    public static string Ensure()
    {
        lock (gate)
        {
            Directory.CreateDirectory(Dir);
            if (!OperatingSystem.IsWindows())
            {
                if (LinuxShipped is { } shipped) return shipped;
                if (!File.Exists(Exe) || new FileInfo(Exe).Length < 1_000_000)
                {
                    using var ls = typeof(XrayCore).Assembly.GetManifestResourceStream("xray-linux.gz")
                        ?? throw new FileNotFoundException("Xray core is not included in this build");
                    var ltmp = Exe + ".tmp";
                    using (var gz = new GZipStream(ls, CompressionMode.Decompress))
                    using (var f = File.Create(ltmp)) gz.CopyTo(f);
                    File.SetUnixFileMode(ltmp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
                    File.Move(ltmp, Exe, true);
                    LogHub.Instance.I($"Xray core {Version} extracted to {Dir}");
                }
                return Exe;
            }
            if (!File.Exists(Exe) || new FileInfo(Exe).Length < 1_000_000)
            {
                using var s = typeof(XrayCore).Assembly.GetManifestResourceStream("xray.exe.gz")
                    ?? throw new FileNotFoundException("Xray core is not included in this build");
                var tmp = Exe + ".tmp";
                using (var gz = new GZipStream(s, CompressionMode.Decompress))
                using (var f = File.Create(tmp)) gz.CopyTo(f);
                File.Move(tmp, Exe, true);
                LogHub.Instance.I($"Xray core {Version} extracted to {Dir}");
            }
            var w = Path.Combine(Dir, "wintun.dll");
            if (!File.Exists(w))
            {
                using var ws = typeof(XrayCore).Assembly.GetManifestResourceStream("wintun-amd64.dll");
                if (ws != null) { using var f = File.Create(w); ws.CopyTo(f); }
            }
            return Exe;
        }
    }

    /// <summary>Kills xray.exe instances of ours left over from a crash (they would hold the port / TUN).</summary>
    public static void KillStale()
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("xray"))
            {
                try
                {
                    var f = p.MainModule?.FileName;
                    if (f != null && (f.StartsWith(Dir, StringComparison.OrdinalIgnoreCase) || f == Exe)) { p.Kill(); p.WaitForExit(2000); }
                }
                catch { }
            }
        }
        catch { }
    }

    public static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int p = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return p;
    }

    public static bool PortFree(int port)
    {
        try { var l = new TcpListener(IPAddress.Loopback, port); l.Start(); l.Stop(); return true; }
        catch { return false; }
    }

    // ---- job object: children die with us even if Tunnelix is killed
    static IntPtr job;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string? name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int cls, ref ExtLimits info, int len);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr proc);
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinWs, MaxWs; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)]
    struct IoCounters { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtLimits { public BasicLimits Basic; public IoCounters Io; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }

    public static void Attach(Process p)
    {
        if (!OperatingSystem.IsWindows()) return;   // Linux: the service / KillStale cleans up instead
        try
        {
            lock (gate)
            {
                if (job == IntPtr.Zero)
                {
                    job = CreateJobObject(IntPtr.Zero, null);
                    var info = new ExtLimits { Basic = new BasicLimits { LimitFlags = 0x2000 } };   // KILL_ON_JOB_CLOSE
                    SetInformationJobObject(job, 9, ref info, Marshal.SizeOf<ExtLimits>());
                }
            }
            AssignProcessToJobObject(job, p.Handle);
        }
        catch { }
    }
}

/// <summary>One running xray.exe.</summary>
public sealed class XrayProcess : IDisposable
{
    readonly Process p;
    readonly string cfg;
    public readonly ManualResetEventSlim Started = new(false), Ended = new(false);
    readonly ConcurrentQueue<string> tail = new();
    public event Action<string>? Line;

    public XrayProcess(string configJson, string tag, Action<string>? onLine = null)
    {
        if (onLine != null) Line += onLine;
        var exe = XrayCore.Ensure();
        cfg = Path.Combine(XrayCore.Dir, $"cfg-{tag}-{Environment.ProcessId}.json");
        File.WriteAllText(cfg, configJson);
        var psi = new ProcessStartInfo(exe, $"run -c \"{cfg}\"")
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = XrayCore.Dir,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8,
        };
        psi.Environment["XRAY_LOCATION_ASSET"] = XrayCore.Dir;
        p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        p.OutputDataReceived += (_, e) => OnLine(e.Data);
        p.ErrorDataReceived += (_, e) => OnLine(e.Data);
        p.Exited += (_, _) => { Ended.Set(); Started.Set(); };
        p.Start();
        XrayCore.Attach(p);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
    }

    void OnLine(string? l)
    {
        if (l == null) return;
        if (l.Contains("core: Xray") && l.Contains("started")) Started.Set();
        tail.Enqueue(l);
        while (tail.Count > 30) tail.TryDequeue(out _);
        try { Line?.Invoke(l); } catch { }
    }

    public bool HasExited { get { try { return p.HasExited; } catch { return true; } } }
    public string LastLines(int n = 6) => string.Join(" | ", tail.ToArray().TakeLast(n));
    public string? FailReason => tail.ToArray().LastOrDefault(l => l.Contains("Failed to start") || l.Contains("failed to"));

    /// <summary>Waits until "Xray … started" (true) or the process exits / times out (false).</summary>
    public bool WaitStarted(int ms, CancellationToken ct = default)
    {
        try { Started.Wait(ms, ct); } catch (OperationCanceledException) { return false; }
        Thread.Sleep(80);
        // the "started" line needs loglevel ≥ warning – if xray is still alive without a fatal line, treat it as started
        return !HasExited && (Started.IsSet || FailReason == null || !FailReason.Contains("Failed to start"));
    }

    public void Dispose()
    {
        try { if (!p.HasExited) { p.Kill(true); p.WaitForExit(3000); } } catch { }
        try { p.Dispose(); } catch { }
        try { File.Delete(cfg); } catch { }
    }
}

// =====================================================================================================
// Requests log
// =====================================================================================================

public static class RequestLog
{
    const int Max = 5000;
    static readonly LinkedList<RequestEntry> items = new();
    public static volatile bool Paused;
    public static int Version;
    static int inited;
    public static void Init() { if (Interlocked.Exchange(ref inited, 1) == 0) ProxyServer.Request += Add; }
    /// <summary>v2.0: every new entry (the Linux service forwards them to the app).</summary>
    public static event Action<RequestEntry>? Added;
    public static void Add(RequestEntry e)
    {
        Added?.Invoke(e);
        if (Paused) return;
        lock (items) { items.AddLast(e); while (items.Count > Max) items.RemoveFirst(); Version++; }
    }
    public static List<RequestEntry> Snapshot() { lock (items) return items.ToList(); }
    /// <summary>Bumped by <see cref="Clear"/> so the Requests log knows it must redraw instead of appending.</summary>
    public static int Generation;
    public static void Clear() { lock (items) { items.Clear(); Version++; Generation++; } }
    /// <summary>Snapshot plus the version it belongs to (taken under one lock).</summary>
    public static (List<RequestEntry> list, int version, int generation) SnapshotV() { lock (items) return (items.ToList(), Version, Generation); }
}

// =====================================================================================================
// Certificate probe ("insecure" servers – Xray removed allowInsecure, so we pin the certificate on first use)
// =====================================================================================================

public static class CertProbe
{
    /// <summary>Returns the SHA-256 of the server certificate when it does NOT validate for <paramref name="sni"/>, "" when it is valid, null on error.</summary>
    public static string? PinIfUntrusted(string host, int port, string sni, string alpn, int timeoutMs = 5000)
    {
        try
        {
            using var tcp = new TcpClient();
            if (!tcp.ConnectAsync(host, port).Wait(timeoutMs)) return null;
            bool valid = true; byte[]? raw = null;
            using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, errors) =>
            {
                valid = errors == SslPolicyErrors.None;
                raw = cert?.GetRawCertData();
                return true;
            });
            var opts = new SslClientAuthenticationOptions { TargetHost = sni.Length > 0 ? sni : host };
            if (alpn.Length > 0) opts.ApplicationProtocols = alpn.Split(',').Select(a => new SslApplicationProtocol(a.Trim())).ToList();
            var t = ssl.AuthenticateAsClientAsync(opts);
            if (!t.Wait(timeoutMs)) return null;
            if (valid) return "";
            return raw == null ? null : Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
        }
        catch { return null; }
    }

    /// <summary>Fills PinSha256 for insecure TLS servers whose certificate does not validate. Returns false if the probe failed.</summary>
    public static bool Prepare(V2Server s)
    {
        if (!s.Insecure || s.Security != "tls" || s.PinSha256.Length > 0 || s.Protocol == "hysteria2") return true;
        var sni = s.Sni.Length > 0 ? s.Sni : s.HostHeader.Length > 0 ? s.HostHeader.Split(',')[0] : s.Host;
        var pin = PinIfUntrusted(s.Host, s.Port, sni, s.Network is "ws" or "httpupgrade" ? "http/1.1" : s.Alpn);
        if (pin == null) return false;
        if (pin.Length > 0) s.PinSha256 = pin;
        return true;
    }
}

// =====================================================================================================
// Server + subscription store (v2ray.json, separate from settings.json – it can hold thousands of servers)
// =====================================================================================================

public sealed class V2Sub
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public bool AutoUpdate { get; set; } = true;
    public DateTime? Updated { get; set; }
    public int Count { get; set; }
    public string Error { get; set; } = "";
}

public sealed class V2Store
{
    public List<V2Server> Servers { get; set; } = new();
    public List<V2Sub> Subs { get; set; } = new();
    public string SelectedId { get; set; } = "";

    [JsonIgnore] public SynchronizationContext? Ui;
    public event Action? Changed;
    static readonly JsonSerializerOptions Json = new() { WriteIndented = false };
    static string FilePath => Path.Combine(AppSettings.Dir, "v2ray.json");
    System.Threading.Timer? saveTimer;
    readonly object saveLock = new();

    public static readonly (string name, string url)[] Presets =
    {
        ("barry-far · all configs", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt"),
        ("barry-far · small mix (Sub1)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"),
        ("barry-far · VLESS only", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt"),
        ("barry-far · VMess only", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vmess.txt"),
        ("barry-far · Trojan only", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/trojan.txt"),
        ("barry-far · Shadowsocks only", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/ss.txt"),
    };

    public static V2Store Load()
    {
        V2Store s;
        try { s = File.Exists(FilePath) ? JsonSerializer.Deserialize<V2Store>(File.ReadAllText(FilePath), Json) ?? new() : new(); }
        catch (Exception e) { LogHub.Instance.W("Could not read v2ray.json: " + e.Message); s = new(); }
        // v1.4: names saved with flag emoji show as boxes in WinForms – take the country from the flag and strip it
        bool migrated = false;
        foreach (var x in s.Servers)
        {
            var cc = V2Link.FlagCode(x.Name);
            if (cc != null && x.CountryCode.Length == 0) { x.CountryCode = cc; migrated = true; }
            var clean = V2Link.StripFlags(x.Name);
            if (clean.Length > 0 && clean != x.Name) { x.Name = clean; migrated = true; }
        }
        if (migrated) s.SaveNow();
        return s;
    }

    public V2Server? Selected() => Servers.FirstOrDefault(x => x.Id == SelectedId) ?? Servers.FirstOrDefault();
    public V2Server? Find(string id) => Servers.FirstOrDefault(x => x.Id == id);

    void OnUi(Action a) { if (Ui == null || SynchronizationContext.Current == Ui) a(); else Ui.Post(_ => a(), null); }
    public void Notify() => OnUi(() => Changed?.Invoke());

    /// <summary>Debounced save (the file can be a few MB).</summary>
    public void Save()
    {
        saveTimer ??= new System.Threading.Timer(_ => SaveNow());
        saveTimer.Change(1200, Timeout.Infinite);
    }

    public void SaveNow()
    {
        try
        {
            string json;
            lock (Servers) json = JsonSerializer.Serialize(this, Json);
            lock (saveLock)
            {
                Directory.CreateDirectory(AppSettings.Dir);
                var tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, json);
                File.Move(tmp, FilePath, true);
            }
        }
        catch (Exception e) { LogHub.Instance.E("Could not save v2ray.json: " + e.Message); }
    }

    /// <summary>Adds links from pasted text. Returns (added, duplicates, unsupported, invalid).</summary>
    public (int added, int dup, int uns, int bad) AddLinks(string text, string subId = "")
    {
        var (ok, uns, bad) = V2Link.ParseMany(text);
        var fresh = V2Link.Dedup(ok, Servers);
        foreach (var s in fresh) s.SubId = subId;
        Servers.AddRange(fresh);
        if (SelectedId.Length == 0 && Servers.Count > 0) SelectedId = Servers[0].Id;
        Save();
        GeoLookup(fresh);
        Notify();
        return (fresh.Count, ok.Count - fresh.Count, uns, bad);
    }

    public static HttpClient MakeHttp(AppSettings st)
    {
        var h = new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All };
        if (st.FetchUseProxy && st.ProxyEnabled && st.ProxyHost.Length > 0)
        {
            h.Proxy = new WebProxy(st.ProxyHost, st.ProxyPort) { Credentials = st.ProxyUser.Length > 0 ? new NetworkCredential(st.ProxyUser, st.ProxyPass) : null };
            h.UseProxy = true;
        }
        else if (TunnelManager.AppProxy is { } ap) { h.Proxy = ap; h.UseProxy = true; }   // v1.5.3: proxy mode – through the tunnel
        var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(40) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("v2rayN/7.0 Tunnelix");
        return c;
    }

    /// <summary>Downloads a subscription and replaces its servers (test results of servers that stay are kept).</summary>
    public async Task<string> UpdateSub(V2Sub sub, AppSettings st)
    {
        if (sub.Url.Length == 0) return $"{sub.Name}: no link – paste servers while it is selected on Home";
        try
        {
            using var http = MakeHttp(st);
            var body = await http.GetStringAsync(sub.Url);
            var (ok, uns, bad) = V2Link.ParseMany(body);
            var list = V2Link.Dedup(ok);
            if (list.Count == 0) throw new InvalidDataException($"no supported servers found ({uns} unsupported, {bad} invalid lines)");
            var r = await Task.Run(() =>
            {
                string msg = "";
                OnUiSync(() =>
                {
                    var old = Servers.Where(x => x.SubId == sub.Id).ToDictionary(x => x.Key, x => x);
                    var others = new HashSet<string>(Servers.Where(x => x.SubId != sub.Id).Select(x => x.Key));
                    var merged = new List<V2Server>();
                    foreach (var s in list)
                    {
                        if (others.Contains(s.Key)) continue;
                        if (old.TryGetValue(s.Key, out var o)) { o.Name = s.Name; o.Link = s.Link; merged.Add(o); }
                        else { s.SubId = sub.Id; merged.Add(s); }
                    }
                    int at = Servers.FindIndex(x => x.SubId == sub.Id);
                    Servers.RemoveAll(x => x.SubId == sub.Id);
                    if (at < 0 || at > Servers.Count) at = Servers.Count;
                    Servers.InsertRange(at, merged);
                    if (Find(SelectedId) == null) SelectedId = Servers.FirstOrDefault()?.Id ?? "";
                    sub.Updated = DateTime.Now; sub.Count = merged.Count; sub.Error = "";
                    int added = merged.Count(m => !old.ContainsKey(m.Key));
                    msg = $"{sub.Name}: {merged.Count} servers, {added} new{(uns > 0 ? $", {uns} unsupported skipped" : "")}";
                    GeoLookup(merged.Where(m => m.CountryCode.Length == 0).ToList());
                });
                return msg;
            });
            Save(); Notify();
            LogHub.Instance.I("Subscription updated – " + r);
            return r;
        }
        catch (Exception e)
        {
            sub.Error = e.Message; sub.Updated = DateTime.Now;
            Save(); Notify();
            LogHub.Instance.W($"Subscription {sub.Name} failed: {e.Message}");
            return $"{sub.Name}: {e.Message}";
        }
    }

    void OnUiSync(Action a)
    {
        if (Ui == null || SynchronizationContext.Current == Ui) { a(); return; }
        using var done = new ManualResetEventSlim();
        Ui.Post(_ => { try { a(); } finally { done.Set(); } }, null);
        done.Wait(15000);
    }

    // ---- country flags for servers without a flag emoji – v1.5.3: built-in offline database (no lookup service)
    readonly ConcurrentQueue<V2Server> geoQueue = new();
    int geoRunning;
    public void GeoLookup(IEnumerable<V2Server> list)
    {
        foreach (var s in list) if (s.CountryCode.Length == 0) geoQueue.Enqueue(s);
        if (Interlocked.Exchange(ref geoRunning, 1) == 1) return;
        Task.Run(async () =>
        {
            try
            {
                while (!geoQueue.IsEmpty)
                {
                    var batch = new List<V2Server>();
                    while (batch.Count < 16 && geoQueue.TryDequeue(out var s)) if (s.CountryCode.Length == 0) batch.Add(s);
                    if (batch.Count == 0) break;
                    var codes = await Task.WhenAll(batch.Select(b => GeoDb.CountryOfHostAsync(b.Host)));
                    bool any = false;
                    for (int i = 0; i < batch.Count; i++)
                        if (codes[i] is { } c) { batch[i].CountryCode = c.ToLowerInvariant(); batch[i].Country = Countries.NameForCode(c); any = true; }
                    if (any) { Save(); Notify(); }
                }
            }
            catch (Exception e) { LogHub.Instance.D("Flag lookup: " + e.Message); }
            finally { Interlocked.Exchange(ref geoRunning, 0); }
        });
    }
}

// =====================================================================================================
// Tester: TCP ping (ICMP for Hysteria2) and real delay through Xray
// =====================================================================================================

public sealed class V2Tester
{
    readonly AppSettings settings;
    readonly V2Store store;
    CancellationTokenSource? cts;
    XrayProcess? current;
    public readonly ConcurrentDictionary<string, byte> Running = new();
    public int Total { get; private set; }
    int done, ok;
    public int Done => done;
    public int Ok => ok;
    public string Kind { get; private set; } = "";
    /// <summary>v2.2.1: why servers failed in the last real-delay run (" · 3 timed out · 5 failed"), for the log.</summary>
    public string LastDetail { get; private set; } = "";
    public bool Busy => cts != null;
    public event Action? Changed;
    /// <summary>Raised on the UI thread when a run finished (not cancelled).</summary>
    public event Action<string>? Finished;

    public V2Tester(AppSettings settings, V2Store store) { this.settings = settings; this.store = store; }

    void Notify() => store.Ui?.Post(_ => Changed?.Invoke(), null);

    public void Cancel()
    {
        var c = cts; cts = null;
        try { c?.Cancel(); } catch { }
        try { current?.Dispose(); } catch { }
        Running.Clear();
        Notify();
    }

    void Begin(string kind, int total)
    {
        Cancel();
        cts = new CancellationTokenSource();
        Kind = kind; Total = total; done = 0; ok = 0; LastDetail = "";
        Notify();
    }

    void End(CancellationTokenSource my, string kind)
    {
        if (cts != my) return;
        cts = null; Running.Clear();
        store.Save();
        store.Ui?.Post(_ => { Changed?.Invoke(); Finished?.Invoke(kind); }, null);
    }

    // ------------------------------------------------------------------ TCP / ICMP ping
    public void Ping(IReadOnlyList<V2Server> list, Action? then = null)
    {
        if (list.Count == 0) return;
        Begin("ping", list.Count);
        var my = cts!;
        Task.Run(async () =>
        {
            using var sem = new SemaphoreSlim(48);
            var tasks = list.Select(async s =>
            {
                await sem.WaitAsync(my.Token).ConfigureAwait(false);
                try
                {
                    if (my.IsCancellationRequested) return;
                    Running[s.Id] = 1; Notify();
                    int ms = s.Protocol == "hysteria2" ? await Icmp(s.Host) : await Tcp(s.Host, s.Port, my.Token);
                    if (my.IsCancellationRequested) return;
                    s.PingMs = ms < 0 ? -2 : ms; s.TestedAt = DateTime.Now;
                    if (ms >= 0) Interlocked.Increment(ref ok);
                }
                catch { }
                finally { Running.TryRemove(s.Id, out _); Interlocked.Increment(ref done); sem.Release(); Notify(); }
            }).ToList();
            try { await Task.WhenAll(tasks); } catch { }
            End(my, "ping");
            if (!my.IsCancellationRequested) then?.Invoke();
        });
    }

    static async Task<int> Tcp(string host, int port, CancellationToken ct)
    {
        try
        {
            // v2.3: resolved like the connection (DoH when enabled), before the 3 s connect timer starts
            var addrs = IPAddress.TryParse(host, out var ip) ? new[] { ip } : await Task.Run(() => DohResolver.Resolve(host, "v2", ipv6: true, ct), ct);
            using var c = new CancellationTokenSource(3000);
            using var link = CancellationTokenSource.CreateLinkedTokenSource(ct, c.Token);
            var a = addrs.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            if (a == null) return -1;
            using var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            var sw = Stopwatch.StartNew();
            await s.ConnectAsync(a, port, link.Token);
            return (int)Math.Max(1, sw.ElapsedMilliseconds);
        }
        catch { return -1; }
    }

    static async Task<int> Icmp(string host)
    {
        try
        {
            using var p = new System.Net.NetworkInformation.Ping();
            var r = await p.SendPingAsync(host, 2500);
            return r.Status == IPStatus.Success ? (int)Math.Max(1, r.RoundtripTime) : -1;
        }
        catch { return -1; }
    }

    // ------------------------------------------------------------------ real delay
    public XrayOptions TestOptions() => settings.XrayOptions(tun: false);

    public void RealDelay(IReadOnlyList<V2Server> list, Action? then = null)
    {
        if (list.Count == 0) return;
        Begin("delay", list.Count);
        var my = cts!;
        new Thread(() =>
        {
            try { RunDelay(list, my); }
            catch (Exception e) { LogHub.Instance.W("Real delay test: " + e.Message); }
            End(my, "delay");
            if (!my.IsCancellationRequested) then?.Invoke();
        }) { IsBackground = true, Name = "v2-delay" }.Start();
    }

    string TestUrl() => string.IsNullOrWhiteSpace(settings.V2TestUrl) ? "http://www.gstatic.com/generate_204" : settings.V2TestUrl.Trim();

    void RunDelay(IReadOnlyList<V2Server> list, CancellationTokenSource my)
    {
        var opts = TestOptions();
        var url = TestUrl();
        var log = LogHub.Instance;
        int batchSize = 64, par = Math.Clamp(settings.V2TestParallel, 4, 64);
        int timeouts = 0, failed = 0, notStarted = 0;
        for (int b = 0; b < list.Count && !my.IsCancellationRequested; b += batchSize)
        {
            var batch = list.Skip(b).Take(batchSize).Select(s => s).ToList();
            foreach (var s in batch) Running[s.Id] = 1;
            Notify();
            // v2.3: names resolved by the app (DoH when enabled) – Xray gets the IPs; results stay on the original entries
            var xr = new ConcurrentDictionary<string, V2Server>();
            try
            {
                if (DohResolver.EnabledFor("v2"))
                    Parallel.ForEach(batch.Where(s => !DohResolver.IsLiteral(s.Host)), new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = my.Token },
                        s => xr[s.Id] = DohResolver.ForXray(s));
            }
            catch (OperationCanceledException) { break; }
            V2Server R(V2Server s) => xr.TryGetValue(s.Id, out var c) ? c : s;
            // insecure TLS servers: learn the certificate pin first (Xray no longer has allowInsecure)
            try
            {
                Parallel.ForEach(batch.Where(s => s.Insecure && s.PinSha256.Length == 0 && s.Security == "tls"), new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = my.Token },
                    s => { var r = R(s); CertProbe.Prepare(r); if (!ReferenceEquals(r, s)) s.PinSha256 = r.PinSha256; });
            }
            catch (OperationCanceledException) { break; }
            var live = batch.ToList();
            int basePort = 0, otherFails = 0;
            string why = "";
            XrayProcess? x = null;
            for (int attempt = 0; attempt < 12 && live.Count > 0 && !my.IsCancellationRequested; attempt++)
            {
                // v2.2.1: fresh ports for every attempt – a port taken in the meantime no longer fails the whole batch
                basePort = FindBase(live.Count);
                x = new XrayProcess(XrayConfig.BuildTest(live.Select(R).ToList(), basePort, opts), "test");
                current = x;
                if (x.WaitStarted(8000, my.Token)) break;
                why = x.FailReason ?? x.LastLines(3);
                x.Dispose(); x = null;
                // a broken outbound kills the whole instance: drop it ("… outbound config with tag outN …") and retry
                var m = System.Text.RegularExpressions.Regex.Match(why, @"tag out(\d+)");
                if (m.Success && int.Parse(m.Groups[1].Value) is var idx && idx < live.Count)
                {
                    var bad = live[idx];
                    bad.DelayMs = -2; bad.TestedAt = DateTime.Now;
                    Running.TryRemove(bad.Id, out _); Interlocked.Increment(ref done); failed++;
                    live.RemoveAt(idx);
                    Notify();
                    continue;
                }
                // any other reason (port taken, slow start …): try again with other ports, twice at most
                if (++otherFails > 2 || my.IsCancellationRequested) break;
                log.W($"Real delay: Xray did not start ({why.Trim()}) – retrying with other ports");
            }
            if (x == null)
            {
                if (my.IsCancellationRequested) break;
                if (live.Count > 0) log.W($"Real delay: Xray could not start for {live.Count} server(s) – {why.Trim()}");
                foreach (var s in live) { s.DelayMs = -2; s.TestedAt = DateTime.Now; Running.TryRemove(s.Id, out _); Interlocked.Increment(ref done); }
                notStarted += live.Count;
                Notify();
                continue;
            }
            try
            {
                // v2.2.1: asynchronous requests limited by a semaphore. The old Parallel.For blocked one pool thread per
                // request, the pool ran short of threads and working servers ran into the 8 s timeout.
                using var sem = new SemaphoreSlim(par);
                var tasks = live.Select(async (s, i) =>
                {
                    await sem.WaitAsync(my.Token).ConfigureAwait(false);
                    try
                    {
                        var (ms, timedOut) = await MeasureAsync(basePort + i, url, my.Token).ConfigureAwait(false);
                        if (my.IsCancellationRequested) return;
                        s.DelayMs = ms < 0 ? -2 : ms; s.TestedAt = DateTime.Now;
                        if (ms >= 0) Interlocked.Increment(ref ok);
                        else if (timedOut) Interlocked.Increment(ref timeouts);
                        else Interlocked.Increment(ref failed);
                        Running.TryRemove(s.Id, out _); Interlocked.Increment(ref done);
                        Notify();
                    }
                    finally { sem.Release(); }
                }).ToList();
                Task.WhenAll(tasks).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) { }
            finally { x.Dispose(); current = null; }
        }
        LastDetail = timeouts + failed + notStarted == 0 ? "" :
            $" · {timeouts} timed out · {failed} failed" + (notStarted > 0 ? $" · {notStarted} not tested (Xray did not start)" : "");
    }

    /// <summary>
    /// v2.2.1: one server from its menu. While a bulk test runs, it runs next to it (own Xray process) instead of
    /// cancelling the bulk test.
    /// </summary>
    public void RealDelayOne(V2Server s)
    {
        if (!Busy) { RealDelay(new[] { s }); return; }
        if (!Running.TryAdd(s.Id, 1)) return;
        Notify();
        var opts = TestOptions(); var url = TestUrl();
        int seq = Interlocked.Increment(ref oneSeq);
        new Thread(() =>
        {
            int ms = -1;
            try
            {
                var r = DohResolver.ForXray(s);
                if (s.Insecure && s.PinSha256.Length == 0 && s.Security == "tls") { CertProbe.Prepare(r); if (!ReferenceEquals(r, s)) s.PinSha256 = r.PinSha256; }
                int port = FindBase(1);
                using var x = new XrayProcess(XrayConfig.BuildTest(new[] { r }, port, opts), "one" + seq);
                if (x.WaitStarted(8000)) ms = MeasureAsync(port, url, CancellationToken.None).GetAwaiter().GetResult().ms;
            }
            catch { }
            s.DelayMs = ms < 0 ? -2 : ms; s.TestedAt = DateTime.Now;
            Running.TryRemove(s.Id, out _);
            store.Save(); Notify();
        }) { IsBackground = true, Name = "v2-delay-one" }.Start();
    }
    int oneSeq;

    /// <summary>v2.2.1: TCP / ICMP ping of one server; runs next to a bulk test instead of cancelling it.</summary>
    public void PingOne(V2Server s)
    {
        if (!Busy) { Ping(new[] { s }); return; }
        if (!Running.TryAdd(s.Id, 1)) return;
        Notify();
        Task.Run(async () =>
        {
            int ms = -1;
            try { ms = s.Protocol == "hysteria2" ? await Icmp(s.Host) : await Tcp(s.Host, s.Port, CancellationToken.None); } catch { }
            s.PingMs = ms < 0 ? -2 : ms; s.TestedAt = DateTime.Now;
            Running.TryRemove(s.Id, out _);
            store.Save(); Notify();
        });
    }

    // ------------------------------------------------------------------ v2.2: download speed
    /// <summary>Download speed test, one server at a time: a private Xray instance (SOCKS5 inbound) → <see cref="SpeedTest"/>.</summary>
    public void Speed(IReadOnlyList<V2Server> list, Action? then = null)
    {
        if (list.Count == 0) return;
        Begin("speed", list.Count);
        var my = cts!;
        new Thread(() =>
        {
            try { RunSpeed(list, my); }
            catch (Exception e) { LogHub.Instance.W("Speed test: " + e.Message); }
            End(my, "speed");
            if (!my.IsCancellationRequested) then?.Invoke();
        }) { IsBackground = true, Name = "v2-speed" }.Start();
    }

    void RunSpeed(IReadOnlyList<V2Server> list, CancellationTokenSource my)
    {
        var opts = TestOptions();
        var log = LogHub.Instance;
        log.I($"V2Ray download speed test: {list.Count} server(s), one at a time…");
        foreach (var s in list)
        {
            if (my.IsCancellationRequested) break;
            Running[s.Id] = 1; Notify();
            int kbps = -2;
            try
            {
                var r = DohResolver.ForXray(s);
                if (s.Insecure && s.PinSha256.Length == 0 && s.Security == "tls") { CertProbe.Prepare(r); if (!ReferenceEquals(r, s)) s.PinSha256 = r.PinSha256; }
                int port = FindBase(1);
                using var x = new XrayProcess(XrayConfig.BuildTest(new[] { r }, port, opts), "speed");
                current = x;
                if (!x.WaitStarted(8000, my.Token)) throw new IOException(x.FailReason ?? "Xray did not start");
                kbps = SpeedTest.Measure(new WebProxy($"socks5://127.0.0.1:{port}"), my.Token);
                log.I($"Speed ✓ {s.Name} – {SpeedTest.Format(kbps)}");
            }
            catch (Exception e) when (!my.IsCancellationRequested) { log.W($"Speed ✗ {s.Name} – {e.Message}"); }
            catch { }
            finally { current = null; }
            if (my.IsCancellationRequested) break;
            s.DlKbps = kbps; s.TestedAt = DateTime.Now;
            if (kbps > 0) Interlocked.Increment(ref ok);
            Running.TryRemove(s.Id, out _); Interlocked.Increment(ref done);
            Notify();
        }
        log.I($"V2Ray speed test finished: {ok}/{Total} servers measured");
    }

    static int FindBase(int n)
    {
        var rnd = new Random();
        for (int t = 0; t < 20; t++)
        {
            int b = rnd.Next(21000, 60000 - n);
            if (XrayCore.PortFree(b) && XrayCore.PortFree(b + n - 1) && XrayCore.PortFree(b + n / 2)) return b;
        }
        return 31000;
    }

    /// <summary>HTTP GET through the SOCKS5 inbound; returns the time of the full request in ms or -1.</summary>
    public static int Measure(int socksPort, string url, CancellationToken ct, int timeoutMs = 8000) =>
        MeasureAsync(socksPort, url, ct, timeoutMs).GetAwaiter().GetResult().ms;

    /// <summary>v2.2.1: asynchronous <see cref="Measure"/>; also tells whether a failure was a timeout.</summary>
    public static async Task<(int ms, bool timedOut)> MeasureAsync(int socksPort, string url, CancellationToken ct, int timeoutMs = 8000)
    {
        using var limit = new CancellationTokenSource(timeoutMs);
        using var link = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
        try
        {
            using var h = new SocketsHttpHandler { Proxy = new WebProxy($"socks5://127.0.0.1:{socksPort}"), UseProxy = true, ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs) };
            using var c = new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan };
            var sw = Stopwatch.StartNew();
            using var r = await c.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, link.Token).ConfigureAwait(false);
            // a broken tunnel often yields an HTTP error from some intermediate server – require the expected answer
            int code = (int)r.StatusCode;
            if (url.Contains("generate_204") ? code != 204 : code >= 400) return (-1, false);
            return ((int)Math.Max(1, sw.ElapsedMilliseconds), false);
        }
        catch (Exception e) when (!ct.IsCancellationRequested && (limit.IsCancellationRequested || e is TimeoutException
                                  || e.InnerException is TimeoutException)) { return (-1, true); }
        catch { return (-1, false); }
    }
}
