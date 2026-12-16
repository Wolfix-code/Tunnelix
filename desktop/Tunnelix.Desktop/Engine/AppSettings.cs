using System.Text.Json;
using System.Text.Json.Serialization;
using Tunnelix.Core;

namespace Tunnelix.Desktop.Engine;

public enum LastStatus { Unknown, Ok, Failed }
public enum ThemeMode { System, Dark, Light }
public enum ConnectionMode { Vpn, Proxy }
public sealed class MirrorEntry { public string Url { get; set; } = ""; public string Location { get; set; } = ""; }

public sealed class ServerEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
    public string Username { get; set; } = "vpn";
    public string Password { get; set; } = "vpn";
    public string Country { get; set; } = "";
    public double SpeedMbps { get; set; }
    public int PingMs { get; set; } = -1;
    /// <summary>VPN Gate DDNS hostname, used as SNI when the server was imported by IP address.</summary>
    public string SniHint { get; set; } = "";
    /// <summary>IP from the VPN Gate list – used when DNS for <see cref="Host"/> fails or is filtered.</summary>
    public string FallbackIp { get; set; } = "";
    /// <summary>ISO 3166 alpha-2 code (lower case) used for the flag.</summary>
    public string CountryCode { get; set; } = "";
    /// <summary>Result of the last connection attempt / test (✓ / ✗); can also be set by the user.</summary>
    public LastStatus LastStatus { get; set; } = LastStatus.Unknown;
    public DateTime? StatusAt { get; set; }
    public bool StatusManual { get; set; }
    public string StatusNote { get; set; } = "";
    /// <summary>v1.5: SSTP, L2TP/IPsec or OpenVPN.</summary>
    public TunnelProtocol Protocol { get; set; } = TunnelProtocol.Sstp;
    /// <summary>L2TP/IPsec pre-shared key (VPN Gate: "vpn").</summary>
    public string L2tpPsk { get; set; } = "vpn";
    /// <summary>OpenVPN transport of the stored profile (for display).</summary>
    public bool OvpnTcp { get; set; }
    /// <summary>v2.2: measured download speed through this server (kbit/s); -1 untested, -2 failed.</summary>
    public int DlKbps { get; set; } = -1;
    /// <summary>OpenVPN profile text – kept in its own file servers\&lt;id&gt;.ovpn, not in the JSON.</summary>
    [JsonIgnore] public string? OvpnText { get; set; }
    /// <summary>v2.3: WireGuard config (wg-quick text) – kept in its own file servers\&lt;id&gt;.conf, not in the JSON.</summary>
    [JsonIgnore] public string? WgText { get; set; }
    /// <summary>The parsed WireGuard config (null for other protocols or when the text is broken).</summary>
    public WgConfig? Wg()
    {
        if (Protocol != TunnelProtocol.WireGuard || string.IsNullOrWhiteSpace(WgText)) return null;
        try { var l = WgConfig.ParseMany(WgText); return l.Count > 0 ? l[0] : null; } catch { return null; }
    }
    [JsonIgnore] string HostText => Host.Contains(':') ? $"[{Host}]" : Host;
    [JsonIgnore] public string Address => Protocol switch
    {
        TunnelProtocol.L2tp => Host,
        TunnelProtocol.OpenVpn => $"{HostText}:{Port}/{(OvpnTcp ? "TCP" : "UDP")}",
        _ => $"{HostText}:{Port}",
    };
    [JsonIgnore] public string ProtocolLabel => Protocol switch { TunnelProtocol.L2tp => "L2TP/IPsec", TunnelProtocol.OpenVpn => "OpenVPN", TunnelProtocol.WireGuard => "WireGuard", _ => "SSTP" };
    public ServerEntry Clone() => (ServerEntry)MemberwiseClone();
}

public sealed class AppSettings
{
    /// <summary>v1.5: every server lives in its own file (servers\&lt;id&gt;.json, + .ovpn) – deleting really removes it.</summary>
    [JsonIgnore] public List<ServerEntry> Servers { get; set; } = new();
    /// <summary>Pre-1.5 settings kept the servers inside settings.json; read once for the migration.</summary>
    [JsonPropertyName("Servers"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<ServerEntry>? LegacyServers { get; set; }
    public string SelectedServerId { get; set; } = "";
    /// <summary>Selected server per protocol (L2tp / OpenVpn); SSTP keeps <see cref="SelectedServerId"/>.</summary>
    public Dictionary<string, string> SelectedIds { get; set; } = new();
    /// <summary>1.5 moved V2Ray from tab 1 to tab 3 (SSTP | L2TP | OpenVPN | V2Ray).</summary>
    public int TabsVersion { get; set; }
    /// <summary>Data used by the app over all sessions (Status page).</summary>
    public long LifetimeRx { get; set; }
    public long LifetimeTx { get; set; }
    public DateTime? LifetimeSince { get; set; }
    public ThemeMode Theme { get; set; } = ThemeMode.System;
    public int ServerSort { get; set; } = -1;

    public bool SniEnabled { get; set; }
    public string SniList { get; set; } = "";
    public bool VerifyCert { get; set; }
    public SslVersionOption SslVersion { get; set; } = SslVersionOption.Auto;
    public AuthMethod AuthMethod { get; set; } = AuthMethod.Auto;
    public bool ProxyEnabled { get; set; }
    public string ProxyHost { get; set; } = "";
    public int ProxyPort { get; set; } = 8080;
    public string ProxyUser { get; set; } = "";
    public string ProxyPass { get; set; } = "";
    public bool FetchUseProxy { get; set; }
    public int Mru { get; set; } = 1500;
    public int Mtu { get; set; } = 1400;
    public bool Ipv4 { get; set; } = true;
    public bool Ipv6 { get; set; }
    public bool CustomDnsEnabled { get; set; }
    public string DnsList { get; set; } = "1.1.1.1, 8.8.8.8";
    public bool TaskbarStats { get; set; } = true;
    public bool AutoReconnect { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    public string FetchUrl { get; set; } = "https://www.vpngate.net/en/";
    /// <summary>mirror sites read from sites.aspx (newest first).</summary>
    public List<MirrorEntry> Mirrors { get; set; } = new();
    public DateTime? MirrorsUpdated { get; set; }
    /// <summary>Update check: "Later" hides the update prompt until then.</summary>
    public DateTime? UpdateSnoozeUntil { get; set; }
    /// <summary>Home · V2Ray: "" = all servers, "-" = servers added by hand, otherwise a subscription id.</summary>
    public string V2SubFilter { get; set; } = "";
    // ---- v1.2: connection mode
    public ConnectionMode Mode { get; set; } = ConnectionMode.Vpn;
    public int LocalProxyPort { get; set; } = 10808;
    public bool LocalProxyLan { get; set; }
    public bool SetSystemProxy { get; set; } = true;
    /// <summary>Windows proxy settings saved before we changed them (restored on disconnect / next start after a crash).</summary>
    public SystemProxyBackup? ProxyBackup { get; set; }
    public bool FetchUseIp { get; set; }
    public int FetchSort { get; set; }
    // ---- v1.3
    /// <summary>Discover: show only servers on port 443.</summary>
    public bool Only443 { get; set; }
    public bool BypassEnabled { get; set; }
    public string BypassList { get; set; } = "";
    /// <summary>Built-in preset: *.ir and Iranian IP ranges go direct.</summary>
    public bool BypassIran { get; set; }
    /// <summary>v2.0.1: LAN sharing asks other devices for a login only when this is on (optional).</summary>
    public bool LocalProxyAuth { get; set; } = true;
    public string LocalProxyUser { get; set; } = "tunnelix";
    public string LocalProxyPass { get; set; } = "";
    /// <summary>Never send *.opengw.net (VPN Gate) in the clear-text TLS SNI.</summary>
    public bool HideGateSni { get; set; } = true;
    public string CoverSni { get; set; } = "www.microsoft.com";
    /// <summary>VPN mode: block DNS (port 53) outside the tunnel to stop Windows' parallel-DNS leak.</summary>
    public bool BlockDnsLeak { get; set; } = true;
    /// <summary>v1.4: block the internet after an unexpected drop until the tunnel is back or the user disconnects.</summary>
    public bool KillSwitch { get; set; }
    /// <summary>v1.4: UI motion on/off (also off when Windows "Show animations" is off).</summary>
    public bool Animations { get; set; } = true;

    // ---- v1.4: V2Ray (Xray-core)
    public int HomeTab { get; set; }
    public int DiscoverTab { get; set; }
    public bool V2Fragment { get; set; }
    public string V2FragLengths { get; set; } = "100-200";
    public string V2FragDelays { get; set; } = "10-20";
    public bool V2Mux { get; set; }
    public int V2MuxConcurrency { get; set; } = 8;
    public string V2Fingerprint { get; set; } = "chrome";
    public bool V2ForceFingerprint { get; set; }
    public string V2Dns { get; set; } = "https://1.1.1.1/dns-query, 8.8.8.8";
    public bool V2AutoSelect { get; set; }
    public bool V2Failover { get; set; } = true;
    public string V2TestUrl { get; set; } = "http://www.gstatic.com/generate_204";
    public int V2TestParallel { get; set; } = 32;
    public int V2SubHours { get; set; } = 12;
    public int V2Sort { get; set; } = -1;

    // ---- v2.3: encrypted DNS (DoH / DoT) for the server names – see DohResolver
    public DohMode DohMode { get; set; } = DohMode.Auto;
    public string DohServers { get; set; } = string.Join("\n", DohResolver.Defaults);
    public bool DohSstp { get; set; } = true;
    public bool DohL2tp { get; set; } = true;
    public bool DohOvpn { get; set; } = true;
    public bool DohV2 { get; set; } = true;
    public bool DohWg { get; set; } = true;
    /// <summary>v2.3.1: 1 = Quad9 migration done (see DohResolver.MigrateQuad9).</summary>
    public int DohVersion { get; set; }

    public void ApplyDoh() =>
        DohResolver.Configure(DohMode, DohServers.Split(new[] { '\n', '\r', ',', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries),
            DohSstp, DohL2tp, DohOvpn, DohV2, DohWg);

    public XrayOptions XrayOptions(bool tun)
    {
        var o = new XrayOptions
        {
            Tun = tun, Mtu = Math.Clamp(Mtu, 1280, 1500), WfpBlockLeak = BlockDnsLeak, IPv6 = Ipv6,
            // v2.0 Linux: interface names have no spaces (max 15 chars); DNS → Xray through systemd-resolved when it runs
            TunName = OperatingSystem.IsWindows() ? "Tunnelix V2" : "tunnelix-v2",
            LinuxDnsToGateway = tun && OperatingSystem.IsLinux() && BlockDnsLeak && Tunnelix.Desktop.Platform.Linux.LinuxNetConfig.ResolvedActive(),
            ProxyPort = LocalProxyPort, ProxyLan = LocalProxyLan,
            ProxyUser = LanLogin()?.User ?? "",
            ProxyPass = LanLogin()?.Pass ?? "",
            Fragment = V2Fragment, FragmentLengths = V2FragLengths.Trim().Length > 0 ? V2FragLengths.Trim() : "100-200",
            FragmentDelays = V2FragDelays.Trim().Length > 0 ? V2FragDelays.Trim() : "10-20",
            Mux = V2Mux, MuxConcurrency = V2MuxConcurrency,
            Fingerprint = string.IsNullOrWhiteSpace(V2Fingerprint) ? "chrome" : V2Fingerprint.Trim(), ForceFingerprint = V2ForceFingerprint,
            Dns = SplitList(V2Dns.Replace(" ", ",")).Where(d => d.StartsWith("https://") || d.StartsWith("tls://") || d.StartsWith("quic+local://") || System.Net.IPAddress.TryParse(d, out _)).ToList(),
        };
        // v1.5: shared settings that make sense for V2Ray too
        var snis = SplitList(SniList);
        if (SniEnabled && snis.Count > 0) o.Sni = snis[0];   // plain TLS only – REALITY keeps the link's name
        o.TlsVersion = SslVersion switch { SslVersionOption.Tls10 => "1.0", SslVersionOption.Tls11 => "1.1", SslVersionOption.Tls12 => "1.2", SslVersionOption.Tls13 => "1.3", _ => "" };
        if (ProxyEnabled && ProxyHost.Trim().Length > 0 && ProxyPort > 0)
        { o.UpstreamHost = ProxyHost.Trim(); o.UpstreamPort = ProxyPort; o.UpstreamUser = ProxyUser; o.UpstreamPass = ProxyPass; }
        var rules = GetBypassRules();
        o.BypassDomains = rules.Domains.ToList();
        o.BypassCidrs = rules.Cidrs().Select(c => $"{BypassRules.ToIp(c.net)}/{c.prefix}").ToList();
        return o;
    }

    public BypassRules GetBypassRules() => BypassEnabled ? BypassRules.Parse(BypassList, BypassIran) : BypassRules.Empty;

    /// <summary>The login other LAN devices must use, or null when sharing is off or the login is turned off.</summary>
    public Tunnelix.Core.ProxyAuth? LanLogin() => LocalProxyLan && LocalProxyAuth
        ? new Tunnelix.Core.ProxyAuth(string.IsNullOrWhiteSpace(LocalProxyUser) ? "tunnelix" : LocalProxyUser.Trim(), EnsureProxyPass())
        : null;

    public string EnsureProxyPass()
    {
        if (string.IsNullOrWhiteSpace(LocalProxyPass))
        {
            const string abc = "abcdefghijkmnpqrstuvwxyz23456789";
            LocalProxyPass = new string(Enumerable.Range(0, 12).Select(_ => abc[System.Security.Cryptography.RandomNumberGenerator.GetInt32(abc.Length)]).ToArray());
            Save();
        }
        return LocalProxyPass;
    }

    public int? WidgetX { get; set; }
    /// <summary>v2.0 stats card: stay above other windows (right-click → Always on top).</summary>
    public bool WidgetTopmost { get; set; } = true;
    /// <summary>v2.0 stats card: dragging disabled (right-click → Lock position).</summary>
    public bool WidgetLocked { get; set; }
    public int? WidgetY { get; set; }

    /// <summary>v2.0 Linux service: a copy received from the app – never written to disk; status changes go back through <see cref="StatusSet"/>.</summary>
    [JsonIgnore] public bool Detached { get; set; }
    public event Action<string, LastStatus, string>? StatusSet;

    /// <summary>UI thread context: every mutation coming from worker threads is marshalled here.</summary>
    [JsonIgnore] public SynchronizationContext? Ui { get; set; }
    /// <summary>Raised on the UI thread whenever a server's data (status, flag, …) changed from the background.</summary>
    public event Action? ServersChanged;
    static readonly object saveLock = new();

    void OnUi(Action a) { if (Ui == null || SynchronizationContext.Current == Ui) a(); else Ui.Post(_ => a(), null); }

    /// <summary>Automatic status update (connection attempt / test). Overrides a manual mark.</summary>
    public void SetStatus(string id, LastStatus st, string note) => OnUi(() =>
    {
        if (Detached) { StatusSet?.Invoke(id, st, note); return; }
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        s.LastStatus = st; s.StatusAt = DateTime.Now; s.StatusManual = false;
        s.StatusNote = note.Length > 160 ? note[..160] : note;
        Save(); ServersChanged?.Invoke();
    });

    /// <summary>v2.2: result of a download speed test (kbit/s, -2 = failed).</summary>
    /// <summary>v2.3: measured latency (WireGuard handshake time) shown as the ping badge.</summary>
    public void SetPing(string id, int ms) => OnUi(() =>
    {
        if (Detached) return;
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        s.PingMs = ms;
        Save(); ServersChanged?.Invoke();
    });

    public void SetSpeed(string id, int kbps) => OnUi(() =>
    {
        if (Detached) return;
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        s.DlKbps = kbps;
        Save(); ServersChanged?.Invoke();
    });

    /// <summary>User clicked the mark: unknown → ✓ → ✗ → ✓ …</summary>
    public void ToggleStatus(string id)
    {
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        s.LastStatus = s.LastStatus == LastStatus.Ok ? LastStatus.Failed : LastStatus.Ok;
        s.StatusAt = DateTime.Now; s.StatusManual = true; s.StatusNote = "Set manually";
        Save(); ServersChanged?.Invoke();
    }

    public void SetStatusManual(string id, LastStatus st)
    {
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        s.LastStatus = st; s.StatusAt = st == LastStatus.Unknown ? null : DateTime.Now;
        s.StatusManual = st != LastStatus.Unknown; s.StatusNote = st == LastStatus.Unknown ? "" : "Set manually";
        Save(); ServersChanged?.Invoke();
    }

    public void SetLocation(string id, string country, string code) => OnUi(() =>
    {
        var s = Servers.FirstOrDefault(x => x.Id == id);
        if (s == null) return;
        if (country.Length > 0) s.Country = country;
        s.CountryCode = code.ToLowerInvariant();
        Save(); ServersChanged?.Invoke();
    });

    internal static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    static string? dir;
    /// <summary>%APPDATA%\Tunnelix (Windows) or $XDG_CONFIG_HOME/Tunnelix (Linux).</summary>
    public static string Dir => dir ??= ResolveDir();

    static string ResolveDir()
    {
        var root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(root)) root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return Path.Combine(root, "Tunnelix");
    }

    static string FilePath => Path.Combine(Dir, "settings.json");

    public static string ServersDir => Path.Combine(Dir, "servers");
    static string OrderPath => Path.Combine(ServersDir, "order.txt");
    // what is on disk (id → json / ovpn text) so Save() only touches changed files
    readonly Dictionary<string, string> diskJson = new(), diskOvpn = new(), diskWg = new();
    string diskOrder = "";

    public static AppSettings Load()
    {
        AppSettings s;
        try { s = File.Exists(FilePath) ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Json) ?? new() : new(); }
        catch (Exception e) { LogHub.Instance.W("Could not read settings: " + e.Message); s = new(); }
        if (s.TabsVersion < 15)
        {
            if (s.HomeTab == 1) s.HomeTab = 3;
            if (s.DiscoverTab == 1) s.DiscoverTab = 3;
            s.TabsVersion = 15;
        }
        s.LifetimeSince ??= DateTime.Now;
        if (s.DohVersion < 1) { s.DohServers = DohResolver.MigrateQuad9(s.DohServers ?? ""); s.DohVersion = 1; }
        if (OperatingSystem.IsMacOS()) { s.Mode = ConnectionMode.Proxy; s.KillSwitch = false; }   // macOS: proxy mode only (no TUN yet)
        s.LoadServers();
        s.ApplyDoh();
        // SSTP / L2TP / OpenVPN resolve server names through DohResolver (mode + per-protocol switch)
        HostResolver.Hook = (h, proto) => DohResolver.Resolve(h, proto, ipv6: true);
        return s;
    }

    void LoadServers()
    {
        try
        {
            if (File.Exists(OrderPath))
            {
                var ids = File.ReadAllLines(OrderPath).Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
                foreach (var f in Directory.GetFiles(ServersDir, "*.json"))
                {
                    var id = Path.GetFileNameWithoutExtension(f);
                    if (!ids.Contains(id)) ids.Add(id);
                }
                foreach (var id in ids.Distinct())
                {
                    var jf = Path.Combine(ServersDir, id + ".json");
                    if (!File.Exists(jf)) continue;
                    try
                    {
                        var json = File.ReadAllText(jf);
                        var e = JsonSerializer.Deserialize<ServerEntry>(json, Json);
                        if (e == null) continue;
                        e.Id = id;
                        var of = Path.Combine(ServersDir, id + ".ovpn");
                        if (File.Exists(of)) { e.OvpnText = File.ReadAllText(of); diskOvpn[id] = e.OvpnText; }
                        var wf = Path.Combine(ServersDir, id + ".conf");
                        if (File.Exists(wf)) { e.WgText = File.ReadAllText(wf); diskWg[id] = e.WgText; }
                        Servers.Add(e);
                        diskJson[id] = json;
                    }
                    catch (Exception ex) { LogHub.Instance.W($"Skipping unreadable server file {id}.json: {ex.Message}"); }
                }
                diskOrder = string.Join("\n", Servers.Select(x => x.Id));
                // leftovers from servers that no longer exist (e.g. an .ovpn without its .json)
                foreach (var f in Directory.GetFiles(ServersDir))
                {
                    var n = Path.GetFileName(f);
                    if (n == "order.txt") continue;
                    if (!diskJson.ContainsKey(Path.GetFileNameWithoutExtension(f))) try { File.Delete(f); } catch { }
                }
            }
            if (LegacyServers is { Count: > 0 } legacy && Servers.Count == 0)
            {
                Servers = legacy;
                LegacyServers = null;
                Save();
                LogHub.Instance.I($"Moved {Servers.Count} server(s) to per-server files in {ServersDir}");
            }
            LegacyServers = null;
        }
        catch (Exception e) { LogHub.Instance.W("Could not read the server files: " + e.Message); }
    }

    public void Save()
    {
        if (Detached) return;
        ApplyDoh();
        try
        {
            lock (saveLock)
            {
                Directory.CreateDirectory(Dir);
                var tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
                File.Move(tmp, FilePath, true);
                SaveServerFiles();
            }
        }
        catch (Exception e) { LogHub.Instance.E("Could not save settings: " + e.Message); }
    }

    void SaveServerFiles()
    {
        Directory.CreateDirectory(ServersDir);
        var list = Servers.ToList();
        var live = new HashSet<string>();
        foreach (var s in list)
        {
            if (!live.Add(s.Id)) continue;
            var json = JsonSerializer.Serialize(s, Json);
            if (!diskJson.TryGetValue(s.Id, out var old) || old != json)
            {
                WriteAtomic(Path.Combine(ServersDir, s.Id + ".json"), json);
                diskJson[s.Id] = json;
            }
            var op = Path.Combine(ServersDir, s.Id + ".ovpn");
            if (s.Protocol == TunnelProtocol.OpenVpn && s.OvpnText != null)
            {
                if (!diskOvpn.TryGetValue(s.Id, out var oo) || oo != s.OvpnText) { WriteAtomic(op, s.OvpnText); diskOvpn[s.Id] = s.OvpnText; }
            }
            else if (diskOvpn.Remove(s.Id)) TryDelete(op);
            var wp = Path.Combine(ServersDir, s.Id + ".conf");
            if (s.Protocol == TunnelProtocol.WireGuard && s.WgText != null)
            {
                if (!diskWg.TryGetValue(s.Id, out var wo) || wo != s.WgText) { WriteAtomic(wp, s.WgText); diskWg[s.Id] = s.WgText; }
            }
            else if (diskWg.Remove(s.Id)) TryDelete(wp);
        }
        var order = string.Join("\n", list.Select(x => x.Id).Distinct());
        if (order != diskOrder) { WriteAtomic(OrderPath, order); diskOrder = order; }
        // deleted servers: remove their files from the disk for real
        foreach (var id in diskJson.Keys.Where(k => !live.Contains(k)).ToList())
        {
            TryDelete(Path.Combine(ServersDir, id + ".json"));
            TryDelete(Path.Combine(ServersDir, id + ".ovpn"));
            TryDelete(Path.Combine(ServersDir, id + ".conf"));
            diskJson.Remove(id); diskOvpn.Remove(id); diskWg.Remove(id);
        }
    }

    static void WriteAtomic(string path, string text)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text);
        File.Move(tmp, path, true);
    }

    static void TryDelete(string path) { try { if (File.Exists(path)) File.Delete(path); } catch (Exception e) { LogHub.Instance.W($"Could not delete {path}: {e.Message}"); } }

    public void SaveMirrors(IEnumerable<Tunnelix.Core.VpnGateMirror> fresh)
    {
        var merged = new List<MirrorEntry>();
        foreach (var m in fresh.Select(f => new MirrorEntry { Url = f.Url, Location = f.Location }).Concat(Mirrors))
            if (!merged.Any(x => x.Url.TrimEnd('/').Equals(m.Url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))) merged.Add(m);
        Mirrors = merged.Take(40).ToList();
        MirrorsUpdated = DateTime.Now;
        Save();
    }

    public ServerEntry? SelectedServer(TunnelProtocol p = TunnelProtocol.Sstp)
    {
        var id = p == TunnelProtocol.Sstp ? SelectedServerId : SelectedIds.GetValueOrDefault(p.ToString(), "");
        return Servers.FirstOrDefault(s => s.Id == id && s.Protocol == p) ?? Servers.FirstOrDefault(s => s.Protocol == p);
    }

    public void SelectServer(ServerEntry s)
    {
        if (s.Protocol == TunnelProtocol.Sstp) SelectedServerId = s.Id; else SelectedIds[s.Protocol.ToString()] = s.Id;
    }

    public static List<string> SplitList(string s) =>
        s.Split(new[] { ',', ';', '\n', '\r', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    public VpnConfig BuildConfig(ServerEntry s)
    {
        var snis = SplitList(SniList);
        if (SniEnabled && snis.Count > 0) return BuildConfig(s, true, snis);
        // The name that would be visible in the TLS SNI: the host, or the VPN Gate hostname for servers imported by IP.
        var visible = AddressParser.IsIpLiteral(s.Host) ? s.SniHint : s.Host;
        if (HideGateSni && !VerifyCert && visible.Trim().TrimEnd('.').EndsWith("opengw.net", StringComparison.OrdinalIgnoreCase))
            return BuildConfig(s, true, new List<string> { string.IsNullOrWhiteSpace(CoverSni) ? "www.microsoft.com" : CoverSni.Trim() });
        bool useHint = !string.IsNullOrWhiteSpace(s.SniHint) && AddressParser.IsIpLiteral(s.Host);
        return BuildConfig(s, useHint || SniEnabled, useHint ? new List<string> { s.SniHint } : snis);
    }

    VpnConfig BuildConfig(ServerEntry s, bool sniOn, List<string> snis) => new()
    {
        Host = s.Host, Port = s.Port, Username = s.Username, Password = s.Password,
        SniEnabled = sniOn, SniList = snis, VerifyCert = VerifyCert,
        SslVersion = SslVersion, AuthMethod = AuthMethod,
        ProxyEnabled = ProxyEnabled, ProxyHost = ProxyHost.Trim(), ProxyPort = ProxyPort, ProxyUser = ProxyUser, ProxyPass = ProxyPass,
        Mru = Math.Clamp(Mru, 576, 4000), Mtu = Math.Clamp(Mtu, 576, 4000), Ipv4 = Ipv4, Ipv6 = Ipv6,
        CustomDnsEnabled = CustomDnsEnabled, DnsServers = SplitList(DnsList).Where(d => System.Net.IPAddress.TryParse(d, out _)).ToList(),
        FallbackIp = s.FallbackIp, L2tpPsk = string.IsNullOrEmpty(s.L2tpPsk) ? "vpn" : s.L2tpPsk,
    };

    /// <summary>v1.5: the client for a server's protocol (all three share <see cref="IIpTunnel"/>).</summary>
    public IIpTunnel CreateTunnel(ServerEntry s, IVpnLogger log, VpnConfig? config = null)
    {
        var cfg = config ?? BuildConfig(s);
        switch (s.Protocol)
        {
            case TunnelProtocol.L2tp:
                return new L2tpClient(cfg, log);
            case TunnelProtocol.OpenVpn:
                if (string.IsNullOrWhiteSpace(s.OvpnText)) throw new IOException("The OpenVPN profile of this server is missing – import it again");
                var pr = OvpnProfile.Parse(s.OvpnText);
                // SNI only for OpenVPN over TCP and only when the user enabled custom SNI
                cfg.SniEnabled = SniEnabled && SplitList(SniList).Count > 0; cfg.SniList = SplitList(SniList);
                return new OpenVpnClient(pr, cfg, log, "win");
            case TunnelProtocol.WireGuard:
                var wg = s.Wg() ?? throw new IOException("The WireGuard config of this server is missing or broken – edit or import it again");
                return new WireGuardClient(wg, log)
                {
                    Resolver = (h, ct) => DohResolver.ResolveOne(h, "wg", ct: ct),
                    CustomDns = cfg.CustomDnsEnabled ? cfg.DnsServers.Select(d => System.Net.IPAddress.TryParse(d, out var ip) ? ip : null).OfType<System.Net.IPAddress>().ToList() : null,
                };
            default:
                return new SstpClient(cfg, log);
        }
    }
}

/// <summary>Thread-safe log store shared by all components.</summary>
public sealed class LogHub : IVpnLogger
{
    public static readonly LogHub Instance = new();
    readonly LinkedList<string> lines = new();
    const int Max = 10000;
    public event Action<string>? LineAdded;
    public event Action? Cleared;

    public void Log(char level, string msg)
    {
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {msg}";
        lock (lines) { lines.AddLast(line); while (lines.Count > Max) lines.RemoveFirst(); }
        System.Diagnostics.Debug.WriteLine(line);
        LineAdded?.Invoke(line);
    }

    /// <summary>v2.0: a line that is already formatted (forwarded from the Linux service).</summary>
    public void Append(string line)
    {
        lock (lines) { lines.AddLast(line); while (lines.Count > Max) lines.RemoveFirst(); }
        LineAdded?.Invoke(line);
    }

    public string All() { lock (lines) return string.Join(Environment.NewLine, lines); }
    public void Clear() { lock (lines) lines.Clear(); Cleared?.Invoke(); }
}

public static class Fmt
{
    public static string Bytes(long b) => b < 1024 ? $"{b} B" : b < 1048576 ? $"{b / 1024.0:0.0} KB" : b < 1073741824 ? $"{b / 1048576.0:0.00} MB" : $"{b / 1073741824.0:0.00} GB";
    public static string Rate(long b) => Bytes(b) + "/s";
    public static string Ago(DateTime t)
    {
        var d = DateTime.Now - t;
        if (d.TotalSeconds < 60) return "just now";
        if (d.TotalMinutes < 60) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalHours < 24) return $"{(int)d.TotalHours} h ago";
        return $"{(int)d.TotalDays} d ago";
    }
    public static string Duration(TimeSpan t) => $"{(int)t.TotalHours:00}:{t.Minutes:00}:{t.Seconds:00}";
}
