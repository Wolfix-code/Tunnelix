using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Tunnelix.Core;

namespace Tunnelix.Desktop.Engine;

public enum VpnState { Disconnected, Connecting, Connected, Reconnecting, Disconnecting }

/// <summary>
/// Owns the connection life-cycle with auto-reconnect. VPN mode: SSTP session + Wintun adapter + Windows routes.
/// Proxy mode: SSTP session + user-space TCP/IP stack + local SOCKS5/HTTP proxy (no adapter, no admin rights needed for routing).
/// </summary>
public sealed class TunnelManager : ITunnel
{
    sealed class RunToken { public volatile bool Stop; public readonly CancellationTokenSource Cts = new(); }

    readonly IVpnLogger log = LogHub.Instance;
    readonly object sync = new();
    RunToken token = new();
    Thread? worker;
    volatile IIpTunnel? client;

    public event Action? StateChanged;
    public VpnState State { get; private set; } = VpnState.Disconnected;
    public ServerEntry? Server { get; private set; }
    public NegotiatedInfo? Info { get; private set; }
    public DateTime ConnectedSince { get; private set; }
    public string? LastError { get; private set; }
    /// <summary>"host:port" of the local proxy while connected in proxy mode, otherwise null.</summary>
    public string? ProxyEndpoint { get; private set; }
    public ConnectionMode Mode { get; private set; }
    /// <summary>
    /// v1.5.3: while connected in proxy mode, the app's own downloads (VPN Gate lists, subscriptions) use the local proxy
    /// so they go through the tunnel too. Null otherwise (VPN mode already routes everything into the tunnel).
    /// </summary>
    public static volatile IWebProxy? AppProxy;
    volatile ProxyServer? proxy;
    public int ProxyClients => proxy?.Active ?? 0;
    long baseRx, baseTx;
    AppSettings? settings;

    /// <summary>v1.4: true while the kill switch blocks the internet (after an unexpected drop).</summary>
    public bool KillSwitchActive { get; private set; }

    public long RxTotal => baseRx + (client?.RxBytes ?? 0) + v2Rx;
    public long TxTotal => baseTx + (client?.TxBytes ?? 0) + v2Tx;
    public bool IsActive => worker != null;

    void SetState(VpnState s, NegotiatedInfo? info = null)
    {
        State = s;
        Info = s == VpnState.Connected ? info : null;
        if (s == VpnState.Connected) { ConnectedSince = DateTime.Now; LastError = null; }
        try { StateChanged?.Invoke(); } catch { }
    }

    public void Connect(ServerEntry server, AppSettings settings)
    {
        lock (sync)
        {
            var old = worker;
            var tk = new RunToken();
            var g = NewGuard(settings, tk);
            var oldIps = liveIps;
            token.Stop = true; token.Cts.Cancel();
            client?.Disconnect();
            token = tk;
            guard = g;
            this.settings = settings;
            V2 = null;
            Server = server.Clone();   // set now, not in the worker: a second click right after a switch must see the new server
            var cfg = settings.BuildConfig(server);
            bool autoReconnect = settings.AutoReconnect;
            Mode = settings.Mode;
            var hosts = new List<string?> { server.Host, cfg.FallbackIp, cfg.ProxyEnabled ? cfg.ProxyHost : null };
            var t = new Thread(() =>
            {
                if (g != null) ArmGuard(g, hosts, oldIps);
                try { old?.Join(10000); } catch { }
                if (!tk.Stop) RunLoop(server.Clone(), cfg, autoReconnect, tk);
                else ReleaseUnusedGuard(g);
            }) { IsBackground = true, Name = "vpn-worker" };
            worker = t;
            t.Start();
        }
    }

    public void Disconnect()
    {
        lock (sync)
        {
            if (worker == null) return;
            token.Stop = true; token.Cts.Cancel();
            SetState(VpnState.Disconnecting);
            var c = client;
            if (c != null) ThreadPool.QueueUserWorkItem(_ => c.Disconnect());
        }
    }

    /// <summary>Disconnects and waits until routes/adapter are cleaned up (used on exit).</summary>
    public void DisconnectAndWait(int ms)
    {
        var w = worker;
        Disconnect();
        try { w?.Join(ms); } catch { }
    }

    /// <summary>Forces a reconnect of the current session (e.g. after resume from sleep).</summary>
    public void Kick(string reason)
    {
        if (State == VpnState.Connected) client?.Abort(reason);
    }

    // ------------------------------------------------------------------ v1.5.3: server-switch guard

    /// <summary>
    /// Switching servers while connected: the internet stays blocked from the moment the old tunnel goes down until the
    /// new one is up (before 1.5.3 a few seconds of traffic went out unprotected). VPN mode: the kill-switch firewall
    /// rule with the old and new server open. Proxy mode: the Windows proxy stays pointed at the local port.
    /// If the new server fails: kill switch off → unblock and show the error; kill switch on → stay blocked.
    /// </summary>
    sealed class SwitchGuard
    {
        public SwitchGuard(RunToken t) { For = t; }
        public readonly RunToken For;
        public bool Firewall, HoldProxy;
        public volatile bool Engaged;
        public List<IPAddress> Ips = new();
        public readonly ManualResetEventSlim Ready = new(false);
    }
    volatile SwitchGuard? guard;
    volatile List<IPAddress> liveIps = new();   // server address(es) of the session that is up

    SwitchGuard? NewGuard(AppSettings s, RunToken tk)
    {
        if (worker == null || !(State == VpnState.Connected || KillSwitchActive || guard != null)) return null;
        if (Mode == ConnectionMode.Vpn && s.Mode == ConnectionMode.Vpn) return new SwitchGuard(tk) { Firewall = true };
        if (Mode == ConnectionMode.Proxy && s.Mode == ConnectionMode.Proxy && s.SetSystemProxy && s.ProxyBackup != null)
        {
            var g = new SwitchGuard(tk) { HoldProxy = true, Engaged = true };
            g.Ready.Set();
            log.I("Server switch: the Windows proxy stays on the local port until the new tunnel is up");
            return g;
        }
        return null;
    }

    /// <summary>Runs on the new worker before the old session is torn down (the old one waits for <see cref="SwitchGuard.Ready"/>).</summary>
    void ArmGuard(SwitchGuard g, IEnumerable<string?> hosts, List<IPAddress> oldIps)
    {
        try
        {
            if (!g.Firewall) return;
            var ips = oldIps.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            foreach (var h in hosts)
                if (!string.IsNullOrWhiteSpace(h))
                    foreach (var a in ResolveQuick(h.Trim())) if (!ips.Contains(a)) ips.Add(a);
            g.Ips = ips;
            g.Engaged = Net.EngageKillSwitch(ips, serverSwitch: true);
        }
        catch (Exception e) { log.W("Server switch: could not block the internet during the switch – " + e.Message); }
        finally { g.Ready.Set(); }
    }

    static List<IPAddress> ResolveQuick(string host)
    {
        if (IPAddress.TryParse(host, out var ip)) return new() { ip };
        try
        {
            var t = Dns.GetHostAddressesAsync(host);
            var l = t.Wait(3000) ? t.Result.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList() : new();
            foreach (var a in DohResolver.Cached(host)) if (!l.Contains(a)) l.Add(a);   // v2.3: the address DoH gave
            return l;
        }
        catch { return new(); }
    }

    /// <summary>Old session: wait until a newer session's switch block is in place before tearing anything down.</summary>
    void WaitGuard(RunToken tk) { var g = guard; if (g != null && g.For != tk) g.Ready.Wait(6000); }
    /// <summary>A newer session holds the block – the old one must not release the firewall rule / Windows proxy.</summary>
    bool GuardedByOther(RunToken tk) { var g = guard; return g != null && g.For != tk && g.Engaged; }
    void DropGuard(RunToken tk) { lock (sync) { if (guard?.For == tk) guard = null; } }

    /// <summary>The new session was cancelled before it started (Disconnect pressed during the switch).</summary>
    void ReleaseUnusedGuard(SwitchGuard? g)
    {
        if (g == null) return;
        lock (sync)
        {
            if (guard != g && guard != null) return;   // an even newer switch took the block over
            if (guard == g) guard = null;
        }
        if (g.Firewall && g.Engaged) { try { Net.ReleaseKillSwitch(); } catch { } }
        if (g.HoldProxy && settings != null) { try { SysProxy.Restore(settings); } catch { } }
    }

    static string? LanAddress()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && !n.Description.Contains("Wintun"))
                .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && (a.GetAddressBytes()[0] is 10 or 192 or 172))?.ToString();
        }
        catch { return null; }
    }

    void RunLoop(ServerEntry server, VpnConfig cfg, bool autoReconnect, RunToken tk)
    {
        Server = server;
        baseRx = 0; baseTx = 0;
        int attempt = 0;
        bool everConnected = false;
        bool ks = settings?.KillSwitch ?? false;
        var g0 = guard;
        bool guarded = g0 != null && g0.For == tk && g0.Engaged;   // v1.5.3: server switch – still blocked from the old session
        bool killFw = guarded && g0!.Firewall;           // VPN mode: firewall block rule in place
        bool sysProxyHeld = guarded && g0!.HoldProxy;    // proxy mode: Windows proxy left pointing at the (closed) local port = blocked
        var keepIps = guarded ? g0!.Ips.ToList() : new List<IPAddress>();
        KillSwitchActive = false;
        try
        {
            while (!tk.Stop)
            {
                SetState(attempt == 0 ? VpnState.Connecting : VpnState.Reconnecting);
                var c = settings!.CreateTunnel(server, log, cfg);
                client = c;
                var ended = new ManualResetEventSlim(false);
                string endReason = "";
                c.OnClosed = (r, _) => { endReason = r; ended.Set(); };
                ITunDevice? tun = null;
                INetSetup? net = null;
                NetStack? stack = null;
                ProxyServer? px = null;
                bool sysProxy = sysProxyHeld;
                bool up = false;
                try
                {
                    var info = c.Connect(tk.Cts.Token);
                    if (tk.Stop) { c.Disconnect(); break; }
                    if (Mode == ConnectionMode.Proxy)
                    {
                        if (info.LocalIPv4 == null) throw new InvalidOperationException("Proxy mode needs an IPv4 address from the server");
                        var st = new NetStack(info.LocalIPv4, info.Mtu, (b, o, l) => c.SendIpPacket(b, o, l), log);
                        stack = st;
                        c.PacketSink = st.Input;
                        var dnsServers = new List<IPAddress>();
                        if (cfg.CustomDnsEnabled) dnsServers.AddRange(cfg.DnsServers.Select(IPAddress.Parse));
                        dnsServers.AddRange(info.DnsServers);
                        var dns = new TunnelDns(st, dnsServers);
                        bool lan = settings?.LocalProxyLan ?? false;
                        int port = settings?.LocalProxyPort ?? 10808;
                        var rules = settings?.GetBypassRules() ?? BypassRules.Empty;
                        if (rules.Invalid.Count > 0) log.W("Bypass: ignored invalid entries: " + string.Join(", ", rules.Invalid.Take(8)));
                        // No adapter in proxy mode: a plain socket follows the normal Windows route (= direct internet).
                        var direct = new SocketDialer();
                        var auth = settings?.LanLogin();
                        px = new ProxyServer(new TunnelDialer(st, dns, rules, direct, log), direct, rules, lan ? IPAddress.Any : IPAddress.Loopback, port, log, "Tunnelix", auth, privateOnly: lan);
                        if (!rules.IsEmpty) log.I($"Bypass: {rules.IpRangeCount} IP range(s){(rules.HasDomains ? " + domain rules" : "")} go direct");
                        if (auth != null) log.I($"Proxy LAN sharing: other devices must log in as \"{auth.User}\" (password in Settings)");
                        else if (lan) log.W("Proxy LAN sharing without a login: any device on your local network can use this proxy");
                        try { px.Start(); }
                        catch (SocketException se) { throw new InvalidOperationException($"Local proxy port {port} is not available ({se.SocketErrorCode}). Choose another port in Settings."); }
                        proxy = px;
                        AppProxy = new WebProxy($"socks5://127.0.0.1:{port}") { Credentials = auth != null ? new NetworkCredential(auth.User, auth.Pass) : null };
                        ProxyEndpoint = $"{(lan ? LanAddress() ?? "0.0.0.0" : "127.0.0.1")}:{port}";
                        log.I($"Proxy mode: SOCKS5 / HTTP proxy listening on {(lan ? "0.0.0.0" : "127.0.0.1")}:{port}");
                        if (settings is { SetSystemProxy: true } && (!sysProxy || guarded))
                        {
                            try { SysProxy.Enable(settings, $"127.0.0.1:{port}"); sysProxy = true; }
                            catch (Exception e) { log.W("Could not set the Windows proxy: " + e.Message); }
                        }
                    }
                    else
                    {
                        tun = Net.CreateTun("Tunnelix");
                        var t = tun;
                        var n = Net.CreateNetConfig();
                        net = n;
                        var rules = settings?.GetBypassRules() ?? BypassRules.Empty;
                        var sniff = new TunSniffer();   // v2.0: Requests log for SSTP / L2TP / OpenVPN in VPN mode
                        c.PacketSink = rules.HasDomains ? (b, o, l) => { sniff.Inbound(b, o, l); n.Observe(b, o, l); t.Write(b, o, l); } : (b, o, l) => { sniff.Inbound(b, o, l); t.Write(b, o, l); };
                        n.Apply(tun.IfIndex, info, rules, settings?.BlockDnsLeak ?? true);
                        tun.StartReading((b, o, l) => { sniff.Outbound(b, o, l); c.SendIpPacket(b, o, l); });
                    }
                    attempt = 0;
                    everConnected = true;
                    up = true;
                    if (ks)
                    {
                        // remember where the tunnel goes so the block can keep that path open for reconnects
                        keepIps.Clear();
                        if (info.ServerAddress != null) keepIps.Add(info.ServerAddress);
                        if (info.ServerAddress != null && !info.ViaProxy && string.IsNullOrWhiteSpace(cfg.FallbackIp)) cfg.FallbackIp = info.ServerAddress.ToString();
                        try { foreach (var a in Dns.GetHostAddresses(cfg.Host)) if (a.AddressFamily == AddressFamily.InterNetwork && !keepIps.Contains(a)) keepIps.Add(a); } catch { }
                        foreach (var a in DohResolver.Cached(cfg.Host)) if (!keepIps.Contains(a)) keepIps.Add(a);
                    }
                    if (info.ServerAddress != null) liveIps = new() { info.ServerAddress };
                    if (killFw) { Net.ReleaseKillSwitch(quiet: guarded && !KillSwitchActive); killFw = false; }
                    if (guarded) { guarded = false; DropGuard(tk); log.I("Server switch done – traffic flows through the new tunnel"); }
                    sysProxyHeld = false;
                    KillSwitchActive = false;
                    settings?.SetStatus(server.Id, LastStatus.Ok, $"Connected · {info.TlsProtocol} · {info.Auth}");
                    SetState(VpnState.Connected, info);
                    WaitHandle.WaitAny(new[] { ended.WaitHandle, tk.Cts.Token.WaitHandle });
                    if (tk.Stop) c.Disconnect();
                    LastError = endReason;
                }
                catch (Exception e)
                {
                    LastError = e.Message;
                    if (!tk.Stop)
                    {
                        log.E("Connection failed: " + e.Message);
                        if (!everConnected) settings?.SetStatus(server.Id, LastStatus.Failed, e.Message);
                    }
                    c.Disconnect();
                }
                finally
                {
                    WaitGuard(tk);   // switching away from this session: the new one blocks first
                    if (guarded && !up && !tk.Stop && !ks)
                    {
                        // the server we switched to failed and the kill switch is off: unblock and show why
                        guarded = false; DropGuard(tk);
                        if (killFw) { Net.ReleaseKillSwitch(quiet: true); killFw = false; }
                        sysProxyHeld = false;
                        LastError = "Server switch failed – " + LastError;
                        log.E("Server switch failed – internet unblocked (the kill switch is off)");
                    }
                    // Kill switch: block BEFORE routes / proxy are torn down so nothing slips out in between.
                    bool block = ks && (everConnected || guarded) && !tk.Stop;
                    if (block && (up || KillSwitchActive || guarded))
                    {
                        if (guarded && !KillSwitchActive) log.W("Kill switch ON: the new server did not connect – internet stays blocked until a tunnel is up or you press Disconnect");
                        if (Mode == ConnectionMode.Vpn && !killFw) killFw = Net.EngageKillSwitch(keepIps);
                        if (Mode == ConnectionMode.Proxy && sysProxy)
                        {
                            sysProxyHeld = true;
                            if (!KillSwitchActive) log.W("Kill switch ON: the Windows proxy stays pointed at the closed local port – proxied apps are blocked until the tunnel is back or you press Disconnect");
                        }
                        KillSwitchActive = true;
                    }
                    if (sysProxy && settings != null && !sysProxyHeld && !GuardedByOther(tk)) SysProxy.Restore(settings);
                    try { px?.Stop(); } catch { }
                    try { stack?.Close(); } catch { }
                    proxy = null; ProxyEndpoint = null; AppProxy = null;
                    try { net?.Revert(); } catch (Exception e) { log.W("Route cleanup: " + e.Message); }
                    try { tun?.Dispose(); } catch (Exception e) { log.W("Adapter cleanup: " + e.Message); }
                    baseRx += c.RxBytes; baseTx += c.TxBytes;
                    client = null;
                }
                if (tk.Stop) break;
                if (!autoReconnect && !(ks && (everConnected || guarded))) break;
                if (!autoReconnect && attempt == 0) log.I("Kill switch: reconnecting although auto-reconnect is off (the block stays until the tunnel is back or you press Disconnect)");
                attempt++;
                if (!everConnected && !(ks && guarded) && attempt >= 4)
                {
                    log.E("Giving up: the server could not be reached after 4 attempts. Try another server.");
                    break;
                }
                int delay = Math.Min(30, 1 << Math.Min(attempt, 5));
                log.W($"Reconnecting in {delay}s (attempt {attempt})…");
                SetState(VpnState.Reconnecting);
                if (tk.Cts.Token.WaitHandle.WaitOne(delay * 1000)) break;
            }
        }
        finally
        {
            WaitGuard(tk);
            bool other = GuardedByOther(tk);
            if (killFw && !other) { try { Net.ReleaseKillSwitch(); } catch { } }
            if (sysProxyHeld && settings != null && !other) { try { SysProxy.Restore(settings); } catch { } }
            if (!other) KillSwitchActive = false;
            lock (sync)
            {
                if (guard?.For == tk) guard = null;
                if (worker == Thread.CurrentThread)
                {
                    worker = null;
                    SetState(VpnState.Disconnected);
                }
            }
        }
    }

    // =================================================================================== V2Ray (Xray-core)

    /// <summary>The V2Ray server of the running session (null for SSTP).</summary>
    public V2Server? V2 { get; private set; }
    public bool IsV2 => V2 != null && worker != null;
    volatile XrayProcess? xray;
    long v2Rx, v2Tx;
    /// <summary>Failover: returns the next server to try after <c>failed</c>, or null.</summary>
    public Func<V2Server, V2Server?>? NextV2 { get; set; }
    /// <summary>Raised (worker thread) when failover switched to another server, or a certificate pin was learned.</summary>
    public event Action<V2Server>? V2Updated;
    static readonly HttpClient local = new(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(2) };

    public static ServerEntry Display(V2Server s) => new()
    {
        Id = s.Id, Name = s.Name, Host = s.Host, Port = s.Port, CountryCode = s.CountryCode, Country = s.Country,
        Username = "vpn", Password = "", LastStatus = s.DelayMs > 0 ? LastStatus.Ok : s.DelayMs == -2 ? LastStatus.Failed : LastStatus.Unknown,
    };

    public void ConnectV2(V2Server server, AppSettings settings)
    {
        lock (sync)
        {
            var old = worker;
            var tk = new RunToken();
            var g = NewGuard(settings, tk);
            var oldIps = liveIps;
            token.Stop = true; token.Cts.Cancel();
            client?.Disconnect();
            token = tk;
            guard = g;
            this.settings = settings;
            Mode = settings.Mode;
            V2 = server.Clone();
            Server = Display(server);
            var hosts = new List<string?> { server.Host };
            var t = new Thread(() =>
            {
                if (g != null) ArmGuard(g, hosts, oldIps);
                try { old?.Join(10000); } catch { }
                if (!tk.Stop) RunLoopV2(server.Clone(), tk);
                else ReleaseUnusedGuard(g);
            }) { IsBackground = true, Name = "v2-worker" };
            worker = t;
            t.Start();
        }
    }

    void OnXrayLine(string l)
    {
        var req = XrayConfig.ParseAccess(l);
        if (req != null) { RequestLog.Add(req); return; }
        if (l.Contains("[Error]") || l.Contains("Failed")) log.W("xray: " + l);
        else if (l.Contains("[Warning]")) { if (!l.Contains("deprecated")) log.D("xray: " + l); }
        else if (l.Length > 0 && !l.StartsWith("Xray ") && !l.StartsWith("A unified")) log.D("xray: " + l);
    }

    /// <summary>Real delay through the running tunnel: TUN mode = normal request (routed into the TUN), proxy mode = via the local SOCKS port.</summary>
    static int CheckThrough(bool tun, XrayOptions o, string url, CancellationToken ct, int timeoutMs = 10000)
    {
        if (!tun)
        {
            try
            {
                var proxyHost = "127.0.0.1";
                using var h = new SocketsHttpHandler { Proxy = new WebProxy($"socks5://{proxyHost}:{o.ProxyPort}") { Credentials = o.ProxyUser.Length > 0 ? new NetworkCredential(o.ProxyUser, o.ProxyPass) : null }, UseProxy = true };
                using var c = new HttpClient(h) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
                var sw = System.Diagnostics.Stopwatch.StartNew();
                using var r = c.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).GetAwaiter().GetResult();
                return (int)r.StatusCode < 500 ? (int)Math.Max(1, sw.ElapsedMilliseconds) : -1;
            }
            catch { return -1; }
        }
        try
        {
            using var h = new SocketsHttpHandler { UseProxy = false };
            using var c = new HttpClient(h) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var r = c.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).GetAwaiter().GetResult();
            return (int)r.StatusCode < 500 ? (int)Math.Max(1, sw.ElapsedMilliseconds) : -1;
        }
        catch { return -1; }
    }

    static (long rx, long tx)? ReadStats(int port)
    {
        try
        {
            var json = local.GetStringAsync($"http://127.0.0.1:{port}/debug/vars").GetAwaiter().GetResult();
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            var p = doc.RootElement.GetProperty("stats").GetProperty("outbound").GetProperty("proxy");
            return (p.GetProperty("downlink").GetInt64(), p.GetProperty("uplink").GetInt64());
        }
        catch { return null; }
    }

    static List<IPAddress> Resolve(string host)
    {
        try
        {
            if (IPAddress.TryParse(host, out var ip)) return new() { ip };
            return Dns.GetHostAddresses(host).Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
        }
        catch { return new(); }
    }

    void RunLoopV2(V2Server srv, RunToken tk)
    {
        var st = settings!;
        V2 = srv; Server = Display(srv);
        baseRx = 0; baseTx = 0; v2Rx = 0; v2Tx = 0;
        int attempt = 0, failovers = 0;
        bool everConnected = false;
        bool ks = st.KillSwitch, tunMode = Mode == ConnectionMode.Vpn;
        var g0 = guard;
        bool guarded = g0 != null && g0.For == tk && g0.Engaged;   // v1.5.3: server switch – still blocked from the old session
        bool killFw = guarded && g0!.Firewall, sysProxyHeld = guarded && g0!.HoldProxy;
        var keepIps = guarded ? g0!.Ips.ToList() : new List<IPAddress>();
        string url = string.IsNullOrWhiteSpace(st.V2TestUrl) ? "http://www.gstatic.com/generate_204" : st.V2TestUrl.Trim();
        KillSwitchActive = false;
        try
        {
            while (!tk.Stop)
            {
                SetState(attempt == 0 ? VpnState.Connecting : VpnState.Reconnecting);
                XrayProcess? x = null;
                bool sysProxy = sysProxyHeld, up = false;
                long runRx = 0, runTx = 0;
                try
                {
                    // v2.3: the app resolves the name (DoH when enabled); Xray gets the IP, SNI / Host keep the name
                    var run = DohResolver.ForXray(srv);
                    if (srv.Insecure && srv.Security == "tls" && srv.PinSha256.Length == 0 && srv.Protocol != "hysteria2")
                    {
                        if (!CertProbe.Prepare(run)) throw new IOException($"{srv.Address} is not reachable (TLS handshake failed)");
                        if (!ReferenceEquals(run, srv)) srv.PinSha256 = run.PinSha256;
                        if (srv.PinSha256.Length > 0) { log.I($"Self-signed certificate – pinned {srv.PinSha256[..16]}… (replaces the removed allowInsecure)"); V2Updated?.Invoke(srv); }
                    }
                    var o = st.XrayOptions(tunMode);
                    o.MetricsPort = XrayCore.FreePort();
                    o.AccessLog = true; o.AccessLogPath = "";
                    if (!tunMode && !XrayCore.PortFree(o.ProxyPort)) throw new InvalidOperationException($"Local proxy port {o.ProxyPort} is not available. Choose another port in Settings.");
                    if (killFw && KillSwitchActive)
                    {
                        // failover / reconnect while blocked: open the path to the (new) server
                        foreach (var a in Resolve(run.Host)) if (!keepIps.Contains(a)) keepIps.Add(a);
                        Net.EngageKillSwitch(keepIps);
                    }
                    log.I($"Starting Xray {XrayCore.Version}: {srv.ProtocolLabel} · {srv.TransportLabel} → {srv.Address}{(ReferenceEquals(run, srv) ? "" : " (" + run.Host + ")")}  ({(tunMode ? "VPN / TUN" : "proxy")} mode)");
                    x = new XrayProcess(XrayConfig.Build(run, o), "main", OnXrayLine);
                    xray = x;
                    if (!x.WaitStarted(25000, tk.Cts.Token))
                    {
                        if (tk.Stop) break;
                        throw new InvalidOperationException("Xray did not start: " + (x.FailReason ?? x.LastLines()));
                    }
                    if (tunMode) tk.Cts.Token.WaitHandle.WaitOne(1200);   // let Windows bring the TUN adapter and routes up
                    // The TUN routes now carry all traffic (nothing can leak), but the firewall block would also stop the
                    // test request below inside the tunnel – lift it now; the finally block re-engages it if the test fails.
                    if (tunMode && killFw && !x.HasExited) { Net.ReleaseKillSwitch(quiet: true); killFw = false; }
                    int ms = -1;
                    for (int i = 0; i < 2 && ms < 0 && !tk.Stop && !x.HasExited; i++) ms = CheckThrough(tunMode, o, url, tk.Cts.Token);
                    if (tk.Stop) break;
                    if (x.HasExited) throw new InvalidOperationException("Xray stopped: " + (x.FailReason ?? x.LastLines()));
                    if (ms < 0) throw new IOException("No response through the server (real delay test failed)");
                    srv.DelayMs = ms; srv.TestedAt = DateTime.Now; V2Updated?.Invoke(srv);
                    if (!tunMode)
                    {
                        ProxyEndpoint = $"{(o.ProxyLan ? LanAddress() ?? "0.0.0.0" : "127.0.0.1")}:{o.ProxyPort}";
                        AppProxy = new WebProxy($"socks5://127.0.0.1:{o.ProxyPort}") { Credentials = o.ProxyUser.Length > 0 ? new NetworkCredential(o.ProxyUser, o.ProxyPass) : null };
                        log.I($"Proxy mode: SOCKS5 / HTTP proxy listening on {(o.ProxyLan ? "0.0.0.0" : "127.0.0.1")}:{o.ProxyPort}");
                        if (o.ProxyLan) { if (o.ProxyUser.Length > 0) log.I($"Proxy LAN sharing: other devices must log in as \"{o.ProxyUser}\" (password in Settings)"); else log.W("Proxy LAN sharing without a login: any device on your local network can use this proxy"); }
                        if (st.SetSystemProxy && (!sysProxy || guarded))
                        {
                            try { SysProxy.Enable(st, $"127.0.0.1:{o.ProxyPort}"); sysProxy = true; }
                            catch (Exception e) { log.W("Could not set the Windows proxy: " + e.Message); }
                        }
                    }
                    var srvIps = Resolve(run.Host);
                    liveIps = srvIps;
                    if (ks) { keepIps = srvIps.ToList(); }
                    if (killFw) { Net.ReleaseKillSwitch(quiet: guarded && !KillSwitchActive); killFw = false; }
                    else if (KillSwitchActive) log.I("Kill switch released – tunnel is back");
                    if (guarded) { guarded = false; DropGuard(tk); log.I("Server switch done – traffic flows through the new tunnel"); }
                    sysProxyHeld = false; KillSwitchActive = false;
                    attempt = 0; failovers = 0; everConnected = true; up = true;
                    log.I($"Connected through {srv.Name} – real delay {ms} ms");
                    SetState(VpnState.Connected);

                    // monitor: traffic counters every second, health check when idle
                    int idle = 0, bad = 0; long lastSeen = 0;
                    while (!tk.Stop && !x.HasExited)
                    {
                        if (tk.Cts.Token.WaitHandle.WaitOne(1000)) break;
                        if (ReadStats(o.MetricsPort) is { } stt) { runRx = stt.rx; runTx = stt.tx; v2Rx = runRx; v2Tx = runTx; }
                        if (runRx != lastSeen) { lastSeen = runRx; idle = 0; bad = 0; continue; }
                        if (++idle < 45) continue;
                        idle = 0;
                        if (CheckThrough(tunMode, o, url, tk.Cts.Token, 8000) >= 0) { bad = 0; continue; }
                        if (++bad >= 3) { LastError = "The server stopped responding"; log.W("Health check: no response through the server 3 times – reconnecting"); break; }
                        idle = 30;   // re-check in 15 s
                    }
                    if (!tk.Stop && x.HasExited) LastError = "Xray stopped: " + (x.FailReason ?? x.LastLines(3));
                }
                catch (Exception e)
                {
                    LastError = e.Message;
                    if (!tk.Stop) { log.E("Connection failed: " + e.Message); srv.DelayMs = -2; V2Updated?.Invoke(srv); }
                }
                finally
                {
                    WaitGuard(tk);   // switching away from this session: the new one blocks first
                    if (guarded && !up && !tk.Stop && !ks)
                    {
                        guarded = false; DropGuard(tk);
                        if (killFw) { Net.ReleaseKillSwitch(quiet: true); killFw = false; }
                        sysProxyHeld = false;
                        LastError = "Server switch failed – " + LastError;
                        log.E("Server switch failed – internet unblocked (the kill switch is off)");
                    }
                    bool block = ks && (everConnected || guarded) && !tk.Stop;
                    if (block && (up || KillSwitchActive || guarded))
                    {
                        if (guarded && !KillSwitchActive) log.W("Kill switch ON: the new server did not connect – internet stays blocked until a tunnel is up or you press Disconnect");
                        if (tunMode && !killFw) killFw = Net.EngageKillSwitch(keepIps);
                        if (!tunMode && sysProxy) sysProxyHeld = true;
                        KillSwitchActive = true;
                    }
                    if (sysProxy && !sysProxyHeld && !GuardedByOther(tk)) SysProxy.Restore(st);
                    ProxyEndpoint = null; AppProxy = null;
                    try { x?.Dispose(); } catch { }
                    xray = null;
                    baseRx += runRx; baseTx += runTx; v2Rx = 0; v2Tx = 0;
                }
                if (tk.Stop) break;
                // failover to the next best server
                if (st.V2Failover && NextV2 != null && failovers < 15 && NextV2(srv) is { } next)
                {
                    failovers++;
                    log.W($"Failover: switching to {next.Name} ({next.Address})");
                    srv = next.Clone(); V2 = srv; Server = Display(srv);
                    V2Updated?.Invoke(next);
                    attempt = 1;
                    continue;
                }
                if (!st.AutoReconnect && !(ks && (everConnected || guarded))) break;
                attempt++;
                if (!everConnected && !(ks && guarded) && attempt >= 4) { log.E("Giving up: the server could not be reached after 4 attempts. Try another server."); break; }
                int delay = Math.Min(30, 1 << Math.Min(attempt, 5));
                log.W($"Reconnecting in {delay}s (attempt {attempt})…");
                SetState(VpnState.Reconnecting);
                if (tk.Cts.Token.WaitHandle.WaitOne(delay * 1000)) break;
            }
        }
        finally
        {
            WaitGuard(tk);
            bool other = GuardedByOther(tk);
            if (killFw && !other) { try { Net.ReleaseKillSwitch(); } catch { } }
            if (sysProxyHeld && !other) { try { SysProxy.Restore(st); } catch { } }
            if (!other) KillSwitchActive = false;
            lock (sync)
            {
                if (guard?.For == tk) guard = null;
                if (worker == Thread.CurrentThread)
                {
                    worker = null;
                    SetState(VpnState.Disconnected);
                }
            }
        }
    }
}
