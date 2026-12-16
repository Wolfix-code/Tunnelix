using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Views;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>v2.3: the IP scanner page (own navigation item) – built in code like the other pages.</summary>
public sealed partial class AppCore
{
    public readonly IpScanner Scanner = new();
    ScannerPage? scannerPage;

    /// <summary>The page control for the main window (created once).</summary>
    public Control BuildScannerPage() => (scannerPage ??= new ScannerPage(this)).Root;

    /// <summary>From a V2Ray server's menu: the server becomes the template; SNI, Host and port are filled in.</summary>
    public void OpenScanner(V2Server? template)
    {
        BuildScannerPage();
        if (template != null) scannerPage!.UseTemplate(template, prefill: true);
        ShowPage(ScannerPage.Index);
    }

    /// <summary>v2.3: WireGuard mode – the server's keys are used for the handshakes; WARP ranges / ports are filled in.</summary>
    public void OpenScannerWg(ServerEntry? server)
    {
        BuildScannerPage();
        server ??= Settings.SelectedServer(TunnelProtocol.WireGuard) is { } sel && sel.Wg()?.PublicKey.Trim() == WgConfig.WarpPublicKey ? sel
                 : Settings.Servers.FirstOrDefault(x => x.Protocol == TunnelProtocol.WireGuard && x.Wg()?.PublicKey.Trim() == WgConfig.WarpPublicKey)
                 ?? Settings.SelectedServer(TunnelProtocol.WireGuard);
        scannerPage!.UseWg(server);
        ShowPage(ScannerPage.Index);
    }
}

/// <summary>Row of the results table.</summary>
public sealed class ScanRowVm : INotifyPropertyChanged
{
    public required ScanResult R { get; init; }
    bool selected;
    public bool Selected { get => selected; set { if (selected == value) return; selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public event PropertyChangedEventHandler? PropertyChanged;
}

sealed class ScannerPage
{
    /// <summary>Index of the page in the main window's page list.</summary>
    public const int Index = 4;
    const string Cols = "2.4*,0.9*,*,1.1*,0.8*,1.1*,1.3*";
    static readonly string[] ColNames = { "IP", "Port", "TCP", "Handshake", "Loss", "Real delay", "Speed" };
    /// <summary>WireGuard results: no TCP stage; the delay column is the data check through the tunnel.</summary>
    static readonly string[] WgColNames = { "IP", "Port", "", "Handshake", "Loss", "Data", "Speed" };
    internal const string DataTip = "Round trip of a DNS query / ping through the tunnel – ✗ = the handshake works but no data comes back on this network";

    readonly AppCore core;
    readonly ScanSettings S = ScanSettings.Load();
    IpScanner Sc => core.Scanner;
    public readonly Control Root;

    TextBox targets = null!, iPorts = null!, iSni = null!, iHost = null!, iMax = null!, iPer = null!, iConc = null!, iTimeout = null!, iRetries = null!, iDelayTop = null!, iSpeedTop = null!;
    TextBlock targetsInfo = null!, status = null!, countInfo = null!;
    ChoiceBox cProbe = null!;
    Controls.ToggleSwitch tVerify = null!, tDelay = null!, tSpeed = null!, tOnlyOk = null!;
    SettingRow tplRow = null!;
    FlatButton startBtn = null!, optBtn = null!;
    Border options = null!;
    ProgressBar bar = null!;
    readonly RangeCollection<ScanRowVm> rows = new();
    readonly HashSet<string> selected = new();
    readonly TextBlock[] headers = new TextBlock[ColNames.Length];
    StackPanel empty = null!;
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(400) };
    readonly DispatcherTimer infoTimer = new() { Interval = TimeSpan.FromMilliseconds(450) };
    int seenVersion = -1;
    V2Server? template;
    ServerEntry? wgServer;
    bool WgMode => cProbe.SelectedIndex == (int)ProbeKind.WireGuard;
    /// <summary>The results table never gets smaller than this (header + about six rows).</summary>
    const double ResultsMinHeight = 300;

    public ScannerPage(AppCore c)
    {
        core = c;
        template = S.TemplateId.Length > 0 ? core.V2.Find(S.TemplateId) : null;
        wgServer = S.WgServerId.Length > 0 ? core.Settings.Servers.FirstOrDefault(x => x.Id == S.WgServerId) : null;
        if (ScanSnapshot.Load() is { } snap && !Sc.Running) Sc.LoadSnapshot(snap);

        var dock = new DockPanel();
        startBtn = UiKit.Button("Start scan", G.Play, ButtonKind.Primary, StartStop);
        startBtn.MinWidth = 130;
        optBtn = UiKit.Button("Hide options", G.Settings, ButtonKind.Ghost, () => ShowOptions(!options!.IsVisible));
        var header = UiKit.PageHeader("IP scanner", "Working IPs in any range – CDN edges (TCP, TLS / HTTP, real delay, speed) or WireGuard endpoints", startBtn, optBtn);
        DockPanel.SetDock(header, Dock.Top);
        dock.Children.Add(header);

        // v2.3.1: the cards above the results are measured at their natural height and the page grows to fit them plus
        // a usable results table – a fixed minimum let the table slide over the options on smaller windows
        var top = new StackPanel();
        top.Children.Add(TargetsCard());
        options = OptionsCard(); top.Children.Add(options);
        top.Children.Add(ProgressRow());
        var topWrap = new NaturalHeight { Child = top };
        DockPanel.SetDock(topWrap, Dock.Top); dock.Children.Add(topWrap);
        var bottom = BottomBar(); DockPanel.SetDock(bottom, Dock.Bottom); dock.Children.Add(bottom);
        dock.Children.Add(ResultsTable());

        var scroller = new PageScroller(dock, 430, 760);
        double topH = 0;
        void Grow()
        {
            double need = 78 + topH + Math.Max(56, bottom.DesiredSize.Height) + ResultsMinHeight;
            if (Math.Abs(need - scroller.MinPageHeight) > 1) scroller.MinPageHeight = need;
        }
        topWrap.Measured = h => { topH = h; Dispatcher.UIThread.Post(Grow); };
        bottom.SizeChanged += (_, _) => Dispatcher.UIThread.Post(Grow);
        Root = scroller.Host;
        timer.Tick += (_, _) => { if (Sc.Version != seenVersion) Refresh(); };
        timer.Start();
        infoTimer.Tick += (_, _) => { infoTimer.Stop(); UpdateTargetsInfo(); };
        Sc.Ended += () => Dispatcher.UIThread.Post(Refresh);
        UpdateTemplateRow();
        UpdateTargetsInfo();
        Refresh();
    }

    // ================================================================== targets

    Border TargetsCard()
    {
        targets = UiKit.Input(S.Targets, "One per line or separated by spaces / commas:\n104.16.0.0/13   1.2.3.10-1.2.3.90   1.2.3.4   2606:4700::/32   example.com").Multiline(5);
        targets.FontFamily = new FontFamily("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace");
        targets.TextChanged += (_, _) => { infoTimer.Stop(); infoTimer.Start(); };
        targetsInfo = UiKit.Info("").Min(160);

        var presets = new WrapPanel { ItemSpacing = 8, LineSpacing = 8, Margin = new Thickness(0, 2, 0, 4) };
        foreach (var p in ScanPresets.All)
        {
            var b = UiKit.Button(p.Name, G.Globe, ButtonKind.Secondary, null, p.Hint);
            b.Click += (_, _) => PresetMenu(p, b);
            presets.Children.Add(b);
        }
        var lists = UiKit.Button("My lists", G.Document, ButtonKind.Secondary, null, "Save the ranges under a name and load them again");
        lists.Click += (_, _) => ListsMenu(lists);
        presets.Children.Add(lists);

        var paste = UiKit.Button("Paste", G.Copy, ButtonKind.Ghost, () => _ = PasteAsync(), "Add the IPs / ranges from the clipboard").Right();
        var file = UiKit.Button("File…", G.FolderOpen, ButtonKind.Ghost, () => _ = FileAsync(), "Add the IPs / ranges found in a text, CSV or JSON file").Right();
        var url = UiKit.Button("URL…", G.Link, ButtonKind.Ghost, () => _ = UrlAsync(), "Download a list (text, JSON …) and add every IP / range in it").Right();
        var clear = UiKit.Button("Clear", G.Clear, ButtonKind.Ghost, () => targets.Text = "").Right();

        var card = UiKit.Card(
            new SectionTitle { Text = "Ranges to scan", Glyph = G.Search },
            presets,
            targets,
            UiKit.Bar(targetsInfo, paste, file, url, clear));
        card.Padding = new Thickness(20, 10, 20, 14);
        return card;
    }

    void PresetMenu(ScanPreset p, Control anchor)
    {
        var m = new MenuBuilder();
        bool cached = S.PresetCache.ContainsKey(p.Name);
        m.Item("Replace the list with " + p.Name, () => SetTargets(ScanPresets.Text(p, S), replace: true));
        m.Item("Add " + p.Name + " to the list", () => SetTargets(ScanPresets.Text(p, S), replace: false));
        m.Separator();
        m.Item("Update from the official list", () => _ = UpdatePresetAsync(p));
        if (cached) m.Item("Back to the built-in ranges", () => { S.PresetCache.Remove(p.Name); S.Save(); core.Toast($"{p.Name}: built-in ranges"); });
        m.ShowBelow(anchor);
    }

    async Task UpdatePresetAsync(ScanPreset p)
    {
        core.Toast($"Downloading the {p.Name} list…");
        try
        {
            var text = await ScanPresets.FetchAsync(p.Url, core.FetchProxy(), CancellationToken.None);
            S.PresetCache[p.Name] = text; S.Save();
            core.Toast($"{p.Name}: {text.Split('\n').Length} ranges saved – used from now on");
        }
        catch (Exception e) { core.Toast($"{p.Name}: could not download the list – {e.Message}. The built-in ranges stay in use."); }
    }

    void ListsMenu(Control anchor)
    {
        var m = new MenuBuilder();
        foreach (var l in S.Lists.ToList())
            m.Item($"Load “{l.Name}”", () => SetTargets(l.Text, replace: true));
        if (S.Lists.Count > 0) m.Separator();
        m.Item("Save the current ranges as a list…", () => _ = SaveListAsync());
        foreach (var l in S.Lists.ToList())
            m.Item($"Delete “{l.Name}”", () => { S.Lists.Remove(l); S.Save(); core.Toast($"List “{l.Name}” deleted"); }, danger: true);
        m.ShowBelow(anchor);
    }

    async Task SaveListAsync()
    {
        var text = targets.T().Trim();
        if (text.Length == 0) { core.Toast("The list is empty."); return; }
        var name = (await Dialogs.Prompt(core.Window, "Save list", "Name", ""))?.Trim();
        if (string.IsNullOrEmpty(name)) return;
        S.Lists.RemoveAll(l => l.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        S.Lists.Add(new ScanList { Name = name, Text = text });
        S.Save();
        core.Toast($"List “{name}” saved");
    }

    void SetTargets(string text, bool replace)
    {
        var cur = targets.T().TrimEnd();
        targets.Text = replace || cur.Length == 0 ? text.Trim() : cur + "\n" + text.Trim();
    }

    async Task PasteAsync()
    {
        var t = await core.ClipboardText();
        AddFound(t, "the clipboard");
    }

    async Task FileAsync()
    {
        var files = await core.OpenFiles("Load IPs / ranges", "Lists", new[] { "*.txt", "*.csv", "*.json", "*.conf", "*.list" }, multi: true);
        foreach (var f in files)
        {
            try { AddFound(await File.ReadAllTextAsync(f), Path.GetFileName(f)); }
            catch (Exception e) { core.Toast($"{Path.GetFileName(f)}: {e.Message}"); }
        }
    }

    async Task UrlAsync()
    {
        var url = (await Dialogs.Prompt(core.Window, "Load from a URL", "Address of a text / JSON list of IPs or CIDRs", "https://"))?.Trim();
        if (string.IsNullOrEmpty(url) || url == "https://") return;
        core.Toast("Downloading…");
        try { AddFound(await ScanPresets.FetchAsync(url, core.FetchProxy(), CancellationToken.None), url); }
        catch (Exception e) { core.Toast("Could not load the list: " + e.Message); }
    }

    /// <summary>Adds what a pasted text / file / download contains: plain entries as they are, otherwise every IP / CIDR found in it.</summary>
    void AddFound(string text, string from)
    {
        if (string.IsNullOrWhiteSpace(text)) { core.Toast($"Nothing found in {from}."); return; }
        var ranges = ScanTargets.Parse(text, out var hosts, out var bad);
        string use = bad.Count == 0 && ranges.Count + hosts.Count > 0 ? text.Trim() : string.Join("\n", ScanTargets.Extract(text));
        if (use.Length == 0) { core.Toast($"No IPs or ranges found in {from}."); return; }
        SetTargets(use, replace: false);
        core.Toast($"Added from {from}");
    }

    void UpdateTargetsInfo()
    {
        var ranges = ScanTargets.Parse(targets.T(), out var hosts, out var bad);
        if (ranges.Count + hosts.Count + bad.Count == 0) { targetsInfo.Text = "Pick a preset or enter ranges"; return; }
        ulong n = ScanTargets.CountAll(ranges);
        var parts = new List<string> { $"{ranges.Count} entr{(ranges.Count == 1 ? "y" : "ies")}", n == ulong.MaxValue ? "≫ 10¹⁹ addresses" : $"{n:N0} addresses" };
        if (hosts.Count > 0) parts.Add($"{hosts.Count} name(s)");
        if (bad.Count > 0) parts.Add($"{bad.Count} invalid: {string.Join(" ", bad.Take(3))}");
        targetsInfo.Text = string.Join(" · ", parts);
    }

    // ================================================================== options

    Border OptionsCard()
    {
        iPorts = UiKit.Input(S.Ports, "443, 2053, 8443, 80");
        cProbe = new ChoiceBox("Auto – HTTP on 80/8080/…, TLS on the rest", "TLS handshake", "HTTP request", "TCP only", "WireGuard handshake (UDP)")
        { SelectedIndex = (int)S.Probe, HorizontalAlignment = HorizontalAlignment.Stretch };
        cProbe.PropertyChanged += (_, e) => { if (e.Property.Name == "SelectedIndex") UpdateTemplateRow(); };
        iSni = UiKit.Input(S.Sni, "SNI for the TLS handshake (your domain on the CDN)");
        iHost = UiKit.Input(S.HostHeader, "Host header for HTTP (empty = the SNI)");
        iMax = UiKit.Input(S.MaxIps.ToString(), "1000");
        iPer = UiKit.Input(S.PerBlock.ToString(), "2");
        iConc = UiKit.Input(S.Concurrency.ToString(), "256");
        iTimeout = UiKit.Input(S.TimeoutMs.ToString(), "2000");
        iRetries = UiKit.Input(S.Retries.ToString(), "1");
        tVerify = UiKit.Toggle(S.VerifyCert);
        tDelay = UiKit.Toggle(S.RealDelay);
        iDelayTop = UiKit.Input(S.RealDelayTop.ToString(), "100");
        tSpeed = UiKit.Toggle(S.Speed);
        iSpeedTop = UiKit.Input(S.SpeedTop.ToString(), "5");
        void Enable() { iDelayTop.IsEnabled = tDelay.IsChecked; iSpeedTop.IsEnabled = tSpeed.IsChecked; }
        tDelay.Toggled += _ => Enable(); tSpeed.Toggled += _ => Enable();
        Enable();

        var useSel = useSelBtn = UiKit.Button("Use the selected server", G.Check, ButtonKind.Secondary, () =>
        {
            if (WgMode)
            {
                var w = core.Settings.SelectedServer(TunnelProtocol.WireGuard);
                if (w == null) { core.Toast("There are no WireGuard servers yet – get a free WARP config on Discover › WireGuard."); return; }
                wgServer = w; S.WgServerId = w.Id; S.Save(); UpdateTemplateRow();
                return;
            }
            var s = core.V2.Selected();
            if (s == null) { core.Toast("There are no V2Ray servers yet."); return; }
            UseTemplate(s, prefill: false);
        }, "The V2Ray server selected on the Home page");
        var clearTpl = UiKit.Button(null, G.Cancel, ButtonKind.Ghost, () => { if (WgMode) { wgServer = null; S.WgServerId = ""; S.Save(); UpdateTemplateRow(); } else UseTemplate(null, false); }, "No config – TCP and handshake only");
        sniRow = new RowOf(new FieldRow("SNI", iSni), new FieldRow("HTTP Host", iHost));
        verifyRow = new SettingRow("Verify the certificate", "Keep only IPs whose TLS certificate is valid for the SNI – the IP really serves that domain", tVerify);
        delayRow = new SettingRow("Real delay through Xray", "", tDelay);
        delayTopRow = new FieldRow("Real-delay test for the best … results", iDelayTop);
        speedRow = new SettingRow("Download speed", "Measures the fastest results one at a time (≈10 s each)", tSpeed);
        tplRow = new SettingRow("V2Ray config", "", new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { useSel, clearTpl } }) { Divider = false };

        var card = UiKit.Card(
            new SectionTitle { Text = "Options", Glyph = G.Settings },
            new RowOf(new FieldRow("Ports (comma separated, ranges like 2050-2060)", iPorts), probeRow = new FieldRow("After the TCP connect", cProbe)),
            sniRow,
            new RowOf(new FieldRow("Max IPs", iMax), new FieldRow("Random IPs per /24 (0 = all)", iPer), new FieldRow("At once (1–1024)", iConc)),
            new RowOf(new FieldRow("Timeout (ms)", iTimeout), new FieldRow("Retries (for the loss column)", iRetries)),
            verifyRow,
            tplRow,
            delayRow,
            delayTopRow,
            speedRow,
            new FieldRow("Speed test for the best … results", iSpeedTop),
            UiKit.Hint("Disconnect first – while connected the scan runs through the tunnel. Many probes at once can upset some routers; lower “At once” if the network stalls."));
        card.Padding = new Thickness(20, 10, 20, 14);
        card.Margin = new Thickness(0, 12, 0, 0);
        return card;
    }

    void ShowOptions(bool on)
    {
        options.IsVisible = on;
        optBtn.Text = on ? "Hide options" : "Options";
    }

    public void UseTemplate(V2Server? s, bool prefill)
    {
        template = s;
        S.TemplateId = s?.Id ?? "";
        if (s != null && prefill)
        {
            var host = s.Host.Trim('[', ']');
            bool named = host.Length > 0 && !System.Net.IPAddress.TryParse(host, out _);
            var sni = s.Sni.Length > 0 ? s.Sni : s.HostHeader.Length > 0 ? s.HostHeader.Split(',')[0].Trim() : named ? host : "";
            iSni.Text = sni;
            iHost.Text = s.HostHeader.Length > 0 ? s.HostHeader.Split(',')[0].Trim() : named ? host : sni;
            iPorts.Text = s.Port.ToString();
            cProbe.SelectedIndex = s.Security is "tls" or "reality" ? (int)ProbeKind.Tls : s.Network is "ws" or "httpupgrade" or "xhttp" ? (int)ProbeKind.Http : (int)ProbeKind.Auto;
            tDelay.IsChecked = true;
            ShowOptions(true);
            if (targets.T().Trim().Length == 0) core.Toast("Now pick the ranges to scan (for example a CDN preset) and press Start scan.");
            if (s.Security == "reality") core.Toast("REALITY config: the scan only helps when the server's address is behind the scanned network.");
        }
        S.Save();
        UpdateTemplateRow();
    }

    /// <summary>v2.3: WireGuard mode with this server's keys; WARP: the WARP ranges and ports are filled in.</summary>
    public void UseWg(ServerEntry? s)
    {
        wgServer = s;
        S.WgServerId = s?.Id ?? "";
        cProbe.SelectedIndex = (int)ProbeKind.WireGuard;
        var c = s?.Wg();
        bool warp = c == null || c.PublicKey.Trim() == WgConfig.WarpPublicKey;
        if (warp)
        {
            var cur = targets.T();
            if (!Warp.EndpointRanges.Any(r => cur.Contains(r.Split('/')[0][..^2])))
            {
                if (cur.Trim().Length > 0) core.Toast("The ranges were replaced by the Cloudflare WARP ranges (WireGuard mode).");
                targets.Text = string.Join("\n", Warp.EndpointRanges.Where(r => !r.Contains(':')));
                UpdateTargetsInfo();
            }
            // the common WARP ports – every port multiplies the probes; more are listed under Discover › WireGuard › Port
            iPorts.Text = string.Join(", ", Warp.Ports.Take(12));
        }
        else if (c != null) iPorts.Text = c.Port.ToString();
        if (S.PerBlock == 0 || S.PerBlock > 16) iPer.Text = "8";
        tDelay.IsChecked = true;   // WireGuard: the data check
        ShowOptions(true);
        S.Save();
        UpdateTemplateRow();
        if (s == null) core.Toast("WireGuard mode needs a WireGuard config (its keys are used for the handshakes) – get a free WARP config on Discover › WireGuard first.");
    }

    Control sniRow = null!, verifyRow = null!;
    SettingRow speedRow = null!, delayRow = null!;
    FieldRow delayTopRow = null!;
    FlatButton createBtn = null!, replaceBtn = null!, useSelBtn = null!;
    FieldRow probeRow = null!;

    void UpdateTemplateRow()
    {
        bool wgm = WgMode;
        sniRow.IsVisible = verifyRow.IsVisible = !wgm;
        delayRow.Title.Text = wgm ? "Data check through the tunnel" : "Real delay through Xray";
        delayRow.Desc.Text = wgm ? "A DNS query and a ping through every endpoint that answered – a handshake alone does not prove that traffic passes; filtered networks often drop the data"
                                 : "Tests the best results with the config above (its address replaced by the IP, SNI / Host kept)";
        delayRow.Desc.IsVisible = true;
        probeRow.Caption.Text = (wgm ? "Test" : "After the TCP connect").ToUpperInvariant();
        ToolTip.SetTip(useSelBtn, wgm ? "The WireGuard server selected on the Home page" : "The V2Ray server selected on the Home page");
        delayTopRow.Caption.Text = (wgm ? "Data check for the best … endpoints" : "Real-delay test for the best … results").ToUpperInvariant();
        ToolTip.SetTip(createBtn, wgm ? "Copies of the WireGuard config with the chosen endpoints, added at the end of the WireGuard list"
                                      : "Copies of the config with the chosen IPs, added at the end of the V2Ray list");
        ToolTip.SetTip(replaceBtn, wgm ? "Put the chosen endpoint into the WireGuard config itself" : "Put the chosen IP into the config itself (SNI / Host keep the domain)");
        speedRow.Desc.Text = wgm ? "Measures the fastest endpoints one at a time through a WireGuard tunnel (≈10 s each)" : "Measures the fastest results one at a time (≈10 s each)";
        if (wgm)
        {
            if (wgServer != null && !core.Settings.Servers.Any(x => x.Id == wgServer.Id)) wgServer = null;
            tplRow.Title.Text = "WireGuard config";
            tplRow.Desc.Text = wgServer == null
                ? "None – choose a WireGuard server (a WARP config works for every WARP endpoint): open the scanner from its menu or use the selected server."
                : $"{wgServer.Name} · {wgServer.Address} – its keys are used for the handshakes";
            tplRow.Desc.IsVisible = true;
            return;
        }
        tplRow.Title.Text = "V2Ray config";
        if (template != null && core.V2.Find(template.Id) == null) template = null;
        tplRow.Desc.Text = template == null
            ? "None – only TCP and handshake. Open the scanner from a V2Ray server's menu or use the selected server to add the real-delay stage."
            : $"{template.Name} · {template.ProtocolLabel} · {template.TransportLabel} · {template.Address}";
        tplRow.Desc.IsVisible = true;
    }

    bool ReadOptions()
    {
        bool ok = true;
        int Int(TextBox b, int min, int max, int cur) { var v = UiKit.ParseInt(b, min, max); if (v == null) ok = false; return v ?? cur; }
        S.Targets = targets.T();
        S.Ports = iPorts.T().Trim();
        var ports = ScanSettings.ParsePorts(S.Ports);
        UiKit.SetError(iPorts, ports.Count == 0 ? "Enter at least one port" : null);
        if (ports.Count == 0) ok = false;
        S.Probe = (ProbeKind)Math.Max(0, cProbe.SelectedIndex);
        S.Sni = iSni.T().Trim();
        S.HostHeader = iHost.T().Trim();
        S.MaxIps = Int(iMax, 1, 100000, S.MaxIps);
        S.PerBlock = Int(iPer, 0, 256, S.PerBlock);
        S.Concurrency = Int(iConc, 1, 1024, S.Concurrency);
        S.TimeoutMs = Int(iTimeout, 200, 20000, S.TimeoutMs);
        S.Retries = Int(iRetries, 0, 5, S.Retries);
        S.VerifyCert = tVerify.IsChecked;
        S.RealDelay = tDelay.IsChecked;
        S.RealDelayTop = Int(iDelayTop, 1, 2000, S.RealDelayTop);
        S.Speed = tSpeed.IsChecked;
        S.SpeedTop = Int(iSpeedTop, 1, 50, S.SpeedTop);
        S.Save();
        return ok;
    }

    // ================================================================== run

    void StartStop()
    {
        if (Sc.Running) { Sc.Stop(); startBtn.Text = "Stopping…"; return; }
        if (!ReadOptions()) { core.Toast("Check the highlighted fields."); ShowOptions(true); return; }
        var ranges = ScanTargets.Parse(S.Targets, out var hosts, out _);
        if (ranges.Count + hosts.Count == 0) { core.Toast("Enter IPs, ranges or CIDRs first – or pick a preset."); return; }
        if (S.Probe == ProbeKind.WireGuard)
        {
            var wc = wgServer == null ? null : core.Settings.Servers.FirstOrDefault(x => x.Id == wgServer.Id)?.Wg();
            if (wc == null) { core.Toast("Choose a WireGuard config first (Options → Use the selected server, or open the scanner from a WireGuard server's menu)."); ShowOptions(true); return; }
            if (core.Tunnel.State != VpnState.Disconnected) core.Toast("Connected: the scan runs through the tunnel. Disconnect for results that match your own network.");
            selected.Clear();
            core.Scanner.Start(S, S.Targets, null, core.V2Tester.TestOptions(), "", wc);
            if (core.Window?.Width < 900) ShowOptions(false);
            Refresh();
            return;
        }
        bool tls = S.Probe == ProbeKind.Tls || (S.Probe == ProbeKind.Auto && S.PortList().Any(p => !IpScanner.HttpPorts.Contains(p)));
        if (tls && S.Sni.Length == 0) core.Toast("Tip: without an SNI most CDN edges refuse the TLS handshake – enter your domain as SNI.");
        if (core.Tunnel.State != VpnState.Disconnected) core.Toast("Connected: the scan runs through the tunnel. Disconnect for results that match your own network.");
        if (template != null && core.V2.Find(template.Id) is { } fresh) template = fresh;
        selected.Clear();
        core.Scanner.Start(S, S.Targets, (S.RealDelay || S.Speed) ? template : null, core.V2Tester.TestOptions(),
            string.IsNullOrWhiteSpace(core.Settings.V2TestUrl) ? "http://www.gstatic.com/generate_204" : core.Settings.V2TestUrl.Trim());
        if (core.Window?.Width < 900) ShowOptions(false);
        Refresh();
    }

    Control ProgressRow()
    {
        status = UiKit.Info("");
        status.Margin = new Thickness(2, 0, 0, 0);
        bar = new ProgressBar { Minimum = 0, Maximum = 1, Height = 4, MinHeight = 4, Margin = new Thickness(0, 8, 0, 0), IsVisible = false };
        tOnlyOk = UiKit.Toggle(true, _ => Refresh());
        var top = new DockPanel { Margin = new Thickness(0, 14, 0, 8) };
        var only = UiKit.Labeled("Only working", tOnlyOk);
        DockPanel.SetDock(only, Dock.Right);
        top.Children.Add(only);
        top.Children.Add(status);
        return new StackPanel { Children = { top, bar } };
    }

    void Refresh()
    {
        seenVersion = Sc.Version;
        // status line + progress
        if (Sc.Running)
        {
            startBtn.Text = "Stop"; startBtn.Glyph = G.Stop; startBtn.Kind = ButtonKind.Danger;
            var eta = Sc.Eta;
            status.Text = $"{Sc.Stage} · {Sc.Done:N0} / {Sc.Total:N0} · {Sc.Alive:N0} answered" + (eta is { } e ? $" · about {Fmt.Duration(e)} left" : "");
            bar.IsVisible = true;
            bar.Value = Sc.Total > 0 ? Sc.Done / (double)Sc.Total : 0;
            bar.IsIndeterminate = Sc.Total == 0;
        }
        else
        {
            startBtn.Text = "Start scan"; startBtn.Glyph = G.Play; startBtn.Kind = ButtonKind.Primary;
            status.Text = Sc.Summary.Length > 0 ? (Sc.Finished is { } f ? $"{Fmt.Ago(f)} · " : "") + Sc.Summary : "Ready";
            bar.IsVisible = false;
        }
        // results
        var all = Sc.Snapshot();
        var view = tOnlyOk.IsChecked ? all.Where(r => r.Handshake && r.DelayMs != -2) : all;
        var sorted = IpScanner.Sort(view, S.SortColumn, S.SortDescending).Take(5000).ToList();
        rows.ReplaceAll(sorted.Select(r => new ScanRowVm { R = r, Selected = selected.Contains(Key(r)) }));
        empty.IsVisible = rows.Count == 0;
        bool wgView = all.Count > 0 ? all.All(r => r.Probe == "WireGuard") : WgMode;
        for (int i = 0; i < headers.Length; i++)
        {
            var name = wgView ? WgColNames[i] : ColNames[i];
            headers[i].Text = name + (name.Length > 0 && i == S.SortColumn ? (S.SortDescending ? "  ↓" : "  ↑") : "");
            ToolTip.SetTip(headers[i], name.Length == 0 ? null : wgView && i == 5 ? DataTip : "Sort by " + name.ToLowerInvariant());
        }
        UpdateCount();
    }

    void UpdateCount()
    {
        int total = Sc.Snapshot().Count;
        countInfo.Text = selected.Count > 0 ? $"{selected.Count} selected of {rows.Count:N0}" : rows.Count == total ? $"{rows.Count:N0} result(s)" : $"{rows.Count:N0} of {total:N0} shown";
    }

    static string Key(ScanResult r) => r.Endpoint;

    // ================================================================== results table

    Control ResultsTable()
    {
        var head = new Grid { ColumnDefinitions = new ColumnDefinitions(Cols), Height = 34, Margin = new Thickness(14, 0, 14, 4) };
        for (int i = 0; i < ColNames.Length; i++)
        {
            int col = i;
            var tb = new TextBlock { Text = ColNames[i], FontSize = 12, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, Cursor = new Cursor(StandardCursorType.Hand), Background = Brushes.Transparent }
                .Res(TextBlock.ForegroundProperty, "B.Dim");
            ToolTip.SetTip(tb, "Sort by " + ColNames[i].ToLowerInvariant());
            tb.PointerPressed += (_, e) =>
            {
                e.Handled = true;
                if (S.SortColumn == col) S.SortDescending = !S.SortDescending;
                else { S.SortColumn = col; S.SortDescending = col == 6; }
                S.Save();
                Refresh();
            };
            Grid.SetColumn(tb, i);
            headers[i] = tb;
            head.Children.Add(tb);
        }

        var list = new ItemsControl
        {
            ItemsPanel = new FuncTemplate<Panel?>(() => new VirtualizingStackPanel()),
            ItemsSource = rows,
            ItemTemplate = new FuncDataTemplate<ScanRowVm>((_, _) => new ScanRowView(), supportsRecycling: true),
            Margin = new Thickness(2, 0, 2, 0),
        };
        var scroll = new SmoothScroll { WheelStep = 72, Content = list };
        list.AddHandler(InputElement.PointerReleasedEvent, (_, e) =>
        {
            if (Row(e.Source) is not { } vm) return;
            if (e.InitialPressMouseButton == MouseButton.Right) { RowMenu(vm, e.Source as Control ?? list); return; }
            if (e.InitialPressMouseButton != MouseButton.Left) return;
            vm.Selected = !vm.Selected;
            if (vm.Selected) selected.Add(Key(vm.R)); else selected.Remove(Key(vm.R));
            UpdateCount();
        }, RoutingStrategies.Bubble, true);
        list.AddHandler(InputElement.DoubleTappedEvent, (_, e) => { if (Row(e.Source) is { } vm) core.CopyText(vm.R.Ip, $"Copied {vm.R.Ip}"); }, RoutingStrategies.Bubble, true);

        empty = UiKit.Empty(G.Search, "No results yet", "Pick ranges, set the SNI and press Start scan. Working IPs appear here while the scan runs.", out _, out _);
        var body = new Panel { Children = { scroll, empty } };
        var card = new Border { Classes = { "card" }, Padding = new Thickness(6, 8, 6, 6), MinHeight = 220 };
        var inner = new DockPanel();
        DockPanel.SetDock(head, Dock.Top);
        inner.Children.Add(head);
        inner.Children.Add(body);
        card.Child = inner;
        return card;
    }

    static ScanRowVm? Row(object? src)
    {
        for (var c = src as StyledElement; c != null; c = c.Parent)
            if (c is ScanRowView v) return v.DataContext as ScanRowVm;
        return null;
    }

    void RowMenu(ScanRowVm vm, Control anchor)
    {
        var r = vm.R;
        var m = new MenuBuilder();
        m.Item("Copy IP", () => core.CopyText(r.Ip, $"Copied {r.Ip}"));
        m.Item("Copy IP:port", () => core.CopyText(r.Endpoint, $"Copied {r.Endpoint}"));
        m.Separator();
        bool wg = r.Probe == "WireGuard";
        m.Item("Create a server with this IP", () => CreateServers(new[] { r }), enabled: wg ? wgServer != null : template != null);
        m.Item("Use as the config's address", () => _ = ReplaceAddress(r), enabled: wg ? wgServer != null : template != null);
        m.ShowBelow(anchor);
    }

    // ================================================================== actions

    Control BottomBar()
    {
        countInfo = UiKit.Info("").Min(120);
        var selAll = UiKit.Button("Select all", null, ButtonKind.Secondary, () => { foreach (var v in rows) { v.Selected = true; selected.Add(Key(v.R)); } UpdateCount(); }).Right();
        var unsel = UiKit.Button("Unselect", null, ButtonKind.Secondary, () => { foreach (var v in rows) v.Selected = false; selected.Clear(); UpdateCount(); }).Right();
        var copy = UiKit.Button("Copy", G.Copy, ButtonKind.Secondary).Right();
        copy.Click += (_, _) => CopyMenu(copy);
        var export = UiKit.Button("Export", G.Save, ButtonKind.Secondary).Right();
        export.Click += (_, _) => ExportMenu(export);
        var create = createBtn = UiKit.Button("Create servers", G.Add, ButtonKind.Primary, () => CreateServers(Chosen())).Right();
        var replace = replaceBtn = UiKit.Button("Use as address", G.Edit, ButtonKind.Secondary, () =>
        {
            var c = Chosen();
            if (c.Count != 1) { core.Toast("Select exactly one result."); return; }
            _ = ReplaceAddress(c[0]);
        }).Right();
        var clear = UiKit.Button(null, G.Delete, ButtonKind.Ghost, () =>
        {
            if (Sc.Running) return;
            selected.Clear(); Sc.Clear(); Refresh();
        }, "Clear the results").Right();
        var b = UiKit.Bar(countInfo, clear, selAll, unsel, copy, export, replace, create);
        b.Margin = new Thickness(0, 12, 0, 0);
        return b;
    }

    /// <summary>The selected rows, or – without a selection – nothing (actions ask for a selection).</summary>
    List<ScanResult> Chosen() => rows.Where(v => v.Selected).Select(v => v.R).ToList();

    /// <summary>Selected rows, otherwise every row shown.</summary>
    List<ScanResult> ChosenOrShown() { var c = Chosen(); return c.Count > 0 ? c : rows.Select(v => v.R).ToList(); }

    void CopyMenu(Control anchor)
    {
        var m = new MenuBuilder();
        string what = Chosen().Count > 0 ? "selected" : "shown";
        m.Item($"IPs ({what})", () => Copy(ChosenOrShown().Select(r => r.Ip).Distinct()));
        m.Item($"IP:port ({what})", () => Copy(ChosenOrShown().Select(r => r.Endpoint)));
        m.Item($"Table as CSV ({what})", () => core.CopyText(IpScanner.ToCsv(ChosenOrShown()), "Copied"));
        m.ShowBelow(anchor, alignRight: true);
    }

    void Copy(IEnumerable<string> lines)
    {
        var l = lines.ToList();
        if (l.Count == 0) { core.Toast("Nothing to copy."); return; }
        core.CopyText(string.Join("\n", l), $"Copied {l.Count} line(s)");
    }

    void ExportMenu(Control anchor)
    {
        var m = new MenuBuilder();
        m.Item("CSV – the whole table", () => _ = Export(true));
        m.Item("TXT – one IP:port per line", () => _ = Export(false));
        m.ShowBelow(anchor, alignRight: true);
    }

    async Task Export(bool csv)
    {
        var list = ChosenOrShown();
        if (list.Count == 0) { core.Toast("Nothing to export."); return; }
        var name = $"tunnelix-scan-{DateTime.Now:yyyyMMdd-HHmm}." + (csv ? "csv" : "txt");
        var path = await core.SaveFile("Export scan results", name, csv ? "CSV" : "Text", csv ? "*.csv" : "*.txt");
        if (path == null) return;
        try { await File.WriteAllTextAsync(path, csv ? IpScanner.ToCsv(list) : IpScanner.ToTxt(list)); core.Toast($"Saved {list.Count} result(s) to {Path.GetFileName(path)}"); }
        catch (Exception e) { core.Toast("Could not save: " + e.Message); }
    }

    void CreateServers(IReadOnlyList<ScanResult> list)
    {
        if (list.Count > 0 && list.All(r => r.Probe == "WireGuard")) { CreateWgServers(list); return; }
        if (template == null) { core.Toast("Choose a V2Ray config first (Options → Use the selected server, or open the scanner from a server's menu)."); return; }
        if (list.Count == 0) { core.Toast("Select results first (click the rows)."); return; }
        var tpl = core.V2.Find(template.Id) ?? template;
        var fresh = list.Select(r =>
        {
            var c = IpScanner.Retarget(tpl, r.Ip, r.Port, asNew: true);
            if (r.DelayMs > 0) { c.DelayMs = r.DelayMs; c.TestedAt = DateTime.Now; }
            if (r.Kbps > 0) c.DlKbps = r.Kbps;
            return c;
        }).ToList();
        List<V2Server> add;
        lock (core.V2.Servers)
        {
            add = V2Link.Dedup(fresh, core.V2.Servers);
            core.V2.Servers.AddRange(add);       // at the end – the order of the list never changes
        }
        core.V2.Save();
        core.V2.GeoLookup(add);
        core.V2.Notify();
        int dup = fresh.Count - add.Count;
        core.Toast(add.Count == 0 ? "These servers are already in the list." : $"Added {add.Count} server(s) at the end of the V2Ray list" + (dup > 0 ? $" ({dup} already there)" : ""));
        core.Log.I($"Scanner: created {add.Count} server(s) from {tpl.Name}");
    }

    /// <summary>v2.3: copies of the WireGuard server with the found endpoints ("Name @ IP:port"), at the end of the list.</summary>
    void CreateWgServers(IReadOnlyList<ScanResult> list)
    {
        var src = wgServer == null ? null : core.Settings.Servers.FirstOrDefault(x => x.Id == wgServer.Id);
        var c0 = src?.Wg();
        if (src == null || c0 == null) { core.Toast("Choose a WireGuard config first."); return; }
        var baseName = System.Text.RegularExpressions.Regex.Replace(src.Name, @"\s+@\s+\S+$", "");
        var fresh = list.Select(r =>
        {
            var c = c0.Clone();
            c.Endpoint = r.Endpoint;
            c.Name = $"{baseName} @ {r.Endpoint}";
            return c;
        }).ToList();
        int added = core.AddWgConfigs(fresh, null, "scanner", quiet: true);
        foreach (var r in list)
        {
            var e = core.Settings.Servers.LastOrDefault(x => x.Protocol == TunnelProtocol.WireGuard && x.Host == r.Ip && x.Port == r.Port);
            if (e == null) continue;
            e.PingMs = r.TlsMs;
            if (r.Kbps > 0) e.DlKbps = r.Kbps;
        }
        core.SaveServers();
        int dup = fresh.Count - added;
        core.Toast(added == 0 ? "These servers are already in the list." : $"Added {added} server(s) at the end of the WireGuard list" + (dup > 0 ? $" ({dup} already there)" : ""));
    }

    async Task ReplaceAddress(ScanResult r)
    {
        if (r.Probe == "WireGuard")
        {
            var src = wgServer == null ? null : core.Settings.Servers.FirstOrDefault(x => x.Id == wgServer.Id);
            var wc = src?.Wg();
            if (src == null || wc == null) { core.Toast("Choose a WireGuard config first."); return; }
            if (!await Dialogs.Confirm(core.Window, "Use as address", $"Change the endpoint of “{src.Name}” from {wc.Endpoint} to {r.Endpoint}?", "Change")) return;
            wc.Endpoint = r.Endpoint;
            if (wc.Name == src.Name && System.Text.RegularExpressions.Regex.IsMatch(src.Name, @"^(WARP\+? |WireGuard )")) wc.Name = WgConfig.DefaultName(wc).Replace("WARP ", src.Name.StartsWith("WARP+") ? "WARP+ " : "WARP ");
            var e = AppCore.WgEntry(wc, src);
            e.PingMs = r.TlsMs; e.DlKbps = r.Kbps > 0 ? r.Kbps : -1; e.CountryCode = "";
            core.SaveServers();
            _ = Task.Run(() => GeoIp.Lookup(core.Settings, e));
            bool wgLive = core.Tunnel.State != VpnState.Disconnected && core.Tunnel.Server?.Id == src.Id;
            core.Toast($"{e.Name} now uses {r.Endpoint}" + (wgLive ? " – reconnect to use it" : ""));
            UpdateTemplateRow();
            return;
        }
        if (template == null) { core.Toast("Choose a V2Ray config first."); return; }
        var stored = core.V2.Find(template.Id);
        if (stored == null) { core.Toast("The config is no longer in the list."); UpdateTemplateRow(); return; }
        var c = IpScanner.Retarget(stored, r.Ip, r.Port, asNew: false);
        var keep = c.Security == "tls" ? c.Sni : c.HostHeader;
        if (!await Dialogs.Confirm(core.Window, "Use as address",
                $"Change the address of “{stored.Name}” from {stored.Address} to {c.Address}?" + (keep.Length > 0 ? $"\n\nSNI / Host stay “{keep}”." : ""), "Change"))
            return;
        stored.Host = c.Host; stored.Port = c.Port; stored.Sni = c.Sni; stored.HostHeader = c.HostHeader; stored.Link = c.Link;
        stored.PingMs = -1; stored.DlKbps = r.Kbps > 0 ? r.Kbps : -1;
        stored.DelayMs = r.DelayMs > 0 ? r.DelayMs : -1; stored.TestedAt = r.DelayMs > 0 ? DateTime.Now : null;
        core.V2.Save();
        core.V2.GeoLookup(new[] { stored });
        core.V2.Notify();
        template = stored;
        UpdateTemplateRow();
        bool live = core.Tunnel.State != VpnState.Disconnected && core.Tunnel.V2?.Id == stored.Id;
        core.Toast($"{stored.Name} now uses {c.Address}" + (live ? " – reconnect to use it" : ""));
    }
}

/// <summary>One row of the results table (recycled by the virtualizing list).</summary>
sealed class ScanRowView : Border
{
    protected override Type StyleKeyOverride => typeof(Border);
    readonly TextBlock[] cells = new TextBlock[7];
    readonly Border shade;
    ScanRowVm? vm;

    public ScanRowView()
    {
        Height = 34;
        Margin = new Thickness(0, 0, 0, 2);
        CornerRadius = new CornerRadius(8);
        Background = Brushes.Transparent;
        Cursor = new Cursor(StandardCursorType.Hand);
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("2.4*,0.9*,*,1.1*,0.8*,1.1*,1.3*"), Margin = new Thickness(12, 0, 12, 0) };
        for (int i = 0; i < cells.Length; i++)
        {
            cells[i] = new TextBlock { FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
            if (i == 0) cells[i].FontFamily = new FontFamily("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace");
            Grid.SetColumn(cells[i], i);
            grid.Children.Add(cells[i]);
        }
        shade = new Border { CornerRadius = new CornerRadius(8), Opacity = 0, IsHitTestVisible = false }.Res(Border.BackgroundProperty, "B.Accent");
        Child = new Panel { Children = { shade, grid } };
        PointerEntered += (_, _) => { if (vm is not { Selected: true }) shade.Opacity = 0.06; };
        PointerExited += (_, _) => Shade();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (vm != null) vm.PropertyChanged -= OnVm;
        vm = DataContext as ScanRowVm;
        if (vm == null) return;
        vm.PropertyChanged += OnVm;
        var r = vm.R;
        Set(0, r.Ip, "B.Text");
        Set(1, r.Port.ToString(), "B.Dim");
        if (r.Probe == "WireGuard") Set(2, "", "B.Faint");
        else SetMs(2, r.TcpMs);
        if (r.Probe == "TCP") Set(3, "–", "B.Faint");
        else SetMs(3, r.TlsMs, r.TlsMs == -2 ? r.Note : r.Probe + (r.Note.Length > 0 ? " · " + r.Note : ""));
        Set(4, r.Loss + "%", r.Loss == 0 ? "B.Dim" : r.Loss >= 50 ? "B.Red" : "B.Orange");
        SetMs(5, r.DelayMs, r.Probe == "WireGuard" && r.DelayMs == -2 ? "Handshake OK, but no data came back through the tunnel" : null);
        if (r.Kbps > 0) Set(6, SpeedTest.Format(r.Kbps), "B.Green");
        else Set(6, r.Kbps == -2 ? "✗" : "–", r.Kbps == -2 ? "B.Red" : "B.Faint");
        Shade();
    }

    void OnVm(object? s, PropertyChangedEventArgs e) => Shade();

    void Shade() => shade.Opacity = vm is { Selected: true } ? 0.16 : 0;

    void Set(int i, string text, string brush, string? tip = null)
    {
        cells[i].Text = text;
        cells[i].Res(TextBlock.ForegroundProperty, brush);
        ToolTip.SetTip(cells[i], tip);
    }

    void SetMs(int i, int v, string? tip = null)
    {
        if (v >= 0) Set(i, $"{v} ms", v < 300 ? "B.Green" : v < 1000 ? "B.Text" : "B.Orange", tip);
        else if (v == -2) Set(i, "✗", "B.Red", tip);
        else Set(i, "–", "B.Faint", tip);
    }
}
