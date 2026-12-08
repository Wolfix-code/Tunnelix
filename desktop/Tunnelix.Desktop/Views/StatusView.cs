using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Views;

/// <summary>"Current status" card: state dot with halo, big state text, sub line and key/value rows (WinForms StatusView).</summary>
public sealed class StatusCard : Control
{
    public VpnState State = VpnState.Disconnected;
    public string StateText = "Disconnected", Sub = "";
    public List<(string key, string value, string? tint)> Rows = new();

    public StatusCard() { ActualThemeVariantChanged += (_, _) => InvalidateVisual(); }

    public void Apply(bool relayout) { if (relayout) InvalidateMeasure(); InvalidateVisual(); }

    protected override Size MeasureOverride(Size avail) => new(double.IsInfinity(avail.Width) ? 600 : avail.Width, 150 + Rows.Count * 44 + 16);

    static Color Tinted(Palette P, string? t) => t switch { "Green" => P.Green, "Red" => P.Red, "Accent" => P.Accent, "Orange" => P.Orange, "Dim" => P.Dim, _ => P.Text };

    FormattedText Txt(string s, double size, Color c, FontWeight w = FontWeight.Normal)
    {
        var ff = this.TryFindResource("Font.Ui", out var f) && f is FontFamily fam ? fam : FontFamily.Default;
        return new FormattedText(s, System.Globalization.CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(ff, FontStyle.Normal, w), size, new SolidColorBrush(c))
        { Trimming = TextTrimming.CharacterEllipsis, MaxLineCount = 1 };
    }

    public override void Render(DrawingContext g)
    {
        var P = Palette.Of(this);
        var r = new Rect(Bounds.Size).Deflate(0.5);
        var border = State == VpnState.Connected ? Color.FromArgb((byte)(P.Dark ? 110 : 140), P.Green.R, P.Green.G, P.Green.B) : P.Border;
        g.DrawRectangle(new SolidColorBrush(P.Card), new Pen(new SolidColorBrush(border), 1), r, 20, 20);
        var glow = State == VpnState.Connected ? P.Green : State == VpnState.Disconnected ? (Color?)null : P.Orange;
        if (glow is Color gc)
        {
            var rg = new RadialGradientBrush
            {
                Center = new RelativePoint(0.08, 0.1, RelativeUnit.Relative), GradientOrigin = new RelativePoint(0.08, 0.1, RelativeUnit.Relative),
                RadiusX = new RelativeScalar(0.5, RelativeUnit.Relative), RadiusY = new RelativeScalar(0.9, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Color.FromArgb(40, gc.R, gc.G, gc.B), 0), new GradientStop(Color.FromArgb(0, gc.R, gc.G, gc.B), 1) },
            };
            using (g.PushClip(new RoundedRect(r, 20))) g.DrawRectangle(rg, null, r);
        }
        var dotC = State switch { VpnState.Connected => P.Green, VpnState.Disconnected => P.Faint, _ => P.Orange };
        var stateC = State switch { VpnState.Connected => P.Green, VpnState.Disconnected => P.Text, _ => P.Orange };
        double x = 30, w = Bounds.Width - 60;
        var dot = new Rect(x, 40, 26, 26);
        g.DrawEllipse(new SolidColorBrush(Color.FromArgb(50, dotC.R, dotC.G, dotC.B)), null, dot.Center, 20, 20);
        g.DrawEllipse(new SolidColorBrush(dotC), null, dot.Center, 13, 13);
        double tx = dot.Right + 22;
        var cap = Txt("CURRENT STATUS", 11.333, P.Faint, FontWeight.SemiBold); cap.MaxTextWidth = Math.Max(10, w - tx);
        g.DrawText(cap, new Point(tx, 22));
        var big = Txt(StateText, 40, stateC, FontWeight.Bold); big.MaxTextWidth = Math.Max(10, Bounds.Width - 30 - tx);
        g.DrawText(big, new Point(tx - 3, 36));
        var sub = Txt(Sub, 14, P.Dim); sub.MaxTextWidth = Math.Max(10, w);
        g.DrawText(sub, new Point(x, 106));
        double y = 146, keyW = Math.Min(200, w / 3);
        var line = new Pen(new SolidColorBrush(P.Border), 1);
        foreach (var (key, value, tint) in Rows)
        {
            g.DrawLine(line, new Point(x, y + 0.5), new Point(x + w, y + 0.5));
            var k = Txt(key, 14, P.Dim); k.MaxTextWidth = Math.Max(10, keyW - 8);
            g.DrawText(k, new Point(x, y + (44 - k.Height) / 2));
            var v = Txt(value, 14.667, Tinted(P, tint), FontWeight.SemiBold); v.MaxTextWidth = Math.Max(10, w - keyW);
            g.DrawText(v, new Point(x + keyW, y + (44 - v.Height) / 2));
            y += 44;
        }
    }
}

/// <summary>Status &amp; log page: Status / Log / Requests (WinForms <c>BuildStatus</c> + <c>BuildRequests</c>).</summary>
public sealed class StatusView : UserControl
{
    AppCore core = null!;
    readonly Segmented seg = new()
    {
        Items = new[] { new SegmentItem("Status", G.Info), new SegmentItem("Log", G.Document), new SegmentItem("Requests", G.Network) },
        Height = 44, Width = 480, HorizontalAlignment = HorizontalAlignment.Left,
    };
    readonly StatusCard card = new();
    readonly ConsoleBox console = new(), reqBox = new();
    Control statusPane = null!, logPane = null!, reqPane = null!;
    int tab;
    PageScroller scroller = null!;
    bool logStale = true;
    readonly List<string> pending = new();
    // requests
    int reqFilter, reqVersion = -1, reqGeneration = -1, reqShown;
    string reqSearch = "";
    FlatButton reqFilterBtn = null!;
    TextBlock reqInfo = null!;
    Controls.ToggleSwitch reqAuto = null!, logAuto = null!;

    public void Bind(AppCore c)
    {
        core = c;
        var segRow = new Panel { Height = 60 };
        segRow.Children.Add(seg);
        segRow.SizeChanged += (_, e) => seg.Width = Math.Min(480, Math.Max(280, e.NewSize.Width));
        seg.PropertyChanged += (_, e) => { if (e.Property == Segmented.SelectedIndexProperty) ShowTab(seg.SelectedIndex); };
        statusPane = BuildStatus(); logPane = BuildLog(); reqPane = BuildRequests();
        var host = new Panel();
        host.Children.Add(statusPane); host.Children.Add(logPane); host.Children.Add(reqPane);
        var dock = new DockPanel();
        var header = UiKit.PageHeader("Status & log", "Live connection details and the complete connection log");
        DockPanel.SetDock(header, Dock.Top); DockPanel.SetDock(segRow, Dock.Top);
        dock.Children.Add(header); dock.Children.Add(segRow); dock.Children.Add(host);
        scroller = new PageScroller(dock, 420, 0);
        Content = scroller.Host;
        c.Ticked += OnTick;
        c.Log.LineAdded += l => { lock (pending) pending.Add(l); };
        c.Log.Cleared += () => Avalonia.Threading.Dispatcher.UIThread.Post(() => { lock (pending) pending.Clear(); console.SetAll(Array.Empty<string>()); });
        ShowTab(0);
    }

    bool OnScreen => IsVisible && core.Window is { IsVisible: true, WindowState: not WindowState.Minimized } w && w.CurrentPage == 3;

    void OnTick()
    {
        if (!OnScreen) { if (tab == 1) { lock (pending) { if (pending.Count > 0) { pending.Clear(); logStale = true; } } } return; }
        if (tab == 0) UpdateStatus();
        else if (tab == 1) FlushLog();
        else RefreshRequests();
    }

    void ShowTab(int i)
    {
        tab = i;
        if (seg.SelectedIndex != i) seg.SelectedIndex = i;
        statusPane.IsVisible = i == 0;
        logPane.IsVisible = i == 1;
        reqPane.IsVisible = i == 2;
        // Status: natural height (the page scrolls on small windows) · Log / Requests: fill the window, the console scrolls
        scroller.MinPageHeight = i == 0 ? 0 : 380;
        if (i == 0) scroller.Offset = new Vector(scroller.Offset.X, Math.Min(scroller.Offset.Y, 0));
        if (i == 0) UpdateStatus();
        if (i == 1) { if (logStale) { logStale = false; lock (pending) pending.Clear(); console.SetAll(core.Log.All()); } else FlushLog(); }
        if (i == 2) { reqVersion = -1; RefreshRequests(); }
    }

    /// <summary>Shown by the sidebar status pill: jump to the Status tab.</summary>
    public void ShowStatusTab() => ShowTab(0);

    // ------------------------------------------------------------------ status

    Control BuildStatus()
    {
        var sp = new StackPanel { Spacing = 14, MaxWidth = 900, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 12, 16) };
        var copy = UiKit.Button("Copy status", G.Copy, ButtonKind.Secondary, () => { UpdateStatus(); core.CopyText(StatusReport(), "Status copied to the clipboard."); });
        var save = UiKit.Button("Save log to file…", G.Save, ButtonKind.Primary, SaveLog);
        sp.Children.Add(card);
        sp.Children.Add(UiKit.Bar(copy, save));
        card.HorizontalAlignment = HorizontalAlignment.Stretch;
        sp.SizeChanged += (_, e) => card.Width = e.NewSize.Width;
        return sp;
    }

    void UpdateStatus()
    {
        var t = core.Tunnel;
        var st = t.State;
        var i = t.Info;
        var S = core.Settings;
        card.State = st;
        card.StateText = MainViewModel.StateTextFor(st);
        bool v2Tab = S.HomeTab == 3;
        var srv = st != VpnState.Disconnected ? t.Server
                : v2Tab ? (core.V2.Selected() is { } sv ? TunnelManager.Display(sv) : null) : S.SelectedServer(core.CurProto);
        var live = srv == null ? null : S.Servers.FirstOrDefault(x => x.Id == srv.Id) ?? srv;
        card.Sub = live == null ? "No server selected" : $"{live.Name}  ·  {live.Address}" + (st == VpnState.Connected ? $"  ·  {Fmt.Duration(DateTime.Now - t.ConnectedSince)}" : "");
        var rows = new List<(string, string, string?)>();
        string vpnKind = OperatingSystem.IsWindows() ? "Wintun adapter" : "TUN device";
        rows.Add(("Mode", t.ProxyEndpoint != null ? "Local proxy (no VPN adapter)" : st != VpnState.Disconnected && t.Mode == ConnectionMode.Proxy ? "Local proxy"
            : S.Mode == ConnectionMode.Proxy && st == VpnState.Disconnected ? "Local proxy (next connection)"
            : t.IsV2 || st == VpnState.Disconnected && v2Tab ? $"VPN (Xray TUN / {vpnKind})" : $"VPN ({vpnKind})", null));
        if (st != VpnState.Disconnected && t.V2 is { } v2s)
        {
            rows.Add(("Protocol", $"{v2s.ProtocolLabel}  ·  {v2s.TransportLabel}", "Accent"));
            rows.Add(("Core", $"Xray-core {XrayCore.Version}" + (S.V2Fragment ? "  ·  TLS fragment" : "") + (S.V2Mux ? "  ·  mux" : ""), null));
            if (v2s.DelayMs > 0) rows.Add(("Real delay", $"{v2s.DelayMs} ms", null));
            if (v2s.PinSha256.Length > 0) rows.Add(("Certificate", "self-signed – pinned " + v2s.PinSha256[..Math.Min(16, v2s.PinSha256.Length)] + "…", null));
        }
        if (t.ProxyEndpoint != null)
        {
            rows.Add(("Proxy", $"SOCKS5 + HTTP  {t.ProxyEndpoint}" + (t.IsV2 ? "" : $"  ·  {t.ProxyClients} active"), "Accent"));
            if (S.ProxyBackup != null) rows.Add((OperatingSystem.IsWindows() ? "Windows proxy" : "System proxy", $"set to 127.0.0.1:{S.LocalProxyPort} (restored on disconnect)", null));
        }
        if (st == VpnState.Connected && i != null)
        {
            rows.Add(("Server IP", (i.ServerAddress?.ToString() ?? "-") + (i.ViaProxy ? "  (via proxy)" : ""), null));
            rows.Add(("Local IPv4", i.LocalIPv4?.ToString() ?? "-", null));
            if (i.LocalIPv6 != null) rows.Add(("Local IPv6", i.LocalIPv6.ToString(), null));
            rows.Add(("DNS", i.DnsServers.Count > 0 ? string.Join(", ", i.DnsServers) : "-", null));
            rows.Add(("MTU", i.Mtu.ToString(), null));
            if (!t.IsV2 && live != null) rows.Add(("Protocol", live.ProtocolLabel + (live.Protocol == TunnelProtocol.OpenVpn ? (live.OvpnTcp ? " over TCP" : " over UDP") : ""), "Accent"));
            if (i.TlsProtocol.Length > 0) rows.Add((live?.Protocol == TunnelProtocol.L2tp ? "IPsec" : "TLS", i.TlsProtocol, null));
            if (i.CipherSuite.Length > 0) rows.Add(("Cipher", i.CipherSuite, null));
            if (live?.Protocol != TunnelProtocol.L2tp) rows.Add(("SNI", i.Sni ?? "(none)", null));
            rows.Add(("Authentication", i.Auth, null));
            rows.Add(("Download", $"{Fmt.Rate(core.RxRate)}   ·   session {Fmt.Bytes(t.RxTotal)}", "Green"));
            rows.Add(("Upload", $"{Fmt.Rate(core.TxRate)}   ·   session {Fmt.Bytes(t.TxTotal)}", "Accent"));
            rows.Add(("Lifetime total", core.LifetimeText(), null));
        }
        else
        {
            if (live != null)
            {
                var when = live.StatusAt is DateTime at ? $"  ·  {Fmt.Ago(at)}" : "";
                rows.Add(("Last attempt", live.LastStatus switch
                {
                    LastStatus.Ok => "✓ worked" + when, LastStatus.Failed => "✗ failed" + when, _ => "not tried yet",
                }, live.LastStatus == LastStatus.Ok ? "Green" : live.LastStatus == LastStatus.Failed ? "Red" : "Dim"));
                if (live.StatusNote.Length > 0) rows.Add(("Details", live.StatusNote, null));
            }
            if (!string.IsNullOrEmpty(t.LastError)) rows.Add(("Last error", t.LastError!, "Red"));
            rows.Add(("Session data", $"↓ {Fmt.Bytes(t.RxTotal)}    ↑ {Fmt.Bytes(t.TxTotal)}", null));
            rows.Add(("Lifetime total", core.LifetimeText(), null));
            foreach (var pr in new[] { TunnelProtocol.Sstp, TunnelProtocol.L2tp, TunnelProtocol.OpenVpn })
            {
                var l = S.Servers.Where(s => s.Protocol == pr).ToList();
                rows.Add(($"{AppCore.ProtoName(pr)} servers", $"{l.Count} saved  ·  {l.Count(s => s.LastStatus == LastStatus.Ok)} ✓  ·  {l.Count(s => s.LastStatus == LastStatus.Failed)} ✗", null));
            }
            var vl = core.V2.Servers.ToArray();
            rows.Add(("V2Ray servers", $"{vl.Length} saved  ·  {vl.Count(x => x.DelayMs > 0)} ✓  ·  {vl.Count(x => x.DelayMs == -2)} ✗  ·  {core.V2.Subs.Count} subscription(s)", null));
        }
        bool relayout = rows.Count != card.Rows.Count;
        card.Rows = rows;
        card.Apply(relayout);
    }

    string StatusReport()
    {
        var sb = new System.Text.StringBuilder();
        var t = core.Tunnel;
        sb.AppendLine($"State          : {MainViewModel.StateTextFor(t.State)}");
        if (t.Server != null && t.State != VpnState.Disconnected) sb.AppendLine($"Server         : {t.Server.Name} ({t.Server.Address})");
        foreach (var (k, v, _) in card.Rows) sb.AppendLine($"{k,-15}: {v}");
        sb.AppendLine($"App            : Tunnelix {core.Vm.VersionText.TrimStart('v', 'V')}  ·  {Environment.OSVersion}  ·  {System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}");
        return sb.ToString().TrimEnd();
    }

    async void SaveLog()
    {
        var path = await core.SaveFile("Save connection log", $"tunnelix-log-{DateTime.Now:yyyyMMdd-HHmmss}.txt", "Text files", "*.txt");
        if (path == null) return;
        try
        {
            UpdateStatus();
            File.WriteAllText(path, "==== Tunnelix log ====" + Environment.NewLine + StatusReport() + Environment.NewLine + Environment.NewLine + core.Log.All() + Environment.NewLine);
            core.Log.I("Log saved to " + path);
        }
        catch (Exception e) { core.Toast("Could not save: " + e.Message); }
    }

    // ------------------------------------------------------------------ log

    static Border ConsoleCard(ConsoleBox box)
    {
        var b = new Border { CornerRadius = new CornerRadius(16), BorderThickness = new Thickness(1), Padding = new Thickness(16, 12, 4, 6), Child = new ConsoleView(box) }
            .Res(Border.BackgroundProperty, "B.Console").Res(Border.BorderBrushProperty, "B.ConsoleBorder");
        return b;
    }

    Control BuildLog()
    {
        logAuto = new Controls.ToggleSwitch { IsChecked = true };
        logAuto.Toggled += on => console.AutoScroll = on;
        var bar = UiKit.Bar(
            UiKit.Button("Save…", G.Save, ButtonKind.Primary, SaveLog),
            UiKit.Button("Copy", G.Copy, ButtonKind.Secondary, () => { var all = core.Log.All(); if (all.Length > 0) core.CopyText(all, "Log copied."); }),
            UiKit.Button("Clear", G.Clear, ButtonKind.Secondary, () => core.Log.Clear()),
            UiKit.Labeled("Auto-scroll", logAuto).Right());
        bar.Margin = new Thickness(0, 0, 0, 12);
        DockPanel.SetDock(bar, Dock.Top);
        var dock = new DockPanel();
        dock.Children.Add(bar);
        dock.Children.Add(ConsoleCard(console));
        return dock;
    }

    void FlushLog()
    {
        List<string> lines;
        lock (pending) { if (pending.Count == 0) return; lines = pending.ToList(); pending.Clear(); }
        if (console.Count > 10000) console.SetAll(core.Log.All());
        else console.Append(lines);
    }

    // ------------------------------------------------------------------ requests

    Control BuildRequests()
    {
        var search = UiKit.Input("", "Search address…").Min(150, 260);
        search.TextChanged += (_, _) => { reqSearch = search.T().Trim(); reqVersion = -1; RefreshRequests(); };
        reqFilterBtn = UiKit.Button("All", G.Filter, ButtonKind.Secondary);
        reqFilterBtn.Width = 118;
        reqFilterBtn.Click += (_, _) =>
        {
            var m = new MenuBuilder(checks: true);
            string[] names = { "All", "Proxied", "Direct", "Blocked" };
            for (int k = 0; k < 4; k++) { int kk = k; m.Item(names[k], () => { reqFilter = kk; reqFilterBtn.Text = names[kk]; reqVersion = -1; RefreshRequests(); }, check: reqFilter == k); }
            m.ShowBelow(reqFilterBtn);
        };
        var pause = new Controls.ToggleSwitch { IsChecked = RequestLog.Paused };
        pause.Toggled += on => { RequestLog.Paused = on; reqVersion = -1; RefreshRequests(); };
        reqAuto = new Controls.ToggleSwitch { IsChecked = true };
        reqAuto.Toggled += on => reqBox.AutoScroll = on;
        reqInfo = new TextBlock { FontSize = 11.333, VerticalAlignment = VerticalAlignment.Center, Height = 40, Padding = new Thickness(0, 12, 0, 0) }.Res(TextBlock.ForegroundProperty, "B.Faint");
        var bar = UiKit.Bar(search, reqFilterBtn,
            UiKit.Button("Save…", G.Save, ButtonKind.Primary, SaveRequests),
            UiKit.Button("Copy", G.Copy, ButtonKind.Secondary, () => { var t = RequestsText(); if (t.Length > 0) core.CopyText(t, "Requests copied."); }),
            UiKit.Button("Clear", G.Clear, ButtonKind.Secondary, () => { RequestLog.Clear(); RefreshRequests(); }),
            reqInfo,
            UiKit.Labeled("Auto-scroll", reqAuto).Right(), UiKit.Labeled("Pause", pause).Right());
        bar.Margin = new Thickness(0, 0, 0, 12);
        DockPanel.SetDock(bar, Dock.Top);
        reqBox.LineColor = ReqColor;
        var dock = new DockPanel();
        dock.Children.Add(bar);
        dock.Children.Add(ConsoleCard(reqBox));
        return dock;
    }

    Color? ReqColor(string line)
    {
        var P = Palette.Of(this);
        if (line.Length < 18) return null;
        var tag = line.Substring(10, 7);
        return tag.StartsWith("DIRECT") ? P.Accent : tag.StartsWith("BLOCKED") ? P.Red : tag.StartsWith("PROXY") ? P.Green : null;
    }

    bool ReqMatch(RequestEntry r) => (reqFilter == 0 || (int)r.Action == reqFilter - 1) &&
        (reqSearch.Length == 0 || r.Dest.Contains(reqSearch, StringComparison.OrdinalIgnoreCase));

    static string ReqTag(RequestAction a) => a switch { RequestAction.Direct => "DIRECT ", RequestAction.Blocked => "BLOCKED", _ => "PROXY  " };

    /// <summary>One line, e.g. "12:04:31  PROXY    tcp  www.google.com:443".</summary>
    static string ReqLine(RequestEntry e) => $"{e.Time:HH:mm:ss}  {ReqTag(e.Action)}  {e.Proto.ToLowerInvariant(),-4} {e.Dest}" + (e.Inbound.Length > 0 ? $"   ({e.Inbound})" : "");

    void RefreshRequests()
    {
        if (reqVersion == RequestLog.Version && reqGeneration == RequestLog.Generation) return;
        var (all, version, gen) = RequestLog.SnapshotV();
        var list = all.Where(ReqMatch).ToList();
        bool append = reqGeneration == gen && reqVersion >= 0 && reqShown <= list.Count && reqFilter == 0 && reqSearch.Length == 0 && list.Count - reqShown < 2000 && all.Count < 5000;
        if (append) reqBox.Append(list.Skip(reqShown).Select(ReqLine), 5000);
        else reqBox.SetAll(list.TakeLast(5000).Select(ReqLine));
        reqShown = list.Count;
        reqVersion = version; reqGeneration = gen;
        int px = all.Count(r => r.Action == RequestAction.Proxied), dr = all.Count(r => r.Action == RequestAction.Direct), bl = all.Count(r => r.Action == RequestAction.Blocked);
        reqInfo.Text = all.Count == 0 ? (RequestLog.Paused ? "Paused" : "Requests appear here while connected")
            : $"{all.Count} requests  ·  {px} proxied  ·  {dr} direct  ·  {bl} blocked" + (RequestLog.Paused ? "  ·  paused" : "");
    }

    string RequestsText() => string.Join(Environment.NewLine, RequestLog.Snapshot().Where(ReqMatch).Select(ReqLine));

    async void SaveRequests()
    {
        var path = await core.SaveFile("Save requests", $"tunnelix-requests-{DateTime.Now:yyyyMMdd-HHmmss}.txt", "Text files", "*.txt");
        if (path == null) return;
        try { File.WriteAllText(path, RequestsText() + Environment.NewLine); core.Log.I("Requests saved to " + path); }
        catch (Exception e) { core.Toast("Could not save: " + e.Message); }
    }
}
