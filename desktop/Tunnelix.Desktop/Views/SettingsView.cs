using System.Net;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Tunnelix.Desktop.Engine;
using Avalonia.Threading;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;
using A = Tunnelix.Desktop.Anim.Anim;
using TSwitch = Tunnelix.Desktop.Controls.ToggleSwitch;

namespace Tunnelix.Desktop.Views;

/// <summary>
/// Settings (WinForms <c>BuildSettings</c> + <c>BuildV2Settings</c>): one column of cards, max 860 px wide. Toggles and
/// choices save at once; text fields save 600 ms after the last key stroke, invalid values get a red frame and are
/// not stored.
/// </summary>
public sealed class SettingsView : UserControl
{
    static readonly bool Win = OperatingSystem.IsWindows();
    AppCore core = null!;
    AppSettings S => core.Settings;
    bool building;
    readonly Avalonia.Threading.DispatcherTimer saveTimer = new() { Interval = TimeSpan.FromMilliseconds(600) };
    readonly StackPanel stack = new() { Spacing = 14, MaxWidth = 860, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 12, 16) };

    Segmented segTheme = null!, segMode = null!;
    TextBox iLocalPort = null!, iLanUser = null!, iLanPass = null!, iSni = null!, iCoverSni = null!, iBypass = null!, iProxyHost = null!, iProxyPort = null!,
        iProxyUser = null!, iProxyPass = null!, iMru = null!, iMtu = null!, iDns = null!, iFragLen = null!, iFragDelay = null!, iMuxConc = null!, iV2Dns = null!,
        iTestUrl = null!, iTestPar = null!;
    TSwitch tLanAuth = null!;
    TSwitch tLan = null!, tSysProxy = null!, tSni = null!, tHideSni = null!, tVerify = null!, tBypass = null!, tIran = null!, tProxy = null!, tFetchProxy = null!,
        tV4 = null!, tV6 = null!, tDns = null!, tDnsLeak = null!, tTaskbar = null!, tReconnect = null!, tKill = null!, tAnim = null!, tTray = null!,
        tFrag = null!, tMux = null!, tForceFp = null!, tAutoSel = null!, tFailover = null!;
    ChoiceBox cSsl = null!, cAuth = null!, cFp = null!;
    // v2.3: encrypted DNS for server names
    ChoiceBox cDoh = null!;
    TextBox iDohServers = null!;
    TSwitch tDohSstp = null!, tDohL2tp = null!, tDohOvpn = null!, tDohV2 = null!, tDohWg = null!;

    public void Bind(AppCore c)
    {
        core = c;
        building = true;
        saveTimer.Tick += (_, _) => { saveTimer.Stop(); SaveFromUi(); };
        foreach (var card in new[] { Appearance(), Mode(), Bypass(), V2Ray(), Tls(), Auth(), Proxy(), Network(), Doh(), App(), AutoUpdate(), Updates() }) stack.Children.Add(card);
        var dock = new DockPanel();
        var header = UiKit.PageHeader("Settings", "Changes are saved automatically and apply to the next connection");
        DockPanel.SetDock(header, Dock.Top);
        dock.Children.Add(header);
        stack.Children.Add(Footer());
        dock.Children.Add(stack);
        Content = new PageScroller(dock, 430, 0).Host;
        building = false;
        c.SettingsChanged += () =>
        {
            if (building) return;
            building = true;
            if (segTheme.SelectedIndex != (int)S.Theme) segTheme.SelectedIndex = (int)S.Theme;
            if (tTaskbar.IsChecked != S.TaskbarStats) tTaskbar.IsChecked = S.TaskbarStats;
            building = false;
        };
        c.SettingsSaveNow += () => { if (saveTimer.IsEnabled) { saveTimer.Stop(); SaveFromUi(); } };
    }

    TSwitch T(bool v)
    {
        var t = new TSwitch { IsChecked = v };
        t.Toggled += _ => Changed();
        return t;
    }

    TextBox I(string text, string ph, bool pw = false)
    {
        var i = UiKit.Input(text, ph, pw);
        i.TextChanged += (_, _) => { if (building) return; saveTimer.Stop(); saveTimer.Start(); };
        return i;
    }

    static Border Card(string title, string glyph, params Control[] rows)
    {
        var all = new List<Control> { new SectionTitle { Text = title, Glyph = glyph } };
        all.AddRange(rows);
        return UiKit.Card(all.ToArray());
    }

    static TextBlock Applies(string text) => UiKit.Hint(text, accent: true);

    void Changed()
    {
        if (building) return;
        saveTimer.Stop();
        SaveFromUi();
    }

    // ------------------------------------------------------------------ cards

    Border Appearance()
    {
        segTheme = new Segmented
        {
            Items = new[] { new SegmentItem("System", G.Monitor), new SegmentItem("Dark", G.Moon), new SegmentItem("Light", G.Sun) },
            SelectedIndex = (int)S.Theme, Height = 44, Margin = new Thickness(0, 4, 0, 2),
        };
        segTheme.PropertyChanged += (_, e) =>
        {
            if (e.Property != Segmented.SelectedIndexProperty || building) return;
            core.Vm.Theme = (ThemeMode)segTheme.SelectedIndex;
        };
        return Card("Appearance", G.Sun, segTheme,
            UiKit.Hint(Win ? "System follows the Windows app mode (Settings → Personalization → Colors)."
                           : "System follows the desktop's light / dark preference (GNOME, KDE and other freedesktop portals)."));
    }

    Border Mode()
    {
        segMode = new Segmented { Items = new[] { new SegmentItem("VPN", G.Shield), new SegmentItem("Proxy", G.Network) }, SelectedIndex = (int)S.Mode, Height = 44, Margin = new Thickness(0, 4, 0, 2) };
        iLocalPort = I(S.LocalProxyPort.ToString(), "10808");
        tLan = T(S.LocalProxyLan);
        tSysProxy = T(S.SetSystemProxy);
        var modeHint = UiKit.Hint("");
        var proxyRows = new Control[]
        {
            new FieldRow("Local proxy port (SOCKS5 + HTTP on the same port)", iLocalPort),
            new SettingRow(Win ? "Use as the Windows proxy while connected" : "Use as the system proxy while connected",
                (Win ? "Browsers and most apps follow it automatically" : OperatingSystem.IsMacOS() ? "macOS network proxy settings – browsers and most apps follow them" : "GNOME / KDE proxy settings – browsers and most apps follow them") + "; restored when you disconnect", tSysProxy) { Divider = false },
            new SettingRow("Share on the local network", "Listen on 0.0.0.0 so phones / other PCs on your network can use it (allow it in the firewall).", tLan),
        };
        tLanAuth = T(S.LocalProxyAuth);
        var lanAuthRow = new SettingRow("Require a login (optional)", "Other devices must enter a user name and password. Turn off to let any device on your network connect without one.", tLanAuth);
        iLanUser = I(S.LocalProxyUser, "tunnelix");
        iLanPass = I(S.LocalProxyPass, "(generated when sharing is turned on)");
        var lanRow = new RowOf(new FieldRow("Proxy user (other devices)", iLanUser), new FieldRow("Proxy password", iLanPass));
        var lanHint = UiKit.Hint("");
        void ModeUi()
        {
            bool px = segMode.SelectedIndex == 1;
            foreach (var r in proxyRows) r.IsEnabled = px;
            lanAuthRow.IsEnabled = lanHint.IsEnabled = px && tLan.IsChecked;
            lanRow.IsEnabled = px && tLan.IsChecked && tLanAuth.IsChecked;
            lanRow.IsVisible = tLanAuth.IsChecked;
            lanHint.Text = tLanAuth.IsChecked
                ? "Other devices must enter this user and password as the SOCKS5 / HTTP proxy login. Only devices on private networks (home Wi-Fi, LAN) are accepted; this PC itself needs no login."
                : "No login: any device on a private network (home Wi-Fi, LAN) can use the proxy. Devices outside private networks are still refused.";
            modeHint.Text = px
                ? $"No VPN adapter is created. Apps that support a proxy use SOCKS5 or HTTP at {(tLan.IsChecked ? "<this PC's IP>" : "127.0.0.1")}:{(int.TryParse(iLocalPort.Text, out var pp) ? pp : S.LocalProxyPort)}."
                : OperatingSystem.IsMacOS() ? "VPN mode is not available on macOS yet – Tunnelix runs as a local proxy."
                : Win ? "All traffic of this PC goes through the tunnel (Wintun adapter, administrator rights)."
                      : "All traffic of this PC goes through the tunnel (TUN device, set up by the Tunnelix system service).";
        }
        if (!Net.VpnSupported) { segMode.SelectedIndex = 1; segMode.IsEnabled = false; }
        segMode.PropertyChanged += (_, e) =>
        {
            if (e.Property != Segmented.SelectedIndexProperty || building) return;
            Changed(); ModeUi();
            if (core.Tunnel.IsActive) core.Toast("Reconnect to switch the mode.");
            core.UpdateHero();
            core.CheckService();
        };
        tLanAuth.Toggled += on =>
        {
            if (on && string.IsNullOrWhiteSpace(iLanPass.Text)) iLanPass.Text = S.EnsureProxyPass();
            ModeUi();
        };
        tLan.Toggled += on =>
        {
            if (on && tLanAuth.IsChecked && string.IsNullOrWhiteSpace(iLanPass.Text)) iLanPass.Text = S.EnsureProxyPass();
            ModeUi();
        };
        iLocalPort.TextChanged += (_, _) => ModeUi();
        ModeUi();
        var list = new List<Control> { Applies("Applies to: SSTP · L2TP · OpenVPN · V2Ray · WireGuard"), segMode, modeHint };
        list.AddRange(proxyRows);
        list.Add(lanAuthRow); list.Add(lanRow); list.Add(lanHint);
        return Card("Connection mode", G.Network, list.ToArray());
    }

    Border Bypass()
    {
        tBypass = T(S.BypassEnabled);
        tIran = T(S.BypassIran);
        iBypass = I(S.BypassList, "192.168.*   10.10.*   1.2.3.0/24   *.ir   example.com").Multiline(5);
        var hint = UiKit.Hint("");
        void BypassUi()
        {
            iBypass.IsEnabled = tIran.IsEnabled = tBypass.IsChecked;
            var r = BypassRules.Parse(iBypass.Text ?? "");
            UiKit.SetError(iBypass, r.Invalid.Count > 0 ? "Not understood" : null);
            hint.Text = r.Invalid.Count > 0 ? "Not understood: " + string.Join("  ", r.Invalid.Take(6))
                : "One rule per line (or separated by commas/spaces). IP: 192.168.*  10.10.*  5.6.7.8  1.2.3.0/24 · Domain: *.ir  example.com (includes sub-domains). " +
                  "IP rules work in VPN and proxy mode. In VPN mode domains are learned from DNS answers (browsers with \"secure DNS\" bypass this – use IP rules or proxy mode). Reconnect to apply.";
            hint.Classes.Set("err", r.Invalid.Count > 0);
        }
        tBypass.Toggled += _ => BypassUi();
        iBypass.TextChanged += (_, _) => BypassUi();
        BypassUi();
        return Card("Direct (bypass) list", G.Globe,
            Applies("Applies to: SSTP · L2TP · OpenVPN · V2Ray · WireGuard"),
            new SettingRow("Bypass the tunnel for these addresses", "Matching sites use your normal internet instead of the VPN", tBypass) { Divider = false },
            new SettingRow("Iran preset", $"All *.ir domains and Iranian IP ranges ({BypassRules.IranCidrs.Count:N0} ranges) go direct", tIran),
            new FieldRow("Rules", iBypass), hint);
    }

    Border V2Ray()
    {
        tFrag = T(S.V2Fragment);
        iFragLen = I(S.V2FragLengths, "100-200");
        iFragDelay = I(S.V2FragDelays, "10-20");
        tMux = T(S.V2Mux);
        iMuxConc = I(S.V2MuxConcurrency.ToString(), "8");
        int fi = Array.IndexOf(AppCore.Fingerprints, S.V2Fingerprint);
        cFp = new ChoiceBox(AppCore.Fingerprints) { SelectedIndex = fi < 0 ? 0 : fi, HorizontalAlignment = HorizontalAlignment.Stretch };
        cFp.SelectionChanged += _ => Changed();
        tForceFp = T(S.V2ForceFingerprint);
        iV2Dns = I(S.V2Dns, "https://1.1.1.1/dns-query, 8.8.8.8");
        tAutoSel = T(S.V2AutoSelect);
        tFailover = T(S.V2Failover);
        iTestUrl = I(S.V2TestUrl, "http://www.gstatic.com/generate_204");
        iTestPar = I(S.V2TestParallel.ToString(), "32");
        void FragUi() { iFragLen.IsEnabled = iFragDelay.IsEnabled = tFrag.IsChecked; iMuxConc.IsEnabled = tMux.IsChecked; }
        tFrag.Toggled += _ => FragUi();
        tMux.Toggled += _ => FragUi();
        FragUi();
        return Card("V2Ray (Xray-core " + XrayCore.Version + ")", G.Bolt,
            UiKit.Hint("Connection mode (VPN / proxy), the local proxy port, kill switch, bypass list + Iran preset, IPv6 and DNS-leak protection above apply to V2Ray too."),
            new SettingRow("Auto-select the fastest server", "The power button first measures the real delay of the best 40 servers in the current list and connects to the fastest one", tAutoSel),
            new SettingRow("Failover", "When the server fails or stops responding, switch to the next fastest server automatically", tFailover),
            new SettingRow("TLS fragment (anti-filtering)", "Splits the TLS ClientHello into small TCP pieces so SNI-based filtering can't read it. Applies to TLS / REALITY servers.", tFrag),
            new RowOf(new FieldRow("Fragment lengths (bytes)", iFragLen), new FieldRow("Fragment delays (ms)", iFragDelay)),
            new SettingRow("Mux (multiplex)", "Many connections inside one – fewer handshakes. Not used with XTLS Vision, XHTTP, Hysteria2 or Shadowsocks.", tMux),
            new FieldRow("Mux concurrency (1–128)", iMuxConc),
            new FieldRow("uTLS fingerprint (used when the link has none)", cFp),
            new SettingRow("Use this fingerprint for every server", "Override the fingerprint given in the links", tForceFp),
            new FieldRow("DNS for V2Ray (DoH https://…, tls://…, or IPs; comma separated)", iV2Dns),
            new RowOf(new FieldRow("Real-delay test URL", iTestUrl), new FieldRow("Parallel tests (4–64)", iTestPar)));
    }

    Border Tls()
    {
        tSni = T(S.SniEnabled);
        iSni = I(S.SniList, "cdn.example.com, www.example.org");
        tSni.Toggled += on => iSni.IsEnabled = on;
        iSni.IsEnabled = S.SniEnabled;
        cSsl = new ChoiceBox(Enum.GetValues<SslVersionOption>().Select(v => v.Label()).ToArray()) { Width = 300, SelectedIndex = (int)S.SslVersion };
        cSsl.SelectionChanged += _ => Changed();
        tVerify = T(S.VerifyCert);
        tHideSni = T(S.HideGateSni);
        iCoverSni = I(S.CoverSni, "www.microsoft.com");
        iCoverSni.IsEnabled = S.HideGateSni;
        tHideSni.Toggled += on => iCoverSni.IsEnabled = on;
        return Card("TLS & SNI", G.Lock,
            Applies("Custom SNI: SSTP, OpenVPN over TCP and V2Ray (plain TLS only – not REALITY).  Hide the VPN Gate name: SSTP.  TLS version / verify certificate: SSTP, OpenVPN, V2Ray.  Not used by L2TP/IPsec or WireGuard (no TLS)."),
            new SettingRow("Custom SNI", "Send another server name in the TLS handshake. Several values separated by commas are tried in order until one connects.", tSni) { Divider = false },
            new FieldRow("SNI value(s)", iSni),
            new SettingRow("Hide the VPN Gate name (SNI)", "Don't send *.opengw.net in the clear – filters detect it. A neutral name is sent instead (custom SNI above takes priority; off when certificates are verified).", tHideSni),
            new FieldRow("Neutral SNI", iCoverSni),
            new SettingRow("SSL / TLS version", null, cSsl),
            new SettingRow("Verify server certificate", "Keep off for VPN Gate servers (self-signed certificates)", tVerify));
    }

    Border Auth()
    {
        cAuth = new ChoiceBox(Enum.GetValues<AuthMethod>().Select(a => a.Label()).ToArray()) { Width = 300, SelectedIndex = (int)S.AuthMethod };
        cAuth.SelectionChanged += _ => Changed();
        return Card("Authentication", G.Key,
            Applies("Applies to: SSTP · L2TP/IPsec.  OpenVPN authenticates with its certificates and username/password; V2Ray with its link; WireGuard with its keys."),
            new SettingRow("Method", "VPN Gate servers: user vpn / password vpn (set per server)", cAuth) { Divider = false });
    }

    Border Proxy()
    {
        tProxy = T(S.ProxyEnabled);
        iProxyHost = I(S.ProxyHost, "proxy.example.com");
        iProxyPort = I(S.ProxyPort.ToString(), "8080");
        iProxyUser = I(S.ProxyUser, "(optional)");
        iProxyPass = I(S.ProxyPass, "(optional)", true);
        tFetchProxy = T(S.FetchUseProxy);
        var fetchRow = new SettingRow("Use the proxy on the Discover page too", null, tFetchProxy);
        void ProxyEnable() { foreach (Control c in new Control[] { iProxyHost, iProxyPort, iProxyUser, iProxyPass, fetchRow }) c.IsEnabled = tProxy.IsChecked; }
        tProxy.Toggled += _ => ProxyEnable();
        ProxyEnable();
        return Card("HTTP proxy", G.Network,
            Applies("Applies to: SSTP · OpenVPN over TCP · V2Ray.  Not L2TP/IPsec, OpenVPN over UDP or WireGuard – UDP can't pass an HTTP proxy."),
            new SettingRow("Use HTTP proxy", "Send the VPN connection itself through an HTTP CONNECT proxy (upstream)", tProxy) { Divider = false },
            new RowOf(new FieldRow("Host", iProxyHost), new FieldRow("Port", iProxyPort)),
            new RowOf(new FieldRow("Username", iProxyUser), new FieldRow("Password", iProxyPass)),
            fetchRow);
    }

    Border Network()
    {
        iMru = I(S.Mru.ToString(), "1500");
        iMtu = I(S.Mtu.ToString(), "1400");
        tV4 = T(S.Ipv4); tV6 = T(S.Ipv6);
        tDns = T(S.CustomDnsEnabled);
        iDns = I(S.DnsList, "1.1.1.1, 8.8.8.8");
        iDns.IsEnabled = S.CustomDnsEnabled;
        tDns.Toggled += on => iDns.IsEnabled = on;
        tV4.Toggled += _ => { if (!tV4.IsChecked && !tV6.IsChecked) { tV4.IsChecked = true; core.Toast("At least IPv4 or IPv6 must stay enabled."); } };
        tV6.Toggled += _ => { if (!tV4.IsChecked && !tV6.IsChecked) { tV6.IsChecked = true; core.Toast("At least IPv4 or IPv6 must stay enabled."); } };
        tDnsLeak = T(S.BlockDnsLeak);
        return Card("Network", G.Globe,
            Applies("MTU: all protocols (V2Ray: the TUN adapter) except WireGuard, which uses the MTU of its config.  MRU: SSTP · L2TP (PPP).  IPv4 / IPv6, DNS and leak protection: all protocols."),
            new RowOf(new FieldRow("MRU  (SSTP, L2TP)", iMru), new FieldRow("MTU  (all)", iMtu)),
            new SettingRow("Enable IPv4", null, tV4),
            new SettingRow("Enable IPv6", "Used only if the server offers IPv6 – otherwise IPv6 is blocked while connected to prevent leaks", tV6),
            new SettingRow("Custom DNS servers", "Use these instead of the DNS servers pushed by the VPN server", tDns),
            new FieldRow("DNS servers (comma separated)", iDns),
            new SettingRow("DNS leak protection (VPN mode)", Win
                ? "Blocks DNS queries outside the tunnel with a temporary Windows Firewall rule – Windows otherwise also asks your ISP's DNS in parallel. IPv6 stays blocked (when off in Settings) either way."
                : "Blocks DNS queries outside the tunnel with a temporary nftables rule and points systemd-resolved at the tunnel's DNS. IPv6 stays blocked (when off in Settings) either way.", tDnsLeak));
    }

    Border App()
    {
        tTaskbar = T(S.TaskbarStats);
        tReconnect = T(S.AutoReconnect);
        tKill = T(S.KillSwitch);
        tKill.IsEnabled = Net.VpnSupported;
        tAnim = T(S.Animations);
        tTray = T(S.MinimizeToTray);
        var openDir = UiKit.Button("Open", G.FolderOpen, ButtonKind.Secondary, () => core.OpenFolder(AppSettings.Dir));
        return Card("Application", G.App,
            Applies("Auto-reconnect and kill switch apply to SSTP · L2TP · OpenVPN · V2Ray · WireGuard."),
            new SettingRow("Floating traffic widget", "A small always-on-top card with the live speed and data usage while connected (drag it anywhere; double-click opens Tunnelix). The tray tooltip shows the same numbers.", tTaskbar) { Divider = false },
            new SettingRow("Auto-reconnect", "Reconnect automatically when the connection drops", tReconnect),
            new SettingRow("Kill switch", "If the connection drops unexpectedly, block the internet until it reconnects or you press Disconnect. The local network stays reachable; the bypass list is blocked too. VPN mode: " +
                (Win ? "Windows Firewall rule" : "nftables rule") + " · proxy mode: the system proxy stays on.", tKill),
            new SettingRow("Animations", "Smooth transitions and hover effects", tAnim),
            new SettingRow("Keep running in the tray", "Closing the window minimises Tunnelix to the notification area", tTray),
            new SettingRow("Data folder", AppSettings.Dir, openDir));
    }

    Border AutoUpdate()
    {
        var hours = AppCore.SubHours;
        int cur = Enumerable.Range(0, hours.Length).MinBy(i => Math.Abs(hours[i] - S.V2SubHours) + (S.V2SubHours > 0 && hours[i] == 0 ? 1000 : 0));
        var choice = new ChoiceBox("Off", "Every 3 hours", "Every 6 hours", "Every 12 hours", "Every 24 hours") { Width = 180, SelectedIndex = cur };
        choice.SelectionChanged += i => { S.V2SubHours = hours[Math.Max(0, i)]; core.Save(); };
        return Card("Auto-update", G.Refresh,
            new SettingRow("Subscriptions and mirrors", "Refreshes the V2Ray subscriptions and the mirror list in the background. Duplicates are removed; test results are kept.", choice) { Divider = false });
    }

    /// <summary>End of the page: app line, "View on GitHub" pill with the GitHub mark, author.</summary>
    Control Footer()
    {
        var mark = new Avalonia.Controls.Shapes.Path
        {
            Data = Avalonia.Media.Geometry.Parse("M12,0.297c-6.63,0 -12,5.373 -12,12 0,5.303 3.438,9.8 8.205,11.385 0.6,0.113 0.82,-0.258 0.82,-0.577 0,-0.285 -0.01,-1.04 -0.015,-2.04 -3.338,0.724 -4.042,-1.61 -4.042,-1.61C4.422,18.07 3.633,17.7 3.633,17.7c-1.087,-0.744 0.084,-0.729 0.084,-0.729 1.205,0.084 1.838,1.236 1.838,1.236 1.07,1.835 2.809,1.305 3.495,0.998 0.108,-0.776 0.417,-1.305 0.76,-1.605 -2.665,-0.3 -5.466,-1.332 -5.466,-5.93 0,-1.31 0.465,-2.38 1.235,-3.22 -0.135,-0.303 -0.54,-1.523 0.105,-3.176 0,0 1.005,-0.322 3.3,1.23 0.96,-0.267 1.98,-0.399 3,-0.405 1.02,0.006 2.04,0.138 3,0.405 2.28,-1.552 3.285,-1.23 3.285,-1.23 0.645,1.653 0.24,2.873 0.12,3.176 0.765,0.84 1.23,1.91 1.23,3.22 0,4.61 -2.805,5.625 -5.475,5.92 0.42,0.36 0.81,1.096 0.81,2.22 0,1.606 -0.015,2.896 -0.015,3.286 0,0.315 0.21,0.69 0.825,0.57C20.565,22.092 24,17.592 24,12.297c0,-6.627 -5.373,-12 -12,-12"),
            Stretch = Avalonia.Media.Stretch.Uniform, Width = 22, Height = 22, VerticalAlignment = VerticalAlignment.Center,
        }.Res(Avalonia.Controls.Shapes.Shape.FillProperty, "B.Text");
        var title = new TextBlock { Text = "View on GitHub", FontWeight = Avalonia.Media.FontWeight.SemiBold, FontSize = 14 }.Res(TextBlock.ForegroundProperty, "B.Text");
        var sub = new TextBlock { Text = "Source code · releases · issues", FontSize = 11.5 }.Res(TextBlock.ForegroundProperty, "B.Dim");
        var pill = new Border
        {
            CornerRadius = new CornerRadius(24), BorderThickness = new Thickness(1), Padding = new Thickness(18, 10, 22, 10),
            HorizontalAlignment = HorizontalAlignment.Center, Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Child = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { mark, new StackPanel { Spacing = 1, Children = { title, sub } } } },
        }.Res(Border.BackgroundProperty, "B.Card").Res(Border.BorderBrushProperty, "B.Border");
        ToolTip.SetTip(pill, Updater.RepoUrl);
        pill.PointerEntered += (_, _) => pill.Res(Border.BorderBrushProperty, "B.Accent");
        pill.PointerExited += (_, _) => pill.Res(Border.BorderBrushProperty, "B.Border");
        pill.PointerPressed += (_, e) => { e.Handled = true; Updater.OpenUrl(Updater.RepoUrl); };
        var by = new TextBlock { Text = "Developed by Wolfix", FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Center, Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand) }
            .Res(TextBlock.ForegroundProperty, "B.Faint");
        by.PointerEntered += (_, _) => by.TextDecorations = Avalonia.Media.TextDecorations.Underline;
        by.PointerExited += (_, _) => by.TextDecorations = null;
        by.PointerPressed += (_, e) => { e.Handled = true; Updater.OpenUrl(Updater.AuthorUrl); };
        return new StackPanel
        {
            Spacing = 6, Margin = new Thickness(0, 14, 0, 8), HorizontalAlignment = HorizontalAlignment.Stretch,
            Children =
            {
                new TextBlock { Text = $"Tunnelix {Updater.Current}", FontWeight = Avalonia.Media.FontWeight.Bold, FontSize = 14, HorizontalAlignment = HorizontalAlignment.Center }.Res(TextBlock.ForegroundProperty, "B.Text"),
                new TextBlock { Text = "SSTP · L2TP/IPsec · OpenVPN · V2Ray", FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Center }.Res(TextBlock.ForegroundProperty, "B.Faint"),
                new Panel { Height = 6 },
                pill,
                by,
            },
        };
    }

    Border Updates()
    {
        var row = new SettingRow($"Installed version  {Updater.Current}", core.UpdateStatus,
            UiKit.Button("Check for updates", G.Refresh, ButtonKind.Primary, () => core.CheckForUpdate(manual: true))) { Divider = false };
        core.UpdateStatusChanged += () => Dispatcher.UIThread.Post(() => { row.Desc.Text = core.UpdateStatus; row.Desc.IsVisible = true; });
        return Card("Updates", G.Download, row,
            UiKit.Hint(Updater.CanInstall ? "New versions are downloaded from GitHub Releases and installed in place."
                : "Installed from a package (.deb / .rpm / pacman): new versions open the release page to download."));
    }

    // ------------------------------------------------------------------ save

    Border Doh()
    {
        cDoh = new ChoiceBox("Off – only the system DNS", "Auto – when the system DNS fails or looks filtered", "Always – encrypted DNS first")
        { SelectedIndex = (int)S.DohMode, HorizontalAlignment = HorizontalAlignment.Stretch };
        tDohSstp = T(S.DohSstp); tDohL2tp = T(S.DohL2tp); tDohOvpn = T(S.DohOvpn); tDohV2 = T(S.DohV2); tDohWg = T(S.DohWg);
        iDohServers = I(S.DohServers, "https://1.1.1.1/dns-query\ntls://9.9.9.9").Multiline(7);   // the seven defaults fit without scrolling
        iDohServers.FontFamily = new FontFamily("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace");
        var result = UiKit.Info("");
        result.TextWrapping = TextWrapping.Wrap;
        result.IsVisible = false;
        FlatButton? test = null;
        test = UiKit.Button("Test servers", G.Bolt, ButtonKind.Secondary, async () =>
        {
            SaveFromUi();
            var list = DohResolver.Servers.ToList();
            test!.IsEnabled = false;
            result.IsVisible = true;
            result.Text = $"Testing {list.Count} server(s)…";
            try
            {
                var res = await Task.WhenAll(list.Select(s => DohResolver.TestServerAsync(s)));
                result.Text = string.Join("\n", list.Select((s, i) => (res[i].ok ? "✓ " : "✗ ") + (DohResolver.ProviderName(s) is { Length: > 0 } pn ? pn + " · " : "") + s + " – " + (res[i].ok ? $"{res[i].ms} ms · {res[i].info}" : res[i].info)));
                int ok = res.Count(r => r.ok);
                core.Log.I($"DoH test: {ok} of {list.Count} server(s) answered");
            }
            finally { test.IsEnabled = true; }
        }, "Resolves www.google.com through every server in the list");
        var reset = UiKit.Button("Defaults", G.Refresh, ButtonKind.Ghost, () => { iDohServers.Text = string.Join("\n", DohResolver.Defaults); SaveFromUi(); }, "Restore the built-in server list");
        var protos = new WrapPanel { ItemSpacing = 18, LineSpacing = 8 };
        foreach (var (name, t) in new[] { ("SSTP", tDohSstp), ("L2TP", tDohL2tp), ("OpenVPN", tDohOvpn), ("V2Ray", tDohV2), ("WireGuard", tDohWg) })
            protos.Children.Add(UiKit.Labeled(name, t));
        var protoRow = new FieldRow("Use for", protos);
        protos.Height = double.NaN;   // FieldRow fixes fields at 40 px – the switches wrap to two lines on narrow windows
        var serversRow = new FieldRow("Servers – https://IP/dns-query or tls://IP, one per line", iDohServers);
        ToolTip.SetTip(serversRow.Caption, "Tried in order, the first two at once");
        var bar = UiKit.Bar(result, test, reset);
        void DohUi() { protoRow.IsEnabled = serversRow.IsEnabled = cDoh.SelectedIndex != (int)DohMode.Off; }
        DohUi();
        cDoh.SelectionChanged += _ => { Changed(); DohUi(); };
        return Card("Encrypted DNS (DoH / DoT)", G.Lock,
            Applies("Resolves the server names (not the websites) through encrypted DNS when the system DNS is poisoned – for tests and connections. The address goes to the protocol; SSTP / V2Ray keep the name as SNI. Servers with an IP address skip it."),
            new SettingRow("Mode", null, cDoh) { Divider = false },
            protoRow,
            serversRow,
            bar);
    }

    void SaveFromUi()
    {
        if (building || core == null) return;
        S.SniEnabled = tSni.IsChecked; S.SniList = iSni.T().Trim();
        UiKit.SetError(iSni, tSni.IsChecked && AppSettings.SplitList(iSni.T()).Count == 0 ? "Enter at least one name" : null);
        if (cSsl.SelectedIndex >= 0) S.SslVersion = (SslVersionOption)cSsl.SelectedIndex;
        S.VerifyCert = tVerify.IsChecked;
        if (cAuth.SelectedIndex >= 0) S.AuthMethod = (AuthMethod)cAuth.SelectedIndex;
        S.ProxyEnabled = tProxy.IsChecked; S.ProxyHost = iProxyHost.T().Trim();
        UiKit.SetError(iProxyHost, tProxy.IsChecked && S.ProxyHost.Length == 0 ? "Required" : null);
        if (UiKit.ParseInt(iProxyPort, 1, 65535) is int port) S.ProxyPort = port;
        S.ProxyUser = iProxyUser.T().Trim(); S.ProxyPass = iProxyPass.T();
        S.FetchUseProxy = tFetchProxy.IsChecked;
        if (UiKit.ParseInt(iMru, 576, 4000) is int mru) S.Mru = mru;
        if (UiKit.ParseInt(iMtu, 576, 4000) is int mtu) S.Mtu = mtu;
        S.Ipv4 = tV4.IsChecked; S.Ipv6 = tV6.IsChecked;
        S.CustomDnsEnabled = tDns.IsChecked; S.DnsList = iDns.T().Trim();
        var bad = AppSettings.SplitList(iDns.T()).Where(d => !IPAddress.TryParse(d, out _)).ToList();
        UiKit.SetError(iDns, tDns.IsChecked && bad.Count > 0 ? "Invalid: " + string.Join(", ", bad) : null);
        bool taskbarWas = S.TaskbarStats;
        S.TaskbarStats = tTaskbar.IsChecked; S.AutoReconnect = tReconnect.IsChecked; S.MinimizeToTray = tTray.IsChecked;
        if (segMode.SelectedIndex >= 0) S.Mode = (ConnectionMode)segMode.SelectedIndex;
        if (UiKit.ParseInt(iLocalPort, 1024, 65535) is int lp) S.LocalProxyPort = lp;
        S.LocalProxyLan = tLan.IsChecked; S.SetSystemProxy = tSysProxy.IsChecked;
        S.LocalProxyAuth = tLanAuth.IsChecked;
        S.LocalProxyUser = iLanUser.T().Trim(); S.LocalProxyPass = iLanPass.T();
        S.HideGateSni = tHideSni.IsChecked; S.CoverSni = iCoverSni.T().Trim();
        S.BypassEnabled = tBypass.IsChecked; S.BypassIran = tIran.IsChecked; S.BypassList = iBypass.T();
        S.BlockDnsLeak = tDnsLeak.IsChecked;
        S.KillSwitch = tKill.IsChecked;
        S.Animations = tAnim.IsChecked;
        A.Off = !S.Animations;
        // V2Ray
        S.V2Fragment = tFrag.IsChecked;
        static bool RangeOk(string v) => System.Text.RegularExpressions.Regex.IsMatch(v.Trim(), @"^\d{1,4}(-\d{1,4})?$");
        UiKit.SetError(iFragLen, RangeOk(iFragLen.T()) ? null : "e.g. 100-200"); if (RangeOk(iFragLen.T())) S.V2FragLengths = iFragLen.T().Trim();
        UiKit.SetError(iFragDelay, RangeOk(iFragDelay.T()) ? null : "e.g. 10-20"); if (RangeOk(iFragDelay.T())) S.V2FragDelays = iFragDelay.T().Trim();
        S.V2Mux = tMux.IsChecked;
        if (UiKit.ParseInt(iMuxConc, 1, 128) is int mc) S.V2MuxConcurrency = mc;
        if (cFp.SelectedIndex >= 0) S.V2Fingerprint = AppCore.Fingerprints[cFp.SelectedIndex];
        S.V2ForceFingerprint = tForceFp.IsChecked;
        S.V2Dns = iV2Dns.T().Trim();
        // DoH
        if (cDoh.SelectedIndex >= 0) S.DohMode = (DohMode)cDoh.SelectedIndex;
        S.DohSstp = tDohSstp.IsChecked; S.DohL2tp = tDohL2tp.IsChecked; S.DohOvpn = tDohOvpn.IsChecked; S.DohV2 = tDohV2.IsChecked; S.DohWg = tDohWg.IsChecked;
        var dohBad = iDohServers.T().Split(new[] { '\n', '\r', ',', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).Where(x => DohResolver.Normalize(x).Length == 0).ToList();
        UiKit.SetError(iDohServers, dohBad.Count > 0 ? "Not https:// or tls://: " + string.Join(", ", dohBad.Take(3)) : null);
        S.DohServers = iDohServers.T().Trim();
        S.V2AutoSelect = tAutoSel.IsChecked;
        S.V2Failover = tFailover.IsChecked;
        var u = iTestUrl.T().Trim();
        bool urlOk = Uri.TryCreate(u, UriKind.Absolute, out var uu) && uu.Scheme is "http" or "https";
        UiKit.SetError(iTestUrl, urlOk ? null : "http(s) URL");
        if (urlOk) S.V2TestUrl = u;
        if (UiKit.ParseInt(iTestPar, 4, 64) is int tp) S.V2TestParallel = tp;
        core.Save();
        if (taskbarWas != S.TaskbarStats) core.TaskbarStatsChanged();
        building = true;
        try { core.RaiseSettingsChanged(); } finally { building = false; }
    }
}
