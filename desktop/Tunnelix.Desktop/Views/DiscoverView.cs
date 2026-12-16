using System.Net;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Views;

/// <summary>
/// Discover: SSTP and L2TP/IPsec (fetch + multi-select import), OpenVPN (list → Check active → Download &amp; add) and
/// V2Ray subscriptions. Port of WinForms <c>BuildDiscover</c>, <c>BuildGateDiscover</c> and <c>BuildV2Discover</c>.
/// </summary>
public sealed class DiscoverView : UserControl
{
    AppCore core = null!;
    AppSettings S => core.Settings;
    readonly Segmented tabs = new() { Height = 44, HorizontalAlignment = HorizontalAlignment.Left, Width = 640 };
    readonly Panel host = new();
    Control sstpPane = null!, gatePane = null!, v2Pane = null!, wgPane = null!;

    public void Bind(AppCore c)
    {
        core = c;
        tabs.Items = c.Vm.ProtocolTabs;
        tabs.SelectedIndex = Math.Clamp(S.DiscoverTab, 0, 4);
        tabs.PropertyChanged += (_, e) => { if (e.Property == Segmented.SelectedIndexProperty) ShowTab(tabs.SelectedIndex); };
        var tabRow = new Panel { Height = 60 };
        tabRow.Children.Add(tabs);
        tabRow.SizeChanged += (_, e) => tabs.Width = Math.Min(640, Math.Max(300, e.NewSize.Width));
        sstpPane = BuildSstp(); gatePane = BuildGate(); v2Pane = BuildV2(); wgPane = c.BuildWgDiscover();
        host.Children.Add(sstpPane); host.Children.Add(gatePane); host.Children.Add(v2Pane); host.Children.Add(wgPane);
        var dock = new DockPanel();
        var header = UiKit.PageHeader("Discover", "Free servers from VPN Gate, V2Ray subscriptions and WireGuard (WARP)");
        DockPanel.SetDock(header, Dock.Top); DockPanel.SetDock(tabRow, Dock.Top);
        dock.Children.Add(header); dock.Children.Add(tabRow); dock.Children.Add(host);
        Content = new PageScroller(dock, 430, 430).Host;
        c.SubsChanged += FillSubs;
        c.MirrorsChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(() => mirrorBtn.Text = MirrorButtonText());
        ShowTab(tabs.SelectedIndex);
    }

    public void SelectTab(int i) => tabs.SelectedIndex = Math.Clamp(i, 0, 4);

    void ShowTab(int i)
    {
        if (S.DiscoverTab != i) { S.DiscoverTab = i; core.Save(); }
        sstpPane.IsVisible = i == 0;
        gatePane.IsVisible = i is 1 or 2;
        v2Pane.IsVisible = i == 3;
        wgPane.IsVisible = i == 4;
        if (i is 1 or 2) ApplyGateProtocol();
        if (i == 3) FillSubs();
    }

    static Border TopCard(params Control[] rows)
    {
        var c = UiKit.Card(rows);
        c.Padding = new Thickness(20, 10, 20, 14);
        DockPanel.SetDock(c, Dock.Top);
        return c;
    }

    static FlowBar BottomBar(params Control[] items)
    {
        var b = UiKit.Bar(items);
        b.Margin = new Thickness(0, 14, 0, 0);
        DockPanel.SetDock(b, Dock.Bottom);
        return b;
    }

    static Control ChipRow(ChipBar chips)
    {
        chips.Margin = new Thickness(0, 16, 0, 10);
        DockPanel.SetDock(chips, Dock.Top);
        return chips;
    }

    IWebProxy? FetchProxy() => core.FetchProxy();

    // ================================================================ SSTP

    static readonly string[] FetchSorts = { "Speed", "Ping", "Score", "Users", "Sessions", "Transfers", "Country" };
    List<VpnGateServer> fetched = new();
    readonly HashSet<string> fetchChecked = new();
    readonly RangeCollection<ListItem> fetchItems = new();
    bool fetching;
    string fetchInfo = "Press Fetch servers to load the MS-SSTP list.";
    TextBox urlBox = null!;
    FlatButton fetchBtn = null!, mirrorBtn = null!, addSelBtn = null!, unselBtn = null!, clearBtn = null!;
    TextBlock fetchLabel = null!;
    ChipBar chips = null!;
    CardListHost fetchList = null!;

    Control BuildSstp()
    {
        urlBox = UiKit.Input(S.FetchUrl, "https://www.vpngate.net/en/  or a mirror").Min(220);
        urlBox.KeyDown += async (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; await FetchAsync(); } };
        fetchBtn = UiKit.Button("Fetch servers", G.Download, ButtonKind.Primary, () => _ = FetchAsync()).Right();
        fetchBtn.MinWidth = 150;
        mirrorBtn = UiKit.Button(MirrorButtonText(), G.Globe, ButtonKind.Secondary, MirrorMenu, "Pick a mirror (list from sites.aspx) or refresh the list").Right();
        var useIp = UiKit.Toggle(S.FetchUseIp, v => { S.FetchUseIp = v; core.Save(); });
        var only443 = UiKit.Toggle(S.Only443, v => { S.Only443 = v; core.Save(); FillFetchList(); });
        var card = TopCard(
            new SectionTitle { Text = "Fetch from VPN Gate", Glyph = G.Globe },
            UiKit.Bar(urlBox, mirrorBtn, fetchBtn),
            new SettingRow("Import IP instead of hostname", "Helps when *.opengw.net is blocked", useIp) { Divider = false },
            new SettingRow("Only servers on port 443", "Other ports are often blocked", only443) { Divider = false });

        chips = new ChipBar(FetchSorts) { SelectedIndex = Math.Clamp(S.FetchSort, 0, FetchSorts.Length - 1) };
        chips.Descending = chips.SelectedIndex is not (1 or 6);
        chips.Changed += () => { S.FetchSort = chips.SelectedIndex; core.Save(); FillFetchList(); };

        fetchList = new CardListHost(68, G.Download, "No servers fetched yet", "Press Fetch servers to load the MS-SSTP list.") { Items = fetchItems };
        fetchList.RowClicked += (li, e) =>
        {
            if (e.InitialPressMouseButton != MouseButton.Left || li.Source is not VpnGateServer g) return;
            if (!fetchChecked.Remove(g.Address)) fetchChecked.Add(g.Address);
            li.On = fetchChecked.Contains(g.Address);
            UpdateFetchLabel();
        };
        fetchList.RowDoubleClicked += li => { if (li.Source is VpnGateServer g) Import(new List<VpnGateServer> { g }); };

        fetchLabel = UiKit.Info(fetchInfo).Min(140);
        addSelBtn = UiKit.Button("Add selected", G.Add, ButtonKind.Primary, () => Import(fetchedView.Where(g => fetchChecked.Contains(g.Address)).ToList())).Right();
        var addAll = UiKit.Button("Add all", null, ButtonKind.Secondary, () => Import(fetchedView.ToList())).Right();
        unselBtn = UiKit.Button("Unselect all", null, ButtonKind.Secondary, () => { fetchChecked.Clear(); foreach (var i in fetchItems) i.On = false; UpdateFetchLabel(); }).Right();
        var all = UiKit.Button("Select all", null, ButtonKind.Secondary, () => { foreach (var g in fetchedView) fetchChecked.Add(g.Address); foreach (var i in fetchItems) i.On = true; UpdateFetchLabel(); }).Right();
        clearBtn = UiKit.Button("Clear list", G.Clear, ButtonKind.Ghost, ClearFetchList, "Empty the fetched list – press Fetch servers to load a fresh one").Right();
        var bottom = BottomBar(fetchLabel, clearBtn, all, unselBtn, addAll, addSelBtn);

        var dock = new DockPanel();
        dock.Children.Add(card); dock.Children.Add(ChipRow(chips)); dock.Children.Add(bottom); dock.Children.Add(fetchList);
        UpdateFetchLabel();
        return dock;
    }

    List<VpnGateServer> fetchedView = new();

    string MirrorButtonText() => S.Mirrors.Count > 0 ? $"Mirrors ({S.Mirrors.Count})" : "Mirrors";

    Task<string?> RefreshMirrorsAsync(IEnumerable<string> sites) => core.RefreshMirrorsAsync(sites);

    void MirrorMenu()
    {
        var m = new MenuBuilder(checks: true);
        var cur = urlBox.T().Trim().TrimEnd('/');
        void Pick(string url) { urlBox.Text = url; S.FetchUrl = url; core.Save(); }
        m.Item("↻  Refresh the mirror list now", async () =>
        {
            var src = urlBox.T().Trim().Length > 0 ? urlBox.T().Trim() : "https://www.vpngate.net/en/";
            if (!src.Contains("://")) src = "http://" + src;
            SetFetchUi("Downloading the mirror list from " + VpnGateFetcher.SitesUrl(src) + " …");
            var err = await RefreshMirrorsAsync(new[] { src });
            SetFetchUi(err == null ? $"{S.Mirrors.Count} mirrors saved – click Mirrors to pick one." : "Mirror list failed: " + err);
        });
        m.Item("✓  Test mirrors – remove unavailable ones…", () => MirrorsDialog.Show(TopLevel.GetTopLevel(this) as Window, core, Pick));
        m.Separator();
        m.Item("www.vpngate.net  ·  official site (Japan)", () => Pick("https://www.vpngate.net/en/"), check: cur.Equals("https://www.vpngate.net/en", StringComparison.OrdinalIgnoreCase));
        foreach (var mi in S.Mirrors)
        {
            var h = mi.Url.Replace("http://", "").Replace("https://", "").TrimEnd('/');
            if (h.EndsWith("/en")) h = h[..^3];
            m.Item($"{h}  ·  {(mi.Location.Length > 0 ? mi.Location.Trim() : "mirror")}", () => Pick(mi.Url), check: mi.Url.TrimEnd('/').Equals(cur, StringComparison.OrdinalIgnoreCase));
        }
        if (S.Mirrors.Count == 0) m.Item("(no saved mirrors yet – refresh the list)", () => { }, enabled: false);
        else
        {
            m.Separator();
            m.Item($"Updated {(S.MirrorsUpdated is DateTime t ? Fmt.Ago(t) : "never")}  ·  type any address in the box for a custom mirror", () => { }, enabled: false);
        }
        m.ShowBelow(mirrorBtn);
    }

    async Task FetchAsync()
    {
        if (fetching) return;
        var url = urlBox.T().Trim();
        if (url.Length == 0) { UiKit.SetError(urlBox, "Required"); return; }
        if (!url.Contains("://")) url = "http://" + url;
        S.FetchUrl = url; core.Save();
        fetching = true;
        try
        {
            var proxy = FetchProxy();
            // the saved mirrors are asked at the same time; the list itself is refreshed by Auto-update (V2Ray tab)
            var candidates = new List<string> { url };
            candidates.AddRange(S.Mirrors.Select(x => x.Url).Take(8));
            candidates.AddRange(VpnGateFetcher.SeedMirrors);
            if (S.Mirrors.Count == 0) _ = RefreshMirrorsAsync(new[] { url }.Concat(VpnGateFetcher.SeedMirrors));
            candidates = candidates.DistinctBy(u => u.TrimEnd('/').ToLowerInvariant()).ToList();
            SetFetchUi(candidates.Count > 1 ? $"Asking {candidates.Count} sites at once (official site + mirrors)…"
                                            : "Fetching… (only MS-SSTP ticked – SoftEther, L2TP/IPsec and OpenVPN unticked – then Refresh Servers List)");
            var (used, list) = await Task.Run(() => VpnGateFetcher.FetchFirstAsync(candidates, proxy, core.Log));
            if (used != url) { urlBox.Text = used; S.FetchUrl = used; core.Save(); }
            fetched = list.Select(g => g.CountryCode.Length > 0 ? g : g with { CountryCode = Countries.CodeForName(g.Country) ?? "" }).ToList();
            fetchChecked.RemoveWhere(k => !fetched.Any(g => g.Address == k));
            int hidden = S.Only443 ? fetched.Count(g => g.SstpPort != 443) : 0;
            fetchInfo = $"{fetched.Count} MS-SSTP servers found" + (used != url ? $" via {new Uri(used).Authority}" : "") + (hidden > 0 ? $" · {hidden} hidden (not port 443)." : ".");
        }
        catch (Exception e)
        {
            core.Log.E("Fetch failed: " + e.Message);
            fetchInfo = "Fetch failed: " + e.Message;
        }
        finally
        {
            fetching = false;
            SetFetchUi(fetchInfo);
            FillFetchList();
        }
    }

    void SetFetchUi(string info)
    {
        fetchInfo = info;
        fetchBtn.Text = fetching ? "Fetching…" : "Fetch servers";
        fetchBtn.IsEnabled = !fetching;
        fetchList.SetEmpty(fetching ? "Fetching…" : "No servers fetched yet");
        fetchLabel.Text = info;
        UpdateFetchLabel();
    }

    void FillFetchList()
    {
        var src = S.Only443 ? fetched.Where(g => g.SstpPort == 443).ToList() : fetched;
        IEnumerable<VpnGateServer> q = chips.SelectedIndex switch
        {
            1 => src.OrderBy(s => s.PingMs < 0 ? int.MaxValue : s.PingMs),
            2 => src.OrderBy(s => s.Score),
            3 => src.OrderBy(s => s.TotalUsers),
            4 => src.OrderBy(s => s.Sessions),
            5 => src.OrderBy(s => ParseSize(s.Transfers)),
            6 => src.OrderBy(s => s.Country, StringComparer.CurrentCultureIgnoreCase),
            _ => src.OrderBy(s => s.SpeedMbps),
        };
        fetchedView = q.ToList();
        if (chips.Descending) fetchedView.Reverse();
        fetchItems.ReplaceAll(fetchedView.Select(FetchItem));
        UpdateFetchLabel();
    }

    ListItem FetchItem(VpnGateServer s)
    {
        bool inList = S.Servers.Any(x => x.Protocol == TunnelProtocol.Sstp && x.Port == s.SstpPort && (x.Host.Equals(s.SstpHost, StringComparison.OrdinalIgnoreCase) || x.Host == s.Ip));
        var b = new List<BadgeInfo>();
        if (inList) b.Add(new("In list", Tint.Green, G.Check));
        b.Add(new($"{s.SpeedMbps:0.0} Mbps", Tint.Accent, G.Speed));
        if (s.PingMs >= 0) b.Add(new($"{s.PingMs} ms", Tint.Orange, G.Clock));
        b.Add(new($"{s.Sessions} sessions", Tint.Accent, G.People));
        return new ListItem
        {
            Source = s, Mark = RowMark.Check, Title = s.Address, CountryCode = s.CountryCode, Badges = b, On = fetchChecked.Contains(s.Address),
            Sub = string.Join("  ·  ", new[] { s.Country, s.Ip, s.Uptime, s.Operator, s.LoggingPolicy }.Where(v => !string.IsNullOrWhiteSpace(v))),
            Ago = $"Score {s.Score:N0}",
        };
    }

    static double ParseSize(string s)
    {
        var m = System.Text.RegularExpressions.Regex.Match(s.Replace(",", ""), @"([\d.]+)\s*([KMGTP])B");
        if (!m.Success) return 0;
        double v = double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        return v * Math.Pow(1024, "KMGTP".IndexOf(m.Groups[2].Value[0]) + 1);
    }

    void ClearFetchList()
    {
        if (fetching) return;
        fetched = new();
        fetchChecked.Clear();
        FillFetchList();
        SetFetchUi("List cleared – press Fetch servers to load a fresh list.");
        core.Log.I("Discover: fetched list cleared");
    }

    void UpdateFetchLabel()
    {
        int n = fetchedView.Count(g => fetchChecked.Contains(g.Address));
        unselBtn.IsEnabled = n > 0;
        clearBtn.IsEnabled = fetched.Count > 0 && !fetching;
        if (fetched.Count > 0 && !fetching) fetchLabel.Text = $"{fetchedView.Count} servers  ·  {n} selected  ·  click a row to select, double-click to add";
        addSelBtn.Text = n > 0 ? $"Add selected ({n})" : "Add selected";
        addSelBtn.IsEnabled = n > 0;
    }

    void Import(List<VpnGateServer> list)
    {
        if (list.Count == 0) { core.Toast("Nothing to add – fetch the list and select some servers first."); return; }
        var sstp = S.Servers.Where(s => s.Protocol == TunnelProtocol.Sstp).ToList();
        var existing = sstp.Select(s => $"{s.Host.ToLowerInvariant()}:{s.Port}")
            .Concat(sstp.Where(s => s.SniHint.Length > 0).Select(s => $"{s.SniHint.ToLowerInvariant()}:{s.Port}")).ToHashSet();
        int added = 0;
        foreach (var g in list)
        {
            var h = S.FetchUseIp && g.Ip.Length > 0 ? g.Ip : g.SstpHost;
            string k1 = $"{h.ToLowerInvariant()}:{g.SstpPort}", k2 = $"{g.SstpHost.ToLowerInvariant()}:{g.SstpPort}";
            if (existing.Contains(k1) || existing.Contains(k2)) continue;
            existing.Add(k1); existing.Add(k2);
            S.Servers.Add(new ServerEntry
            {
                Name = $"{g.Country} · {g.SstpHost.Split('.')[0]}", Host = h, Port = g.SstpPort,
                Country = g.Country, CountryCode = g.CountryCode, SpeedMbps = g.SpeedMbps, PingMs = g.PingMs, SniHint = g.SstpHost,
                FallbackIp = h != g.Ip && IPAddress.TryParse(g.Ip, out _) ? g.Ip : "",
            });
            added++;
        }
        core.SaveServers();
        Task.Run(() => GeoIp.Fill(S));
        core.Log.I($"Imported {added} server(s) ({list.Count - added} duplicates skipped)");
        fetchInfo = $"Added {added} server(s) to Home" + (added < list.Count ? $" ({list.Count - added} already in the list)" : "");
        fetchLabel.Text = fetchInfo;
        FillFetchList();
        fetchLabel.Text = fetchInfo;
    }

    // ================================================================ L2TP / OpenVPN

    sealed class GateCheck { public int Udp = -1, Tcp = -1; }
    readonly Dictionary<VpnGateProtocol, List<VpnGateServer>> gateLists = new() { [VpnGateProtocol.L2tp] = new(), [VpnGateProtocol.OpenVpn] = new() };
    readonly Dictionary<VpnGateProtocol, string> gateInfos = new();
    readonly Dictionary<string, GateCheck> gateChecks = new();
    readonly HashSet<VpnGateProtocol> gateFetching = new();
    readonly RangeCollection<ListItem> gateItems = new();
    List<VpnGateServer> gateView = new();
    string? gateSelKey;
    /// <summary>v2.2: L2TP/IPsec multi-select (like SSTP); OpenVPN keeps the single selection.</summary>
    readonly HashSet<string> gateChecked = new();
    int gateSort;
    bool gateDownloading;
    TextBox gateUrl = null!;
    FlatButton gateFetchBtn = null!, gateCheckBtn = null!, gateAddBtn = null!, gateClearBtn = null!, gateAllBtn = null!, gateUnselBtn = null!, gateAddAllBtn = null!;
    TextBlock gateLabel = null!, gateHint = null!;
    SectionTitle gateTitle = null!;
    ChipBar gateChips = null!;
    CardListHost gateList = null!;
    static readonly string[] GateSorts = { "Speed", "Ping", "Score", "Country" };

    VpnGateProtocol GateProto => S.DiscoverTab == 1 ? VpnGateProtocol.L2tp : VpnGateProtocol.OpenVpn;
    static string GateKey(VpnGateServer g) => g.Ip.Length > 0 ? g.Ip : g.DdnsHost;
    string CheckKey(VpnGateServer g) => GateProto + "|" + GateKey(g);
    VpnGateServer? GateSelected => gateView.FirstOrDefault(g => GateKey(g) == gateSelKey);
    bool GateMulti => GateProto == VpnGateProtocol.L2tp;
    List<VpnGateServer> GateCheckedView => gateView.Where(g => gateChecked.Contains(GateKey(g))).ToList();

    Control BuildGate()
    {
        gateTitle = new SectionTitle { Glyph = G.Globe };
        gateUrl = UiKit.Input(S.FetchUrl, "https://www.vpngate.net/en/  or a mirror").Min(220);
        gateUrl.KeyDown += async (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; await GateFetchAsync(); } };
        gateFetchBtn = UiKit.Button("Fetch list", G.Download, ButtonKind.Primary, () => _ = GateFetchAsync()).Right();
        gateFetchBtn.MinWidth = 130;
        gateHint = UiKit.Hint("");
        var card = TopCard(gateTitle, UiKit.Bar(gateUrl, gateFetchBtn), gateHint);

        gateChips = new ChipBar(GateSorts) { SelectedIndex = gateSort };
        gateChips.Descending = gateSort is not (1 or 3);
        gateChips.Changed += () => { gateSort = gateChips.SelectedIndex; FillGateList(); };

        gateList = new CardListHost(68, G.Download, "No servers fetched yet", "Press Fetch list.") { Items = gateItems };
        gateList.RowClicked += (li, e) =>
        {
            if (li.Source is not VpnGateServer g) return;
            var k = GateKey(g);
            gateSelKey = k;
            if (GateMulti)
            {
                // L2TP: a left click toggles the check box (like SSTP); right click = menu
                if (e.InitialPressMouseButton == MouseButton.Left)
                {
                    if (!gateChecked.Remove(k)) gateChecked.Add(k);
                    li.On = gateChecked.Contains(k);
                }
            }
            else foreach (var i in gateItems) i.On = ReferenceEquals(i, li);
            UpdateGateButtons();
            if (e.InitialPressMouseButton == MouseButton.Right) GateRowMenu(g).ShowAtPointer(gateList);
        };
        gateList.RowDoubleClicked += li =>
        {
            if (li.Source is not VpnGateServer g) return;
            gateSelKey = GateKey(g);
            if (GateMulti) GateImportL2tp(new List<VpnGateServer> { g });
            else _ = GateCheckAsync(g);
        };

        gateLabel = UiKit.Info("").Min(140);
        gateCheckBtn = UiKit.Button("Check active", G.Bolt, ButtonKind.Secondary, GateCheckSelected,
            "Sends a real handshake to the selected server(s) and shows the round-trip time – nothing is downloaded").Right();
        gateAddBtn = UiKit.Button("Download & add", G.Add, ButtonKind.Primary, () =>
        {
            if (GateMulti) GateImportL2tp(GateCheckedView);
            else if (GateSelected is { } g) GateAdd(g, gateAddBtn);
        }).Right();
        gateAddAllBtn = UiKit.Button("Add all", null, ButtonKind.Secondary, () => GateImportL2tp(gateView.ToList())).Right();
        gateUnselBtn = UiKit.Button("Unselect all", null, ButtonKind.Secondary, () => { gateChecked.Clear(); foreach (var i in gateItems) i.On = false; UpdateGateButtons(); }).Right();
        gateAllBtn = UiKit.Button("Select all", null, ButtonKind.Secondary, () => { foreach (var g in gateView) gateChecked.Add(GateKey(g)); foreach (var i in gateItems) i.On = true; UpdateGateButtons(); }).Right();
        gateClearBtn = UiKit.Button("Clear list", G.Clear, ButtonKind.Ghost, GateClear, "Empty the fetched list – pick another mirror and press Fetch list to load a fresh one").Right();
        var bottom = BottomBar(gateLabel, gateClearBtn, gateAllBtn, gateUnselBtn, gateCheckBtn, gateAddAllBtn, gateAddBtn);
        var dock = new DockPanel();
        dock.Children.Add(card); dock.Children.Add(ChipRow(gateChips)); dock.Children.Add(bottom); dock.Children.Add(gateList);
        return dock;
    }

    void ApplyGateProtocol()
    {
        var p = GateProto;
        gateTitle.Text = $"{p.Label()} servers from VPN Gate";
        gateHint.Text = p == VpnGateProtocol.OpenVpn
            ? "Only OpenVPN servers are listed · Check active, then Download & add just that profile."
            : "Only L2TP/IPsec servers are listed · select several (or Add all) · PSK / user / password: vpn.";
        bool multi = p == VpnGateProtocol.L2tp;
        gateAllBtn.IsVisible = gateUnselBtn.IsVisible = gateAddAllBtn.IsVisible = multi;
        if (gateUrl.T().Trim().Length == 0) gateUrl.Text = S.FetchUrl;
        gateSelKey = null;
        FillGateList();
    }

    async Task GateFetchAsync()
    {
        var p = GateProto;
        if (gateFetching.Contains(p)) return;
        var url = gateUrl.T().Trim();
        if (url.Length == 0) { UiKit.SetError(gateUrl, "Required"); return; }
        if (!url.Contains("://")) url = "http://" + url;
        S.FetchUrl = url; core.Save();
        urlBox.Text = url;
        gateFetching.Add(p);
        gateInfos[p] = $"Fetching… (only {p.Label()} ticked, the other protocols unticked, then Refresh Servers List)";
        FillGateList();
        try
        {
            var proxy = FetchProxy();
            var candidates = new List<string> { url };
            candidates.AddRange(S.Mirrors.Select(x => x.Url).Take(8));
            candidates.AddRange(VpnGateFetcher.SeedMirrors);
            candidates = candidates.DistinctBy(u => u.TrimEnd('/').ToLowerInvariant()).ToList();
            var (used, list) = await Task.Run(() => VpnGateFetcher.FetchFirstAsync(candidates, proxy, core.Log, default, p));
            var l = list.Where(g => g.Supports(p))
                .Select(g => g.CountryCode.Length > 0 ? g : g with { CountryCode = Countries.CodeForName(g.Country) ?? "" })
                .DistinctBy(GateKey).ToList();
            gateLists[p] = l;
            if (p == VpnGateProtocol.L2tp) gateChecked.RemoveWhere(k => !l.Any(g => GateKey(g) == k));
            gateInfos[p] = $"{l.Count} {p.Label()} servers" + (used != url ? $" via {new Uri(used).Authority}" : "")
                           + (p == VpnGateProtocol.L2tp ? " – select them, then Add selected" : " – select one, then Check active");
            core.Log.I($"Discover: {l.Count} {p.Label()} servers listed (no configs downloaded)");
        }
        catch (Exception e)
        {
            core.Log.E($"{p.Label()} fetch failed: " + e.Message);
            gateInfos[p] = "Fetch failed: " + e.Message;
        }
        finally
        {
            gateFetching.Remove(p);
            FillGateList();
        }
    }

    void FillGateList()
    {
        var p = GateProto;
        var src = gateLists[p];
        IEnumerable<VpnGateServer> q = gateSort switch
        {
            1 => src.OrderBy(s => s.PingMs < 0 ? int.MaxValue : s.PingMs),
            2 => src.OrderBy(s => s.Score),
            3 => src.OrderBy(s => s.Country, StringComparer.CurrentCultureIgnoreCase),
            _ => src.OrderBy(s => s.SpeedMbps),
        };
        gateView = q.ToList();
        if (gateChips.Descending) gateView.Reverse();
        bool busy = gateFetching.Contains(p);
        gateFetchBtn.Text = busy ? "Fetching…" : "Fetch list";
        gateFetchBtn.IsEnabled = !busy;
        gateList.SetEmpty(busy ? "Fetching…" : $"No {p.Label()} servers fetched yet", "Press Fetch list.");
        gateItems.ReplaceAll(gateView.Select(GateItem));
        UpdateGateButtons();
    }

    void RefreshGateRow(VpnGateServer g)
    {
        for (int i = 0; i < gateItems.Count; i++)
            if (gateItems[i].Source is VpnGateServer s && GateKey(s) == GateKey(g)) { gateItems[i].Badges = GateItem(s).Badges; break; }
    }

    ListItem GateItem(VpnGateServer s)
    {
        var b = new List<BadgeInfo>();
        var c = gateChecks.TryGetValue(CheckKey(s), out var cc) ? cc : null;
        void CheckBadge(string label, int v)
        {
            if (v == -3) b.Add(new($"{label}checking…", Tint.Orange, G.Clock));
            else if (v == -2) b.Add(new($"{label}no answer", Tint.Red, G.Cancel));
            else if (v > 0) b.Add(new($"{label}active {v} ms", Tint.Green, G.Check));
        }
        if (c != null)
        {
            if (GateProto == VpnGateProtocol.L2tp) CheckBadge("", c.Udp);
            else { CheckBadge("UDP ", c.Udp); CheckBadge("TCP ", c.Tcp); }
        }
        if (GateInList(s)) b.Add(new("In list", Tint.Green, G.Check));
        if (GateProto == VpnGateProtocol.OpenVpn)
        {
            if (s.OvpnUdpPort > 0 && (c == null || c.Udp == -1)) b.Add(new($"UDP {s.OvpnUdpPort}", Tint.Accent));
            if (s.OvpnTcpPort > 0 && (c == null || c.Tcp == -1)) b.Add(new($"TCP {s.OvpnTcpPort}", Tint.Accent));
        }
        b.Add(new($"{s.SpeedMbps:0.0} Mbps", Tint.Accent, G.Speed));
        if (s.PingMs >= 0) b.Add(new($"{s.PingMs} ms", Tint.Orange, G.Clock));
        b.Add(new($"{s.Sessions} sessions", Tint.Accent, G.People));
        return new ListItem
        {
            Source = s, Mark = GateMulti ? RowMark.Check : RowMark.Radio, Title = s.DdnsHost.Length > 0 ? s.DdnsHost : GateKey(s), CountryCode = s.CountryCode, Badges = b,
            On = GateMulti ? gateChecked.Contains(GateKey(s)) : GateKey(s) == gateSelKey,
            Sub = string.Join("  ·  ", new[] { s.Country, s.Ip, s.Uptime, s.Operator }.Where(v => !string.IsNullOrWhiteSpace(v))),
        };
    }

    void UpdateGateButtons()
    {
        var p = GateProto;
        bool busy = gateFetching.Contains(p);
        gateClearBtn.IsEnabled = gateLists[p].Count > 0 && !busy;
        var info = gateInfos.TryGetValue(p, out var inf) ? inf : $"Press Fetch list to load the {p.Label()} servers.";
        if (GateMulti)
        {
            int n = GateCheckedView.Count;
            gateAllBtn.IsEnabled = gateAddAllBtn.IsEnabled = gateView.Count > 0;
            gateUnselBtn.IsEnabled = n > 0;
            gateAddBtn.Text = n > 0 ? $"Add selected ({n})" : "Add selected";
            gateAddBtn.IsEnabled = n > 0;
            gateCheckBtn.IsEnabled = n > 0;
            gateLabel.Text = n > 0 && !busy
                ? $"{gateView.Count} servers  ·  {n} selected  ·  click = select, double-click = add, right-click = more"
                : info;
            return;
        }
        var g = GateSelected;
        var c = g != null && gateChecks.TryGetValue(CheckKey(g), out var cc) ? cc : null;
        gateAddBtn.Text = "Download & add";
        gateCheckBtn.IsEnabled = g != null && !(c != null && (c.Udp == -3 || c.Tcp == -3));
        gateAddBtn.IsEnabled = g != null && !gateDownloading;
        gateLabel.Text = info;
        if (g != null) gateLabel.Text = $"{g.Country} · {GateKey(g)}  ·  " + CheckText(c, g) + "  ·  double-click = Check active";
    }

    /// <summary>Check active: the selected OpenVPN server, or every checked L2TP server (16 at a time).</summary>
    async void GateCheckSelected()
    {
        if (!GateMulti) { if (GateSelected is { } g) await GateCheckAsync(g); return; }
        var list = GateCheckedView;
        if (list.Count == 0) return;
        using var sem = new SemaphoreSlim(16);
        await Task.WhenAll(list.Select(async g =>
        {
            await sem.WaitAsync();
            try { await GateCheckAsync(g); } finally { sem.Release(); }
        }));
        int ok = list.Count(g => gateChecks.TryGetValue(CheckKey(g), out var c) && c.Udp > 0);
        gateInfos[GateProto] = $"Check active: {ok} / {list.Count} selected servers answered";
        UpdateGateButtons();
    }

    /// <summary>v2.2: empties the L2TP / OpenVPN list (like SSTP) so another mirror can be fetched.</summary>
    void GateClear()
    {
        var p = GateProto;
        if (gateFetching.Contains(p)) return;
        gateLists[p] = new();
        if (p == VpnGateProtocol.L2tp) gateChecked.Clear();
        gateSelKey = null;
        gateInfos[p] = "List cleared – pick a mirror (or type one) and press Fetch list.";
        FillGateList();
        core.Log.I($"Discover: {p.Label()} list cleared");
    }

    ServerEntry L2tpEntry(VpnGateServer g)
    {
        var h = GateKey(g);
        var c = gateChecks.TryGetValue(VpnGateProtocol.L2tp + "|" + h, out var cc) ? cc : null;
        return new ServerEntry
        {
            Protocol = TunnelProtocol.L2tp, Host = h, Port = 500, L2tpPsk = "vpn",
            Name = $"{g.Country} · {(g.DdnsHost.Length > 0 ? g.DdnsHost.Split('.')[0] : h)}",
            Country = g.Country, CountryCode = g.CountryCode, SpeedMbps = g.SpeedMbps, PingMs = c?.Udp > 0 ? c.Udp : g.PingMs,
            SniHint = g.DdnsHost, StatusNote = c?.Udp > 0 ? $"Check active: {c.Udp} ms" : "",
        };
    }

    /// <summary>v2.2: multi-select import for L2TP/IPsec (Add selected / Add all), duplicates skipped.</summary>
    void GateImportL2tp(List<VpnGateServer> list)
    {
        if (list.Count == 0) { core.Toast("Nothing to add – fetch the list and select some servers first."); return; }
        var keys = S.Servers.Where(x => x.Protocol == TunnelProtocol.L2tp)
            .SelectMany(x => new[] { x.Host, x.SniHint, x.FallbackIp }).Where(k => k.Length > 0).Select(k => k.ToLowerInvariant()).ToHashSet();
        bool first = !S.Servers.Any(x => x.Protocol == TunnelProtocol.L2tp);
        var added = new List<ServerEntry>();
        foreach (var g in list)
        {
            var ks = new[] { GateKey(g), g.DdnsHost, g.Ip }.Where(k => k.Length > 0).Select(k => k.ToLowerInvariant()).ToList();
            if (ks.Any(keys.Contains)) continue;
            keys.UnionWith(ks);
            var e = L2tpEntry(g);
            S.Servers.Add(e);
            added.Add(e);
        }
        if (first && added.Count > 0) S.SelectServer(added[0]);
        core.SaveServers();
        if (added.Any(e => e.CountryCode.Length == 0)) Task.Run(() => GeoIp.Fill(S));
        core.Log.I($"Imported {added.Count} L2TP/IPsec server(s) ({list.Count - added.Count} duplicates skipped)");
        gateInfos[VpnGateProtocol.L2tp] = $"Added {added.Count} server(s) to Home → L2TP" + (added.Count < list.Count ? $" ({list.Count - added.Count} already in the list)" : "");
        gateChecked.Clear();
        FillGateList();
    }

    string CheckText(GateCheck? c, VpnGateServer g)
    {
        if (c == null) return "not checked";
        static string One(int v) => v switch { -3 => "checking…", -2 => "no answer", -1 => "–", _ => $"active, {v} ms" };
        if (GateProto == VpnGateProtocol.L2tp) return "IKE " + One(c.Udp);
        var parts = new List<string>();
        if (g.OvpnUdpPort > 0) parts.Add($"UDP {One(c.Udp)}");
        if (g.OvpnTcpPort > 0) parts.Add($"TCP {One(c.Tcp)}");
        return string.Join("  ·  ", parts);
    }

    async Task GateCheckAsync(VpnGateServer g)
    {
        var p = GateProto;
        var key = CheckKey(g);
        var c = gateChecks.TryGetValue(key, out var old) ? old : gateChecks[key] = new GateCheck();
        var h = GateKey(g);
        var jobs = new List<Task>();
        if (p == VpnGateProtocol.L2tp)
        {
            c.Udp = -3;
            jobs.Add(Task.Run(() => { try { c.Udp = IpsecTransport.Probe(h, 4000); } catch { c.Udp = -2; } }));
        }
        else
        {
            if (g.OvpnUdpPort > 0) { c.Udp = -3; jobs.Add(Task.Run(() => { try { c.Udp = OpenVpnClient.Probe(h, g.OvpnUdpPort, false, 5000); } catch { c.Udp = -2; } })); }
            if (g.OvpnTcpPort > 0) { c.Tcp = -3; jobs.Add(Task.Run(() => { try { c.Tcp = OpenVpnClient.Probe(h, g.OvpnTcpPort, true, 6000); } catch { c.Tcp = -2; } })); }
        }
        UpdateGateButtons(); RefreshGateRow(g);
        await Task.WhenAll(jobs);
        core.Log.I($"Check active · {p.Label()} {h}: {CheckText(c, g)}");
        UpdateGateButtons(); RefreshGateRow(g);
    }

    MenuBuilder GateRowMenu(VpnGateServer g)
    {
        var m = new MenuBuilder();
        m.Item("Check active", () => _ = GateCheckAsync(g));
        if (GateProto == VpnGateProtocol.OpenVpn)
        {
            if (g.OvpnUdpPort > 0) m.Item($"Download & add  ·  UDP {g.OvpnUdpPort}", () => _ = GateDownloadAsync(g, false));
            if (g.OvpnTcpPort > 0) m.Item($"Download & add  ·  TCP {g.OvpnTcpPort}", () => _ = GateDownloadAsync(g, true));
        }
        else m.Item("Add to L2TP", () => GateAddL2tp(g));
        m.Separator();
        m.Item("Copy IP address", () => core.CopyText(GateKey(g)));
        return m;
    }

    void GateAdd(VpnGateServer g, Control anchor)
    {
        if (GateProto == VpnGateProtocol.L2tp) { GateAddL2tp(g); return; }
        if (g.OvpnUdpPort > 0 && g.OvpnTcpPort > 0)
        {
            var c = gateChecks.TryGetValue(CheckKey(g), out var cc) ? cc : null;
            var m = new MenuBuilder();
            static string Note(int v) => v > 0 ? $"  ·  {v} ms" : v == -2 ? "  ·  no answer" : "";
            m.Item($"UDP {g.OvpnUdpPort}  (faster){Note(c?.Udp ?? -1)}", () => _ = GateDownloadAsync(g, false));
            m.Item($"TCP {g.OvpnTcpPort}  (passes stricter firewalls){Note(c?.Tcp ?? -1)}", () => _ = GateDownloadAsync(g, true));
            m.Menu.Placement = Avalonia.Controls.PlacementMode.TopEdgeAlignedRight;
            m.Menu.VerticalOffset = -4;
            m.Menu.Open(anchor);
            return;
        }
        _ = GateDownloadAsync(g, g.OvpnUdpPort <= 0);
    }

    async Task GateDownloadAsync(VpnGateServer g, bool tcp)
    {
        int port = tcp ? g.OvpnTcpPort : g.OvpnUdpPort;
        var h = GateKey(g);
        if (S.Servers.Any(x => x.Protocol == TunnelProtocol.OpenVpn && x.Host == h && x.Port == port && x.OvpnTcp == tcp))
        { core.Toast("That OpenVPN server is already on Home."); return; }
        gateDownloading = true; UpdateGateButtons();
        gateLabel.Text = $"Downloading the profile of {h} ({(tcp ? "TCP" : "UDP")} {port})…";
        try
        {
            var proxy = FetchProxy();
            var text = await Task.Run(() => VpnGateFetcher.DownloadOpenVpnAsync(g, tcp, proxy, core.Log));
            var pr = OvpnProfile.Parse(text);
            var r = pr.Remotes[0];
            var c = gateChecks.TryGetValue(CheckKey(g), out var cc) ? cc : null;
            int rtt = c == null ? -1 : tcp ? c.Tcp : c.Udp;
            core.AddServer(new ServerEntry
            {
                Protocol = TunnelProtocol.OpenVpn, Host = r.Host, Port = r.Port, OvpnTcp = r.Tcp, OvpnText = text.Replace("\r\n", "\n"),
                Name = $"{g.Country} · {(g.DdnsHost.Length > 0 ? g.DdnsHost.Split('.')[0] : h)} · {(r.Tcp ? "TCP" : "UDP")}",
                Country = g.Country, CountryCode = g.CountryCode, SpeedMbps = g.SpeedMbps, PingMs = rtt > 0 ? rtt : g.PingMs,
                StatusNote = rtt > 0 ? $"Check active: {rtt} ms" : "",
            });
            gateInfos[GateProto] = $"Added {h} ({(r.Tcp ? "TCP" : "UDP")} {r.Port}) to Home → OpenVPN";
        }
        catch (Exception e)
        {
            core.Log.E("OpenVPN profile download failed: " + e.Message);
            gateInfos[GateProto] = "Download failed: " + e.Message;
        }
        finally
        {
            gateDownloading = false;
            UpdateGateButtons(); gateLabel.Text = gateInfos[GateProto]; RefreshGateRow(g);
        }
    }

    void GateAddL2tp(VpnGateServer g)
    {
        var h = GateKey(g);
        if (S.Servers.Any(x => x.Protocol == TunnelProtocol.L2tp && (x.Host == h || x.Host.Equals(g.DdnsHost, StringComparison.OrdinalIgnoreCase))))
        { core.Toast("That L2TP server is already on Home."); return; }
        core.AddServer(L2tpEntry(g));
        gateInfos[GateProto] = $"Added {h} to Home → L2TP";
        UpdateGateButtons(); gateLabel.Text = gateInfos[GateProto]; RefreshGateRow(g);
    }

    bool GateInList(VpnGateServer g)
    {
        var h = GateKey(g);
        var p = GateProto == VpnGateProtocol.L2tp ? TunnelProtocol.L2tp : TunnelProtocol.OpenVpn;
        return S.Servers.Any(x => x.Protocol == p && (x.Host == h || (g.DdnsHost.Length > 0 && x.Host.Equals(g.DdnsHost, StringComparison.OrdinalIgnoreCase))));
    }

    // ================================================================ V2Ray subscriptions

    readonly RangeCollection<ListItem> subItems = new();
    TextBox subName = null!, subUrl = null!;
    Tunnelix.Desktop.Controls.ToggleSwitch subHttp = null!;
    TextBlock subInfo = null!;
    FlatButton subUpdateAll = null!;
    CardListHost subList = null!;

    Control BuildV2()
    {
        subName = UiKit.Input("", "Name").Min(130, 200);
        subUrl = UiKit.Input("", "https://…  link (optional)").Min(220);
        subUrl.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; AddSub(); } };
        subName.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; AddSub(); } };
        var add = UiKit.Button("Add", G.Add, ButtonKind.Primary, AddSub).Right();
        subHttp = UiKit.Toggle(false, v => { if (v) _ = ConfirmHttp(); });
        FlatButton presets = null!;
        presets = UiKit.Button("Presets", G.Chevron, ButtonKind.Secondary, () =>
        {
            var m = new MenuBuilder();
            foreach (var (n, u) in V2Store.Presets) m.Item(n, () => { subName.Text = n; subUrl.Text = u; });
            m.ShowBelow(presets);
        }).Right();
        var card = TopCard(
            new SectionTitle { Text = "Add a subscription", Glyph = G.Link },
            UiKit.Bar(subName, subUrl, presets, add),
            new SettingRow("Allow http:// link", "Not encrypted – at your own risk", subHttp) { Divider = false },
            UiKit.Hint("Without a link the subscription is a named group: select it on Home and paste servers into it. Auto-update interval: Settings → Auto-update."));

        var title = UiKit.Title("Your subscriptions");
        title.Margin = new Thickness(0, 18, 0, 10);
        DockPanel.SetDock(title, Dock.Top);
        subList = new CardListHost(66, G.Link, "No subscriptions yet", "Enter a name (and a link, or pick a preset) and press Add.") { Items = subItems };
        subList.UpdateClicked += (li, _b) =>
        {
            if (li.Source is not V2Sub s) return;
            if (s.Url.Length == 0) { core.Vm.HomeTab = 3; core.ShowPage(0); core.ShowSub(s.Id); }
            else _ = core.UpdateSubs(new[] { s });
        };
        subList.MoreClicked += (li, b) => { if (li.Source is V2Sub s) core.SubMenu(s, b, false); };
        subList.RowClicked += (li, e) => { if (e.InitialPressMouseButton == MouseButton.Right && li.Source is V2Sub s) core.SubMenu(s, subList, true); };

        subInfo = UiKit.Info(core.SubInfo).Min(140);
        subUpdateAll = UiKit.Button("Update all", G.Refresh, ButtonKind.Primary, () => _ = core.UpdateSubs(core.V2.Subs.ToList())).Right();   // groups without a link are skipped
        subUpdateAll.MinWidth = 130;
        var paste = UiKit.Button("Import links from clipboard", G.Copy, ButtonKind.Secondary, core.PasteV2FromClipboard).Right();
        var bottom = BottomBar(subInfo, paste, subUpdateAll);
        var dock = new DockPanel();
        dock.Children.Add(card); dock.Children.Add(title); dock.Children.Add(bottom); dock.Children.Add(subList);
        return dock;
    }

    void AddSub()
    {
        var err = core.AddSubscription(subName.T(), subUrl.T(), subHttp.IsChecked);
        UiKit.SetError(subName, err != null && subName.T().Trim().Length == 0 && subUrl.T().Trim().Length == 0 ? err : null);
        UiKit.SetError(subUrl, err != null && !(subName.T().Trim().Length == 0 && subUrl.T().Trim().Length == 0) ? err : null);
        if (err != null) return;
        subUrl.Text = ""; subName.Text = ""; subHttp.IsChecked = false;
    }

    async Task ConfirmHttp()
    {
        if (await Dialogs.Confirm(core.Window, "Allow an unencrypted link?", "http:// links are not encrypted: anyone on the network path can read or change the server list. Use them at your own risk.", "Allow")) return;
        subHttp.IsChecked = false;
    }

    void FillSubs()
    {
        if (subInfo == null) return;
        subInfo.Text = core.SubInfo;
        subUpdateAll.IsEnabled = !core.SubBusy;
        subUpdateAll.Text = core.SubBusy ? "Updating…" : "Update all";
        var subs = core.V2.Subs;
        bool same = subItems.Count == subs.Count && subItems.Zip(subs).All(x => ReferenceEquals(x.First.Source, x.Second));
        if (!same) subItems.ReplaceAll(subs.Select(s => new ListItem { Source = s, Mark = RowMark.Icon, Glyph = G.Link, Buttons = true }));
        foreach (var li in subItems)
        {
            var s = (V2Sub)li.Source!;
            li.Title = s.Name.Length > 0 ? s.Name : s.Url;
            li.Sub = s.Url.Length == 0
                ? $"{core.V2.Servers.Count(x => x.SubId == s.Id)} servers  ·  no link – select it on Home and paste servers into it"
                : (s.Error.Length > 0 ? "⚠ " + s.Error : $"{s.Count} servers") + (s.Updated is DateTime t ? "  ·  updated " + Fmt.Ago(t) : "  ·  never updated") + (s.AutoUpdate ? "" : "  ·  manual") + "  ·  " + s.Url;
        }
    }
}
