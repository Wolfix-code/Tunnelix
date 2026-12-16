using Avalonia.Controls;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>V2Ray (Xray-core): Home list, filters, tests, connect / failover and subscriptions.</summary>
public sealed partial class AppCore
{
    List<V2Server> v2View = new();
    readonly Dictionary<string, ServerRow> v2Rows = new();
    string v2Proto = "", v2Trans = "", v2Country = "";
    readonly HashSet<string> v2Tried = new();
    bool v2Dirty;
    public bool SubBusy { get; private set; }
    public string SubInfo { get; private set; } = "Add a subscription – its servers appear on the Home page under V2Ray.";
    public static readonly int[] SubHours = { 0, 3, 6, 12, 24 };
    public static readonly string[] Fingerprints = { "chrome", "firefox", "safari", "edge", "ios", "android", "360", "qq", "random", "randomized" };

    void InitV2()
    {
        V2.Changed += () => v2Dirty = true;
        V2Tester.Changed += () => v2Dirty = true;
        V2Tester.Finished += kind =>
        {
            int okN = V2Tester.Ok, n = V2Tester.Total;
            Log.I(kind switch
            {
                "ping" => $"TCP ping finished: {okN} / {n} reachable",
                "speed" => $"Download speed test finished: {okN} / {n} measured",
                _ => $"Real delay test finished: {okN} / {n} working{V2Tester.LastDetail}",
            });
            v2Dirty = true;
        };
        Tunnel.NextV2 = NextV2;
        Vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.V2Search)) RefreshV2(); };
        v2Timer.Tick += (_, _) => V2Pulse();
        if (!Live) return;
        RequestLog.Init();
        v2Timer.Start();
        subTimer.Tick += (_, _) => { AutoUpdateSubs(); AutoUpdateMirrors(); };
        subTimer.Start();
        Task.Run(XrayCore.KillStale);
        Avalonia.Threading.DispatcherTimer.RunOnce(() => { AutoUpdateSubs(); AutoUpdateMirrors(); }, TimeSpan.FromSeconds(15));
    }

    void V2Pulse()
    {
        if (!v2Dirty) return;
        v2Dirty = false;
        RefreshV2();
        UpdateV2TestBanner();
        SubsChanged?.Invoke();
    }

    /// <summary>Current Home subscription filter; falls back to "all" when its subscription was deleted.</summary>
    string SubFilter
    {
        get
        {
            var f = Settings.V2SubFilter;
            if (f.Length > 0 && f != "-" && !V2.Subs.Any(x => x.Id == f)) { Settings.V2SubFilter = ""; return ""; }
            return f;
        }
    }

    bool Matches(V2Server s)
    {
        var sf = SubFilter;
        if (sf == "-" ? s.SubId.Length > 0 : sf.Length > 0 && s.SubId != sf) return false;
        if (v2Proto.Length > 0 && s.Protocol != v2Proto) return false;
        if (v2Trans.Length > 0)
        {
            if (v2Trans[0] == '@') { if (s.Security != v2Trans[1..]) return false; }
            else if ((s.Protocol == "hysteria2" ? "hysteria" : s.Network) != v2Trans) return false;
        }
        if (v2Country == "?" && s.CountryCode.Length == 2) return false;
        if (v2Country.Length == 2 && s.CountryCode != v2Country) return false;
        var q = Vm.V2Search.Trim();
        if (q.Length > 0)
        {
            if (!(s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || s.Host.Contains(q, StringComparison.OrdinalIgnoreCase)
                  || s.Country.Contains(q, StringComparison.OrdinalIgnoreCase) || Countries.NameForCode(s.CountryCode).Contains(q, StringComparison.OrdinalIgnoreCase)
                  || s.ProtocolLabel.Contains(q, StringComparison.OrdinalIgnoreCase) || s.TransportLabel.Contains(q, StringComparison.OrdinalIgnoreCase))) return false;
        }
        return true;
    }

    static int DelayKey(V2Server s) => s.DelayMs > 0 ? s.DelayMs : s.DelayMs == -1 ? 100000 : 200000;
    static int PingKey(V2Server s) => s.PingMs > 0 ? s.PingMs : s.PingMs == -1 ? 100000 : 200000;

    public void RefreshV2()
    {
        // v2.2: the stored order is shown as is – sorting is a one-time action (sort menu), so testing or
        // connecting never reshuffles the list
        IEnumerable<V2Server> q = V2.Servers.Where(Matches);
        // v2.2: the list order never changes on connect – the connected server stays where it is
        v2View = q.ToList();
        var st = Tunnel.State;
        var selId = V2.Selected()?.Id;
        var rows = new List<ServerRow>(v2View.Count);
        foreach (var s in v2View)
        {
            if (!v2Rows.TryGetValue(s.Id, out var r)) v2Rows[s.Id] = r = new ServerRow();
            r.Source = s;
            bool active = Tunnel.V2?.Id == s.Id && st != VpnState.Disconnected;
            bool connected = active && st == VpnState.Connected;
            bool testing = V2Tester.Running.ContainsKey(s.Id);
            r.Name = s.Name;
            r.Sub = $"{s.ProtocolLabel}  ·  {s.TransportLabel}  ·  {s.Address}";
            r.CountryCode = s.CountryCode;
            r.Selected = s.Id == selId;
            r.Active = active; r.Connected = connected; r.Testing = testing;
            var b = new List<BadgeInfo>();
            if (active) b.Add(new(MainViewModel.StateTextFor(st).TrimEnd('…'), connected ? Tint.Green : Tint.Orange, connected ? G.Lock : null));
            else if (testing) b.Add(new("Testing…", Tint.Orange));
            if (s.DelayMs > 0) b.Add(new($"{s.DelayMs} ms", s.DelayMs < 400 ? Tint.Green : s.DelayMs < 1000 ? Tint.Orange : Tint.Red, G.Bolt));
            else if (s.DelayMs == -2) b.Add(new("timeout", Tint.Red, G.Cancel));
            if (s.DlKbps > 0) b.Add(new("↓ " + SpeedTest.Format(s.DlKbps), Tint.Green, G.Download));
            else if (s.DlKbps == -2) b.Add(new("speed test failed", Tint.Red, G.Download));
            if (s.PingMs > 0) b.Add(new($"ping {s.PingMs}", Tint.Accent, G.Clock));
            else if (s.PingMs == -2 && s.DelayMs <= 0) b.Add(new("no ping", Tint.Red));
            if (!SameBadges(r.Badges, b)) r.Badges = b;
            rows.Add(r);
        }
        Sync(Vm.V2Servers, rows);
        if (v2Rows.Count > V2.Servers.Count + 64)
        {
            var ids = V2.Servers.Select(s => s.Id).ToHashSet();
            foreach (var id in v2Rows.Keys.Where(k => !ids.Contains(k)).ToList()) v2Rows.Remove(id);
        }
        int ok = V2.Servers.Count(s => s.DelayMs > 0);
        int total = V2.Servers.Count;
        Vm.V2Title = total == 0 ? "V2Ray servers" : $"V2Ray servers   {(v2View.Count != total ? $"{v2View.Count} of {total}" : total.ToString())}" + (ok > 0 ? $"  ·  {ok} ✓" : "");
    }

    void UpdateV2TestBanner()
    {
        bool busy = V2Tester.Busy;
        Vm.V2Testing = busy;
        if (busy) Vm.V2TestText = V2Tester.Kind switch { "ping" => "TCP ping", "speed" => "Download speed test", _ => "Real delay test" }
            + $"…  {V2Tester.Done} / {V2Tester.Total} done  ·  {V2Tester.Ok} " + V2Tester.Kind switch { "ping" => "reachable", "speed" => "measured", _ => "working" };
    }

    public void StopV2Test() => V2Tester.Cancel();

    void SelectV2(V2Server s)
    {
        if (V2.SelectedId == s.Id) return;
        V2.SelectedId = s.Id; if (Live) V2.Save();
        RefreshV2(); UpdateHero(); UpdateMini();
    }

    // ------------------------------------------------------------------ filters

    static readonly (string, string)[] ProtoFilters = { ("", "All protocols"), ("vless", "VLESS"), ("vmess", "VMess"), ("trojan", "Trojan"), ("ss", "Shadowsocks"), ("hysteria2", "Hysteria2") };
    static readonly (string, string)[] TransFilters = { ("", "All transports"), ("tcp", "TCP"), ("ws", "WebSocket"), ("grpc", "gRPC"), ("xhttp", "XHTTP"), ("httpupgrade", "HTTPUpgrade"), ("kcp", "mKCP"), ("hysteria", "QUIC (Hysteria2)"), ("@reality", "REALITY"), ("@tls", "TLS"), ("@none", "No TLS") };

    void FilterTexts()
    {
        Vm.ProtoFilterText = v2Proto.Length == 0 ? "Protocol" : ProtoFilters.First(f => f.Item1 == v2Proto).Item2;
        Vm.TransFilterText = v2Trans.Length == 0 ? "Transport" : TransFilters.First(f => f.Item1 == v2Trans).Item2;
        Vm.CountryFilterText = v2Country.Length == 0 ? "Country" : v2Country == "?" ? "Unknown" : Countries.NameForCode(v2Country) is { Length: > 0 } n ? n : v2Country.ToUpperInvariant();
        var sf = SubFilter;
        Vm.SubFilterText = sf == "" ? "All subscriptions" : sf == "-" ? "Added by hand" : V2.Subs.FirstOrDefault(x => x.Id == sf)?.Name is { Length: > 0 } sn ? sn : "Subscription";
    }

    /// <summary>Shows only the servers of one subscription on Home ("" = all, "-" = added by hand).</summary>
    public void ShowSub(string key)
    {
        Settings.V2SubFilter = key; Save();
        FilterTexts(); RefreshV2();
    }

    public void SubFilterMenu(Control b)
    {
        var m = new MenuBuilder(checks: true);
        var cur = SubFilter;
        m.Item($"All subscriptions  ({V2.Servers.Count})", () => ShowSub(""), check: cur == "");
        foreach (var s in V2.Subs.ToList())
            m.Item($"{s.Name}  ({V2.Servers.Count(x => x.SubId == s.Id)})", () => ShowSub(s.Id), check: cur == s.Id);
        int manual = V2.Servers.Count(x => x.SubId.Length == 0);
        if (manual > 0 || cur == "-") m.Item($"Added by hand  ({manual})", () => ShowSub("-"), check: cur == "-");
        m.ShowBelow(b);
    }

    void FilterMenu(Control b, (string value, string text)[] items, string current, Action<string> set)
    {
        var m = new MenuBuilder(checks: true);
        foreach (var (value, text) in items)
            m.Item(text, () => { set(value); FilterTexts(); RefreshV2(); }, check: value == current);
        m.ShowBelow(b);
    }

    public void ProtoFilterMenu(Control b) => FilterMenu(b, ProtoFilters, v2Proto, v => v2Proto = v);
    public void TransFilterMenu(Control b) => FilterMenu(b, TransFilters, v2Trans, v => v2Trans = v);

    public void CountryFilterMenu(Control b)
    {
        var counts = V2.Servers.GroupBy(s => s.CountryCode.Length == 2 ? s.CountryCode : "?").Select(g => (code: g.Key, n: g.Count()))
            .OrderByDescending(x => x.n).ToList();
        var items = new List<(string, string)> { ("", "All countries") };
        foreach (var (code, n) in counts.Take(40))
            items.Add((code, code == "?" ? $"Unknown  ({n})" : $"{(Countries.NameForCode(code) is { Length: > 0 } nm ? nm : code.ToUpperInvariant())}  ({n})"));
        FilterMenu(b, items.ToArray(), v2Country, v => v2Country = v);
    }

    // ------------------------------------------------------------------ adding

    public void AddV2Text(string text, bool fromBox)
    {
        text = text.Trim();
        if (text.Length == 0) { if (fromBox) PasteV2FromClipboard(); return; }
        // a subscription without a link is a group: links pasted while it is selected on Home go into it
        var group = V2.Subs.FirstOrDefault(x => x.Id == SubFilter && x.Url.Length == 0);
        var (added, dup, uns, bad) = V2.AddLinks(text, group?.Id ?? "");
        // v2.3: wireguard:// links in the same text go to the WireGuard list
        int wg = 0;
        if (text.Contains("wireguard://", StringComparison.OrdinalIgnoreCase))
        {
            var wl = WgConfig.ParseMany(string.Join("\n", text.Split('\n').Select(l => l.Trim()).Where(l => l.StartsWith("wireguard://", StringComparison.OrdinalIgnoreCase))));
            if (wl.Count > 0) wg = AddWgConfigs(wl, null, "V2Ray paste", quiet: true);
            if (wg > 0 && added == 0 && dup == 0 && uns == 0 && bad == 0)
            {
                if (fromBox) Vm.V2PasteText = "";
                Toast($"{wg} WireGuard config(s) added – they are on Home › WireGuard.");
                return;
            }
        }
        var msg = added > 0 ? $"{added} server(s) added" + (group != null ? $" to {group.Name}" : "") : "No new servers";
        if (dup > 0) msg += $", {dup} duplicate(s) skipped";
        if (uns > 0) msg += $", {uns} unsupported (TUIC / Hysteria v1 / plain-text VLESS·Trojan…)";
        if (bad > 0) msg += $", {bad} invalid";
        if (wg > 0) msg += $", {wg} WireGuard config(s) added to Home › WireGuard";
        if (fromBox)
        {
            if (added > 0 || dup > 0) Vm.V2PasteText = "";
            else if (Window?.HomePage.V2PasteBox is { } box) DataValidationErrors.SetError(box, new Exception("No valid link"));
        }
        Toast(msg + ".");
        if (added > 0)
        {
            RefreshV2();
            if (v2Rows.TryGetValue(V2.Servers[^1].Id, out var row)) Window?.HomePage.ScrollToRow(row);
        }
    }

    public async void PasteV2FromClipboard()
    {
        var t = await ClipboardText();
        if (string.IsNullOrWhiteSpace(t)) { Toast("The clipboard is empty – copy one or more vless:// vmess:// trojan:// ss:// hy2:// links first."); return; }
        var one = t.Trim();
        if (!one.Contains('\n') && !V2Link.LooksLikeLink(one) && Uri.TryCreate(one, UriKind.Absolute, out var su) && su.Scheme is "http" or "https")
        {
            if (AddSubscription(su.Host, one, allowHttp: false) is { } err) Toast(err);
            return;
        }
        AddV2Text(t, false);
    }

    // ------------------------------------------------------------------ v2.2: QR codes, manual entry, editing

    public void V2QrMenu(Control anchor)
    {
        var m = new MenuBuilder();
        if (QrReader.CanScanScreen) m.Item("Scan the screen for QR codes", ScanQrScreen);
        m.Item("QR code from an image file…", ScanQrFiles);
        m.Item("QR code from the clipboard (image)", ScanQrClipboard);
        m.Separator();
        m.Item("Add a server by hand…", AddV2Manual);
        m.ShowBelow(anchor);
    }

    async void ScanQrScreen()
    {
        var w = Window;
        var prev = w?.WindowState ?? WindowState.Normal;
        List<string> codes = new();
        try
        {
            // the QR code is usually behind Tunnelix (browser, messenger): step aside while the screen is read
            if (w != null) w.WindowState = WindowState.Minimized;
            await Task.Delay(450);
            codes = await Task.Run(QrReader.ScanScreen);
        }
        catch (Exception e) { Log.W("Screen scan failed: " + e.Message); }
        finally { if (w != null) { w.WindowState = prev == WindowState.Minimized ? WindowState.Normal : prev; w.Activate(); } }
        AddQrCodes(codes, "on the screen – show the QR code fully and try again");
    }

    async void ScanQrFiles()
    {
        var files = await OpenFiles("Choose QR code images", "Images", new[] { "*.png", "*.jpg", "*.jpeg", "*.bmp", "*.gif", "*.webp" }, multi: true);
        if (files.Count == 0) return;
        var codes = await Task.Run(() =>
        {
            var all = new List<string>();
            foreach (var f in files)
            {
                try { all.AddRange(QrReader.DecodeFile(f)); }
                catch (Exception e) { Log.W($"QR code: cannot read {Path.GetFileName(f)}: {e.Message}"); }
            }
            return all;
        });
        AddQrCodes(codes, files.Count == 1 ? "in the picture" : "in the pictures");
    }

    async void ScanQrClipboard()
    {
        Avalonia.Media.Imaging.Bitmap? bmp = null;
        try { if (Clipboard is { } c) bmp = await Avalonia.Input.Platform.ClipboardExtensions.TryGetBitmapAsync(c); }
        catch (Exception e) { Log.D("Clipboard image: " + e.Message); }
        if (bmp == null) { Toast("The clipboard holds no picture – copy a QR code image first (for example right-click → Copy image)."); return; }
        List<string> codes;
        try { codes = await Task.Run(() => QrReader.Decode(bmp)); }
        finally { bmp.Dispose(); }
        AddQrCodes(codes, "in the clipboard picture");
    }

    async void AddQrCodes(List<string> codes, string where)
    {
        if (codes.Count == 0) { Toast($"No QR code found {where}."); return; }
        Log.I($"QR code: {codes.Count} code(s) read");
        var one = codes[0].Trim();
        if (codes.Count == 1 && !V2Link.LooksLikeLink(one) && Uri.TryCreate(one, UriKind.Absolute, out var su) && su.Scheme is "http" or "https")
        {
            if (V2.Subs.Any(x => string.Equals(x.Url.Trim(), one, StringComparison.OrdinalIgnoreCase))) { Toast("This subscription is already added."); return; }
            bool http = su.Scheme == "http";
            if (!await Dialogs.Confirm(Window, $"Add the subscription {su.Host}?",
                    http ? "The QR code holds an http:// subscription. http:// is not encrypted: anyone on the network path can read or change the server list."
                         : "The QR code holds a subscription address. Its servers are downloaded now and on every update.",
                    "Add", danger: http)) return;
            if (AddSubscription(su.Host, one, allowHttp: http) is { } err) Toast(err);
            else Log.I($"Subscription added from a QR code: {su.Host}");
            return;
        }
        var text = string.Join("\n", codes);
        if (AddWgQr(text)) return;      // v2.3: wireguard:// links / WireGuard .conf QR codes go to the WireGuard list
        var (ok, _, _) = V2Link.ParseMany(text);
        if (ok.Count == 0 && !codes.Any(V2Link.LooksLikeLink)) { Toast("The QR code holds no V2Ray share link."); return; }
        AddV2Text(text, false);
    }

    async void AddV2Manual()
    {
        var s = new V2Server { Protocol = "vless", Port = 443, Network = "tcp", Security = "tls", Encryption = "none" };
        if (!await V2EditDialog.Show(Window, this, s, isNew: true)) return;
        if (V2.Servers.Any(x => x.Key == s.Key)) { Toast("This server is already in the list."); return; }
        var group = V2.Subs.FirstOrDefault(x => x.Id == SubFilter && x.Url.Length == 0);
        s.SubId = group?.Id ?? "";
        V2.Servers.Add(s);
        if (V2.SelectedId.Length == 0) V2.SelectedId = s.Id;
        V2.Save(); V2.GeoLookup(new[] { s });
        Toast($"{s.Name} added.");
        RefreshV2(); UpdateHero();
        if (v2Rows.TryGetValue(s.Id, out var row)) Window?.HomePage.ScrollToRow(row);
    }

    async void EditV2(V2Server s)
    {
        if (!await V2EditDialog.Show(Window, this, s, isNew: false)) return;
        V2.Save(); V2.GeoLookup(new[] { s });
        RefreshV2(); UpdateHero();
        if (V2.Servers.Any(x => x.Id != s.Id && x.Key == s.Key)) Toast("Saved. Another server in the list has the same settings.");
        else Toast(Tunnel.IsActive && Tunnel.V2?.Id == s.Id ? "Saved – reconnect to use the changes." : "Saved.");
    }

    // ------------------------------------------------------------------ menus

    public void V2TestMenu(Control anchor)
    {
        var m = new MenuBuilder();
        if (V2Tester.Busy) m.Item("Stop the test", V2Tester.Cancel);
        var list = v2View.ToList();
        string n = list.Count == V2.Servers.Count ? $"all {list.Count}" : $"{list.Count} shown";
        m.Item($"Smart test ({n}): TCP ping → real delay", () => SmartTest(list));
        m.Item($"Real delay ({n})", () => V2Tester.RealDelay(list));
        m.Item($"TCP ping ({n})  ·  ICMP for Hysteria2", () => V2Tester.Ping(list));
        m.Separator();
        m.Item("Real delay – untested only", () => V2Tester.RealDelay(list.Where(s => s.DelayMs == -1).ToList()));
        m.Item("Real delay – working ✓ only (re-check)", () => V2Tester.RealDelay(list.Where(s => s.DelayMs > 0).ToList()));
        m.Separator();
        var working = list.Where(s => s.DelayMs > 0).ToList();
        m.Item($"Download speed test – working ✓ only ({working.Count})", () => V2SpeedTest(working), enabled: working.Count > 0);
        m.Item($"Download speed test ({n})  ·  one at a time, up to {SpeedTest.MaxMs / 1000} s each", () => V2SpeedTest(list));
        m.ShowBelow(anchor);
    }

    void SmartTest(List<V2Server> list)
    {
        if (list.Count == 0) return;
        V2Tester.Ping(list, () => Settings.Ui?.Post(_ =>
        {
            var alive = list.Where(s => s.PingMs > 0).ToList();
            foreach (var s in list.Where(s => s.PingMs == -2)) s.DelayMs = -2;
            if (alive.Count > 0) V2Tester.RealDelay(alive);
        }, null));
    }

    /// <summary>v2.2: download speed through each server, one at a time.</summary>
    void V2SpeedTest(IReadOnlyList<V2Server> list)
    {
        if (list.Count == 0) { Toast("No servers to test."); return; }
        if (Tunnel.IsActive) Toast("Tip: disconnect first – otherwise the speed test runs through the active VPN.");
        V2Tester.Speed(list);
    }

    public void V2SortMenu(Control anchor)
    {
        var m = new MenuBuilder(checks: true);
        void Add(int id, string text) => m.Item(text, () => SortV2Once(id));
        Add(0, "Lowest real delay first");
        Add(1, "Lowest ping first");
        Add(2, "Name (A–Z)");
        Add(3, "Country (A–Z)");
        Add(4, "Protocol");
        Add(5, "Fastest download first (speed test)");
        m.ShowBelow(anchor);
    }

    /** v2.2: sorts the saved list once (stable); afterwards the order stays until the user sorts or moves again. */
    void SortV2Once(int id)
    {
        IEnumerable<V2Server> q = V2.Servers;
        q = id switch
        {
            0 => q.OrderBy(DelayKey).ThenBy(PingKey),
            1 => q.OrderBy(PingKey),
            2 => q.OrderBy(s => s.Name, StringComparer.CurrentCultureIgnoreCase),
            3 => q.OrderBy(s => Countries.NameForCode(s.CountryCode) is { Length: > 0 } n ? n : "~").ThenBy(DelayKey),
            4 => q.OrderBy(s => s.Protocol).ThenBy(DelayKey),
            5 => q.OrderByDescending(s => s.DlKbps).ThenBy(DelayKey),
            _ => q,
        };
        var sorted = q.ToList();               // same list object – other code may hold a reference to it
        V2.Servers.Clear(); V2.Servers.AddRange(sorted);
        Settings.V2Sort = -1;
        V2.Save(); Save(); RefreshV2();
    }

    public void V2MoreMenu(Control anchor)
    {
        var m = new MenuBuilder();
        m.Item("Paste links from the clipboard", PasteV2FromClipboard);
        m.Item($"Copy {v2View.Count} shown link(s)", () => CopyText(string.Join(Environment.NewLine, v2View.Select(s => s.Link.Length > 0 ? s.Link : V2Link.ToLink(s))), $"{v2View.Count} links copied."));
        m.Item("Clear filters", () =>
        {
            v2Proto = v2Trans = v2Country = ""; Vm.V2Search = ""; Settings.V2SubFilter = "";
            FilterTexts(); RefreshV2();
        });
        m.Separator();
        m.Item("Clear test results", () => { foreach (var s in V2.Servers) { s.DelayMs = -1; s.PingMs = -1; s.DlKbps = -1; s.TestedAt = null; } V2.Save(); RefreshV2(); });
        m.Item("Remove dead servers (timeout / no ping)", () =>
        {
            var dead = V2.Servers.Where(s => (s.DelayMs == -2 || s.DelayMs == -1 && s.PingMs == -2) && Tunnel.V2?.Id != s.Id).ToList();
            DeleteV2(dead, confirm: false);
            Toast($"{dead.Count} dead server(s) removed.");
        }, danger: true);
        m.Item($"Delete {v2View.Count} shown server(s)…", () => DeleteV2(v2View.ToList()), danger: true);
        m.Item("Delete all V2Ray servers…", () => DeleteV2(V2.Servers.ToList()), danger: true);
        m.ShowBelow(anchor, alignRight: true);
    }

    MenuBuilder V2Menu(V2Server s)
    {
        var m = new MenuBuilder();
        bool active = Tunnel.V2?.Id == s.Id && Tunnel.IsActive;
        if (active) m.Item("Disconnect", () => Tunnel.Disconnect());
        else m.Item("Connect", () => ConnectV2(s));
        m.Item("Real delay test", () => V2Tester.RealDelayOne(s));
        m.Item(s.Protocol == "hysteria2" ? "Ping (ICMP)" : "TCP ping", () => V2Tester.PingOne(s));
        m.Item("Download speed test", () => V2SpeedTest(new[] { s }));
        m.Separator();
        m.Item("Copy share link", () => CopyText(s.Link.Length > 0 ? s.Link : V2Link.ToLink(s), "Link copied."));
        m.Item("Show QR code…", () => QrDialog.Show(Window, this, s.Name, s.Link.Length > 0 ? s.Link : V2Link.ToLink(s)));
        m.Item("Copy address", () => CopyText(s.Address));
        m.Item("Edit…", () => EditV2(s));
        m.Item("Rename…", async () =>
        {
            var name = await Dialogs.Prompt(Window, "Rename server", "Name", s.Name);
            if (name != null && name.Trim().Length > 0) { s.Name = name.Trim(); V2.Save(); RefreshV2(); UpdateHero(); }
        });
        m.Item("Move to top", () => { V2.Servers.Remove(s); V2.Servers.Insert(0, s); V2.Save(); RefreshV2(); });
        m.Separator();
        m.Item("Delete", () => DeleteV2(new[] { s }, confirm: false), danger: true);
        return m;
    }

    async void DeleteV2(IReadOnlyCollection<V2Server> list, bool confirm = true)
    {
        var del = list.Where(s => !(Tunnel.IsActive && Tunnel.V2?.Id == s.Id)).ToList();
        if (del.Count == 0) { if (list.Count > 0) Toast("Disconnect before deleting the active server."); return; }
        if (confirm && del.Count > 1 && !await Dialogs.Confirm(Window, $"Delete {del.Count} V2Ray servers?", "This cannot be undone (subscriptions bring them back on the next update).", "Delete", danger: true)) return;
        var ids = new HashSet<string>(del.Select(d => d.Id));
        V2.Servers.RemoveAll(s => ids.Contains(s.Id));
        if (ids.Contains(V2.SelectedId)) V2.SelectedId = V2.Servers.FirstOrDefault()?.Id ?? "";
        V2.Save(); RefreshV2(); UpdateHero(); UpdateMini();
    }

    // ------------------------------------------------------------------ connecting

    void ConnectV2(V2Server s)
    {
        if (!XrayCore.Bundled) { Toast("This build does not include the Xray core."); return; }
        if (IsLive(s)) return;
        if (!CheckService()) return;
        lock (v2Tried) { v2Tried.Clear(); v2Tried.Add(s.Id); }
        V2.SelectedId = s.Id; V2.Save();
        Log.I($"Connecting to {s.Name} ({s.ProtocolLabel} · {s.Address})");
        Tunnel.ConnectV2(s, Settings);
        RefreshV2(); UpdateHero();
    }

    void ConnectV2Default()
    {
        if (V2.Servers.Count == 0) { Toast("Add V2Ray servers first – paste links or add a subscription on the Discover page."); Window?.HomePage.FocusV2Paste(); return; }
        if (!Settings.V2AutoSelect) { if (V2.Selected() is { } s) ConnectV2(s); return; }
        var cands = (v2View.Count > 0 ? v2View : V2.Servers).OrderBy(DelayKey).ThenBy(PingKey).Take(40).ToList();
        Toast($"Auto-select: testing {cands.Count} servers to find the fastest…");
        V2Tester.RealDelay(cands, () => Settings.Ui?.Post(_ =>
        {
            var best = cands.Where(c => c.DelayMs > 0).OrderBy(c => c.DelayMs).FirstOrDefault();
            if (best == null) { Toast("Auto-select: none of the tested servers responded. Update the subscription or run a full test."); return; }
            ConnectV2(best);
        }, null));
    }

    /// <summary>Failover (worker thread): best untried server of the current list.</summary>
    V2Server? NextV2(V2Server failed)
    {
        var view = v2View;
        lock (v2Tried)
        {
            v2Tried.Add(failed.Id);
            var next = view.Where(s => !v2Tried.Contains(s.Id) && s.DelayMs > 0).OrderBy(s => s.DelayMs).FirstOrDefault()
                       ?? view.Where(s => !v2Tried.Contains(s.Id) && s.DelayMs == -1 && s.PingMs != -2).OrderBy(PingKey).FirstOrDefault();
            if (next != null) v2Tried.Add(next.Id);
            return next?.Clone();
        }
    }

    // ------------------------------------------------------------------ subscriptions (Discover · V2Ray)

    /// <summary>Validation shared by Add and Edit. Returns an error text or null.</summary>
    public string? CheckSub(string name, string url, bool allowHttp, V2Sub? editing = null)
    {
        if (name.Trim().Length == 0) return "Enter a name";
        url = url.Trim();
        if (url.Length == 0) return null;   // no link: a named group filled by pasting links
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.Host.Length == 0) return "Enter a https:// link";
        if (u.Scheme == "http" && !allowHttp && editing?.Url != url) return "http:// is not encrypted – turn on \"Allow http://\" first";
        if (V2.Subs.Any(s => s != editing && s.Url.Equals(url, StringComparison.OrdinalIgnoreCase))) return "This link is already in the list";
        return null;
    }

    /// <summary>Adds a subscription (empty <paramref name="url"/> = named group). Returns an error text or null.</summary>
    public string? AddSubscription(string name, string url, bool allowHttp)
    {
        url = url.Trim(); name = name.Trim();
        if (name.Length == 0 && url.Length > 0) name = V2Store.Presets.FirstOrDefault(p => p.url == url).name ?? (Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : "");
        if (CheckSub(name, url, allowHttp) is { } err) return err;
        var sub = new V2Sub { Name = name, Url = url };
        V2.Subs.Add(sub);
        V2.Save();
        SubsChanged?.Invoke();
        if (url.Length > 0) _ = UpdateSubs(new[] { sub });
        else { SetSubInfo($"{name} added – select it on Home (subscription filter) and paste servers into it."); FilterTexts(); }
        return null;
    }

    public async void EditSub(V2Sub sub)
    {
        var r = await SubDialog.Show(Window, this, sub);
        if (r == null) return;
        bool newLink = r.Value.url != sub.Url;
        sub.Name = r.Value.name; sub.Url = r.Value.url;
        V2.Save(); SubsChanged?.Invoke(); FilterTexts(); RefreshV2();
        if (newLink && sub.Url.Length > 0) _ = UpdateSubs(new[] { sub });
    }

    public async Task UpdateSubs(IReadOnlyList<V2Sub> subs)
    {
        subs = subs.Where(s => s.Url.Length > 0).ToList();
        if (SubBusy || subs.Count == 0) return;
        SubBusy = true;
        SetSubInfo("Updating " + (subs.Count == 1 ? subs[0].Name : $"{subs.Count} subscriptions") + "…");
        var msgs = new List<string>();
        foreach (var s in subs) msgs.Add(await V2.UpdateSub(s, Settings));
        SubBusy = false;
        SetSubInfo(string.Join("   ·   ", msgs));
        RefreshV2();
    }

    void SetSubInfo(string info) { SubInfo = info; SubsChanged?.Invoke(); }

    void AutoUpdateSubs()
    {
        if (Settings.V2SubHours <= 0 || SubBusy) return;
        var due = V2.Subs.Where(s => s.Url.Length > 0 && s.AutoUpdate && (s.Updated == null || DateTime.Now - s.Updated.Value > TimeSpan.FromHours(Settings.V2SubHours))).ToList();
        if (due.Count > 0) { Log.I($"Auto-updating {due.Count} subscription(s)"); _ = UpdateSubs(due); }
    }

    public void SubMenu(V2Sub sub, Control anchor, bool atPointer)
    {
        var m = new MenuBuilder();
        bool local = sub.Url.Length == 0;
        if (!local) m.Item("Update now", () => _ = UpdateSubs(new[] { sub }));
        m.Item("Show its servers on Home", () => { Vm.V2Search = ""; Vm.HomeTab = 3; ShowPage(0); ShowSub(sub.Id); });
        m.Item("Edit name / link…", () => EditSub(sub));
        if (!local) m.Item("Copy link", () => CopyText(sub.Url));
        if (!local) m.Item(sub.AutoUpdate ? "Exclude from auto-update" : "Include in auto-update", () => { sub.AutoUpdate = !sub.AutoUpdate; V2.Save(); SubsChanged?.Invoke(); });
        m.Separator();
        m.Item("Delete subscription and its servers", () =>
        {
            if (Tunnel.IsActive && Tunnel.V2?.SubId == sub.Id) { Toast("Disconnect first – you are connected to a server of this subscription."); return; }
            V2.Subs.Remove(sub);
            V2.Servers.RemoveAll(s => s.SubId == sub.Id);
            if (V2.Find(V2.SelectedId) == null) V2.SelectedId = V2.Servers.FirstOrDefault()?.Id ?? "";
            V2.Save(); SubsChanged?.Invoke(); FilterTexts(); RefreshV2(); UpdateHero();
        }, danger: true);
        m.Item("Delete subscription, keep its servers", () =>
        {
            V2.Subs.Remove(sub);
            foreach (var s in V2.Servers.Where(s => s.SubId == sub.Id)) s.SubId = "";
            V2.Save(); SubsChanged?.Invoke(); FilterTexts(); RefreshV2();
        });
        if (atPointer) m.ShowAtPointer(anchor); else m.ShowBelow(anchor, alignRight: true);
    }
}
