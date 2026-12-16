using System.Net;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.ViewModels;
using Tunnelix.Desktop.Views;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>
/// v2.3: WireGuard – servers on Home (import .conf / wireguard:// / QR, editor, export, QR share) and the Discover tab
/// (free Cloudflare WARP config generator + public lists on GitHub). The tunnel itself is Tunnelix.Core.WireGuardClient.
/// </summary>
public sealed partial class AppCore
{
    const int WgTab = 4;

    // ================================================================ servers

    /// <summary>A server entry for <paramref name="c"/> (updates <paramref name="into"/> when given).</summary>
    public static ServerEntry WgEntry(WgConfig c, ServerEntry? into = null)
    {
        var (h, p) = WgConfig.SplitEndpoint(c.Endpoint);
        var e = into ?? new ServerEntry();
        e.Protocol = TunnelProtocol.WireGuard;
        e.Host = h; e.Port = p;
        if (c.Name.Length == 0) c.Name = WgConfig.DefaultName(c);
        e.Name = c.Name;
        e.WgText = c.ToConf();
        return e;
    }

    void WgBadges(ServerEntry s, List<BadgeInfo> b)
    {
        var c = s.Wg();
        if (c == null) { b.Add(new("config broken", Tint.Red, G.Warning)); return; }
        if (c.PublicKey.Trim() == WgConfig.WarpPublicKey) b.Add(new("WARP", Tint.Accent));
        if (c.IsAmnezia) b.Add(new("AmneziaWG", Tint.Accent));
        if (c.HasJunk) b.Add(new("noise", Tint.Accent));
    }

    void WgServerMenu(MenuBuilder m, ServerEntry s)
    {
        var c = s.Wg();
        if (c == null) return;
        m.Item("Show QR code…", () => QrDialog.Show(Window, this, s.Name, c.ToLink()));
        m.Item("Copy wireguard:// link", () => CopyText(c.ToLink(), "Link copied."));
        m.Item("Copy .conf text", () => CopyText(c.ToConf(), "WireGuard config copied."));
        m.Item("Export .conf file…", () => ExportWg(s, c));
        m.Item("Scan for a working endpoint…", () => OpenScannerWg(s));
    }

    void WgMoreMenu(MenuBuilder m)
    {
        m.Item("Import .conf file(s)…", ImportWgFiles);
        m.Item("Paste links / .conf from the clipboard", PasteWgFromClipboard);
        if (QrReader.CanScanScreen) m.Item("Scan the screen for QR codes", ScanQrScreen);
        m.Item("QR code from an image file…", ScanQrFiles);
        m.Item("QR code from the clipboard (image)", ScanQrClipboard);
        m.Item("Get a free WARP config…", () => { Settings.DiscoverTab = WgTab; Save(); ShowPage(1); Window?.DiscoverPage.SelectTab(WgTab); });
    }

    async void ExportWg(ServerEntry s, WgConfig c)
    {
        var file = string.Concat(s.Name.Split(Path.GetInvalidFileNameChars())).Trim();
        var path = await SaveFile("Export WireGuard config", (file.Length > 0 ? file : "wireguard") + ".conf", "WireGuard config", "*.conf");
        if (path == null) return;
        try { File.WriteAllText(path, OperatingSystem.IsWindows() ? c.ToConf().Replace("\n", "\r\n") : c.ToConf()); }
        catch (Exception e) { Toast("Could not save: " + e.Message); }
    }

    public async void ImportWgFiles()
    {
        var files = await OpenFiles("Import WireGuard configs", "WireGuard configs", new[] { "*.conf", "*.txt" }, multi: true);
        if (files.Count == 0) return;
        var all = new List<WgConfig>();
        var errors = new List<string>();
        foreach (var f in files)
        {
            try
            {
                if (new FileInfo(f).Length > 1024 * 1024) throw new IOException("the file is too large to be a WireGuard config");
                var text = File.ReadAllText(f);
                var errs = new List<string>();
                var list = WgConfig.ParseMany(text, errs);
                if (list.Count == 0) throw new IOException(errs.FirstOrDefault() ?? "no WireGuard config in this file");
                // an official .conf has no name line: use the file name
                if (list.Count == 1 && !System.Text.RegularExpressions.Regex.IsMatch(text, @"^\s*#\s*Name\s*=", System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                    list[0].Name = Path.GetFileNameWithoutExtension(f);
                all.AddRange(list);
                errors.AddRange(errs.Select(e => $"{Path.GetFileName(f)}: {e}"));
            }
            catch (Exception e) { errors.Add($"{Path.GetFileName(f)}: {e.Message}"); }
        }
        AddWgConfigs(all, errors, "file");
    }

    async void PasteWgFromClipboard()
    {
        var t = await ClipboardText();
        if (string.IsNullOrWhiteSpace(t)) { Toast("The clipboard is empty."); return; }
        if (!QuickAddWg(t)) return;
    }

    /// <summary>Home quick-add on the WireGuard tab: a file path, wireguard:// links or .conf text.</summary>
    bool QuickAddWg(string text)
    {
        var path = text.Trim().Trim('"');
        if (path.Length < 400 && !path.Contains('\n') && File.Exists(path))
        {
            try
            {
                if (new FileInfo(path).Length > 1024 * 1024) throw new IOException("the file is too large");
                text = File.ReadAllText(path);
            }
            catch (Exception e) { QuickAddError("Could not read the file: " + e.Message); return false; }
        }
        var errs = new List<string>();
        var list = WgConfig.ParseMany(text, errs);
        if (list.Count == 0) { QuickAddError(errs.FirstOrDefault() ?? "No WireGuard config found – paste wireguard:// links or the text of a .conf file."); return false; }
        AddWgConfigs(list, errs, "paste");
        return true;
    }

    /// <summary>QR codes holding WireGuard configs (called from the shared QR scanner). False when they hold none.</summary>
    bool AddWgQr(string text)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(text, @"(wireguard|wg)://|\[Interface\]", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) return false;
        var errs = new List<string>();
        var list = WgConfig.ParseMany(text, errs);
        if (list.Count == 0) { Toast("The QR code holds a WireGuard config that could not be read: " + (errs.FirstOrDefault() ?? "unknown format")); return true; }
        AddWgConfigs(list, errs, "QR code");
        return true;
    }

    /// <summary>Adds configs at the end of the list (never reorders), skipping duplicates and broken ones. Returns the number added.</summary>
    public int AddWgConfigs(IReadOnlyList<WgConfig> list, List<string>? errors = null, string source = "import", bool quiet = false)
    {
        errors ??= new();
        var have = Settings.Servers.Where(x => x.Protocol == TunnelProtocol.WireGuard).Select(x => x.Wg()?.DedupKey).OfType<string>().ToHashSet();
        int added = 0, dup = 0;
        ServerEntry? first = null;
        foreach (var c in list)
        {
            if (c.Validate() is { } err) { errors.Add($"{c.Name}: {err}"); continue; }
            if (!have.Add(c.DedupKey)) { dup++; continue; }
            var e = WgEntry(c);
            Settings.Servers.Add(e);
            first ??= e;
            added++;
        }
        if (added > 0)
        {
            if (Settings.SelectedServer(TunnelProtocol.WireGuard) == null && first != null) Settings.SelectServer(first);
            SaveServers();
            Task.Run(() => GeoIp.Fill(Settings));
        }
        var msg = $"{added} WireGuard config(s) added" + (dup > 0 ? $", {dup} already in the list" : "") + (errors.Count > 0 ? $", {errors.Count} skipped" : "");
        Log.I($"WireGuard ({source}): {msg}" + (errors.Count > 0 ? " – " + string.Join("; ", errors.Take(6)) : ""));
        if (!quiet) Toast(msg + (errors.Count > 0 ? " (see Log)." : ".") + (added > 0 && CurProto != TunnelProtocol.WireGuard ? "  They are on Home › WireGuard." : ""));
        if (added > 0 && CurProto == TunnelProtocol.WireGuard && first != null && rowCache.TryGetValue(first.Id, out var row)) Window?.HomePage.ScrollToRow(row);
        return added;
    }

    async void AddWgDialog()
    {
        var r = await WgDialog.Show(Window, this, null);
        if (r == null) return;
        AddWgConfigs(new[] { r });
    }

    async void EditWg(ServerEntry s)
    {
        var old = s.Wg();
        var r = await WgDialog.Show(Window, this, s);
        if (r == null) return;
        int i = Settings.Servers.FindIndex(x => x.Id == s.Id);
        if (i < 0) return;
        var e = WgEntry(r, Settings.Servers[i].Clone());
        bool moved = old == null || !old.Endpoint.Equals(r.Endpoint, StringComparison.OrdinalIgnoreCase) || old.PublicKey != r.PublicKey || old.PrivateKey != r.PrivateKey;
        if (moved) { e.CountryCode = ""; e.LastStatus = LastStatus.Unknown; e.StatusAt = null; e.StatusNote = ""; e.PingMs = -1; e.DlKbps = -1; }
        Settings.Servers[i] = e;
        SaveServers();
        if (moved) _ = Task.Run(() => GeoIp.Lookup(Settings, e));
    }

    // ================================================================ Discover › WireGuard

    readonly RangeCollection<ListItem> wgItems = new();
    readonly List<WgConfig> wgFetched = new();
    readonly HashSet<string> wgChecked = new();
    readonly Dictionary<string, int> wgProbe = new();      // DedupKey → handshake ms, -3 testing, -2 no reply
    readonly Dictionary<string, int> wgData = new();       // DedupKey → data check ms, -2 no data, -1 not checked
    Control wgBottom = null!;
    CardListHost wgList = null!;
    TextBlock wgLabel = null!, wgListHint = null!, wgWarpInfo = null!;
    FlatButton wgFetchBtn = null!, wgGenBtn = null!, wgTestBtn = null!, wgAddBtn = null!;
    bool wgFetching, wgRegistering;
    CancellationTokenSource? wgTestCts;

    public Control BuildWgDiscover()
    {
        // -- WARP generator
        var license = UiKit.Input("", "WARP+ license key (optional)").Min(200);
        var endpoint = UiKit.Input(Warp.DefaultEndpoint, Warp.DefaultEndpoint).Min(220);
        var portBtn = UiKit.Button("Port", G.Chevron, ButtonKind.Secondary, null, "Pick another WARP port – some networks only let one through");
        portBtn.Click += (_, _) =>
        {
            var m = new MenuBuilder(checks: true);
            var (h, cur) = WgConfig.SplitEndpoint(endpoint.T());
            if (h.Length == 0) h = WgConfig.SplitEndpoint(Warp.DefaultEndpoint).host;
            foreach (var p in Warp.Ports) { int port = p; m.Item(port.ToString(), () => endpoint.Text = WgConfig.JoinEndpoint(h, port), check: cur == port); }
            m.ShowBelow(portBtn);
        };
        var noise = UiKit.Toggle(true);
        wgGenBtn = UiKit.Button("Generate & add", G.Add, ButtonKind.Primary, () => _ = WarpGenerateAsync(license.T().Trim(), endpoint.T().Trim(), noise.IsChecked)).Right();
        wgGenBtn.MinWidth = 150;
        var scanBtn = UiKit.Button("Scan WARP endpoints…", G.Search, ButtonKind.Secondary, () => OpenScannerWg(null),
            "Finds Cloudflare WARP addresses and ports that answer a WireGuard handshake on your network");
        wgWarpInfo = UiKit.Hint("A new free Cloudflare WARP account is created. The private key is made on this computer – Cloudflare only receives the public key. "
                                + "In Iran keep the noise on; when the handshake fails try port 500, 1701 or 4500, or scan for a working endpoint.");
        var warpCard = WgCard(new SectionTitle { Text = "Cloudflare WARP – free", Glyph = G.Shield },
            UiKit.Bar(license, endpoint, portBtn, wgGenBtn),
            UiKit.Bar(UiKit.Labeled("Anti-filter noise", noise), scanBtn.Right()),
            wgWarpInfo);

        // -- public lists
        wgFetchBtn = UiKit.Button("Fetch lists", G.Download, ButtonKind.Primary, () => _ = WgFetchAsync()).Right();
        wgFetchBtn.MinWidth = 130;
        wgListHint = UiKit.Hint("Public wireguard:// lists on GitHub (wg-config-fetcher): " + string.Join(", ", Warp.PublicSources.Select(s => s.Name)) + ". They are updated often; test before adding.");
        var listCard = WgCard(new SectionTitle { Text = "Public WireGuard lists", Glyph = G.Globe }, UiKit.Bar(wgListHint.Min(240), wgFetchBtn));
        listCard.Margin = new Thickness(0, 12, 0, 0);
        DockPanel.SetDock(listCard, Dock.Top);

        wgList = new CardListHost(68, G.Network, "No configs fetched yet", "Press Fetch lists.") { Items = wgItems };
        wgList.Margin = new Thickness(0, 12, 0, 0);
        wgList.RowClicked += (li, e) =>
        {
            if (li.Source is not WgConfig c) return;
            if (e.InitialPressMouseButton == MouseButton.Left)
            {
                if (!wgChecked.Remove(c.DedupKey)) wgChecked.Add(c.DedupKey);
                li.On = wgChecked.Contains(c.DedupKey);
                UpdateWgButtons();
            }
            else if (e.InitialPressMouseButton == MouseButton.Right) WgRowMenu(c).ShowAtPointer(wgList);
        };
        wgList.RowDoubleClicked += li => { if (li.Source is WgConfig c) AddWgConfigs(new[] { c.Clone() }, null, "Discover"); FillWgList(); };

        wgLabel = UiKit.Info("").Min(140);
        var clear = UiKit.Button("Clear list", G.Clear, ButtonKind.Ghost, () => { wgTestCts?.Cancel(); wgFetched.Clear(); wgChecked.Clear(); wgProbe.Clear(); wgData.Clear(); FillWgList(); },
            "Empty the fetched list – press Fetch lists to load a fresh one").Right();
        var selAll = UiKit.Button("Select all", null, ButtonKind.Secondary, () => { foreach (var c in wgFetched) wgChecked.Add(c.DedupKey); foreach (var i in wgItems) i.On = true; UpdateWgButtons(); }).Right();
        var unsel = UiKit.Button("Unselect all", null, ButtonKind.Secondary, () => { wgChecked.Clear(); foreach (var i in wgItems) i.On = false; UpdateWgButtons(); }).Right();
        wgTestBtn = UiKit.Button("Test", G.Bolt, ButtonKind.Secondary, () => _ = WgTestAsync(),
            "Connects to the selected configs (or all) – WireGuard handshake, then a DNS query and a ping through the tunnel – and shows which ones really pass traffic").Right();
        var addAll = UiKit.Button("Add all", null, ButtonKind.Secondary, () => { AddWgConfigs(wgFetched.Select(c => c.Clone()).ToList(), null, "Discover"); FillWgList(); }).Right();
        wgAddBtn = UiKit.Button("Add selected", G.Add, ButtonKind.Primary, () =>
        {
            AddWgConfigs(wgFetched.Where(c => wgChecked.Contains(c.DedupKey)).Select(c => c.Clone()).ToList(), null, "Discover");
            FillWgList();
        }).Right();
        var bottom = UiKit.Bar(wgLabel, clear, selAll, unsel, wgTestBtn, addAll, wgAddBtn);
        wgBottom = bottom;
        bottom.Margin = new Thickness(0, 14, 0, 0);
        DockPanel.SetDock(bottom, Dock.Bottom);

        var dock = new DockPanel();
        dock.Children.Add(warpCard); dock.Children.Add(listCard); dock.Children.Add(bottom); dock.Children.Add(wgList);
        FillWgList();
        return dock;
    }

    static Border WgCard(params Control[] rows)
    {
        var c = UiKit.Card(rows);
        c.Padding = new Thickness(20, 10, 20, 14);
        DockPanel.SetDock(c, Dock.Top);
        return c;
    }

    async Task WarpGenerateAsync(string license, string endpoint, bool noise)
    {
        if (wgRegistering) return;
        wgRegistering = true;
        wgGenBtn.Text = "Creating…"; wgGenBtn.IsEnabled = false;
        try
        {
            Log.I("WARP: registering a new free account…");
            var (cfg, acct) = await Warp.RegisterAsync(license.Length > 0 ? license : null, endpoint.Length > 0 ? endpoint : null, FetchProxy());
            if (noise) Warp.ApplyDefaultNoise(cfg);
            cfg.Name = (acct.WarpPlus ? "WARP+ " : "WARP ") + cfg.Endpoint;
            Log.I($"WARP: account ready ({(acct.WarpPlus ? "WARP+" : "free")}), endpoint {cfg.Endpoint}");
            if (AddWgConfigs(new[] { cfg }, null, "WARP") == 0) return;
            // quick handshake check so the user knows right away whether this network lets WARP through
            try
            {
                var ep = await Task.Run(() => WireGuardClient.ResolveEndpoint(cfg, (h, ct) => DohResolver.ResolveOne(h, "wg", ct: ct), default));
                var (ms, data) = await WireGuardClient.TestAsync(cfg, ep, 6000);
                Log.I($"WARP: handshake with {ep} OK in {ms} ms" + (data > 0 ? $", data OK in {data} ms" : data == -2 ? ", but no data came back" : ""));
                wgWarpInfo.Text = data == -2
                    ? "Added. The handshake works, but no data comes back on this network – try another port or scan for a working endpoint."
                    : $"✓ Added. WARP works on this network (handshake {ms} ms) – connect from Home › WireGuard.";
            }
            catch (Exception e)
            {
                Log.W($"WARP: no handshake reply from {cfg.Endpoint} – {e.Message}");
                wgWarpInfo.Text = "Added, but the WARP server did not answer the handshake on this network. Try another port, keep the noise on, or scan for a working endpoint.";
            }
        }
        catch (Exception e)
        {
            Log.E("WARP: " + e.Message);
            Toast("WARP: " + e.Message);
        }
        finally
        {
            wgRegistering = false;
            wgGenBtn.Text = "Generate & add"; wgGenBtn.IsEnabled = true;
        }
    }

    async Task WgFetchAsync()
    {
        if (wgFetching) return;
        wgFetching = true;
        FillWgList();
        var proxy = FetchProxy();
        int ok = 0;
        var errors = new List<string>();
        foreach (var src in Warp.PublicSources)
        {
            try
            {
                var list = await Warp.FetchListAsync(src.Url, proxy);
                var have = wgFetched.Select(c => c.DedupKey).ToHashSet();
                foreach (var c in list) if (have.Add(c.DedupKey)) { wgFetched.Add(c); ok++; }
                Log.I($"WireGuard lists: {list.Count} config(s) from {src.Name}");
            }
            catch (Exception e) { errors.Add($"{src.Name}: {e.Message}"); Log.W($"WireGuard lists: {src.Name} failed – {e.Message}"); }
            FillWgList();
        }
        wgFetching = false;
        FillWgList();
        Toast(ok > 0 ? $"{ok} WireGuard config(s) fetched" + (errors.Count > 0 ? $" ({errors.Count} list(s) failed)." : ".") : "No configs fetched: " + string.Join("; ", errors));
    }

    async Task WgTestAsync()
    {
        if (wgTestCts != null) { wgTestCts.Cancel(); return; }
        var targets = wgFetched.Where(c => wgChecked.Count == 0 || wgChecked.Contains(c.DedupKey)).ToList();
        if (targets.Count == 0) { Toast("Nothing to test – fetch the lists first."); return; }
        var cts = wgTestCts = new CancellationTokenSource();
        wgTestBtn.Text = "Stop";
        foreach (var c in targets) wgProbe[c.DedupKey] = -3;
        FillWgList();
        foreach (var c in targets) wgData.Remove(c.DedupKey);
        using var gate = new SemaphoreSlim(8);
        var jobs = targets.Select(async c =>
        {
            await gate.WaitAsync(cts.Token).ConfigureAwait(false);
            try
            {
                var ep = await Task.Run(() => WireGuardClient.ResolveEndpoint(c, (h, ct) => DohResolver.ResolveOne(h, "wg", ct: ct), cts.Token), cts.Token);
                var (hs, data) = await WireGuardClient.TestAsync(c, ep, 5000, cts.Token);
                wgData[c.DedupKey] = data;
                wgProbe[c.DedupKey] = hs;
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested) { wgProbe.Remove(c.DedupKey); }
            catch { wgProbe[c.DedupKey] = -2; wgData.Remove(c.DedupKey); }
            finally { gate.Release(); Avalonia.Threading.Dispatcher.UIThread.Post(() => RefreshWgRow(c)); }
        }).ToList();
        try { await Task.WhenAll(jobs); } catch (OperationCanceledException) { }
        foreach (var c in targets) if (wgProbe.TryGetValue(c.DedupKey, out var v) && v == -3) wgProbe.Remove(c.DedupKey);
        wgTestCts = null;
        wgTestBtn.Text = "Test";
        FillWgList();
        int good = targets.Count(c => wgProbe.TryGetValue(c.DedupKey, out var v) && v > 0);
        int data = targets.Count(c => wgData.TryGetValue(c.DedupKey, out var v) && v > 0);
        Log.I($"WireGuard test: {good} of {targets.Count} answered the handshake, {data} pass data");
        if (good > 0 && data == 0 && targets.Any(c => wgData.TryGetValue(c.DedupKey, out var v) && v == -2))
            Toast("The handshakes work but no data comes back – this network drops WireGuard traffic to these servers. Try the IP scanner (WireGuard mode) for other endpoints.");
    }

    MenuBuilder WgRowMenu(WgConfig c)
    {
        var m = new MenuBuilder();
        m.Item("Add to my servers", () => { AddWgConfigs(new[] { c.Clone() }, null, "Discover"); FillWgList(); });
        m.Item("Copy wireguard:// link", () => CopyText(c.ToLink(), "Link copied."));
        m.Item("Show QR code…", () => QrDialog.Show(Window, this, c.Name, c.ToLink()));
        return m;
    }

    void FillWgList()
    {
        if (wgList == null) return;
        wgFetchBtn.Text = wgFetching ? "Fetching…" : "Fetch lists";
        wgFetchBtn.IsEnabled = !wgFetching;
        wgList.SetEmpty(wgFetching ? "Fetching…" : "No configs fetched yet", "Press Fetch lists.");
        // working ones first (fastest), then handshake only, then the rest in list order
        var view = wgFetched.OrderBy(c => wgData.TryGetValue(c.DedupKey, out var d) && d > 0 ? 0 : wgProbe.TryGetValue(c.DedupKey, out var h) && h > 0 && !(wgData.TryGetValue(c.DedupKey, out var d2) && d2 == -2) ? 1 : 2)
                              .ThenBy(c => wgProbe.TryGetValue(c.DedupKey, out var v) && v > 0 ? v : int.MaxValue).ToList();
        wgItems.ReplaceAll(view.Select(WgItem));
        wgBottom.IsVisible = wgFetched.Count > 0;
        UpdateWgButtons();
    }

    void RefreshWgRow(WgConfig c)
    {
        foreach (var i in wgItems) if (ReferenceEquals(i.Source, c)) { i.Badges = WgItem(c).Badges; break; }
    }

    ListItem WgItem(WgConfig c)
    {
        var b = new List<BadgeInfo>();
        if (wgProbe.TryGetValue(c.DedupKey, out var v))
        {
            if (v == -3) b.Add(new("testing…", Tint.Orange, G.Clock));
            else if (v == -2) b.Add(new("no answer", Tint.Red, G.Cancel));
            else if (v > 0)
            {
                int d = wgData.TryGetValue(c.DedupKey, out var dv) ? dv : -1;
                if (d > 0) b.Add(new($"works · {d} ms", Tint.Green, G.Check));
                else if (d == -2) b.Add(new("handshake only – no data", Tint.Red, G.Warning));
                else b.Add(new($"handshake {v} ms", Tint.Green, G.Check));
            }
        }
        var have = Settings.Servers.Any(x => x.Protocol == TunnelProtocol.WireGuard && x.Wg()?.DedupKey == c.DedupKey);
        if (have) b.Add(new("In list", Tint.Green, G.Check));
        if (c.PublicKey.Trim() == WgConfig.WarpPublicKey) b.Add(new("WARP", Tint.Accent));
        if (c.HasJunk) b.Add(new(c.NoiseMode.Length > 0 ? "noise " + c.NoiseMode : "noise", Tint.Accent));
        if (c.IsAmnezia) b.Add(new("AmneziaWG", Tint.Accent));
        return new ListItem
        {
            Source = c, Mark = RowMark.Check, Title = c.Name, Badges = b, On = wgChecked.Contains(c.DedupKey),
            Sub = string.Join("  ·  ", new[] { c.Endpoint, string.Join(", ", c.Addresses), c.Reserved != null ? "reserved " + string.Join(",", c.Reserved) : "" }.Where(x => x.Length > 0)),
        };
    }

    void UpdateWgButtons()
    {
        int sel = wgFetched.Count(c => wgChecked.Contains(c.DedupKey));
        wgLabel.Text = wgFetched.Count == 0 ? "" : $"{wgFetched.Count} configs" + (sel > 0 ? $"  ·  {sel} selected" : "");
        wgAddBtn.IsEnabled = sel > 0;
        wgTestBtn.Text = wgTestCts != null ? "Stop" : sel > 0 ? $"Test {sel}" : "Test all";
    }
}

/// <summary>WireGuard editor: interface, peer and the anti-filter options (WARP reserved, noise, AmneziaWG).</summary>
public sealed class WgDialog : TxDialog
{
    readonly AppCore core;
    readonly TextBox name = UiKit.Input("", "(optional)"), endpoint = UiKit.Input("", "162.159.192.1:2408"),
        priv = UiKit.Input("", "base64, 44 characters"), peer = UiKit.Input("", "the server's public key"),
        addr = UiKit.Input("", "172.16.0.2/32, fd01::2/128"), dns = UiKit.Input("", "empty = 1.1.1.1, 1.0.0.1"),
        mtu = UiKit.Input("", "1280"), keep = UiKit.Input("", "0 = off"), reserved = UiKit.Input("", "WARP: 1,2,3"),
        psk = UiKit.Input("", "(optional)", true), allowed = UiKit.Input("0.0.0.0/0, ::/0", "0.0.0.0/0, ::/0"),
        nMode = UiKit.Input("", "random · quic · hex:… · <b 0x…>"), nCount = UiKit.Input("", "5 or 2-5"), nSize = UiKit.Input("", "10-40"), nDelay = UiKit.Input("", "2-5 ms"),
        jc = UiKit.Input("", "0"), jmin = UiKit.Input("", "0"), jmax = UiKit.Input("", "0"), s1 = UiKit.Input("", "0"), s2 = UiKit.Input("", "0"),
        h1 = UiKit.Input("", "1"), h2 = UiKit.Input("", "2"), h3 = UiKit.Input("", "3"), h4 = UiKit.Input("", "4"),
        ispec = UiKit.Input("", "I1–I5, one per line: <b 0x…><r 16><t>").Multiline(3);
    readonly TextBlock pubInfo = UiKit.Hint(""), err = UiKit.Hint("");
    public WgConfig Result { get; private set; } = new();

    public static async Task<WgConfig?> Show(Window? owner, AppCore core, ServerEntry? existing)
    {
        var d = new WgDialog(core, existing);
        return await d.Run(owner) ? d.Result : null;
    }

    WgDialog(AppCore core, ServerEntry? existing) : base(existing == null ? "Add WireGuard server" : "Edit WireGuard server", 680)
    {
        this.core = core;
        var c = existing?.Wg() ?? new WgConfig { PrivateKey = Convert.ToBase64String(X25519.NewPrivateKey()), Addresses = new() { "172.16.0.2/32" } };
        if (existing != null) c.Name = existing.Name;
        Fill(c);

        AddRow(new SectionTitle { Text = existing == null ? "New WireGuard server" : "Edit WireGuard server", Glyph = existing == null ? G.Add : G.Edit });
        var gen = UiKit.Button("Generate", G.Key, ButtonKind.Secondary, () => { priv.Text = Convert.ToBase64String(X25519.NewPrivateKey()); }, "New random private key");
        var keyRow = new DockPanel();
        DockPanel.SetDock(gen, Dock.Right); gen.Margin = new Thickness(8, 0, 0, 0);
        keyRow.Children.Add(gen); keyRow.Children.Add(priv);
        AddRow(new RowOf(new FieldRow("Name", name), new FieldRow("Endpoint (host:port)", endpoint)));
        AddRow(new RowOf(new FieldRow("Private key", keyRow), new FieldRow("Peer public key", peer)));
        pubInfo.Margin = new Thickness(2, 0, 0, 8);
        AddRow(pubInfo);
        AddRow(new RowOf(new FieldRow("Address", addr), new FieldRow("DNS", dns)));
        AddRow(new RowOf(new FieldRow("MTU", mtu), new FieldRow("Keepalive (s)", keep), new FieldRow("Reserved", reserved)) { StackBelow = 420 });
        AddRow(new RowOf(new FieldRow("Preshared key", psk), new FieldRow("Allowed IPs", allowed)));

        var adv = new StackPanel { Spacing = 0 };
        adv.Children.Add(UiKit.Hint("Noise: junk UDP packets before every handshake (Hiddify / WARP style) – needed on many filtered networks, works with any server.", true));
        adv.Children.Add(new RowOf(new FieldRow("Noise", nMode), new FieldRow("Count", nCount), new FieldRow("Size (bytes)", nSize), new FieldRow("Delay (ms)", nDelay)) { StackBelow = 480 });
        adv.Children.Add(UiKit.Hint("AmneziaWG: only for AmneziaWG servers – S1/S2 and H1–H4 must match the server exactly. Jc junk and I1–I5 work with any server.", true));
        adv.Children.Add(new RowOf(new FieldRow("Jc", jc), new FieldRow("Jmin", jmin), new FieldRow("Jmax", jmax), new FieldRow("S1", s1), new FieldRow("S2", s2)) { StackBelow = 480 });
        adv.Children.Add(new RowOf(new FieldRow("H1", h1), new FieldRow("H2", h2), new FieldRow("H3", h3), new FieldRow("H4", h4)) { StackBelow = 480 });
        adv.Children.Add(new FieldRow("Special junk I1–I5", ispec));
        var advScroll = new ScrollViewer { Content = adv, MaxHeight = 250, IsVisible = c.HasJunk || c.IsAmnezia, Padding = new Thickness(0, 0, 12, 0) };
        var advToggle = UiKit.Toggle(advScroll.IsVisible, on => advScroll.IsVisible = on);
        var warpNoise = UiKit.Button("WARP noise preset", G.Bolt, ButtonKind.Ghost, () =>
        {
            var t = new WgConfig(); Warp.ApplyDefaultNoise(t);
            nMode.Text = t.NoiseMode; nCount.Text = t.NoiseCount; nDelay.Text = t.NoiseDelay; nSize.Text = t.NoiseSize;
            advToggle.IsChecked = true; advScroll.IsVisible = true;
        }, "Fills the noise fields with the values that work for WARP in Iran");
        var paste = UiKit.Button("Paste config", G.Copy, ButtonKind.Ghost, async () =>
        {
            var t = await core.ClipboardText();
            var l = WgConfig.ParseMany(t);
            if (l.Count == 0) { err.Text = "✗ The clipboard holds no wireguard:// link or .conf text."; err.Classes.Set("err", true); return; }
            if (name.T().Length > 0) l[0].Name = name.T();
            Fill(l[0]);
            if (l[0].HasJunk || l[0].IsAmnezia) { advToggle.IsChecked = true; advScroll.IsVisible = true; }
        }, "Fill every field from a wireguard:// link or .conf text in the clipboard");
        AddRow(UiKit.Bar(UiKit.Labeled("Anti-filter options", advToggle), warpNoise.Right(), paste.Right()));
        AddRow(advScroll);
        AddRow(err);

        priv.TextChanged += (_, _) => ShowPublic();
        ShowPublic();
        AddOkCancel(existing == null ? "Add server" : "Save");
        Accept = DoAccept;
        Opened += (_, _) => (existing == null ? endpoint : name).Focus();
    }

    void Fill(WgConfig c)
    {
        name.Text = c.Name; endpoint.Text = c.Endpoint; priv.Text = c.PrivateKey; peer.Text = c.PublicKey;
        addr.Text = string.Join(", ", c.Addresses); dns.Text = string.Join(", ", c.Dns);
        mtu.Text = c.Mtu > 0 ? c.Mtu.ToString() : ""; keep.Text = c.Keepalive > 0 ? c.Keepalive.ToString() : "";
        reserved.Text = c.Reserved != null ? string.Join(",", c.Reserved) : "";
        psk.Text = c.PresharedKey; allowed.Text = string.Join(", ", c.AllowedIps);
        nMode.Text = c.NoiseMode; nCount.Text = c.NoiseCount; nSize.Text = c.NoiseSize; nDelay.Text = c.NoiseDelay;
        static string N(long v) => v != 0 ? v.ToString() : "";
        jc.Text = N(c.Jc); jmin.Text = N(c.Jmin); jmax.Text = N(c.Jmax); s1.Text = N(c.S1); s2.Text = N(c.S2);
        h1.Text = N(c.H1); h2.Text = N(c.H2); h3.Text = N(c.H3); h4.Text = N(c.H4);
        ispec.Text = string.Join("\n", c.I.Where(x => !string.IsNullOrWhiteSpace(x)));
    }

    void ShowPublic()
    {
        var k = priv.T().Trim();
        pubInfo.Classes.Set("err", false);
        if (k.Length == 0) { pubInfo.Text = ""; return; }
        try
        {
            if (!WgConfig.IsKey(k)) throw new FormatException();
            pubInfo.Text = "Your public key (give it to the server's admin): " + Convert.ToBase64String(X25519.PublicKey(WgConfig.Key(k)));
        }
        catch { pubInfo.Text = "✗ Not a WireGuard key (44 characters of base64)."; pubInfo.Classes.Set("err", true); }
    }

    static List<string> List(TextBox b) => b.T().Split(new[] { ',', ' ', ';', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries).ToList();

    bool Int(TextBox b, int min, int max, out int v)
    {
        v = 0;
        var t = b.T().Trim();
        if (t.Length == 0) return true;
        if (int.TryParse(t, out v) && v >= min && v <= max) return true;
        UiKit.SetError(b, $"{min}–{max}"); b.Focus();
        return false;
    }

    bool DoAccept()
    {
        err.Text = ""; err.Classes.Set("err", false);
        var c = new WgConfig
        {
            Name = name.T().Trim(), Endpoint = endpoint.T().Trim(), PrivateKey = priv.T().Trim(), PublicKey = peer.T().Trim(),
            PresharedKey = psk.T().Trim(), Addresses = List(addr), Dns = List(dns), AllowedIps = List(allowed),
            NoiseMode = nMode.T().Trim(), NoiseCount = nCount.T().Trim(), NoiseSize = nSize.T().Trim(), NoiseDelay = nDelay.T().Trim(),
        };
        if (c.AllowedIps.Count == 0) c.AllowedIps = new() { "0.0.0.0/0", "::/0" };
        // a bare address gets /32 or /128
        c.Addresses = c.Addresses.Select(a => a.Contains('/') || !IPAddress.TryParse(a, out var ip) ? a : a + (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "/128" : "/32")).ToList();
        if (!Int(mtu, 0, 9000, out var m) || !Int(keep, 0, 65535, out var k) || !Int(jc, 0, 128, out var vjc) || !Int(jmin, 0, 1280, out var vjn) || !Int(jmax, 0, 1280, out var vjx)
            || !Int(s1, 0, 1280, out var vs1) || !Int(s2, 0, 1280, out var vs2)) return false;
        c.Mtu = m; c.Keepalive = k; c.Jc = vjc; c.Jmin = vjn; c.Jmax = vjx; c.S1 = vs1; c.S2 = vs2;
        uint[] hs = new uint[4]; var hb = new[] { h1, h2, h3, h4 };
        for (int i = 0; i < 4; i++)
        {
            var t = hb[i].T().Trim();
            if (t.Length > 0 && !uint.TryParse(t, out hs[i])) { UiKit.SetError(hb[i], "0–4294967295"); hb[i].Focus(); return false; }
        }
        c.H1 = hs[0]; c.H2 = hs[1]; c.H3 = hs[2]; c.H4 = hs[3];
        var specs = ispec.T().Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        if (specs.Count > 5) { UiKit.SetError(ispec, "At most five lines (I1–I5)"); return false; }
        for (int i = 0; i < specs.Count; i++) c.I[i] = System.Text.RegularExpressions.Regex.Replace(specs[i], @"^I[1-5]\s*=\s*", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var r = reserved.T().Trim();
        if (r.Length > 0)
        {
            var parts = r.Split(new[] { ',', ' ', '-' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 3 || !parts.All(p => byte.TryParse(p, out _))) { UiKit.SetError(reserved, "Three numbers 0–255, e.g. 12,34,56"); reserved.Focus(); return false; }
            var bytes = parts.Select(byte.Parse).ToArray();
            c.Reserved = bytes.All(x => x == 0) ? null : bytes;
        }
        if (c.Validate() is { } e)
        {
            err.Text = "✗ " + e; err.Classes.Set("err", true);
            return false;
        }
        if (c.Name.Length == 0) c.Name = WgConfig.DefaultName(c);
        Result = c;
        return true;
    }
}
