using Avalonia.Controls;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>Home · SSTP / L2TP / OpenVPN (one shared server list, filtered by the protocol tab).</summary>
public sealed partial class AppCore
{
    List<ServerEntry> view = new();
    readonly Dictionary<string, ServerRow> rowCache = new();

    public TunnelProtocol CurProto => Settings.HomeTab switch { 1 => TunnelProtocol.L2tp, 2 => TunnelProtocol.OpenVpn, 4 => TunnelProtocol.WireGuard, _ => TunnelProtocol.Sstp };
    public static string ProtoName(TunnelProtocol p) => p switch { TunnelProtocol.L2tp => "L2TP/IPsec", TunnelProtocol.OpenVpn => "OpenVPN", TunnelProtocol.WireGuard => "WireGuard", _ => "SSTP" };

    void ApplyHomeProtocol()
    {
        var p = CurProto;
        Vm.QuickAddHint = p switch
        {
            TunnelProtocol.L2tp => "Paste an L2TP host and press Enter",
            TunnelProtocol.OpenVpn => "Paste an .ovpn file path and press Enter",
            TunnelProtocol.WireGuard => "Paste wireguard:// links, a .conf text or file path and press Enter",
            _ => "Paste host:port and press Enter",
        };
        Vm.SstpEmptyText = $"No {ProtoName(p)} servers yet";
        Vm.SstpEmptyHint = p switch
        {
            TunnelProtocol.L2tp => "Paste a host above or pick one on Discover.",
            TunnelProtocol.OpenVpn => "Import an .ovpn file or pick one on Discover.",
            TunnelProtocol.WireGuard => "Import a .conf file, paste a wireguard:// link or get a free WARP config on Discover.",
            _ => "Paste host:port above or fetch servers on Discover.",
        };
        if (Window?.HomePage is { } h)
            ToolTip.SetTip(h.TestAllBtn, p switch
            {
                TunnelProtocol.L2tp => "Connection test (IKE, IPsec, L2TP and PPP login, ✓ / ✗ marks) or download speed test",
                TunnelProtocol.OpenVpn => "Connection test (TLS handshake, login and IP config, ✓ / ✗ marks) or download speed test",
                TunnelProtocol.WireGuard => "Connection test (WireGuard handshake, ✓ / ✗ marks with the handshake time) or download speed test",
                _ => "Connection test (full SSTP + PPP handshake, ✓ / ✗ marks) or download speed test",
            });
        RefreshServers();
    }

    /// <summary>Rebuilds the cards of the current protocol tab (reuses the row objects so hover / animations survive).</summary>
    public void RefreshServers()
    {
        var p = CurProto;
        view = Settings.Servers.Where(s => s.Protocol == p).ToList();
        var st = Tunnel.State;
        var selId = Settings.SelectedServer(p)?.Id;
        var rows = new List<ServerRow>(view.Count);
        foreach (var s in view)
        {
            if (!rowCache.TryGetValue(s.Id, out var r)) rowCache[s.Id] = r = new ServerRow { ShowMark = true };
            r.Source = s;
            bool active = Tunnel.V2 == null && Tunnel.Server?.Id == s.Id && st != VpnState.Disconnected;
            bool connected = active && st == VpnState.Connected;
            bool testing = Tester.Running.ContainsKey(s.Id);
            r.Name = s.Name;
            r.Sub = (s.Country.Length > 0 ? s.Country + "  ·  " : "") + s.Address + (s.Username != "vpn" ? "  ·  " + s.Username : "")
                    + (s.Protocol == TunnelProtocol.L2tp && s.L2tpPsk != "vpn" ? "  ·  custom PSK" : "");
            r.CountryCode = s.CountryCode;
            r.Selected = s.Id == selId;
            r.Active = active; r.Connected = connected; r.Testing = testing;
            r.Status = s.LastStatus;
            var b = new List<BadgeInfo>();
            if (active) b.Add(new(MainViewModel.StateTextFor(st).TrimEnd('…'), connected ? Tint.Green : Tint.Orange, connected ? G.Lock : null));
            else if (testing) b.Add(new("Testing…", Tint.Orange));
            if (s.Protocol == TunnelProtocol.OpenVpn) b.Add(new(s.OvpnTcp ? "TCP" : "UDP", Tint.Accent));
            if (s.Protocol == TunnelProtocol.WireGuard) WgBadges(s, b);
            if (s.DlKbps > 0) b.Add(new("↓ " + SpeedTest.Format(s.DlKbps), Tint.Green, G.Download));
            else if (s.DlKbps == -2) b.Add(new("speed test failed", Tint.Red, G.Download));
            if (s.SpeedMbps > 0) b.Add(new($"{s.SpeedMbps:0} Mbps", Tint.Accent, G.Speed));
            if (s.PingMs >= 0) b.Add(new($"{s.PingMs} ms", Tint.Orange, G.Clock));
            if (!SameBadges(r.Badges, b)) r.Badges = b;
            r.Ago = !active && !testing && s.StatusAt is DateTime t ? Fmt.Ago(t) + (s.StatusManual ? " · manual" : "") : "";
            rows.Add(r);
        }
        Sync(Vm.SstpServers, rows);
        foreach (var id in rowCache.Keys.Where(k => !Settings.Servers.Any(s => s.Id == k)).ToList()) rowCache.Remove(id);
        int ok = view.Count(s => s.LastStatus == LastStatus.Ok);
        var title = ProtoName(p) + " servers";
        Vm.SstpTitle = view.Count == 0 ? title : $"{title}   {view.Count}" + (ok > 0 ? $"  ·  {ok} ✓" : "");
    }

    static bool SameBadges(IReadOnlyList<BadgeInfo> a, List<BadgeInfo> b) => a.Count == b.Count && a.Zip(b).All(x => x.First == x.Second);

    static void Sync(RangeCollection<ServerRow> target, List<ServerRow> rows)
    {
        if (target.Count == rows.Count && target.Zip(rows).All(x => ReferenceEquals(x.First, x.Second))) return;
        target.ReplaceAll(rows);
    }

    void RefreshAgo()
    {
        foreach (var r in Vm.SstpServers)
            if (r.Source is ServerEntry s && !r.Active && !r.Testing)
                r.Ago = s.StatusAt is DateTime t ? Fmt.Ago(t) + (s.StatusManual ? " · manual" : "") : "";
    }

    void UpdateTestBanner()
    {
        Vm.Testing = Tester.Busy;
        if (Tester.Busy) Vm.TestText = Tester.SpeedRun
            ? $"Download speed test…  {Tester.Done} / {Tester.Total} done  ·  {Tester.Ok} measured  ·  up to {SpeedTest.MaxMs / 1000} s per server"
            : $"Testing servers…  {Tester.Done} / {Tester.Total} done  ·  {Tester.Ok} working";
    }

    // ------------------------------------------------------------------ row interaction (called by HomeView)

    void OnRowSelected(ServerRow row)
    {
        if (row.Source is ServerEntry s)
        {
            // v1.5.2: connected (any protocol) and clicked another server -> switch the tunnel to it
            if (SessionLive && !IsLive(s)) { Log.I($"Switching to {s.Name}…"); ConnectTo(s); }
            else SelectServer(s);
        }
        else if (row.Source is V2Server v)
        {
            if (SessionLive && !IsLive(v)) { Log.I($"Switching to {v.Name}…"); ConnectV2(v); }
            else SelectV2(v);
        }
    }

    public void RowActivated(ServerRow row)
    {
        if (row.Source is ServerEntry s) ConnectTo(s);
        else if (row.Source is V2Server v) ConnectV2(v);
    }

    public void RowMenu(ServerRow row, Control anchor, bool atPointer)
    {
        MenuBuilder m;
        if (row.Source is ServerEntry s) { SelectServer(s); m = ServerMenu(s); }
        else if (row.Source is V2Server v) m = V2Menu(v);
        else return;
        if (atPointer) m.ShowAtPointer(anchor); else m.ShowBelow(anchor, alignRight: true);
    }

    public void MarkClicked(ServerRow row) { if (row.Source is ServerEntry s) Settings.ToggleStatus(s.Id); }

    public void MarkMenu(ServerRow row, Control anchor)
    {
        if (row.Source is not ServerEntry s) return;
        var m = new MenuBuilder(checks: true);
        m.Item("Mark as working  ✓", () => Settings.SetStatusManual(s.Id, LastStatus.Ok), check: s.LastStatus == LastStatus.Ok);
        m.Item("Mark as not working  ✗", () => Settings.SetStatusManual(s.Id, LastStatus.Failed), check: s.LastStatus == LastStatus.Failed);
        m.Item("Clear mark", () => Settings.SetStatusManual(s.Id, LastStatus.Unknown));
        m.Separator();
        m.Item("Test now", () => Tester.Test(new[] { s }));
        m.Item("Download speed test", () => RunSpeedTest(new[] { s }));
        m.ShowAtPointer(anchor);
    }

    /// <summary>Tooltip of the ✓ / ✗ mark.</summary>
    public static string MarkTip(ServerEntry s)
    {
        var when = s.StatusAt is DateTime t ? $" ({Fmt.Ago(t)})" : "";
        return s.LastStatus switch
        {
            LastStatus.Ok => $"✓ Last connection worked{when}",
            LastStatus.Failed => $"✗ Last connection failed{when}",
            _ => "Not tried yet",
        } + (s.StatusNote.Length > 0 ? "\n" + s.StatusNote : "") + "\n\nClick to toggle ✓ / ✗  ·  right-click for more";
    }

    public void DeleteKey(ServerRow row)
    {
        if (row.Source is ServerEntry s) DeleteServer(s);
        else if (row.Source is V2Server v) DeleteV2(new[] { v }, confirm: false);
    }

    MenuBuilder ServerMenu(ServerEntry s)
    {
        var m = new MenuBuilder();
        bool active = Tunnel.Server?.Id == s.Id && Tunnel.IsActive && Tunnel.V2 == null;
        if (active) m.Item("Disconnect", () => Tunnel.Disconnect());
        else m.Item("Connect", () => ConnectTo(s));
        m.Item("Test this server", () => Tester.Test(new[] { s }));
        m.Item("Download speed test", () => RunSpeedTest(new[] { s }));
        m.Separator();
        m.Item("Edit…", () => { if (s.Protocol == TunnelProtocol.WireGuard) EditWg(s); else EditServer(s); });
        m.Item("Duplicate", () =>
        {
            var c = s.Clone(); c.Id = Guid.NewGuid().ToString(); c.Name += " (copy)";
            c.LastStatus = LastStatus.Unknown; c.StatusAt = null; c.StatusNote = ""; c.StatusManual = false;
            Settings.Servers.Insert(Settings.Servers.IndexOf(s) + 1, c); SaveServers();
        });
        m.Item("Copy address", () => CopyText(s.Protocol == TunnelProtocol.OpenVpn ? $"{s.Host}:{s.Port}" : s.Address));
        if (s.Protocol == TunnelProtocol.OpenVpn && s.OvpnText != null) m.Item("Export .ovpn file…", () => ExportOvpn(s));
        if (s.Protocol == TunnelProtocol.WireGuard) WgServerMenu(m, s);
        m.Item("Move to top", () => { Settings.Servers.Remove(s); Settings.Servers.Insert(0, s); SaveServers(); });
        m.Separator();
        m.Item("Mark as working  ✓", () => Settings.SetStatusManual(s.Id, LastStatus.Ok));
        m.Item("Mark as not working  ✗", () => Settings.SetStatusManual(s.Id, LastStatus.Failed));
        m.Item("Clear mark", () => Settings.SetStatusManual(s.Id, LastStatus.Unknown));
        m.Separator();
        m.Item("Delete", () => DeleteServer(s), danger: true);
        return m;
    }

    public void SortMenu(Control anchor)
    {
        var m = new MenuBuilder(checks: true);
        void Add(int id, string text, Func<List<ServerEntry>, List<ServerEntry>> f) =>
            m.Item(text, () =>
            {
                Settings.ServerSort = id;
                var p = CurProto;
                Settings.Servers = f(Settings.Servers.Where(x => x.Protocol == p).ToList()).Concat(Settings.Servers.Where(x => x.Protocol != p)).ToList();
                SaveServers();
            }, check: Settings.ServerSort == id);
        Add(0, "Fastest first (line speed)", l => l.OrderByDescending(s => s.SpeedMbps).ToList());
        Add(1, "Lowest ping first", l => l.OrderBy(s => s.PingMs < 0 ? int.MaxValue : s.PingMs).ToList());
        Add(2, "Working ✓ first", l => l.OrderBy(s => s.LastStatus switch { LastStatus.Ok => 0, LastStatus.Unknown => 1, _ => 2 }).ThenByDescending(s => s.SpeedMbps).ToList());
        Add(3, "Recently checked first", l => l.OrderByDescending(s => s.StatusAt ?? DateTime.MinValue).ToList());
        Add(4, "Name (A–Z)", l => l.OrderBy(s => s.Name, StringComparer.CurrentCultureIgnoreCase).ToList());
        Add(5, "Country (A–Z)", l => l.OrderBy(s => s.Country, StringComparer.CurrentCultureIgnoreCase).ThenByDescending(s => s.SpeedMbps).ToList());
        Add(6, "Fastest download first (speed test)", l => l.OrderByDescending(s => s.DlKbps).ThenByDescending(s => s.SpeedMbps).ToList());
        m.ShowBelow(anchor);
    }

    public void MoreMenu(Control anchor)
    {
        var m = new MenuBuilder();
        var p = CurProto;
        m.Item("Add server…", AddServerDialog);
        if (p == TunnelProtocol.OpenVpn) m.Item("Import .ovpn file(s)…", ImportOvpnFile);
        if (p == TunnelProtocol.WireGuard) WgMoreMenu(m);
        if (Tester.Busy) m.Item("Cancel test", Tester.Cancel);
        else
        {
            m.Item("Test unchecked servers", () => Tester.Test(view.Where(s => s.LastStatus == LastStatus.Unknown).ToList()));
            m.Item("Download speed test – working ✓ only", () => RunSpeedTest(view.Where(s => s.LastStatus == LastStatus.Ok).ToList()));
        }
        m.Separator();
        m.Item("Clear test results (✓ / ✗ marks, speeds)", () =>
        {
            foreach (var s in view) { s.LastStatus = LastStatus.Unknown; s.StatusAt = null; s.StatusManual = false; s.StatusNote = ""; s.DlKbps = -1; }
            SaveServers();
        });
        m.Separator();
        BulkItem(m, "Delete marked servers (✗ + untested)", s => s.LastStatus != LastStatus.Ok);
        BulkItem(m, "Delete failed servers (✗)", s => s.LastStatus == LastStatus.Failed);
        BulkItem(m, $"Delete all {ProtoName(p)} servers…", _ => true);
        m.ShowBelow(anchor, alignRight: true);
    }

    void BulkItem(MenuBuilder m, string text, Func<ServerEntry, bool> pick)
    {
        var victims = view.Where(pick).ToList();
        m.Item(victims.Count > 0 ? $"{text}  ({victims.Count})" : text, () => BulkDelete(victims), danger: true, enabled: victims.Count > 0);
    }

    async void BulkDelete(List<ServerEntry> victims)
    {
        string? activeId = Tunnel.IsActive ? Tunnel.Server?.Id : null;
        bool keptActive = victims.RemoveAll(s => s.Id == activeId) > 0;
        if (victims.Count == 0) { if (keptActive) Toast("The connected server is never deleted – disconnect first."); return; }
        if (victims.Count > 1 && !await Dialogs.Confirm(Window, $"Delete {victims.Count} servers?", "Their files are removed from this computer.", "Delete", danger: true)) return;
        var ids = victims.Select(v => v.Id).ToHashSet();
        Settings.Servers.RemoveAll(s => ids.Contains(s.Id));
        SaveServers();
        Log.I($"Deleted {victims.Count} {ProtoName(CurProto)} server(s)" + (keptActive ? " – the connected server was kept" : ""));
        Toast($"{victims.Count} server(s) deleted" + (keptActive ? " (the connected one was kept)." : "."));
    }

    public void TestAll() { if (Tester.Busy) Tester.Cancel(); else Tester.Test(view.ToList()); }

    /// <summary>v2.2: the Test button – connection test or download speed test (stops a running test).</summary>
    public void TestMenu(Control anchor)
    {
        if (Tester.Busy) { Tester.Cancel(); Toast("Test stopped."); return; }
        var all = view.ToList();
        if (all.Count == 0) { Toast("No servers to test."); return; }
        var working = all.Where(s => s.LastStatus == LastStatus.Ok).ToList();
        var unchecked_ = all.Where(s => s.LastStatus == LastStatus.Unknown).ToList();
        var m = new MenuBuilder();
        m.Item($"Connection test – all {all.Count}  (✓ / ✗ marks)", () => Tester.Test(all));
        m.Item($"Connection test – untested only ({unchecked_.Count})", () => Tester.Test(unchecked_), enabled: unchecked_.Count > 0);
        m.Separator();
        m.Item($"Download speed test – all {all.Count}", () => RunSpeedTest(all));
        m.Item($"Download speed test – working ✓ only ({working.Count})", () => RunSpeedTest(working), enabled: working.Count > 0);
        m.ShowBelow(anchor);
    }

    /// <summary>v2.2: download speed test through each server, one at a time (up to 10 s each).</summary>
    public void RunSpeedTest(IReadOnlyList<ServerEntry> list)
    {
        if (list.Count == 0) { Toast("No servers to test."); return; }
        Toast(Tunnel.IsActive ? "Tip: disconnect first – otherwise the speed test runs through the active VPN."
                              : $"Downloading for up to {SpeedTest.MaxMs / 1000} s per server, one server at a time.");
        Tester.Test(list, speed: true);
    }
    public void CancelTest() => Tester.Cancel();

    void SelectServer(ServerEntry s)
    {
        if (Settings.SelectedServer(s.Protocol)?.Id == s.Id) return;
        Settings.SelectServer(s);
        Save();
        RefreshServers();
        UpdateHero(); UpdateMini();
    }

    // ------------------------------------------------------------------ adding / editing

    public void QuickAdd()
    {
        var text = Vm.QuickAddText.Trim();
        var proto = CurProto;
        if (text.Length == 0) { if (proto == TunnelProtocol.OpenVpn) ImportOvpnFile(); else if (proto == TunnelProtocol.WireGuard) ImportWgFiles(); else AddServerDialog(); return; }
        if (proto == TunnelProtocol.WireGuard) { if (QuickAddWg(text)) Vm.QuickAddText = ""; return; }
        if (proto == TunnelProtocol.OpenVpn)
        {
            var path = text.Trim('"');
            if (File.Exists(path)) { AddOvpn(new[] { path }); Vm.QuickAddText = ""; return; }
            if (OvpnProfile.LooksLike(text)) { OvpnDialog(text); Vm.QuickAddText = ""; return; }
            QuickAddError("Paste the path of an .ovpn file, or click Import .ovpn."); return;
        }
        if (proto == TunnelProtocol.L2tp)
        {
            var h = AddressParser.Parse(text)?.host ?? text;
            if (h.Contains(' ') || h.Length == 0) { QuickAddError("Use a host name or IP."); return; }
            if (Settings.Servers.Any(x => x.Protocol == TunnelProtocol.L2tp && x.Host.Equals(h, StringComparison.OrdinalIgnoreCase))) { QuickAddError("That server is already in the list."); return; }
            AddServer(new ServerEntry { Protocol = TunnelProtocol.L2tp, Host = h, Port = 500, Name = h });
            Vm.QuickAddText = "";
            return;
        }
        var p = AddressParser.Parse(text);
        if (p == null || p.Value.host.Any(char.IsWhiteSpace)) { QuickAddError("Enter the server as host:port, e.g. vpn154774581.opengw.net:1968"); return; }
        var s = new ServerEntry { Host = p.Value.host, Port = p.Value.port, Name = p.Value.host };
        if (Settings.Servers.Any(x => x.Protocol == TunnelProtocol.Sstp && x.Host.Equals(s.Host, StringComparison.OrdinalIgnoreCase) && x.Port == s.Port)) { QuickAddError("That server is already in the list."); return; }
        AddServer(s);
        Vm.QuickAddText = "";
    }

    void QuickAddError(string msg)
    {
        if (Window?.HomePage.QuickAddBox is { } b) DataValidationErrors.SetError(b, new Exception(msg));
        Toast(msg);
    }

    public async void ImportOvpnFile()
    {
        var files = await OpenFiles("Import OpenVPN profiles", "OpenVPN profiles", new[] { "*.ovpn", "*.conf" }, multi: true);
        if (files.Count > 0) AddOvpn(files);
    }

    void AddOvpn(IReadOnlyList<string> files)
    {
        if (files.Count == 1)
        {
            try
            {
                if (new FileInfo(files[0]).Length > 512 * 1024) throw new IOException("the file is too large to be an OpenVPN profile");
                OvpnDialog(File.ReadAllText(files[0]), Path.GetFileNameWithoutExtension(files[0]));
            }
            catch (Exception e) { Toast($"Could not import {Path.GetFileName(files[0])}: {e.Message}"); }
            return;
        }
        int added = 0;
        var errors = new List<string>();
        foreach (var f in files)
        {
            try
            {
                if (new FileInfo(f).Length > 512 * 1024) throw new IOException("too large");
                var text = File.ReadAllText(f);
                var pr = OvpnProfile.Parse(text);
                if (pr.Remotes.Count == 0) throw new IOException("no remote line");
                var r = pr.Remotes[0];
                Settings.Servers.Add(new ServerEntry
                {
                    Protocol = TunnelProtocol.OpenVpn, Host = r.Host, Port = r.Port, OvpnTcp = r.Tcp,
                    Name = Path.GetFileNameWithoutExtension(f), OvpnText = text.Replace("\r\n", "\n"),
                });
                added++;
            }
            catch (Exception e) { errors.Add($"{Path.GetFileName(f)}: {e.Message}"); }
        }
        SaveServers();
        Task.Run(() => GeoIp.Fill(Settings));
        Log.I($"Imported {added} OpenVPN profile(s)" + (errors.Count > 0 ? "; skipped: " + string.Join("; ", errors) : ""));
        Toast($"{added} OpenVPN profile(s) added" + (errors.Count > 0 ? $", {errors.Count} skipped (see Log)." : "."));
    }

    async void OvpnDialog(string text, string? name = null)
    {
        var r = await ServerDialog.Show(Window, this, null, TunnelProtocol.OpenVpn, text);
        if (r == null) return;
        if (name != null && r.Name.StartsWith(r.Host + " (")) r.Name = name;
        AddServer(r);
    }

    async void ExportOvpn(ServerEntry s)
    {
        var path = await SaveFile("Export OpenVPN profile", string.Concat(s.Name.Split(Path.GetInvalidFileNameChars())) + ".ovpn", "OpenVPN profile", "*.ovpn");
        if (path == null) return;
        try { File.WriteAllText(path, OperatingSystem.IsWindows() ? s.OvpnText!.Replace("\n", "\r\n") : s.OvpnText!); }
        catch (Exception e) { Toast("Could not save: " + e.Message); }
    }

    public void AddServer(ServerEntry s)
    {
        Settings.Servers.Add(s);
        if (Settings.Servers.Count(x => x.Protocol == s.Protocol) == 1) Settings.SelectServer(s);
        SaveServers();
        if (string.IsNullOrEmpty(s.CountryCode)) Task.Run(() => GeoIp.Lookup(Settings, s));
        Log.I($"{ProtoName(s.Protocol)} server added: {s.Name} ({s.Address})");
        if (s.Protocol == CurProto && rowCache.TryGetValue(s.Id, out var row)) Window?.HomePage.ScrollToRow(row);
    }

    public async void AddServerDialog()
    {
        if (CurProto == TunnelProtocol.WireGuard) { AddWgDialog(); return; }
        var r = await ServerDialog.Show(Window, this, null, CurProto);
        if (r != null) AddServer(r);
    }

    async void EditServer(ServerEntry s)
    {
        var r = await ServerDialog.Show(Window, this, s, s.Protocol);
        if (r == null) return;
        int i = Settings.Servers.FindIndex(x => x.Id == s.Id);
        if (i < 0) return;
        bool hostChanged = !Settings.Servers[i].Host.Equals(r.Host, StringComparison.OrdinalIgnoreCase) || Settings.Servers[i].Port != r.Port;
        if (hostChanged) { r.CountryCode = ""; r.LastStatus = LastStatus.Unknown; r.StatusAt = null; r.StatusNote = ""; }
        Settings.Servers[i] = r;
        SaveServers();
        if (hostChanged) Task.Run(() => GeoIp.Lookup(Settings, r));
    }

    void DeleteServer(ServerEntry s)
    {
        if (Tunnel.IsActive && Tunnel.Server?.Id == s.Id) { Toast("Disconnect before deleting the active server."); return; }
        Settings.Servers.RemoveAll(x => x.Id == s.Id);
        SaveServers();
        Log.I($"Server deleted: {s.Name}");
    }

    public void SaveServers() { Save(); RefreshServers(); UpdateHero(); UpdateMini(); }

    void ConnectTo(ServerEntry s)
    {
        if (IsLive(s)) { SelectServer(s); return; }
        if (!CheckService()) return;
        Settings.SelectServer(s);
        Save();
        Log.I($"Connecting to {s.Name} ({s.ProtocolLabel} {s.Address})");
        Tunnel.Connect(s, Settings);
        RefreshServers();
        UpdateHero();
    }
}
