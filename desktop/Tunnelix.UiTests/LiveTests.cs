using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Tunnelix.Core;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Engine;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.ViewModels;
using Tunnelix.Desktop.Views;

namespace Tunnelix.UiTests;

/// <summary>
/// Second phase: the real controller (<see cref="AppCore"/> with <c>live: false</c> – nothing is saved, connected or
/// fetched) drives the window, so Discover, Settings, Status, dialogs, toast and the Home actions are exercised.
/// </summary>
public static partial class Program
{
    static AppCore core = null!;

    static AppSettings DemoSettings()
    {
        var s = new AppSettings { Theme = ThemeMode.Dark, Animations = true };
        void Add(string name, string host, int port, string cc, string country, double mbps, int ping, LastStatus st, TunnelProtocol p = TunnelProtocol.Sstp) =>
            s.Servers.Add(new ServerEntry { Name = name, Host = host, Port = port, CountryCode = cc, Country = country, SpeedMbps = mbps, PingMs = ping, LastStatus = st, Protocol = p,
                StatusAt = st == LastStatus.Unknown ? null : DateTime.Now.AddMinutes(-7) });
        Add("Japan · public-vpn-227", "public-vpn-227.opengw.net", 443, "jp", "Japan", 412.6, 18, LastStatus.Ok);
        Add("Korea · vpn398215677", "vpn398215677.opengw.net", 1555, "kr", "Korea Republic of", 96.1, 41, LastStatus.Ok);
        Add("United States · vpn820937", "vpn820937.opengw.net", 443, "us", "United States", 33.4, 160, LastStatus.Failed);
        Add("Thailand · vpn112250", "vpn112250.opengw.net", 995, "th", "Thailand", 12.2, 88, LastStatus.Unknown);
        Add("Japan · public-vpn-41", "219.100.37.41", 500, "jp", "Japan", 0, -1, LastStatus.Ok, TunnelProtocol.L2tp);
        return s;
    }

    static V2Store DemoV2()
    {
        var v = new V2Store();
        void Add(string name, string proto, string host, string net, string sec, string cc, int delay) =>
            v.Servers.Add(new V2Server { Name = name, Protocol = proto, Host = host, Port = 443, User = Guid.NewGuid().ToString(), Network = net, Security = sec, CountryCode = cc, DelayMs = delay,
                TestedAt = delay == -1 ? null : DateTime.Now.AddMinutes(-3), Method = proto == "ss" ? "chacha20-ietf-poly1305" : "" });
        Add("Germany · Hetzner", "vless", "88.198.1.10", "tcp", "reality", "de", 182);
        Add("Netherlands · ws", "vmess", "51.15.2.20", "ws", "tls", "nl", 240);
        Add("Finland · grpc", "trojan", "95.216.3.30", "grpc", "tls", "fi", 311);
        Add("France · xhttp", "vless", "51.91.4.40", "xhttp", "tls", "fr", -2);
        Add("Canada · ss", "ss", "142.4.5.50", "tcp", "none", "ca", -1);
        v.Subs.Add(new V2Sub { Name = "barry-far · small mix (Sub1)", Url = "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt", Count = 5, Updated = DateTime.Now.AddHours(-2) });
        return v;
    }

    /// <summary>README screenshots: a fresh install – no servers, subscriptions, logs or connection (readme-*.png).</summary>
    static void RunReadme()
    {
        win.Close();
        Pump();
        vm = new MainViewModel();
        core = new AppCore(vm, new AppSettings { Theme = ThemeMode.Dark, Animations = true }, new V2Store(), live: false);
        win = new MainWindow { DataContext = vm, Width = 1200, Height = 760 };
        core.Attach(win);
        win.Show();
        Step(400);
        Check(vm.SstpServers.Count == 0, "readme: no servers");
        foreach (var dark in new[] { true, false })
        {
            string t = dark ? "dark" : "light";
            vm.Theme = dark ? ThemeMode.Dark : ThemeMode.Light; Step(100);
            vm.Page = 0; vm.HomeTab = 0; Step(400); Shot($"readme-{t}-home");
            vm.HomeTab = 3; Step(400); Shot($"readme-{t}-home-v2");
            vm.HomeTab = 0; Step(200);
            vm.Page = 1; Step(400);
            var dseg = Find<DiscoverView>("DiscoverPage").GetVisualDescendants().OfType<Segmented>().First();
            dseg.SelectedIndex = 0; Step(300); Shot($"readme-{t}-discover");
            dseg.SelectedIndex = 3; Step(300); Shot($"readme-{t}-discover-v2");
            dseg.SelectedIndex = 0; Step(200);
            vm.Page = 2; Step(400); Shot($"readme-{t}-settings");
            var ps = Find<SettingsView>("SettingsPage").GetVisualDescendants().OfType<PageScroller>().First();
            ps.Offset = new Vector(0, 100000); Step(50); Shot($"readme-{t}-settings-end");
            ps.Offset = new Vector(0, 0); Step(50);
            vm.Page = 0; Step(300);
        }
        // 2.1: subscriptions without a link, http opt-in, Home filter by subscription
        Check(core.CheckSub("", "", false) != null, "sub: name required");
        Check(core.CheckSub("A", "http://x.example/s", false) != null, "sub: http needs opt-in");
        Check(core.CheckSub("A", "http://x.example/s", true) == null, "sub: http allowed with opt-in");
        Check(core.CheckSub("A", "ftp://x", true) != null, "sub: only http(s)");
        Check(core.AddSubscription("My group", "", false) == null, "sub: added without a link");
        var grp = core.V2.Subs.Single(x => x.Name == "My group");
        vm.HomeTab = 3; core.ShowSub(grp.Id); Step(200);
        core.AddV2Text("vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443?type=tcp&security=tls&sni=a.example#G1", true);
        Step(200);
        Check(core.V2.Servers.Count == 1 && core.V2.Servers[0].SubId == grp.Id, $"sub: pasted into the selected group ({core.V2.Servers.Count})");
        Check(vm.SubFilterText == "My group", $"sub: filter text ({vm.SubFilterText})");
        Shot("readme-check-subfilter");
        core.ShowSub("-"); Step(200);
        Check(vm.V2Servers.Count == 0, $"sub: 'added by hand' hides group servers ({vm.V2Servers.Count})");
        core.ShowSub(""); Step(200);
        Check(vm.V2Servers.Count == 1, $"sub: all shows it ({vm.V2Servers.Count})");
    }

    static void RunLive()
    {
        win.Close();
        Pump();
        vm = new MainViewModel();
        core = new AppCore(vm, DemoSettings(), DemoV2(), live: false);
        win = new MainWindow { DataContext = vm, Width = 1200, Height = 800 };
        core.Attach(win);
        win.Show();
        Step(400);

        Check(vm.SstpServers.Count == 4, $"core: 4 SSTP rows (got {vm.SstpServers.Count})");
        foreach (var dark in new[] { true, false })
        {
            string t = dark ? "dark" : "light";
            vm.Theme = dark ? ThemeMode.Dark : ThemeMode.Light; Step(100);
            vm.Page = 0; vm.HomeTab = 0; Step(400); Shot($"live-{t}-home-sstp");
            vm.HomeTab = 3; Step(400); Shot($"live-{t}-home-v2");
            vm.Page = 1; Step(400);
            var disc = Find<DiscoverView>("DiscoverPage");
            var dseg = disc.GetVisualDescendants().OfType<Segmented>().First();
            for (int i = 0; i < 4; i++) { dseg.SelectedIndex = i; Step(300); Shot($"live-{t}-discover-{i}"); }
            vm.Page = 2; Step(400); Shot($"live-{t}-settings-top");
            var ps = Find<SettingsView>("SettingsPage").GetVisualDescendants().OfType<PageScroller>().First();
            Check(ps.Extent.Height > ps.Viewport.Height + 1500, $"settings page scrolls (extent {ps.Extent.Height:0}, viewport {ps.Viewport.Height:0})");
            ps.Offset = new Vector(0, 1400); Step(50); Shot($"live-{t}-settings-mid");
            Check(ps.Offset.Y > 1000, $"settings offset applied ({ps.Offset.Y:0})");
            ps.Offset = new Vector(0, 100000); Step(50); Shot($"live-{t}-settings-end");
            // mouse wheel over the page: offset AND the scrollbar thumb must follow
            ps.Offset = new Vector(0, 0); Step(50);
            win.MouseMove(new Point(700, 400)); Step(50);
            Step(1500);
            Check(ps.VBar != null && !ps.VBar.Classes.Contains(ScrollFade.ShowClass), $"scroll bar is hidden while the page is idle (classes {string.Join(",", ps.VBar?.Classes ?? new Classes())}, over {ps.VBar?.IsPointerOver})");
            if (dark) Shot("live-dark-settings-idle-nobar");
            for (int w = 0; w < 6; w++) { win.MouseWheel(new Point(700, 400), new Vector(0, -1)); Step(40); }
            Step(400);
            var vbar = ps.VBar;
            var thumb = vbar?.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.Thumb>().FirstOrDefault();
            Check(ps.Offset.Y > 100, $"wheel scrolls settings ({ps.Offset.Y:0})");
            Check(vbar != null && Math.Abs(vbar.Value - ps.Offset.Y) < 2, $"scrollbar value follows the wheel (bar {vbar?.Value:0}, offset {ps.Offset.Y:0})");
            Check(thumb != null && thumb.Bounds.Y > 4, $"thumb moved with the wheel (y {thumb?.Bounds.Y:0})");
            Check(vbar != null && vbar.Classes.Contains(ScrollFade.ShowClass), "scroll bar appears while scrolling");
            Check(vbar != null && win.Bounds.Width - vbar.TranslatePoint(new Point(vbar.Bounds.Width, 0), win)!.Value.X <= 9, $"scrollbar sits at the window edge (right {vbar?.TranslatePoint(new Point(vbar.Bounds.Width, 0), win)?.X:0} of {win.Bounds.Width:0})");
            Shot($"live-{t}-settings-wheel");
            if (thumb != null && vbar != null)
            {
                win.MouseMove(Center(vbar)); for (int k = 0; k < 30; k++) { Step(16); Thread.Sleep(10); }
                Check(vbar.IsPointerOver, "pointer over the scroll bar lane");
                Shot($"live-{t}-scrollbar-hover");
                win.MouseMove(Center(thumb)); for (int k = 0; k < 20; k++) { Step(16); Thread.Sleep(10); }
                win.MouseDown(Center(thumb), MouseButton.Left); for (int k = 0; k < 20; k++) { Step(16); Thread.Sleep(10); }
                Shot($"live-{t}-scrollbar-drag");
                double before = ps.Offset.Y;
                win.MouseMove(Center(thumb) + new Point(0, 60)); Step(50);
                win.MouseUp(Center(thumb), MouseButton.Left); Step(50);
                Check(ps.Offset.Y > before + 20, $"dragging the pill thumb scrolls the page ({before:0} → {ps.Offset.Y:0})");
                win.MouseMove(new Point(700, 400)); Step(300);
                Step(1500);
                Check(!vbar.Classes.Contains(ScrollFade.ShowClass), "scroll bar fades out again after scrolling stops");
            }
            ps.Offset = default;
            vm.Page = 3; Step(400);
            var sseg = Find<StatusView>("StatusPage").GetVisualDescendants().OfType<Segmented>().First();
            sseg.SelectedIndex = 0; Step(200); Shot($"live-{t}-status");
            LogHub.Instance.I("Connecting to public-vpn-227.opengw.net:443 …");
            LogHub.Instance.I("TLS 1.3 · TLS_AES_256_GCM_SHA384 · SNI www.microsoft.com");
            LogHub.Instance.W("Server sent no IPv6 – blocking IPv6 while connected");
            LogHub.Instance.E("Example error line");
            sseg.SelectedIndex = 1; Step(200); Shot($"live-{t}-log");
            if (dark)
                foreach (var (a, d) in new[] { (RequestAction.Proxied, "www.google.com:443"), (RequestAction.Direct, "www.digikala.com:443"), (RequestAction.Blocked, "ads.example.com:443"), (RequestAction.Proxied, "api.github.com:443") })
                    RequestLog.Add(new RequestEntry(DateTime.Now, d, "TCP", a, "socks"));
            sseg.SelectedIndex = 2; Step(200); Shot($"live-{t}-requests");
            sseg.SelectedIndex = 0;
        }
        vm.Theme = ThemeMode.Dark; vm.Page = 0; Step(400);
        TestNavSlide();
        TestStatusResponsive();
        TestSniffer();
        TestLanLogin();
        TestLiveHome();
        TestToast();
        TestDialogs();
        TestChrome();
    }

    static void TestLiveHome()
    {
        vm.HomeTab = 0; Step(300);
        // quick add
        vm.QuickAddText = "vpn777001.opengw.net:1968";
        core.QuickAdd(); Step(300);
        Check(core.Settings.Servers.Any(s => s.Host == "vpn777001.opengw.net" && s.Port == 1968), "quick add stores host:port");
        Check(vm.SstpServers.Any(r => r.Name.Contains("vpn777001")), "quick-added server shows on Home");
        Check(vm.QuickAddText == "", "quick-add box cleared");
        vm.QuickAddText = "not a host"; core.QuickAdd(); Step(100);
        Check(core.Settings.Servers.Count(s => s.Protocol == TunnelProtocol.Sstp) == 5, "invalid quick add is rejected");
        vm.QuickAddText = ""; Step(50);
        // click a row → selected server
        var list = Find<ItemsControl>("SstpList");
        var row2 = list.ContainerFromIndex(1)!;
        var p = row2.TranslatePoint(new Point(200, 30), win)!.Value;
        win.MouseMove(p, RawInputModifiers.None);
        win.MouseDown(p, MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(p, MouseButton.Left, RawInputModifiers.None);
        Step(100);
        var sel = core.Settings.SelectedServer(TunnelProtocol.Sstp);
        Check(sel != null && vm.SstpServers[1].Source == sel, $"row click selects that server (got {sel?.Name})");
        Shot("live-home-selected");
        // ✓ / ✗ mark toggles a manual status
        var mark = row2.GetVisualDescendants().OfType<StatusMark>().First();
        var mp = mark.TranslatePoint(new Point(mark.Bounds.Width / 2, mark.Bounds.Height / 2), win)!.Value;
        var before = ((ServerEntry)vm.SstpServers[1].Source!).LastStatus;
        win.MouseMove(mp, RawInputModifiers.None);
        win.MouseDown(mp, MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(mp, MouseButton.Left, RawInputModifiers.None);
        Step(100);
        var after = core.Settings.Servers.First(s => s.Id == ((ServerEntry)vm.SstpServers.First(r => r.Selected).Source!).Id).LastStatus;
        Check(after != before, $"clicking the mark toggles the status ({before} → {after})");
        // V2: paste links in the box
        vm.HomeTab = 3; Step(300);
        int n = core.V2.Servers.Count;
        core.AddV2Text("trojan://secret@203.0.113.9:443?security=tls&sni=example.com&type=ws&path=%2Fws#Test%20trojan", true);
        Step(300);
        Check(core.V2.Servers.Count == n + 1, $"pasting a trojan link adds a V2Ray server ({n} → {core.V2.Servers.Count})");
        Check(vm.V2Servers.Any(r => r.Name == "Test trojan"), "pasted server listed on Home");
        // search filter
        vm.V2Search = "Finland"; Step(300);
        Check(vm.V2Servers.Count == 1, $"search filters the V2 list (got {vm.V2Servers.Count})");
        Shot("live-v2-search");
        vm.V2Search = ""; Step(300);
    }

    static void TestToast()
    {
        core.Toast("Status copied to the clipboard.");
        Step(200);
        var box = Find<Border>("ToastBox");
        Check(box.IsVisible && box.Opacity > 0.9, "toast fades in");
        Shot("live-toast");
    }

    static Window? Owned() { Dispatcher.UIThread.RunJobs(); return win.OwnedWindows.LastOrDefault(); }

    static void ShotOf(Window w, string name)
    {
        Pump();
        var f = w.CaptureRenderedFrame();
        f?.Save(Path.Combine(outDir, name + ".png"));
        Check(f != null, "no frame for " + name);
    }

    static void TestDialogs()
    {
        // add SSTP server: empty address → red frame, valid → closes and returns the entry
        var task = ServerDialog.Show(win, core, null, TunnelProtocol.Sstp);
        Step(200);
        var d = Owned();
        Check(d is ServerDialog, "server dialog opens as an owned window");
        if (d != null)
        {
            ShotOf(d, "dialog-server-sstp");
            d.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None); Step(100);
            var addr = d.GetVisualDescendants().OfType<TextBox>().First();
            Check(addr.Classes.Contains("error") && d.IsVisible, "Enter with an empty address marks the field and keeps the dialog open");
            ShotOf(d, "dialog-server-error");
            addr.Text = "vpn123456.opengw.net:1555"; Step(50);
            d.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None); Step(200);
            Check(task.IsCompleted && task.Result is { Host: "vpn123456.opengw.net", Port: 1555 }, "valid address closes the dialog with host:port");
        }
        // OpenVPN dialog (wider, profile box)
        var t2 = ServerDialog.Show(win, core, null, TunnelProtocol.OpenVpn);
        Step(200);
        if (Owned() is { } o) { ShotOf(o, "dialog-server-openvpn"); o.Close(); Step(100); }
        // confirm
        var t3 = Dialogs.Confirm(win, "Delete 3 servers?", "The servers are removed from the list. This can't be undone.", "Delete", danger: true);
        Step(200);
        if (Owned() is { } c) { ShotOf(c, "dialog-confirm"); c.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None); Step(100); }
        Check(t3.IsCompleted && !t3.Result, "Esc cancels the confirm dialog");
        // prompt
        var t4 = Dialogs.Prompt(win, "Rename", "Name", "Germany · Hetzner");
        Step(200);
        if (Owned() is { } pr) { ShotOf(pr, "dialog-prompt"); pr.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None); Step(100); }
        Check(t4.IsCompleted && t4.Result == "Germany · Hetzner", "Enter accepts the prompt");
        // QR
        QrDialog.Show(win, core, "Germany · Hetzner", "vless://" + Guid.NewGuid() + "@88.198.1.10:443?security=reality&type=tcp#Germany");
        Step(200);
        if (Owned() is { } q) { ShotOf(q, "dialog-qr"); q.Close(); Step(100); }
    }

    static void TestChrome()
    {
        var caps = Find<StackPanel>("Captions");
        Check(caps.IsVisible && caps.Children.Count == 3, "custom caption buttons present");
        var close = Find<Button>("CloseButton");
        win.MouseMove(close.TranslatePoint(new Point(10, 10), win)!.Value, RawInputModifiers.None);
        Step(200); Shot("chrome-close-hover");
        win.MouseMove(new Point(600, 400), RawInputModifiers.None);
        Step(100);
    }

    static void TestNavSlide()
    {
        var ind = Find<Panel>("NavIndicator");
        var nav = Find<StackPanel>("Nav").Children.OfType<NavItem>().ToArray();
        double Y() => (ind.RenderTransform as TranslateTransform)?.Y ?? -1;
        vm.Page = 0; Step(500);
        Check(Math.Abs(Y() - nav[0].Bounds.Y) < 0.5, $"nav pill on Home ({Y():0} vs {nav[0].Bounds.Y:0})");
        vm.Page = 3; Step(120);
        double mid = Y();
        Check(mid > nav[0].Bounds.Y + 5 && mid < nav[3].Bounds.Y - 5, $"nav pill slides (mid {mid:0} between {nav[0].Bounds.Y:0} and {nav[3].Bounds.Y:0})");
        Shot("anim-nav-pill-sliding");
        Step(500);
        Check(Math.Abs(Y() - nav[3].Bounds.Y) < 0.5, $"nav pill lands on Status ({Y():0} vs {nav[3].Bounds.Y:0})");
        Check(nav.All(n => !n.GetVisualDescendants().OfType<Border>().Any(b => b.Name == "PART_Bar" && b.IsVisible)), "per-item accent bars hidden (shared pill)");
        vm.Page = 0; Step(500);
    }

    static void TestStatusResponsive()
    {
        win.Width = 760; win.Height = 520; Step(150);
        vm.Page = 3; Step(400);
        var sv = Find<StatusView>("StatusPage");
        var seg = sv.GetVisualDescendants().OfType<Segmented>().First();
        var ps = sv.GetVisualDescendants().OfType<PageScroller>().First();
        seg.SelectedIndex = 0; Step(300);
        Check(ps.Extent.Height > ps.Viewport.Height + 50, $"narrow status page scrolls (extent {ps.Extent.Height:0}, viewport {ps.Viewport.Height:0})");
        var vbar = ps.VBar;
        Check(vbar is { IsVisible: true }, "status page shows a scroll bar");
        Shot("narrow-status");
        ps.Offset = new Vector(0, 10000); Step(100); Shot("narrow-status-end");
        for (int i = 0; i < 80; i++) LogHub.Instance.I($"line {i:000} · " + string.Concat(Enumerable.Repeat("a long log line that is much wider than the window ", i % 7 == 0 ? 4 : 1)));
        seg.SelectedIndex = 1; Step(400);
        Check(Math.Abs(ps.Extent.Height - ps.Viewport.Height) < 2, $"log tab fills the window (extent {ps.Extent.Height:0}, viewport {ps.Viewport.Height:0})");
        var cv = sv.GetVisualDescendants().OfType<ConsoleView>().First(c => c.IsEffectivelyVisible);
        var bars = cv.Children.OfType<Avalonia.Controls.Primitives.ScrollBar>().ToArray();
        Check(bars.Length == 2 && bars[0].IsVisible, "log has a vertical scroll bar");
        Check(bars.Length == 2 && bars[1].IsVisible, "log has a horizontal scroll bar for long lines");
        Shot("narrow-log");
        if (bars.Length == 2)
        {
            bars[0].Value = 0; Step(100);
            Check(cv.Box.VOffset < 0.5, $"dragging the log scroll bar scrolls the log ({cv.Box.VOffset:0.0})");
            bars[1].Value = 200; Step(100);
            Check(cv.Box.HOffset > 150, $"horizontal bar scrolls the log ({cv.Box.HOffset:0})");
            Shot("narrow-log-scrolled");
            bars[1].Value = 0; cv.Box.ScrollToEnd(); Step(100);
        }
        seg.SelectedIndex = 2; Step(300); Shot("narrow-requests");
        seg.SelectedIndex = 0;
        win.Width = 1200; win.Height = 800; vm.Page = 0; Step(400);
    }

    // ---- synthetic IPv4 packets for the TUN sniffer
    static byte[] Ip(int proto, uint dst, byte[] l4)
    {
        var b = new byte[20 + l4.Length];
        b[0] = 0x45; b[2] = (byte)(b.Length >> 8); b[3] = (byte)b.Length; b[8] = 64; b[9] = (byte)proto;
        b[12] = 10; b[13] = 0; b[14] = 0; b[15] = 2;
        b[16] = (byte)(dst >> 24); b[17] = (byte)(dst >> 16); b[18] = (byte)(dst >> 8); b[19] = (byte)dst;
        l4.CopyTo(b, 20);
        return b;
    }
    static byte[] Tcp(int sport, int dport, byte flags, byte[]? payload = null)
    {
        payload ??= Array.Empty<byte>();
        var t = new byte[20 + payload.Length];
        t[0] = (byte)(sport >> 8); t[1] = (byte)sport; t[2] = (byte)(dport >> 8); t[3] = (byte)dport;
        t[12] = 5 << 4; t[13] = flags; payload.CopyTo(t, 20);
        return t;
    }
    static byte[] Udp(int sport, int dport, byte[] payload)
    {
        var u = new byte[8 + payload.Length];
        u[0] = (byte)(sport >> 8); u[1] = (byte)sport; u[2] = (byte)(dport >> 8); u[3] = (byte)dport;
        u[4] = (byte)(u.Length >> 8); u[5] = (byte)u.Length; payload.CopyTo(u, 8);
        return u;
    }
    static byte[] DnsAnswer(string name, uint ip)
    {
        var m = new List<byte> { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
        foreach (var lab in name.Split('.')) { m.Add((byte)lab.Length); m.AddRange(System.Text.Encoding.ASCII.GetBytes(lab)); }
        m.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        m.AddRange(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, (byte)(ip >> 24), (byte)(ip >> 16), (byte)(ip >> 8), (byte)ip });
        return m.ToArray();
    }
    static byte[] ClientHello(string sni)
    {
        var name = System.Text.Encoding.ASCII.GetBytes(sni);
        var ext = new List<byte> { 0, 0, (byte)((name.Length + 5) >> 8), (byte)(name.Length + 5), (byte)((name.Length + 3) >> 8), (byte)(name.Length + 3), 0, (byte)(name.Length >> 8), (byte)name.Length };
        ext.AddRange(name);
        var body = new List<byte> { 3, 3 };
        body.AddRange(new byte[32]);
        body.Add(0);                                 // session id
        body.AddRange(new byte[] { 0, 2, 0x13, 0x01 });  // one cipher suite
        body.AddRange(new byte[] { 1, 0 });           // compression
        body.Add((byte)(ext.Count >> 8)); body.Add((byte)ext.Count); body.AddRange(ext);
        var hs = new List<byte> { 1, 0, (byte)(body.Count >> 8), (byte)body.Count }; hs.AddRange(body);
        var rec = new List<byte> { 0x16, 3, 1, (byte)(hs.Count >> 8), (byte)hs.Count }; rec.AddRange(hs);
        return rec.ToArray();
    }

    static void TestLanLogin()
    {
        // settings model: the LAN login is optional
        var s = new AppSettings { LocalProxyLan = true, LocalProxyAuth = false, LocalProxyUser = "bob", LocalProxyPass = "pw" };
        Check(s.LanLogin() == null && s.XrayOptions(false).ProxyUser == "", "LAN sharing without login → no proxy auth (core + Xray)");
        s.LocalProxyAuth = true;
        Check(s.LanLogin() is { User: "bob", Pass: "pw" } && s.XrayOptions(false).ProxyUser == "bob", "LAN sharing with login → user/pass required");
        s.LocalProxyLan = false;
        Check(s.LanLogin() == null, "no LAN sharing → no login");
        // settings page: switching the login off hides the user / password fields
        vm.Page = 2; Step(400);
        var sv = Find<SettingsView>("SettingsPage");
        var f = typeof(SettingsView).GetField("tLanAuth", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        var sw = (Tunnelix.Desktop.Controls.ToggleSwitch)f.GetValue(sv)!;
        var iu = (Control)typeof(SettingsView).GetField("iLanUser", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(sv)!;
        var segMode = (Segmented)typeof(SettingsView).GetField("segMode", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(sv)!;
        var tLan = (Tunnelix.Desktop.Controls.ToggleSwitch)typeof(SettingsView).GetField("tLan", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(sv)!;
        int oldMode = segMode.SelectedIndex; bool oldLan = tLan.IsChecked, oldAuth = sw.IsChecked;
        segMode.SelectedIndex = 1; tLan.IsChecked = true; sw.IsChecked = true; Step(200);
        Check(iu.IsEffectivelyVisible && iu.IsEffectivelyEnabled, "login on: proxy user field visible and editable");
        var ps = sv.GetVisualDescendants().OfType<PageScroller>().First();
        iu.BringIntoView(); Step(300); Shot("live-dark-settings-lan-login-on");
        sw.IsChecked = false; Step(200);
        Check(!iu.IsEffectivelyVisible, "login off: user / password fields hidden");
        Shot("live-dark-settings-lan-login-off");
        segMode.SelectedIndex = oldMode; tLan.IsChecked = oldLan; sw.IsChecked = oldAuth; Step(100);
        ps.Offset = new Vector(0, 0); vm.Page = 0; Step(400);
    }

    static void TestSniffer()
    {
        RequestLog.Clear(); RequestLog.Paused = false;
        var sn = new TunSniffer();
        uint ex = 0x5DB8D822, gg = 0x8EFA4A64, raw = 0x01010101;  // 93.184.216.34, 142.250.74.100, 1.1.1.1
        void Out(byte[] p) => sn.Outbound(p, 0, p.Length);
        var dns = Ip(17, 0x0A000002, Udp(53, 51000, DnsAnswer("example.com", ex)));
        sn.Inbound(dns, 0, dns.Length);
        Out(Ip(6, gg, Tcp(50001, 443, 0x02)));                                   // SYN
        Out(Ip(6, gg, Tcp(50001, 443, 0x18, ClientHello("www.google.com"))));    // first data: TLS ClientHello
        Out(Ip(6, ex, Tcp(50002, 80, 0x02)));
        Out(Ip(6, ex, Tcp(50002, 80, 0x18, System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: x\r\n\r\n"))));
        Out(Ip(17, raw, Udp(50003, 443, new byte[40])));                          // QUIC flow
        Out(Ip(17, raw, Udp(50003, 443, new byte[40])));                          // same flow: no second entry
        Out(Ip(6, ex, Tcp(50004, 8443, 0x02)));                                  // SYN without data → logged by DNS name after 1.5 s
        Thread.Sleep(1700);
        Out(Ip(6, raw, Tcp(50005, 22, 0x10)));                                   // any packet triggers the sweep
        var all = RequestLog.Snapshot().Select(r => $"{r.Proto} {r.Dest}").ToList();
        Check(all.Contains("TCP www.google.com:443"), "sniffer: TLS SNI → www.google.com:443  [" + string.Join(" | ", all) + "]");
        Check(all.Contains("TCP example.com:80"), "sniffer: HTTP Host → example.com:80");
        Check(all.Count(x => x == "QUIC 1.1.1.1:443") == 1, "sniffer: one entry per UDP flow");
        Check(all.Contains("TCP example.com:8443"), "sniffer: DNS name for a connection without data");
        Check(RequestLog.Snapshot().All(r => r.Inbound == "tun"), "sniffer: inbound tag tun");
        vm.Page = 3; Step(300);
        var sv = Find<StatusView>("StatusPage");
        sv.GetVisualDescendants().OfType<Segmented>().First().SelectedIndex = 2; Step(400);
        Shot("live-requests-sstp-tun");
        sv.GetVisualDescendants().OfType<Segmented>().First().SelectedIndex = 0;
        vm.Page = 0; Step(300);
    }
}
