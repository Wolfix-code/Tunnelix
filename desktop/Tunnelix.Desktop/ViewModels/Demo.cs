using Avalonia.Threading;
using Tunnelix.Desktop.Theme;

namespace Tunnelix.Desktop.ViewModels;

/// <summary>
/// Stage 1 only: sample servers and a simulated connection so the UI (and its animations) can be reviewed before
/// the tunnel services are wired in. Removed when Stage 2 connects the real TunnelManager.
/// </summary>
public sealed partial class MainViewModel
{
    DispatcherTimer? demoTimer;
    DateTime connectedAt;
    long rxTotal, txTotal;

    public void LoadDemo()
    {
        SstpServers.Clear(); V2Servers.Clear();
        var sstp = new (string name, string cc, string country, string addr, LastStatus st, int ping, double mbps, string ago)[]
        {
            ("public-vpn-221", "jp", "Japan", "public-vpn-221.opengw.net:443", LastStatus.Ok, 182, 41, "3 min ago"),
            ("vpn580164418", "kr", "Korea Republic of", "219.100.37.12:1734", LastStatus.Ok, 236, 18, "12 min ago · manual"),
            ("opengw-de-03", "de", "Germany", "185.220.101.4:443", LastStatus.Failed, -1, 0, "1 h ago"),
            ("vpn-us-west", "us", "United States", "vpn-us-west.example.net:443", LastStatus.Unknown, -1, 0, ""),
            ("nl-ams-edge", "nl", "Netherlands", "82.38.31.204:443", LastStatus.Unknown, 97, 0, ""),
        };
        bool first = true;
        foreach (var s in sstp)
        {
            var b = new List<BadgeInfo>();
            if (s.mbps > 0) b.Add(new($"{s.mbps:0} Mbps", Tint.Accent, Glyph.Speed));
            if (s.ping >= 0) b.Add(new($"{s.ping} ms", Tint.Orange, Glyph.Clock));
            SstpServers.Add(new ServerRow
            {
                Name = s.name, CountryCode = s.cc, Sub = $"{s.country}  ·  {s.addr}", Status = s.st, ShowMark = true,
                Badges = b, Ago = s.ago, Selected = first, HeroSub = $"SSTP  ·  {s.addr}  ·  {s.country}",
            });
            first = false;
        }
        var v2 = new (string name, string cc, string proto, string trans, string addr, int delay, int ping)[]
        {
            ("@OutlineReleasedKey", "us", "Shadowsocks", "TCP", "67.220.73.247:443", 143, 1),
            ("V2rayng_Fast", "nl", "Shadowsocks", "TCP", "82.38.31.204:8080", 287, 1),
            ("@AZARBAYJB1 2", "de", "Shadowsocks", "TCP", "8.209.106.54:443", 305, 1),
            ("Join+Telegram:@Farah_VPN", "us", "VMess", "TCP", "169.197.142.22:18000", 512, 3),
            ("reality-fi-01", "fi", "VLESS", "TCP · REALITY", "95.216.12.7:443", 1450, -1),
            ("ws-cdn-edge", "", "VLESS", "WebSocket", "cdn.example.org:443", -2, -1),
            ("trojan-sg", "sg", "Trojan", "gRPC", "sg1.example.net:443", 0, -2),
        };
        first = true;
        foreach (var s in v2)
        {
            var b = new List<BadgeInfo>();
            if (s.delay > 0) b.Add(new($"{s.delay} ms", s.delay < 400 ? Tint.Green : s.delay < 1000 ? Tint.Orange : Tint.Red, Glyph.Bolt));
            else if (s.delay == -2) b.Add(new("timeout", Tint.Red, Glyph.Cancel));
            if (s.ping > 0) b.Add(new($"ping {s.ping}", Tint.Accent, Glyph.Clock));
            else if (s.ping == -2 && s.delay <= 0) b.Add(new("no ping", Tint.Red));
            V2Servers.Add(new ServerRow
            {
                Name = s.name, CountryCode = s.cc, Sub = $"{s.proto}  ·  {s.trans}  ·  {s.addr}", Badges = b, Selected = first,
                HeroSub = $"{s.addr}  ·  {s.proto} · {s.trans}",
            });
            first = false;
        }
        SstpTitle = $"Servers   {SstpServers.Count}";
        V2Title = $"V2Ray servers   {V2Servers.Count}  ·  {V2Servers.Count(r => r.Badges.Any(x => x.Tint == Tint.Green))} ✓";
        HomeTab = 3;
        SelectDemoServer();
        PowerClicked += DemoToggle;
        HomeTabChanged += () => { if (State == VpnState.Disconnected) SelectDemoServer(); UpdateDemoTexts(); };
        UpdateDemoTexts();
    }

    void SelectDemoServer()
    {
        var s = CurrentServers.FirstOrDefault(r => r.Selected);
        ServerName = s?.Name ?? "";
        ServerSub = s?.HeroSub ?? "";
        CountryCode = s?.CountryCode ?? "";
    }

    /// <summary>A card was clicked: the hero shows it while nothing is connected.</summary>
    void DemoSelect(ServerRow row)
    {
        if (State == VpnState.Disconnected) { SelectDemoServer(); UpdateDemoTexts(); }
    }

    void DemoToggle()
    {
        switch (State)
        {
            case VpnState.Disconnected:
                ActiveRow = CurrentServers.FirstOrDefault(r => r.Selected);
                SetDemoState(VpnState.Connecting);
                DispatcherTimer.RunOnce(() => { if (State == VpnState.Connecting) SetDemoState(VpnState.Connected); }, TimeSpan.FromMilliseconds(2400));
                break;
            case VpnState.Disconnecting:
                break;
            default:
                SetDemoState(VpnState.Disconnecting);
                DispatcherTimer.RunOnce(() => SetDemoState(VpnState.Disconnected), TimeSpan.FromMilliseconds(900));
                break;
        }
    }

    /// <summary>Puts the UI in a given state (also used by the screenshot tests).</summary>
    public void SetDemoState(VpnState st)
    {
        State = st;
        if (ActiveRow == null && st != VpnState.Disconnected) ActiveRow = CurrentServers.FirstOrDefault(r => r.Selected);
        foreach (var r in SstpServers.Concat(V2Servers))
        {
            bool act = st != VpnState.Disconnected && r == ActiveRow;
            r.Active = act; r.Connected = act && st == VpnState.Connected;
            var b = r.Badges.Where(x => x.Text is not ("Connected" or "Connecting" or "Disconnecting" or "Reconnecting")).ToList();
            if (act) b.Insert(0, new BadgeInfo(StateTextFor(st).TrimEnd('…'), st == VpnState.Connected ? Tint.Green : Tint.Orange, st == VpnState.Connected ? Glyph.Lock : null));
            r.Badges = b;
        }
        if (st == VpnState.Connected)
        {
            connectedAt = DateTime.Now; rxTotal = txTotal = 0;
            demoTimer ??= new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => DemoTick());
            demoTimer.Start();
        }
        else { demoTimer?.Stop(); Timer = ""; RxRate = TxRate = 0; }
        if (st == VpnState.Disconnected) ActiveRow = null;
        UpdateDemoTexts();
    }

    void DemoTick()
    {
        var rnd = Random.Shared;
        RxRate = 900_000 + rnd.Next(1_400_000); TxRate = 40_000 + rnd.Next(300_000);
        rxTotal += RxRate; txTotal += TxRate;
        RxTotal = rxTotal; TxTotal = txTotal;
        Timer = Fmt.Duration(DateTime.Now - connectedAt);
        UpdateDemoTexts();
    }

    void UpdateDemoTexts()
    {
        Hint = State switch
        {
            VpnState.Disconnected => IsV2Tab ? "Click to connect (fastest)" : "Click to connect",
            VpnState.Connected => "Click to disconnect",
            VpnState.Disconnecting => "Disconnecting…",
            _ => "Click to cancel",
        };
        MiniLine1 = StateTextFor(State);
        MiniLine2 = State == VpnState.Connected ? $"↓ {Fmt.Rate(RxRate)}   ↑ {Fmt.Rate(TxRate)}" : ServerName.Length > 0 ? ServerName : "No server";
    }

}
