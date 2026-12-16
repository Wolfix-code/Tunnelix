using A = Tunnelix.Desktop.Anim.Anim;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Tunnelix.Desktop.ViewModels;
using Tunnelix.Desktop.Views;

namespace Tunnelix.Desktop.Shell;

/// <summary>
/// v2.0: the application controller – the WinForms <c>MainForm</c> logic without the drawing. Owns the settings, the
/// tunnel router, the testers and the V2Ray store, keeps <see cref="MainViewModel"/> (Home page, hero, sidebar) in
/// sync and serves the Discover / Settings / Status pages. All members run on the UI thread unless noted.
/// </summary>
public sealed partial class AppCore
{
    public readonly MainViewModel Vm;
    public readonly AppSettings Settings;
    public readonly ITunnel Tunnel;
    public readonly TunnelRouter? Router;
    public readonly ServerTester Tester;
    public readonly V2Store V2;
    public readonly V2Tester V2Tester;
    public readonly LogHub Log = LogHub.Instance;
    /// <summary>False in the screenshot harness: nothing is started, saved or connected.</summary>
    public readonly bool Live;
    public MainWindow? Window { get; private set; }

    readonly DispatcherTimer uiTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    readonly DispatcherTimer v2Timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    readonly DispatcherTimer subTimer = new() { Interval = TimeSpan.FromMinutes(10) };
    long lastRx, lastTx;
    public long RxRate { get; private set; }
    public long TxRate { get; private set; }
    bool reallyExit, trayHintShown;

    /// <summary>Once a second (and on every state change) – the Status page refreshes from it.</summary>
    public event Action? Ticked;
    /// <summary>Settings that other pages show changed (mode, theme …).</summary>
    public event Action? SettingsChanged;
    public event Action? SubsChanged;

    public AppCore(MainViewModel vm, AppSettings settings, V2Store v2, bool live)
    {
        Vm = vm; Settings = settings; V2 = v2; Live = live;
        settings.Ui = SynchronizationContext.Current;
        v2.Ui = settings.Ui;
        if (live) { Router = new TunnelRouter(); Tunnel = Router; }
        else Tunnel = new TunnelManager();
        Tester = new ServerTester(settings);
        V2Tester = new V2Tester(settings, v2);
        vm.Core = this;
    }

    // ------------------------------------------------------------------ start / attach

    public void Attach(MainWindow w)
    {
        Window = w;
        Vm.Theme = Settings.Theme;
        Vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.Theme) && Settings.Theme != Vm.Theme) { Settings.Theme = Vm.Theme; Save(); SettingsChanged?.Invoke(); }
            else if (e.PropertyName == nameof(MainViewModel.HomeTab) && Settings.HomeTab != Vm.HomeTab) { Settings.HomeTab = Vm.HomeTab; Save(); ApplyHomeProtocol(); UpdateHero(); UpdateMini(); }
        };
        Vm.HomeTab = Settings.HomeTab;
        Vm.PowerClicked += ToggleConnect;
        Vm.RowSelected += OnRowSelected;
        A.Off = !Settings.Animations;

        Settings.ServersChanged += RefreshServers;
        Tester.Changed += () => { RefreshServers(); UpdateTestBanner(); };
        Tunnel.StateChanged += () => Dispatcher.UIThread.Post(OnTunnelState);
        Tunnel.V2Updated += s => Dispatcher.UIThread.Post(() =>
        {
            var e = V2.Find(s.Id);
            if (e != null) { e.DelayMs = s.DelayMs; e.TestedAt = s.TestedAt; if (s.PinSha256.Length > 0) e.PinSha256 = s.PinSha256; }
            if (Tunnel.V2 != null) V2.SelectedId = Tunnel.V2.Id;
            V2.Save(); v2Dirty = true; UpdateHero();
        });
        if (Router?.Remote is { } remote)
        {
            remote.StatusSet = (id, st, note) => Settings.SetStatus(id, st, note);
            remote.AvailabilityChanged += _ => Dispatcher.UIThread.Post(() => { SettingsChanged?.Invoke(); UpdateHero(); });
        }
        InitV2();
        w.DiscoverPage.Bind(this);
        w.ScannerHost.Content = BuildScannerPage();
        w.SettingsPage.Bind(this);
        w.StatusPage.Bind(this);
        ApplyHomeProtocol();
        FilterTexts();
        RefreshV2();
        UpdateHero(); UpdateMini();

        if (!Live) return;
        uiTimer.Tick += (_, _) => Tick();
        uiTimer.Start();
        if (OperatingSystem.IsWindows()) GeoIp.Fill(Settings);
        else Task.Run(() => GeoIp.Fill(Settings));
        SetupTray();
        w.Closing += OnClosing;
        Log.I($"Tunnelix {Vm.VersionText.Replace("Version ", "")} started · {System.Runtime.InteropServices.RuntimeInformation.OSDescription} · {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
        DispatcherTimer.RunOnce(() => CheckForUpdate(manual: false), TimeSpan.FromSeconds(4));
        if (Router is { Remote: not null } && Settings.Mode == ConnectionMode.Vpn && !RemoteTunnelInstalled())
            Log.W("VPN mode on Linux needs the Tunnelix service (tunnelix.service) – it is not running. Proxy mode works without it.");
    }

    static bool RemoteTunnelInstalled() => Platform.Linux.RemoteTunnel.Installed;

    public void Save() { if (Live) Settings.Save(); }

    public void RaiseSettingsChanged() => SettingsChanged?.Invoke();

    // ------------------------------------------------------------------ state

    void OnTunnelState()
    {
        var st = Tunnel.State;
        UpdateTrayIcon();
        if (st == VpnState.Connected && Settings.TaskbarStats) Stats.ShowBar();
        if (st == VpnState.Disconnected) Stats.HideBar();
        if (st is VpnState.Connected or VpnState.Disconnected)
        {
            AddLifetime(Tunnel.RxTotal - lastRx, Tunnel.TxTotal - lastTx);
            lastRx = Tunnel.RxTotal; lastTx = Tunnel.TxTotal;
            if (st == VpnState.Disconnected) Save();
        }
        RefreshServers();
        v2Dirty = true;
        Tick();
    }

    void Tick()
    {
        long rx = Tunnel.RxTotal, tx = Tunnel.TxTotal;
        RxRate = Math.Max(0, rx - lastRx); TxRate = Math.Max(0, tx - lastTx);
        lastRx = rx; lastTx = tx;
        AddLifetime(RxRate, TxRate);
        var st = Tunnel.State;
        if (st == VpnState.Connected)
        {
            SetTrayTip(Settings.TaskbarStats
                ? $"Tunnelix ●{(Tunnel.ProxyEndpoint != null ? " proxy " + Tunnel.ProxyEndpoint : "")}\n↓ {Fmt.Rate(RxRate)}  ↑ {Fmt.Rate(TxRate)}\nΣ ↓ {Fmt.Bytes(rx)}  ↑ {Fmt.Bytes(tx)}"
                : $"Tunnelix – Connected\n{Tunnel.Server?.Name}");
            if (Settings.TaskbarStats) Stats.UpdateStats(RxRate, TxRate, rx, tx);
        }
        else SetTrayTip($"Tunnelix – {MainViewModel.StateTextFor(st)}");
        if (Window is not { IsVisible: true } w || w.WindowState == WindowState.Minimized) return;
        UpdateHero();
        UpdateMini();
        Ticked?.Invoke();
        if (DateTime.Now.Second % 20 == 0) RefreshAgo();
    }

    DateTime lifetimeSaved = DateTime.Now;
    bool lifetimeDirty;

    void AddLifetime(long rx, long tx)
    {
        if (rx <= 0 && tx <= 0) return;
        if (rx > 0 && rx < 1L << 40) Settings.LifetimeRx += rx;
        if (tx > 0 && tx < 1L << 40) Settings.LifetimeTx += tx;
        lifetimeDirty = true;
        if ((DateTime.Now - lifetimeSaved).TotalSeconds >= 60) { lifetimeSaved = DateTime.Now; lifetimeDirty = false; Save(); }
    }

    public string LifetimeText() => $"↓ {Fmt.Bytes(Settings.LifetimeRx)}    ↑ {Fmt.Bytes(Settings.LifetimeTx)}    Σ {Fmt.Bytes(Settings.LifetimeRx + Settings.LifetimeTx)}"
        + (Settings.LifetimeSince is DateTime t ? $"    since {t:yyyy-MM-dd}" : "");

    /// <summary>A session is running or starting – clicking another server (in any tab) switches to it.</summary>
    public bool SessionLive => Tunnel.IsActive && Tunnel.State != VpnState.Disconnecting;
    bool IsLive(ServerEntry s) => SessionLive && Tunnel.V2 == null && Tunnel.Server?.Id == s.Id;
    bool IsLive(V2Server s) => SessionLive && Tunnel.V2?.Id == s.Id;

    public void UpdateHero()
    {
        var vm = Vm;
        var st = Tunnel.State;
        vm.State = st;
        V2Server? vs = st != VpnState.Disconnected ? Tunnel.V2 : vm.IsV2Tab ? V2.Selected() : null;
        var s = st != VpnState.Disconnected && Tunnel.Server != null ? Tunnel.Server
              : vm.IsV2Tab ? (vs != null ? TunnelManager.Display(vs) : null) : Settings.SelectedServer(CurProto);
        var live = s == null ? null : Settings.Servers.FirstOrDefault(x => x.Id == s.Id) ?? s;
        vm.ServerName = live?.Name ?? "";
        vm.ServerSub = live == null ? "" : (vs == null ? live.ProtocolLabel + "  ·  " : "") + live.Address + (vs != null ? $"  ·  {vs.ProtocolLabel} · {vs.TransportLabel}" : live.Country.Length > 0 ? "  ·  " + live.Country : "") +
            (st == VpnState.Connected && Tunnel.ProxyEndpoint != null ? "  ·  proxy " + Tunnel.ProxyEndpoint
             : st == VpnState.Connected && Tunnel.Info?.LocalIPv4 != null ? "  ·  IP " + Tunnel.Info.LocalIPv4 : "");
        vm.CountryCode = live?.CountryCode ?? "";
        vm.Timer = st == VpnState.Connected ? Fmt.Duration(DateTime.Now - Tunnel.ConnectedSince) : "";
        var err = st is VpnState.Disconnected or VpnState.Reconnecting ? Tunnel.LastError ?? "" : "";
        if (Tunnel.KillSwitchActive && st != VpnState.Connected) err = "Kill switch: internet blocked until reconnected – Disconnect to unblock" + (err.Length > 0 ? "  ·  " + err : "");
        vm.Error = err;
        vm.Hint = st switch
        {
            VpnState.Disconnected => vm.IsV2Tab && Settings.V2AutoSelect ? "Click to connect (fastest)" : Settings.Mode == ConnectionMode.Proxy ? "Click to start proxy" : "Click to connect",
            VpnState.Connected => "Click to disconnect",
            VpnState.Disconnecting => "Disconnecting…", _ => Tunnel.KillSwitchActive ? "Click to disconnect" : "Click to cancel",
        };
        vm.RxRate = st == VpnState.Connected ? RxRate : 0; vm.TxRate = st == VpnState.Connected ? TxRate : 0;
        vm.RxTotal = Tunnel.RxTotal; vm.TxTotal = Tunnel.TxTotal;
    }

    void UpdateMini()
    {
        var st = Tunnel.State;
        Vm.MiniLine1 = MainViewModel.StateTextFor(st);
        Vm.MiniLine2 = st == VpnState.Connected ? $"↓ {Fmt.Rate(RxRate)}   ↑ {Fmt.Rate(TxRate)}"
            : st == VpnState.Disconnected ? (Vm.IsV2Tab ? V2.Selected()?.Name : Settings.SelectedServer(CurProto)?.Name) ?? "No server" : Tunnel.Server?.Name ?? "";
    }

    void ToggleConnect()
    {
        if (Tunnel.IsActive) { Tunnel.Disconnect(); return; }
        if (Vm.IsV2Tab) { ConnectV2Default(); return; }
        var s = Settings.SelectedServer(CurProto);
        if (s == null) { Toast($"Add a {ProtoName(CurProto)} server first – on the Home page or from Discover."); Window?.HomePage.FocusQuickAdd(); return; }
        ConnectTo(s);
    }

    /// <summary>Linux VPN mode runs in the root service – explain what to do when it isn't there.</summary>
    public bool CheckService()
    {
        if (Router is not { Remote: { } r } || Settings.Mode != ConnectionMode.Vpn || r.Available) return true;
        Toast(Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } ai
            ? $"VPN mode on Linux needs the Tunnelix service. Install it once with: sudo \"{ai}\" --install-service – or switch to Proxy mode in Settings."
            : "VPN mode on Linux needs the Tunnelix service (installed by the .deb / .rpm package). Start it with: sudo systemctl enable --now tunnelix – or switch to Proxy mode in Settings.");
        return false;
    }

    // ------------------------------------------------------------------ helpers for the pages

    public void Toast(string msg)
    {
        Log.I(msg);
        Window?.ShowToast(msg);
    }

    public IClipboard? Clipboard => Window?.Clipboard;

    public async void CopyText(string text, string? toast = null)
    {
        try { if (Clipboard is { } c) { await c.SetTextAsync(text); if (toast != null) Toast(toast); } }
        catch (Exception e) { Toast("Could not copy: " + e.Message); }
    }

    public async Task<string> ClipboardText()
    {
        try { return Clipboard is { } c ? await c.TryGetTextAsync() ?? "" : ""; }
        catch { return ""; }
    }

    public async Task<string?> SaveFile(string title, string fileName, string filterName, string pattern)
    {
        if (Window?.StorageProvider is not { CanSave: true } sp) return null;
        var f = await sp.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title, SuggestedFileName = fileName, ShowOverwritePrompt = true,
            FileTypeChoices = new[] { new FilePickerFileType(filterName) { Patterns = new[] { pattern } }, FilePickerFileTypes.All },
        });
        return f?.TryGetLocalPath();
    }

    public async Task<IReadOnlyList<string>> OpenFiles(string title, string filterName, string[] patterns, bool multi)
    {
        if (Window?.StorageProvider is not { CanOpen: true } sp) return Array.Empty<string>();
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title, AllowMultiple = multi,
            FileTypeFilter = new[] { new FilePickerFileType(filterName) { Patterns = patterns }, FilePickerFileTypes.All },
        });
        return files.Select(f => f.TryGetLocalPath()).OfType<string>().ToList();
    }

    public void OpenFolder(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            if (OperatingSystem.IsWindows()) System.Diagnostics.Process.Start("explorer.exe", dir);
            else System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(OperatingSystem.IsMacOS() ? "open" : "xdg-open", dir) { UseShellExecute = false });
        }
        catch (Exception e) { Toast("Could not open the folder: " + e.Message); }
    }

    public void ShowPage(int page) => Vm.Page = page;

    // ------------------------------------------------------------------ closing

    public bool QuitRequested => reallyExit;

    public void Exit()
    {
        reallyExit = true;
        if (Window is { IsVisible: true }) { Window.Close(); return; }
        // started minimised to the tray: the window was never shown, so Closing won't run
        Shutdown();
        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime d) d.Shutdown();
    }

    void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (!reallyExit && Settings.MinimizeToTray && tray != null && e.CloseReason is WindowCloseReason.WindowClosing)
        {
            e.Cancel = true;
            Window?.Hide();
            if (!trayHintShown) { trayHintShown = true; Log.I("Still running in the system tray. Right-click the icon to exit."); }
            return;
        }
        Shutdown();
        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime d) d.Shutdown();
    }

    bool shut;

    /// <summary>Stops everything (window closed, session ending, process exit). Safe to call twice.</summary>
    public void Shutdown()
    {
        if (shut || !Live) return;
        shut = true;
        SettingsSaveNow?.Invoke();
        uiTimer.Stop(); v2Timer.Stop(); subTimer.Stop();
        if (lifetimeDirty) Settings.Save();
        Tester.Cancel();
        V2Tester.Cancel();
        V2.SaveNow();
        if (Tunnel.IsActive) Tunnel.DisconnectAndWait(8000);
        if (tray != null) { tray.IsVisible = false; tray.Dispose(); tray = null; }
        stats?.Close();
        if (Settings.ProxyBackup != null) SysProxy.Restore(Settings);
    }

    /// <summary>The Settings page flushes pending text edits through this before exit.</summary>
    public event Action? SettingsSaveNow;
}
