using System.Net;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Tunnelix.Core;
using Tunnelix.Desktop.Controls;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>Update check (GitHub releases) and the automatic refresh of the mirror list.</summary>
public sealed partial class AppCore
{
    public string UpdateStatus { get; private set; } = "Checked automatically every time Tunnelix starts.";
    public event Action? UpdateStatusChanged;
    /// <summary>The saved mirror list changed (Discover shows the count).</summary>
    public event Action? MirrorsChanged;
    public void NotifyMirrorsChanged() => MirrorsChanged?.Invoke();
    bool updChecking, mirrorsBusy;

    void SetUpdateStatus(string s) { UpdateStatus = s; UpdateStatusChanged?.Invoke(); }

    /// <summary>Proxy for downloads: the user's proxy (Settings → Proxy, when "use for fetching" is on), or the tunnel in proxy mode.</summary>
    public IWebProxy? FetchProxy()
    {
        var s = Settings;
        if (!(s.FetchUseProxy && s.ProxyEnabled && s.ProxyHost.Length > 0)) return TunnelManager.AppProxy;
        var wp = new WebProxy(s.ProxyHost, s.ProxyPort);
        if (s.ProxyUser.Length > 0) wp.Credentials = new NetworkCredential(s.ProxyUser, s.ProxyPass);
        return wp;
    }

    /// <summary>[manual]: the Settings button – always answers. Automatic (start-up): only when an update exists and "Later" has expired.</summary>
    public async void CheckForUpdate(bool manual)
    {
        if (updChecking) return;
        if (!manual && Settings.UpdateSnoozeUntil is DateTime until && DateTime.Now < until) return;
        updChecking = true;
        if (manual) SetUpdateStatus("Checking GitHub for a new release…");
        try
        {
            var r = await Updater.LatestAsync(Settings);
            if (!Updater.Newer(r.Version, Updater.Current))
            {
                if (manual) SetUpdateStatus($"You have the latest version ({Updater.Current}).");
                return;
            }
            SetUpdateStatus($"Tunnelix {r.Version} is available.");
            Log.I($"Update available: Tunnelix {r.Version} (installed {Updater.Current})");
            if (Window != null) await new UpdateDialog(this, r).Run(Window.IsVisible ? Window : null);
        }
        catch (Exception e)
        {
            if (manual) SetUpdateStatus("Could not check: " + e.Message);
            else Log.I("Update check: " + e.Message);
        }
        finally { updChecking = false; }
    }

    internal void SnoozeUpdate() { Settings.UpdateSnoozeUntil = DateTime.Now + Updater.Snooze; Save(); }

    /// <summary>Called after the new version was handed over: quit so it can replace this one.</summary>
    internal void ExitForUpdate()
    {
        Log.I("Installing the update – Tunnelix restarts.");
        reallyExit = true;
        Exit();
    }

    // ------------------------------------------------------------------ mirror list (Auto-update interval)

    /// <summary>Reads sites.aspx from whichever of <paramref name="sites"/> answers first. Returns an error text or null.</summary>
    public async Task<string?> RefreshMirrorsAsync(IEnumerable<string> sites)
    {
        try
        {
            var proxy = FetchProxy();
            var list = sites.ToList();
            var (src, found) = await Task.Run(() => VpnGateFetcher.FetchMirrorsFirstAsync(list, proxy, Log));
            Settings.SaveMirrors(found);
            Log.I($"Mirror list: {found.Count} mirror(s) from {VpnGateFetcher.SitesUrl(src)}");
            MirrorsChanged?.Invoke();
            return null;
        }
        catch (Exception e) { Log.W($"Mirror list failed: {e.Message}"); return e.Message; }
    }

    /// <summary>Same interval as the V2Ray subscriptions (Discover → V2Ray → Auto-update).</summary>
    async void AutoUpdateMirrors()
    {
        int h = Settings.V2SubHours;
        if (h <= 0 || mirrorsBusy) return;
        if (Settings.MirrorsUpdated is DateTime t && DateTime.Now - t < TimeSpan.FromHours(h)) return;
        mirrorsBusy = true;
        try
        {
            var sites = new List<string> { Settings.FetchUrl.Length > 0 ? Settings.FetchUrl : "https://www.vpngate.net/en/" };
            sites.AddRange(Settings.Mirrors.Select(m => m.Url).Take(6));
            sites.AddRange(VpnGateFetcher.SeedMirrors);
            Log.I("Auto-update: refreshing the mirror list");
            if (await RefreshMirrorsAsync(sites.Distinct(StringComparer.OrdinalIgnoreCase)) != null)
            { Settings.MirrorsUpdated = DateTime.Now; Save(); }   // failed: try again after the next interval, not every 10 minutes
        }
        finally { mirrorsBusy = false; }
    }
}

/// <summary>"Update available" – release notes, Later (24 h) or Download &amp; install with progress.</summary>
public sealed class UpdateDialog : TxDialog
{
    readonly AppCore core;
    readonly ReleaseInfo r;
    readonly ProgressBar bar = new() { Minimum = 0, Maximum = 100, Height = 6, IsVisible = false, Margin = new Thickness(0, 8, 0, 0) };
    readonly TextBlock status = new() { Classes = { "hint" }, Margin = new Thickness(0, 10, 0, 0), TextWrapping = TextWrapping.Wrap };
    FlatButton go = null!, later = null!;
    readonly CancellationTokenSource cts = new();

    public UpdateDialog(AppCore core, ReleaseInfo r) : base("Tunnelix update", 520)
    {
        this.core = core; this.r = r;
        EnterAccepts = false;
        AddRow(new SectionTitle { Text = $"Tunnelix {r.Version} is available", Glyph = G.Download });
        AddRow(new TextBlock { Text = $"You have version {Updater.Current}.", Classes = { "hint" } });
        var notes = string.Join("\n", r.Notes.Replace("\r", "").Split('\n')
            .Select(l => l.Trim().TrimStart('#').Trim().Replace("**", "").Replace("`", ""))
            .Where(l => l.Length > 0 && !l.StartsWith('>')));
        if (notes.Length > 0)
        {
            var tb = new TextBlock { Text = notes.Length > 1500 ? notes[..1500] + " …" : notes, TextWrapping = TextWrapping.Wrap, FontSize = 12.667, Margin = new Thickness(0, 0, 10, 0) };
            var sv = new ScrollViewer { Content = tb, MaxHeight = 240, Margin = new Thickness(0, 12, 0, 0) };
            AddRow(sv);
        }
        string what = r.AssetUrl == null
            ? (Updater.CanInstall ? "This release has no download for this system – the release page opens." : "Installed with a package (.deb / .rpm / pacman): download the new package from the release page.")
            : $"{r.AssetName}  ·  {r.AssetSize / 1048576.0:0.0} MB" + (OperatingSystem.IsWindows() || Updater.AppImage != null ? "  ·  Tunnelix restarts after the update (an active connection is closed)." : "");
        status.Text = what;
        AddRow(status);
        AddRow(bar);
        go = AddButton(r.AssetUrl == null ? "Open release page" : "Download & install", r.AssetUrl == null ? G.Globe : G.Download, ButtonKind.Primary, Go);
        later = AddButton("Later", null, ButtonKind.Secondary, () => { core.SnoozeUpdate(); Close(false); });
        Closed += (_, _) => cts.Cancel();
    }

    async void Go()
    {
        if (r.AssetUrl == null || !Updater.CanInstall) { Updater.OpenUrl(r.PageUrl); Close(true); return; }
        go.IsEnabled = false; later.IsEnabled = false;
        bar.IsVisible = true; bar.IsIndeterminate = true;
        status.Text = "Downloading…";
        try
        {
            var file = await Updater.DownloadAsync(core.Settings, r, p => Dispatcher.UIThread.Post(() =>
            {
                if (p < 0) return;
                bar.IsIndeterminate = false; bar.Value = p; status.Text = $"Downloading…  {p:0} %";
            }), cts.Token);
            status.Text = "Installing…";
            bool exit = Updater.Install(file);
            Close(true);
            if (exit) core.ExitForUpdate();
        }
        catch (Exception e)
        {
            if (cts.IsCancellationRequested) return;
            status.Text = "Update failed: " + e.Message;
            bar.IsVisible = false; go.IsEnabled = true; later.IsEnabled = true;
            core.Log.W("Update failed: " + e.Message);
        }
    }
}
