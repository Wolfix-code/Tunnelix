using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Tunnelix.Desktop.Controls;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>
/// v2.2: tests every saved mirror (and the official site) and shows available / unavailable. Unavailable mirrors can be
/// deleted one by one or all at once. Results stay until Tunnelix is closed.
/// </summary>
public sealed class MirrorsDialog : TxDialog
{
    public const string Official = "https://www.vpngate.net/en/";

    /// <summary>url (no trailing slash, lower case) → result: &gt;0 ms, 0 testing, &lt;0 failed (text in <see cref="Errors"/>).</summary>
    static readonly Dictionary<string, int> Results = new();
    static readonly Dictionary<string, string> Errors = new();
    static string K(string url) => url.Trim().TrimEnd('/').ToLowerInvariant();

    public static void Show(Window? owner, AppCore core, Action<string> pick) => _ = new MirrorsDialog(core, pick).Run(owner);

    readonly AppCore core;
    readonly Action<string> pick;
    readonly StackPanel list = new() { Spacing = 2 };
    readonly TextBlock summary = new() { Classes = { "hint" }, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) };
    readonly FlatButton testBtn, deadBtn;
    CancellationTokenSource? cts;

    AppSettings S => core.Settings;

    MirrorsDialog(AppCore core, Action<string> pick) : base("Mirrors", 640)
    {
        this.core = core;
        this.pick = pick;
        AddRow(new SectionTitle { Text = "Test mirrors", Glyph = G.Globe });
        AddRow(summary);
        AddRow(new ScrollViewer { Content = list, MaxHeight = 420, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled, Padding = new Thickness(0, 0, 12, 0) });
        testBtn = AddButton("Test all", G.Bolt, ButtonKind.Primary, () => { if (cts != null) cts.Cancel(); else _ = TestAll(); });
        deadBtn = AddButton("Delete unavailable", G.Delete, ButtonKind.Danger, DeleteDead);
        AddButton("Close", null, ButtonKind.Secondary, () => Close(false));
        EnterAccepts = false;
        Closed += (_, _) => cts?.Cancel();
        Rebuild();
    }

    IEnumerable<(string url, string location, bool official)> Entries()
    {
        yield return (Official, "Official site (Japan)", true);
        var seen = new HashSet<string> { K(Official) };
        foreach (var m in S.Mirrors.ToList())
            if (seen.Add(K(m.Url))) yield return (m.Url, m.Location.Trim(), false);
    }

    List<MirrorEntry> Dead() => S.Mirrors.Where(m => Results.TryGetValue(K(m.Url), out var r) && r < 0).ToList();

    void Rebuild()
    {
        list.Children.Clear();
        int ok = 0, bad = 0, untested = 0;
        foreach (var (url, loc, official) in Entries())
        {
            Results.TryGetValue(K(url), out var r);
            bool has = Results.ContainsKey(K(url));
            if (!has) untested++; else if (r > 0) ok++; else if (r < 0) bad++;
            list.Children.Add(Row(url, loc, official, has, r));
        }
        if (S.Mirrors.Count == 0) list.Children.Add(UiKit.Hint("No saved mirrors yet – close this window and use Mirrors → Refresh the mirror list now."));
        summary.Text = cts != null ? "Testing… each site gets up to 12 s."
            : ok + bad == 0 ? "Press Test all to check which mirrors answer. The test loads each start page once."
            : $"{ok} available · {bad} unavailable" + (untested > 0 ? $" · {untested} not tested" : "") + ". A mirror that fails now may work again later.";
        int dead = Dead().Count;
        deadBtn.Text = dead > 0 ? $"Delete unavailable ({dead})" : "Delete unavailable";
        deadBtn.IsEnabled = dead > 0 && cts == null;
        testBtn.Text = cts != null ? "Stop" : "Test all";
        testBtn.Glyph = cts != null ? G.Stop : G.Bolt;
    }

    Control Row(string url, string loc, bool official, bool tested, int r)
    {
        var host = url.Replace("https://", "").Replace("http://", "").TrimEnd('/');
        if (host.EndsWith("/en")) host = host[..^3];
        var col = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        col.Children.Add(new TextBlock { Text = host, FontWeight = FontWeight.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
        col.Children.Add(new TextBlock { Text = loc.Length > 0 ? loc : "Mirror", FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis }.Res(TextBlock.ForegroundProperty, "B.Dim"));

        string text, brush;
        if (!tested) { text = "not tested"; brush = "B.Faint"; }
        else if (r == 0) { text = "testing…"; brush = "B.Orange"; }
        else if (r > 0) { text = $"✓ available · {r} ms"; brush = "B.Green"; }
        else { text = "✗ " + (Errors.TryGetValue(K(url), out var e) ? e : "unavailable"); brush = "B.Red"; }
        var status = new TextBlock { Text = text, FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(10, 0) }
            .Res(TextBlock.ForegroundProperty, brush);
        ToolTip.SetTip(status, text);

        var use = UiKit.Button("Use", null, ButtonKind.Secondary, () => { pick(url); Close(false); }, "Fetch servers from this site");
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,190,Auto,Auto"), Margin = new Thickness(0, 4) };
        g.Children.Add(col);
        Grid.SetColumn(status, 1); g.Children.Add(status);
        Grid.SetColumn(use, 2); g.Children.Add(use);
        if (!official)
        {
            var del = UiKit.Button(null, G.Delete, ButtonKind.Ghost, () => Delete(new[] { url }), "Delete this mirror");
            del.Width = 40; del.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(del, 3); g.Children.Add(del);
        }
        else g.Children.Add(new Border { Width = 48, [Grid.ColumnProperty] = 3 });
        return g;
    }

    async Task TestAll()
    {
        var entries = Entries().Select(e => e.url).ToList();
        cts = new CancellationTokenSource();
        var ct = cts.Token;
        foreach (var u in entries) { Results[K(u)] = 0; Errors.Remove(K(u)); }
        Rebuild();
        var proxy = core.FetchProxy();
        var done = new System.Collections.Concurrent.ConcurrentDictionary<string, int>();
        using var gate = new SemaphoreSlim(8);
        var tasks = entries.Select(async u =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                int ms;
                try { ms = await VpnGateFetcher.ProbeAsync(u, proxy, 12000, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception e) { ms = -1; lock (Errors) Errors[K(u)] = Short(e.Message); }
                Dispatcher.UIThread.Post(() => { Results[K(u)] = ms; if (cts != null) Rebuild(); });
                done[K(u)] = ms;
            }
            finally { gate.Release(); }
        }).ToList();
        try { await Task.WhenAll(tasks); } catch (OperationCanceledException) { }
        // results whose UI update is still queued are applied here; stopped tests count as not tested
        foreach (var (k, ms) in done) Results[k] = ms;
        foreach (var u in entries) if (Results.TryGetValue(K(u), out var r) && r == 0) Results.Remove(K(u));
        int ok = entries.Count(u => Results.TryGetValue(K(u), out var r) && r > 0), bad = entries.Count(u => Results.TryGetValue(K(u), out var r) && r < 0);
        core.Log.I($"Mirror test: {ok} available, {bad} unavailable");
        cts.Dispose(); cts = null;
        Rebuild();
    }

    static string Short(string m)
    {
        m = m.Trim().TrimEnd('.');
        int i = m.IndexOf(" from ", StringComparison.Ordinal);
        if (m.StartsWith("HTTP ") && i > 0) m = m[..i];
        if (m.Contains("anti-bot", StringComparison.OrdinalIgnoreCase)) m = "blocked (403)";
        return m.Length > 40 ? m[..40] + "…" : m;
    }

    async void DeleteDead()
    {
        var dead = Dead();
        if (dead.Count == 0) return;
        if (dead.Count > 1 && !await Dialogs.Confirm(this, $"Delete {dead.Count} unavailable mirrors?", "They come back if the mirror list still has them the next time it is refreshed.", "Delete", danger: true)) return;
        Delete(dead.Select(m => m.Url));
    }

    void Delete(IEnumerable<string> urls)
    {
        var set = new HashSet<string>(urls.Select(K));
        int n = S.Mirrors.RemoveAll(m => set.Contains(K(m.Url)));
        foreach (var k in set) { Results.Remove(k); Errors.Remove(k); }
        if (n == 0) return;
        core.Save();
        core.NotifyMirrorsChanged();
        core.Log.I($"Mirrors: {n} deleted");
        Rebuild();
    }
}
