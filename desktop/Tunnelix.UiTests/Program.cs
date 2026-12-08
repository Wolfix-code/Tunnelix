using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Logging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Tunnelix.Desktop;
using Tunnelix.Core;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Engine;
using Tunnelix.Desktop.ViewModels;
using Tunnelix.Desktop.Views;
using A = Tunnelix.Desktop.Anim.Anim;

namespace Tunnelix.UiTests;

/// <summary>
/// Headless (Skia) screenshot + behaviour harness for the Avalonia port. The animation clock runs in manual mode, so
/// every frame is deterministic: <c>Step(ms)</c> moves time forward and renders. Output: PNGs in the given folder
/// plus a list of failed checks (exit code 1 when any check fails).
/// </summary>
public static partial class Program
{
    static string outDir = "shots";
    static readonly List<string> failures = new();
    static readonly StringWriter log = new();
    static int checks;

    public static int Main(string[] args)
    {
        if (args.Length > 0) outDir = args[0];
        // keep the harness away from the real settings (AppSettings.Dir = $XDG_CONFIG_HOME/Tunnelix)
        var cfg = Path.Combine(Path.GetTempPath(), "tunnelix-uitest-" + Environment.ProcessId);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", cfg);
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", cfg);
        Directory.CreateDirectory(outDir);
        AppBuilder.Configure<App>()
            .UseSkia()
            .UseHarfBuzz()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .LogToTextWriter(log, LogEventLevel.Warning)
            .SetupWithoutStarting();
        A.Manual = true;
        try { Run(); }
        catch (Exception ex) { failures.Add("EXCEPTION " + ex); }
        var warnings = log.ToString().Trim();
        File.WriteAllText(Path.Combine(outDir, "avalonia-log.txt"), warnings);
        if (warnings.Length > 0) failures.Add("Avalonia log has warnings (see avalonia-log.txt):\n" + string.Join('\n', warnings.Split('\n').Take(30)));
        Console.WriteLine($"{checks} checks, {failures.Count} failures");
        foreach (var f in failures) Console.WriteLine("FAIL: " + f);
        return failures.Count == 0 ? 0 : 1;
    }

    static void Check(bool ok, string what) { checks++; if (!ok) failures.Add(what); }

    static MainWindow win = null!;
    static MainViewModel vm = null!;

    static void Pump()
    {
        for (int i = 0; i < 3; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }
    }

    static void Step(double ms)
    {
        // advance in 16 ms frames like the real render loop
        while (ms > 0) { double d = Math.Min(16, ms); A.Advance(d); ms -= d; Dispatcher.UIThread.RunJobs(); }
        Pump();
    }

    static void Shot(string name)
    {
        Pump();
        var frame = win.CaptureRenderedFrame();
        frame?.Save(Path.Combine(outDir, name + ".png"));
        Check(frame != null, "no frame for " + name);
    }

    static T Find<T>(string name) where T : Control =>
        win.GetVisualDescendants().OfType<T>().First(c => c.Name == name);

    static Point Center(Control c) => c.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), win) ?? default;

    static void Theme(bool dark)
    {
        vm.Theme = dark ? ThemeMode.Dark : ThemeMode.Light;
        Pump();
    }

    static void Run()
    {
        vm = new MainViewModel();
        vm.LoadDemo();
        win = new MainWindow { DataContext = vm, Width = 1200, Height = 800 };
        win.Show();
        Pump();

        foreach (var dark in new[] { true, false })
        {
            string t = dark ? "dark" : "light";
            Theme(dark);
            vm.HomeTab = 3; Step(400);
            Shot($"{t}-home-v2");
            vm.HomeTab = 0; Step(400);
            Shot($"{t}-home-sstp");
            vm.HomeTab = 3; Step(400);

            // connection states: connecting (two spinner phases), connected, disconnecting
            vm.SetDemoState(VpnState.Connecting); Step(500);
            Shot($"{t}-connecting-a");
            Step(375);
            Shot($"{t}-connecting-b");
            vm.SetDemoState(VpnState.Connected);
            vm.Timer = "00:12:41"; vm.RxRate = 1_960_000; vm.TxRate = 351; vm.RxTotal = 1_960_000; vm.TxTotal = 430;
            vm.MiniLine2 = "↓ 1.87 MB/s   ↑ 351 B/s";
            Step(500);
            Shot($"{t}-connected");
            vm.SetDemoState(VpnState.Disconnecting); Step(200);
            Shot($"{t}-disconnecting");
            vm.SetDemoState(VpnState.Disconnected); Step(600);
        }

        Theme(true);
        TestPowerMorph();
        TestHoverPress();
        TestSegmented();
        TestNavAndSlide();
        TestRowsAndScroll();
        TestResponsive();
        TestEmpty();
        TestTextBox();
        TestThemeButton();
        RunLive();
        RunReadme();
    }

    static void TestPowerMorph()
    {
        var power = Find<PowerButton>("Power");
        vm.SetDemoState(VpnState.Disconnected); Step(600);
        vm.SetDemoState(VpnState.Connected);
        Step(16); Check(power.Morph < 0.2, $"morph should start near 0, got {power.Morph:0.00}");
        Step(209); Shot("anim-power-morph-half");
        Check(power.Morph > 0.3 && power.Morph < 0.7, $"morph at 225 ms should be mid-way, got {power.Morph:0.00}");
        Step(300); Check(Math.Abs(power.Morph - 1) < 1e-6, "morph should end at 1");
        vm.SetDemoState(VpnState.Disconnected); Step(600);
        Check(A.ActiveCount == 0, $"no animation should keep running when idle (active={A.ActiveCount})");
    }

    static void TestHoverPress()
    {
        var power = Find<PowerButton>("Power");
        var p = Center(power);
        win.MouseMove(p, RawInputModifiers.None);
        Step(70); Check(power.HoverT > 0.3 && power.HoverT < 0.99, $"hover at 70/140 ms mid-way, got {power.HoverT:0.00}");
        Step(100); Check(power.HoverT > 0.999, "hover reaches 1 after 140 ms");
        Shot("anim-power-hover");
        win.MouseDown(p, MouseButton.Left, RawInputModifiers.LeftMouseButton);
        Step(100); Check(power.PressT > 0.999, "press reaches 1 after 90 ms");
        Shot("anim-power-pressed");
        // release outside → no click, press springs back
        win.MouseMove(new Point(5, 5), RawInputModifiers.LeftMouseButton);
        win.MouseUp(new Point(5, 5), MouseButton.Left, RawInputModifiers.None);
        Step(300);
        Check(power.PressT < 0.001 && power.HoverT < 0.001, "press / hover return to 0 after leaving");
        Check(vm.State == VpnState.Disconnected, "release outside must not click");

        // FlatButton hover on "Paste"
        var paste = win.GetVisualDescendants().OfType<FlatButton>().First(b => b.Text == "Paste" && b.IsEffectivelyVisible);
        win.MouseMove(Center(paste), RawInputModifiers.None);
        Step(60); Shot("anim-button-hover-mid");
        Step(200); Shot("anim-button-hover-full");
        win.MouseMove(new Point(5, 5), RawInputModifiers.None);
        Step(300);
        Check(paste.HoverT < 0.001, "button hover returns to 0");
    }

    static void TestSegmented()
    {
        var tabs = Find<Segmented>("Tabs");
        vm.HomeTab = 3; Step(400);
        // click the SSTP cell
        var cell = tabs.TranslatePoint(new Point(tabs.Bounds.Width / 8, tabs.Bounds.Height / 2), win)!.Value;
        win.MouseMove(cell, RawInputModifiers.None);
        win.MouseDown(cell, MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(cell, MouseButton.Left, RawInputModifiers.None);
        Check(vm.HomeTab == 0, $"click on SSTP cell selects tab 0 (got {vm.HomeTab})");
        Step(80); Shot("anim-tabs-pill-moving");
        Check(tabs.Pos > 0.2 && tabs.Pos < 2.9, $"pill mid-way at 80 ms, got {tabs.Pos:0.00}");
        Step(300); Check(Math.Abs(tabs.Pos) < 1e-6, "pill ends on cell 0");
        Shot("anim-tabs-pill-done");
        win.MouseMove(new Point(5, 5), RawInputModifiers.None);
        vm.HomeTab = 3; Step(400);
    }

    static void TestNavAndSlide()
    {
        var nav = win.GetVisualDescendants().OfType<NavItem>().ToArray();
        win.MouseMove(Center(nav[2]), RawInputModifiers.None);
        Step(70); Shot("anim-nav-hover-mid");
        win.MouseDown(Center(nav[2]), MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(Center(nav[2]), MouseButton.Left, RawInputModifiers.None);
        Check(vm.Page == 2, $"clicking Settings opens page 2 (got {vm.Page})");
        Step(80); Shot("anim-nav-select-and-slide");
        Check(nav[2].SelT > 0.2 && nav[2].SelT < 1, $"nav selection mid-way, got {nav[2].SelT:0.00}");
        Step(300); Shot("page-settings-demo");
        Check(nav[2].SelT > 0.999 && nav[0].SelT < 0.001, "nav selection settled");
        var settings = Find<SettingsView>("SettingsPage");
        Check(settings.RenderTransform == null, "slide transform removed after the slide");
        win.MouseMove(new Point(600, 5), RawInputModifiers.None);
        vm.Page = 0; Step(400);
    }

    static void TestRowsAndScroll()
    {
        vm.HomeTab = 3; Step(400);
        // add many rows so the list scrolls
        for (int i = 0; i < 40; i++)
            vm.V2Servers.Add(new ServerRow { Name = $"extra-{i}", CountryCode = i % 2 == 0 ? "fr" : "ca", Sub = "VLESS  ·  TCP  ·  10.0.0." + i,
                Badges = new[] { new BadgeInfo($"{200 + i * 30} ms", i < 7 ? Tint.Green : Tint.Orange, Tunnelix.Desktop.Theme.Glyph.Bolt) } });
        Step(100);
        var scroll = Find<SmoothScroll>("V2Scroll");
        Check(scroll.CanScroll, "V2 list scrolls with 47 rows");
        Shot("list-scrollable");
        var p = Center(scroll);
        win.MouseWheel(p, new Vector(0, -1), RawInputModifiers.None);
        Step(60);
        double mid = scroll.Viewer.Offset.Y;
        Step(400);
        double end = scroll.Viewer.Offset.Y;
        Check(mid > 5 && mid < end, $"wheel glides (mid {mid:0}, end {end:0})");
        Check(Math.Abs(end - 78) < 1.5, $"one notch scrolls one row + gap (78), got {end:0.0}");
        // hover a row
        win.MouseMove(p, RawInputModifiers.None); Step(50);
        Shot("list-row-hover");
        // click selects the row under the pointer
        win.MouseDown(p, MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(p, MouseButton.Left, RawInputModifiers.None);
        Step(50);
        Check(vm.V2Servers.Count(r => r.Selected) == 1 && !vm.V2Servers[0].Selected, "click selects exactly the clicked row");
        Shot("list-row-selected");
        // drag the thumb to the bottom
        var thumbX = scroll.TranslatePoint(new Point(scroll.Bounds.Width - 5, 0), win)!.Value.X;
        var top = scroll.TranslatePoint(new Point(0, 0), win)!.Value.Y;
        win.MouseMove(new Point(thumbX, top + 25), RawInputModifiers.None);
        win.MouseDown(new Point(thumbX, top + 25), MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseMove(new Point(thumbX, top + 2000), RawInputModifiers.LeftMouseButton);
        win.MouseUp(new Point(thumbX, top + 2000), MouseButton.Left, RawInputModifiers.None);
        Step(50);
        double max = scroll.Viewer.Extent.Height - scroll.Viewer.Viewport.Height;
        Check(Math.Abs(scroll.Viewer.Offset.Y - max) < 1, $"thumb drag reaches the end ({scroll.Viewer.Offset.Y:0}/{max:0})");
        Shot("list-scrolled-end");
        while (vm.V2Servers.Count > 7) vm.V2Servers.RemoveAt(vm.V2Servers.Count - 1);
        foreach (var r in vm.V2Servers) r.Selected = r == vm.V2Servers[0];
        win.MouseMove(new Point(600, 5), RawInputModifiers.None);
        Step(400);
    }

    static void TestResponsive()
    {
        win.Width = 760; win.Height = 520; Step(100);
        Shot("narrow-760x520-v2");
        vm.HomeTab = 0; Step(400);
        Shot("narrow-760x520-sstp");
        var tabs = Find<Segmented>("Tabs");
        Check(tabs.Bounds.Width >= 300 && tabs.Bounds.Width <= 520, $"tabs width clamped, got {tabs.Bounds.Width}");
        win.Width = 1200; win.Height = 800; vm.HomeTab = 3; Step(400);
    }

    static void TestEmpty()
    {
        var saved = vm.V2Servers.ToList();
        vm.V2Servers.Clear(); Step(50);
        Shot("empty-v2");
        Check(Find<StackPanel>("V2Empty").IsVisible, "empty state visible");
        foreach (var r in saved) vm.V2Servers.Add(r);
        Step(50);
        Check(!Find<StackPanel>("V2Empty").IsVisible, "empty state hidden again");
        vm.Testing = true; vm.TestText = "Testing 12 of 47…  ·  5 working";
        Step(50); Shot("test-banner");
        vm.Testing = false; Step(50);
    }

    static void TestTextBox()
    {
        var box = win.GetVisualDescendants().OfType<TextBox>().First(b => b.IsEffectivelyVisible && b.PlaceholderText == "Paste share links and press Enter");
        win.MouseMove(Center(box), RawInputModifiers.None);
        win.MouseDown(Center(box), MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(Center(box), MouseButton.Left, RawInputModifiers.None);
        Step(50);
        Check(box.IsFocused, "text box takes focus on click");
        win.KeyTextInput("vless://example");
        Step(50);
        Check(vm.V2PasteText == "vless://example", $"typing updates the bound text (got '{vm.V2PasteText}')");
        Shot("textbox-focused-typed");
        vm.V2PasteText = ""; Step(20);
    }

    static void TestThemeButton()
    {
        var btn = Find<FlatButton>("ThemeButton");
        var before = vm.Theme;
        win.MouseMove(Center(btn), RawInputModifiers.None);
        win.MouseDown(Center(btn), MouseButton.Left, RawInputModifiers.LeftMouseButton);
        win.MouseUp(Center(btn), MouseButton.Left, RawInputModifiers.None);
        Step(300);
        Check(vm.Theme != before, "theme button cycles the theme");
        Shot("theme-after-click");
    }
}
