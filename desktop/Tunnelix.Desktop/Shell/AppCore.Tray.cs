using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Input;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Tunnelix.Desktop.ViewModels;

namespace Tunnelix.Desktop.Shell;

/// <summary>Notification-area icon (Windows tray / Linux StatusNotifier) and the live traffic widget.</summary>
public sealed partial class AppCore
{
    TrayIcon? tray;
    NativeMenuItem? trayConnect;
    WindowIcon? iconIdle, iconOn, iconBusy;
    StatsWidget? stats;
    StatsWidget Stats => stats ??= new StatsWidget(this);

    void SetupTray()
    {
        try
        {
            iconIdle = MakeIcon(null);
            iconOn = MakeIcon(Color.FromRgb(34, 197, 94));
            iconBusy = MakeIcon(Color.FromRgb(245, 158, 11));
            var menu = new NativeMenu();
            var open = new NativeMenuItem("Open Tunnelix");
            open.Click += (_, _) => ShowMain();
            trayConnect = new NativeMenuItem("Connect");
            trayConnect.Click += (_, _) => ToggleConnect();
            var exit = new NativeMenuItem("Exit");
            exit.Click += (_, _) => Exit();
            menu.Items.Add(open);
            menu.Items.Add(trayConnect);
            menu.Items.Add(new NativeMenuItemSeparator());
            menu.Items.Add(exit);
            menu.NeedsUpdate += (_, _) => trayConnect.Header = Tunnel.IsActive ? "Disconnect" : "Connect";
            tray = new TrayIcon { Icon = iconIdle, ToolTipText = "Tunnelix – Disconnected", Menu = menu, IsVisible = true };
            tray.Clicked += (_, _) => ShowMain();
            if (Application.Current is { } app) TrayIcon.SetIcons(app, new TrayIcons { tray });
        }
        catch (Exception e) { Log.W("Tray icon unavailable: " + e.Message); tray = null; }
    }

    static WindowIcon MakeIcon(Color? dot)
    {
        using var s = AssetLoader.Open(new Uri("avares://Tunnelix/Assets/logo.png"));
        var logo = new Bitmap(s);
        if (dot == null) return new WindowIcon(logo);
        var rt = new RenderTargetBitmap(new PixelSize(64, 64), new Vector(96, 96));
        using (var g = rt.CreateDrawingContext())
        {
            g.DrawImage(logo, new Rect(0, 0, 64, 64));
            g.DrawEllipse(new SolidColorBrush(dot.Value), new Pen(Brushes.White, 4), new Point(48, 48), 13, 13);
        }
        return new WindowIcon(rt);
    }

    void UpdateTrayIcon()
    {
        var st = Tunnel.State;
        var ic = st == VpnState.Connected ? iconOn : st == VpnState.Disconnected ? iconIdle : iconBusy;
        if (ic == null) return;
        if (tray != null) tray.Icon = ic;
        if (trayConnect != null) trayConnect.Header = Tunnel.IsActive ? "Disconnect" : "Connect";
        if (Window != null) Window.Icon = ic;
    }

    void SetTrayTip(string tip) { if (tray != null) tray.ToolTipText = tip.Length > 127 ? tip[..127] : tip; }

    public void ShowMain()
    {
        if (Window == null) return;
        Window.Show();
        if (Window.WindowState == WindowState.Minimized) Window.WindowState = WindowState.Normal;
        Window.Activate();
    }

    /// <summary>Called by the Settings page when "Traffic stats" is switched.</summary>
    public void TaskbarStatsChanged()
    {
        if (!Settings.TaskbarStats) Stats.HideBar();
        else if (Tunnel.State == VpnState.Connected) Stats.ShowBar();
    }
}

/// <summary>
/// v2.0 live traffic readout: a small borderless, always-on-top card (↓ / ↑ rate + session totals) that can be dragged
/// anywhere; its position is remembered. Replaces the WinForms widget that was embedded in the Windows taskbar.
/// </summary>
public sealed class StatsWidget : Window
{
    readonly AppCore core;
    readonly TextBlock down = new(), up = new(), totDown = new(), totUp = new();

    public StatsWidget(AppCore core)
    {
        this.core = core;
        Title = "Tunnelix stats";
        Width = 210; Height = 44;
        CanResize = false; ShowInTaskbar = false; Topmost = core.Settings.WidgetTopmost;
        WindowDecorations = WindowDecorations.None;
        ExtendClientAreaToDecorationsHint = true;
        TransparencyLevelHint = new[] { WindowTransparencyLevel.Transparent };
        Background = Brushes.Transparent;
        WindowStartupLocation = WindowStartupLocation.Manual;
        TextBlock Arrow(string t, string brush) { var b = new TextBlock { Text = t, FontWeight = FontWeight.Bold, Width = 14, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center }; b[!TextBlock.ForegroundProperty] = new Avalonia.Markup.Xaml.MarkupExtensions.DynamicResourceExtension(brush); return b; }
        foreach (var t in new[] { down, up }) { t.FontWeight = FontWeight.SemiBold; t.FontSize = 12; t.VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center; }
        foreach (var t in new[] { totDown, totUp }) { t.FontSize = 11; t.HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Right; t.VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center; t.Classes.Add("dim"); }
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("14,*,Auto"), RowDefinitions = new RowDefinitions("*,*"), Margin = new Thickness(10, 3) };
        void Put(Control c, int r, int col) { Grid.SetRow(c, r); Grid.SetColumn(c, col); grid.Children.Add(c); }
        Put(Arrow("↓", "B.Green"), 0, 0); Put(down, 0, 1); Put(totDown, 0, 2);
        Put(Arrow("↑", "B.Accent"), 1, 0); Put(up, 1, 1); Put(totUp, 1, 2);
        var card = new Border { CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1), Child = grid };
        card[!Border.BackgroundProperty] = new Avalonia.Markup.Xaml.MarkupExtensions.DynamicResourceExtension("B.Card");
        card[!Border.BorderBrushProperty] = new Avalonia.Markup.Xaml.MarkupExtensions.DynamicResourceExtension("B.BorderStrong");
        foreach (var t in new[] { totDown, totUp }) t[!TextBlock.ForegroundProperty] = new Avalonia.Markup.Xaml.MarkupExtensions.DynamicResourceExtension("B.Dim");
        Content = card;
        ToolTip.SetTip(card, "Drag to move · double-click to open Tunnelix · right-click for options");
        card.PointerPressed += (_, e) =>
        {
            var pt = e.GetCurrentPoint(this);
            if (pt.Properties.IsLeftButtonPressed)
            {
                if (e.ClickCount == 2) { core.ShowMain(); return; }
                if (!core.Settings.WidgetLocked) BeginMoveDrag(e);
            }
            else if (pt.Properties.IsRightButtonPressed)
            {
                var m = new Controls.MenuBuilder(checks: true);
                m.Item("Open Tunnelix", core.ShowMain);
                m.Separator();
                m.Item("Always on top", () =>
                {
                    core.Settings.WidgetTopmost = !core.Settings.WidgetTopmost;
                    Topmost = core.Settings.WidgetTopmost;
                    core.Save();
                }, check: core.Settings.WidgetTopmost);
                m.Item("Lock position", () =>
                {
                    core.Settings.WidgetLocked = !core.Settings.WidgetLocked;
                    UpdateCursor();
                    core.Save();
                }, check: core.Settings.WidgetLocked);
                m.Item("Reset position", () => { core.Settings.WidgetX = core.Settings.WidgetY = null; PlaceDefault(); core.Save(); }, enabled: !core.Settings.WidgetLocked);
                m.Separator();
                m.Item("Hide (turn back on in Settings)", () => { core.Settings.TaskbarStats = false; core.Save(); HideBar(); core.RaiseSettingsChanged(); });
                m.ShowAtPointer(card);
            }
        };
        PositionChanged += (_, _) =>
        {
            if (!IsVisible) return;
            core.Settings.WidgetX = Position.X; core.Settings.WidgetY = Position.Y;
        };
        UpdateStats(0, 0, 0, 0);
        this.card = card;
        UpdateCursor();
    }

    readonly Border card;

    void UpdateCursor()
    {
        card.Cursor = core.Settings.WidgetLocked ? Cursor.Default : new Cursor(StandardCursorType.SizeAll);
        ToolTip.SetTip(card, core.Settings.WidgetLocked
            ? "Position locked · double-click to open Tunnelix · right-click for options"
            : "Drag to move · double-click to open Tunnelix · right-click for options");
    }

    void PlaceDefault()
    {
        var scr = Screens.Primary ?? Screens.All.FirstOrDefault();
        if (scr == null) return;
        var wa = scr.WorkingArea;
        double sc = scr.Scaling;
        Position = new PixelPoint(wa.Right - (int)((Width + 16) * sc), wa.Bottom - (int)((Height + 12) * sc));
    }

    public void ShowBar()
    {
        if (IsVisible) return;
        if (core.Settings.WidgetX is int x && core.Settings.WidgetY is int y && Screens.All.Any(s => s.Bounds.Contains(new PixelPoint(x + 20, y + 10))))
            Position = new PixelPoint(x, y);
        else PlaceDefault();
        try { Show(); } catch (Exception e) { core.Log.W("Stats widget: " + e.Message); }
    }

    public void HideBar() { if (IsVisible) { core.Save(); Hide(); } }

    public void UpdateStats(long rx, long tx, long totRx, long totTx)
    {
        down.Text = Fmt.Rate(rx); up.Text = Fmt.Rate(tx);
        totDown.Text = "Σ " + Fmt.Bytes(totRx); totUp.Text = "Σ " + Fmt.Bytes(totTx);
    }
}
