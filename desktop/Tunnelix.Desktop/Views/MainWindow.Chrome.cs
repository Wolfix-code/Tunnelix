using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Platform;
using Tunnelix.Desktop.Theme;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Views;

/// <summary>
/// v2.0 custom window frame. The client area is extended into the decorations and the app draws its own title strip
/// and caption buttons (marked with <c>WindowDecorationProperties.ElementRole</c>, so Windows still gives snap layouts,
/// Aero-snap, the system menu and double-click-to-maximise). Windows keeps the native resize border, shadow and
/// rounded corners (only the border colour follows the theme / active state); Linux gets a themed 1 px border, rounded
/// corners when the compositor supports transparency, and resize grips. Pointer fallbacks (BeginMoveDrag /
/// BeginResizeDrag) cover window managers that ignore the roles.
/// </summary>
public partial class MainWindow
{
    static readonly bool Win = OperatingSystem.IsWindows();
    bool roundedFrame;

    void SetupChrome()
    {
        if (Win)
        {
            WindowDecorations = WindowDecorations.BorderOnly;
        }
        else
        {
            WindowDecorations = WindowDecorations.None;
            TransparencyLevelHint = new[] { WindowTransparencyLevel.Transparent, WindowTransparencyLevel.None };
            Grips.IsVisible = true;
            Frame.BorderThickness = new Thickness(1);
            foreach (var (grip, edge) in new (Border, WindowEdge)[]
            {
                (GripN, WindowEdge.North), (GripS, WindowEdge.South), (GripW, WindowEdge.West), (GripE, WindowEdge.East),
                (GripNW, WindowEdge.NorthWest), (GripNE, WindowEdge.NorthEast), (GripSW, WindowEdge.SouthWest), (GripSE, WindowEdge.SouthEast),
            })
                grip.PointerPressed += (_, e) =>
                {
                    if (WindowState == WindowState.Normal && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) { BeginResizeDrag(edge, e); e.Handled = true; }
                };
        }

        foreach (var drag in new Control[] { TitleDrag, BrandDrag })
        {
            drag.PointerPressed += (_, e) =>
            {
                if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
                if (e.ClickCount == 2) { ToggleMaximize(); e.Handled = true; return; }
                BeginMoveDrag(e);
                e.Handled = true;
            };
        }
        MinButton.Click += (_, _) => WindowState = WindowState.Minimized;
        MaxButton.Click += (_, _) => ToggleMaximize();
        CloseButton.Click += (_, _) => Close();

        PropertyChanged += (_, e) =>
        {
            if (e.Property == WindowStateProperty || e.Property == IsActiveProperty || e.Property == ActualTransparencyLevelProperty || e.Property == OffScreenMarginProperty)
                UpdateChrome();
        };
        ActualThemeVariantChanged += (_, _) => UpdateChrome();
        Opened += (_, _) => UpdateChrome();
        UpdateChrome();
    }

    void ToggleMaximize() => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    void UpdateChrome()
    {
        bool max = WindowState is WindowState.Maximized or WindowState.FullScreen;
        MaxButton.Content = max ? G.ChromeRestore : G.ChromeMax;
        ToolTip.SetTip(MaxButton, max ? "Restore Down" : "Maximize");
        var P = Palette.Of(this);
        foreach (var b in new[] { MinButton, MaxButton, CloseButton }) b.Opacity = IsActive ? 1 : .55;

        if (Win)
        {
            // maximised windows with an extended client area hang a few pixels off-screen – keep the content inside
            Frame.Padding = max ? OffScreenMargin : default;
            SetDwmColors(P);
            return;
        }
        roundedFrame = !max && ActualTransparencyLevel == WindowTransparencyLevel.Transparent;
        Background = roundedFrame ? Brushes.Transparent : null;
        if (!roundedFrame) ClearValue(BackgroundProperty);
        Frame.CornerRadius = roundedFrame ? new CornerRadius(10) : default;
        Frame.BorderThickness = max ? default : new Thickness(1);
        Frame.BorderBrush = new SolidColorBrush(IsActive ? P.BorderStrong : P.Border);
        Grips.IsVisible = !max && CanResize;
    }

    // ------------------------------------------------------------------ Windows 11: themed native border

    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20, DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWA_BORDER_COLOR = 34;

    void SetDwmColors(Palette P)
    {
        try
        {
            if (TryGetPlatformHandle()?.Handle is not { } h || h == IntPtr.Zero) return;
            int dark = P.Dark ? 1 : 0;
            DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, 4);
            int round = 2;   // DWMWCP_ROUND
            DwmSetWindowAttribute(h, DWMWA_WINDOW_CORNER_PREFERENCE, ref round, 4);
            var c = IsActive ? P.BorderStrong : P.Border;
            int colorref = c.R | (c.G << 8) | (c.B << 16);
            DwmSetWindowAttribute(h, DWMWA_BORDER_COLOR, ref colorref, 4);   // Windows 11 only – ignored on Windows 10
        }
        catch { }
    }
}
