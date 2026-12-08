using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace Tunnelix.Desktop.Theme;

/// <summary>
/// Colour palette of one theme – the exact values of the WinForms app (which mirror the Android app).
/// It is the single source of truth: the AXAML ThemeDictionaries are generated from it at start-up, and
/// controls that blend colours in code (hover / selection mixes) read <see cref="Current"/>.
/// </summary>
public sealed class Palette
{
    public bool Dark;
    public Color Bg, Sidebar, Card, Card2, Input, Border, BorderStrong, Text, Dim, Faint,
        Accent, Accent2, AccentSoft, Green, GreenSoft, Red, RedSoft, Orange, OrangeSoft, OnAccent, Console, ConsoleText;

    public static readonly Palette DarkP = new()
    {
        Dark = true,
        Bg = C(0x0A0E17), Sidebar = C(0x0D121D), Card = C(0x131A27), Card2 = C(0x1A2233), Input = C(0x0F1521),
        Border = C(0x232C3F), BorderStrong = C(0x323D55), Text = C(0xEEF2FA), Dim = C(0x9AA5BA), Faint = C(0x667189),
        Accent = C(0x5B7CFF), Accent2 = C(0x9B5CFF), AccentSoft = A(40, 0x5B7CFF),
        Green = C(0x22C55E), GreenSoft = A(38, 0x22C55E), Red = C(0xF43F5E), RedSoft = A(38, 0xF43F5E),
        Orange = C(0xF59E0B), OrangeSoft = A(38, 0xF59E0B), OnAccent = Colors.White,
        Console = C(0x080B12), ConsoleText = C(0xC9D3E3),
    };

    public static readonly Palette LightP = new()
    {
        Dark = false,
        Bg = C(0xF2F5FB), Sidebar = C(0xFFFFFF), Card = C(0xFFFFFF), Card2 = C(0xF1F4FA), Input = C(0xF3F6FB),
        Border = C(0xE1E6F0), BorderStrong = C(0xC9D1E0), Text = C(0x111827), Dim = C(0x5B6475), Faint = C(0x8B94A6),
        Accent = C(0x3D63F5), Accent2 = C(0x7C4DFF), AccentSoft = A(30, 0x3D63F5),
        Green = C(0x16A34A), GreenSoft = A(30, 0x16A34A), Red = C(0xE11D48), RedSoft = A(30, 0xE11D48),
        Orange = C(0xD97706), OrangeSoft = A(32, 0xD97706), OnAccent = Colors.White,
        Console = C(0x0F1624), ConsoleText = C(0xD5DDEA),
    };

    static Color C(int rgb) => Color.FromRgb((byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);
    static Color A(int a, int rgb) => Color.FromArgb((byte)a, (byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);

    // ------------------------------------------------------------------ current theme

    public static Palette Current { get; private set; } = DarkP;

    /// <summary>Palette of the theme variant <paramref name="e"/> is rendered with (no global state → no event leaks).</summary>
    public static Palette Of(StyledElement e) => e.ActualThemeVariant == ThemeVariant.Light ? LightP : DarkP;
    public static event Action? Changed;

    public static void SetCurrent(bool dark)
    {
        var p = dark ? DarkP : LightP;
        if (ReferenceEquals(p, Current)) return;
        Current = p;
        Changed?.Invoke();
    }

    // ------------------------------------------------------------------ colour maths (same as Theme.Mix / Theme.Over)

    public static Color Mix(Color a, Color b, double t) => Color.FromArgb(
        (byte)(a.A + (b.A - a.A) * t), (byte)(a.R + (b.R - a.R) * t), (byte)(a.G + (b.G - a.G) * t), (byte)(a.B + (b.B - a.B) * t));

    /// <summary>Opaque colour of <paramref name="c"/> blended over <paramref name="bg"/>.</summary>
    public static Color Over(Color c, Color bg) => Color.FromRgb(
        (byte)((c.R * c.A + bg.R * (255 - c.A)) / 255), (byte)((c.G * c.A + bg.G * (255 - c.A)) / 255), (byte)((c.B * c.A + bg.B * (255 - c.A)) / 255));

    public static Color WithAlpha(Color c, int a) => Color.FromArgb((byte)Math.Clamp(a, 0, 255), c.R, c.G, c.B);

    // ------------------------------------------------------------------ AXAML resources

    /// <summary>Colours (C.*) and brushes (B.*) of this palette, plus derived blends used by the control themes.</summary>
    public ResourceDictionary BuildResources()
    {
        var d = new ResourceDictionary();
        void Col(string name, Color c) { d["C." + name] = c; d["B." + name] = new SolidColorBrush(c); }
        Col("Bg", Bg); Col("Sidebar", Sidebar); Col("Card", Card); Col("Card2", Card2); Col("Input", Input);
        Col("Border", Border); Col("BorderStrong", BorderStrong); Col("Text", Text); Col("Dim", Dim); Col("Faint", Faint);
        Col("Accent", Accent); Col("Accent2", Accent2); Col("AccentSoft", AccentSoft);
        Col("Green", Green); Col("GreenSoft", GreenSoft); Col("Red", Red); Col("RedSoft", RedSoft);
        Col("Orange", Orange); Col("OrangeSoft", OrangeSoft); Col("OnAccent", OnAccent);
        Col("Console", Console); Col("ConsoleText", ConsoleText);

        // overlays: drawing colour X with alpha a over a surface S gives exactly Mix(S, X, a) – the WinForms blend
        void Overlay(string name, Color c, double opacity) => d["B." + name] = new SolidColorBrush(c, opacity);
        Overlay("Text05", Text, .05);          // FlatButton hover, Segmented hover wash, NavItem hover
        Overlay("Text04", Text, .04);          // FlatButton press
        Overlay("Text07", Text, .07);          // row "more" button hover
        Overlay("Text08", Text, .08);          // status-mark hover halo
        Overlay("White118", Colors.White, 30 / 255.0);   // primary hover (alpha 30)
        Overlay("Black15", Colors.Black, .15);           // primary press darkening
        Overlay("Black12", Colors.Black, .12);
        Col("RowHover", Mix(Card, Text, Dark ? .03 : .015));
        Col("RowConn", Over(WithAlpha(Green, Dark ? 16 : 12), Card));
        Col("RowConnHover", Over(WithAlpha(Green, Dark ? 16 : 12), Mix(Card, Text, Dark ? .03 : .015)));
        Col("RowMoreHover", WithAlpha(Text, (int)(255 * .07)));
        Col("NavSel", Over(AccentSoft, Sidebar));       // selected nav item face (opaque, sits above the hover wash)
        Col("ChoiceHover", Mix(Input, Text, .04));
        Col("MenuHover", Over(AccentSoft, Card));
        Col("ChipHover", Mix(Card, Text, .05));
        Col("ChipSel", Over(AccentSoft, Card));
        Col("ConsoleBorder", Dark ? Border : Mix(Console, Colors.White, .1));
        Col("TitleActive", BorderStrong); Col("TitleInactive", Border);
        Col("PrimaryDisabled", Over(WithAlpha(Accent, 90), Bg));
        Col("FocusRing", WithAlpha(Accent, 150));
        Col("ThumbIdle", WithAlpha(Dim, 70)); Col("ThumbHover", WithAlpha(Dim, 120)); Col("ThumbDrag", WithAlpha(Dim, 150));
        // v2.0 pill scroll bar: soft thumb, accent-tinted on hover, accent gradient while dragged, faint rounded rail
        Col("SbThumb", WithAlpha(Dim, Dark ? 105 : 120));
        Col("SbThumbHover", WithAlpha(Mix(Dim, Accent, .6), Dark ? 215 : 200));
        Col("SbRail", WithAlpha(Text, Dark ? 13 : 10));
        Col("SbGlow", WithAlpha(Accent, Dark ? 90 : 70));
        // standard Avalonia (Fluent) ScrollBar, themed: thumb in the CardList tint, faint track while expanded
        var thumbIdle = WithAlpha(Dim, Dark ? 110 : 120);
        d["ScrollBarThumbBackgroundColor"] = thumbIdle;
        d["ScrollBarPanningThumbBackgroundColor"] = thumbIdle;
        d["ScrollBarPanningThumbBackground"] = new SolidColorBrush(thumbIdle);
        d["ScrollBarThumbFillPointerOver"] = new SolidColorBrush(WithAlpha(Dim, 170));
        d["ScrollBarThumbFillPressed"] = new SolidColorBrush(Accent);
        d["ScrollBarThumbFillDisabled"] = new SolidColorBrush(WithAlpha(Dim, 40));
        var track = new SolidColorBrush(WithAlpha(Text, Dark ? 14 : 10));
        d["ScrollBarTrackFill"] = track; d["ScrollBarTrackFillPointerOver"] = track;
        d["ScrollBarBackground"] = Brushes.Transparent; d["ScrollBarBackgroundPointerOver"] = track;
        d["ScrollBarTrackStroke"] = Brushes.Transparent; d["ScrollBarTrackStrokePointerOver"] = Brushes.Transparent;
        d["ScrollBarBorderBrush"] = Brushes.Transparent; d["ScrollBarForeground"] = new SolidColorBrush(thumbIdle);
        foreach (var k in new[] { "", "PointerOver", "Pressed", "Disabled" })
        {
            d["ScrollBarButtonBackground" + k] = Brushes.Transparent;
            d["ScrollBarButtonBorderBrush" + k] = Brushes.Transparent;
        }
        d["ScrollBarButtonArrowForeground"] = new SolidColorBrush(Dim);
        d["ScrollBarButtonArrowForegroundPointerOver"] = new SolidColorBrush(Text);
        d["ScrollBarButtonArrowForegroundPressed"] = new SolidColorBrush(Accent);
        d["ScrollBarButtonArrowForegroundDisabled"] = new SolidColorBrush(Faint);
        Col("FlagStroke", WithAlpha(Dark ? Colors.White : Colors.Black, Dark ? 50 : 40));
        Col("TileFace", Dark ? Mix(Card, Colors.White, .035) : Card2);
        Col("TimerFace", Over(WithAlpha(Green, Dark ? 40 : 28), Card));
        Col("BannerFace", Over(OrangeSoft, Bg)); Col("BannerBorder", WithAlpha(Orange, 90));
        Col("CoreStroke", WithAlpha(Colors.White, 60));
        // soft badge / tile tints: alpha 40 (dark) / 30 (light)
        int soft = Dark ? 40 : 30, tile = Dark ? 48 : 34, sect = Dark ? 44 : 30;
        foreach (var (n, c) in new[] { ("Green", Green), ("Orange", Orange), ("Red", Red), ("Accent", Accent) })
        {
            Col(n + "Badge", WithAlpha(c, soft));
            Col(n + "Tile", WithAlpha(c, tile));
            Col(n + "Section", WithAlpha(c, sect));
        }

        // sidebar pill (MiniStatus): idle / connected / busy, hover is instant like the WinForms version
        foreach (var (n, c) in new[] { ("Idle", Faint), ("Conn", Green), ("Busy", Orange) })
        {
            Col("Mini" + n, WithAlpha(c, Dark ? 26 : 18));
            Col("Mini" + n + "Hover", WithAlpha(c, Dark ? 40 : 30));
            Col("Mini" + n + "Halo", WithAlpha(c, 60));
            Col("Mini" + n + "Dot", c);
        }
        // hero card: vertical glow from the state tint (alpha 34 dark / 22 light) into the card colour
        foreach (var (n, c) in new[] { ("Accent", Accent), ("Green", Green), ("Orange", Orange) })
            d["B.HeroGlow" + n] = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(.5, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(.5, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Over(WithAlpha(c, Dark ? 34 : 22), Card), 0), new GradientStop(Card, 1) },
            };
        Col("HeroConnBorder", WithAlpha(Green, Dark ? 110 : 140));
        Col("EmptyCircle", Over(AccentSoft, Bg));

        d["B.AccentGradient"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, .5, RelativeUnit.Relative), EndPoint = new RelativePoint(1, .5, RelativeUnit.Relative),
            GradientStops = { new GradientStop(Accent, 0), new GradientStop(Accent2, 1) },
        };
        d["B.AccentGradientV"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(.5, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(.5, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(Accent, 0), new GradientStop(Accent2, 1) },
        };
        return d;
    }

    /// <summary>Installs both palettes as theme dictionaries of the application.</summary>
    public static void Install(Application app)
    {
        app.Resources.ThemeDictionaries[ThemeVariant.Dark] = DarkP.BuildResources();
        app.Resources.ThemeDictionaries[ThemeVariant.Light] = LightP.BuildResources();
    }
}
