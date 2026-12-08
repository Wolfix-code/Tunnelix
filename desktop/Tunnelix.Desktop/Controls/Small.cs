using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Controls;

/// <summary>Small rounded "pill" on a server card (WinForms <c>Theme.Badge</c>): 20 px high, Semi 7.75 pt, soft tint.</summary>
public class Badge : Border
{
    public static readonly StyledProperty<BadgeInfo?> InfoProperty = AvaloniaProperty.Register<Badge, BadgeInfo?>(nameof(Info));
    public BadgeInfo? Info { get => GetValue(InfoProperty); set => SetValue(InfoProperty, value); }

    readonly TextBlock icon = new() { Width = 14, TextAlignment = TextAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(-1, 0, 1, 0) };
    readonly TextBlock text = new() { VerticalAlignment = VerticalAlignment.Center };

    public Badge()
    {
        Height = 20;
        CornerRadius = new CornerRadius(10);
        Padding = new Thickness(7, 0);
        icon.Classes.Add("icon"); icon.FontSize = 10;          // 7.5 pt
        text.Classes.Add("badge");
        Child = new StackPanel { Orientation = Orientation.Horizontal, Children = { icon, text } };
        ActualThemeVariantChanged += (_, _) => Recolor();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == InfoProperty) Recolor();
    }

    void Recolor()
    {
        var P = Palette.Of(this);
        var i = Info;
        if (i == null) { IsVisible = false; return; }
        IsVisible = true;
        var c = i.Tint switch { Tint.Green => P.Green, Tint.Orange => P.Orange, Tint.Red => P.Red, _ => P.Accent };
        Background = new SolidColorBrush(Palette.WithAlpha(c, P.Dark ? 40 : 30));
        var fg = new SolidColorBrush(c);
        icon.Text = i.Glyph; icon.IsVisible = i.Glyph != null; icon.Foreground = fg;
        text.Text = i.Text; text.Foreground = fg;
    }
}

/// <summary>Country flag with rounded corners and a hairline frame; a globe on a soft tile when the code is unknown.</summary>
public class FlagView : Panel
{
    public static readonly StyledProperty<string?> CodeProperty = AvaloniaProperty.Register<FlagView, string?>(nameof(Code));
    public string? Code { get => GetValue(CodeProperty); set => SetValue(CodeProperty, value); }

    static readonly Dictionary<string, Bitmap?> cache = new();
    readonly Border clip = new() { CornerRadius = new CornerRadius(4), ClipToBounds = true };
    readonly Image image = new() { Stretch = Stretch.Fill };
    readonly Border frame = new() { CornerRadius = new CornerRadius(4), BorderThickness = new Thickness(1) };
    readonly TextBlock globe = new() { Text = G.Globe, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, FontSize = 12 };

    public FlagView()
    {
        RenderOptions.SetBitmapInterpolationMode(image, BitmapInterpolationMode.HighQuality);
        clip.Child = image;
        globe.Classes.Add("icon");
        frame.Classes.Add("flagframe");
        Children.Add(clip); Children.Add(globe); Children.Add(frame);
        Update();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == CodeProperty) Update();
    }

    public static Bitmap? Load(string? code)
    {
        if (string.IsNullOrEmpty(code)) return null;
        code = code.ToLowerInvariant();
        lock (cache)
        {
            if (cache.TryGetValue(code, out var b)) return b;
            try
            {
                var uri = new Uri($"avares://Tunnelix/Assets/flags/{code}.png");
                b = AssetLoader.Exists(uri) ? new Bitmap(AssetLoader.Open(uri)) : null;
            }
            catch { b = null; }
            cache[code] = b;
            return b;
        }
    }

    void Update()
    {
        var bmp = Load(Code);
        image.Source = bmp;
        clip.IsVisible = frame.IsVisible = bmp != null;
        globe.IsVisible = bmp == null;
        Classes.Set("noflag", bmp == null);
    }

    static Dictionary<string, string>? names;

    /// <summary>English country name for an ISO code (from the bundled countries.json).</summary>
    public static string NameFor(string? code)
    {
        if (string.IsNullOrEmpty(code)) return "";
        if (names == null)
        {
            try
            {
                using var s = typeof(FlagView).Assembly.GetManifestResourceStream("countries.json");
                names = s != null ? JsonSerializer.Deserialize<Dictionary<string, string>>(s) ?? new() : new();
            }
            catch { names = new(); }
        }
        return names.TryGetValue(code.ToLowerInvariant(), out var n) ? n : code.ToUpperInvariant();
    }
}

/// <summary>
/// ✓ / ✗ / ? status mark on an SSTP-family server card (WinForms <c>DrawMark</c>): click toggles, hover shows a halo.
/// Drawn in code – the dashed "unknown" ring and the tiny glyph placement are not practical as a template.
/// </summary>
public class StatusMark : Control
{
    public static readonly StyledProperty<LastStatus> StatusProperty = AvaloniaProperty.Register<StatusMark, LastStatus>(nameof(Status));
    public static readonly StyledProperty<bool> TestingProperty = AvaloniaProperty.Register<StatusMark, bool>(nameof(Testing));
    public LastStatus Status { get => GetValue(StatusProperty); set => SetValue(StatusProperty, value); }
    public bool Testing { get => GetValue(TestingProperty); set => SetValue(TestingProperty, value); }

    public event EventHandler? Toggled;

    static StatusMark() => AffectsRender<StatusMark>(StatusProperty, TestingProperty, IsPointerOverProperty);

    public StatusMark()
    {
        Width = Height = 32;
        Cursor = new Cursor(StandardCursorType.Hand);
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (e.InitialPressMouseButton == MouseButton.Left) { Toggled?.Invoke(this, EventArgs.Empty); e.Handled = true; }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e) { base.OnPointerPressed(e); e.Handled = true; }

    FormattedText Glyph1(string g, double pt, Color c) =>
        new(g, System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface(IconFamily()), pt * 4 / 3, new SolidColorBrush(c));

    FontFamily IconFamily() => this.TryFindResource("Font.Icon", ActualThemeVariant, out var f) && f is FontFamily ff ? ff : FontFamily.Default;

    public override void Render(DrawingContext g)
    {
        var P = Palette.Of(this);
        var m = new Rect(Bounds.Size);
        var c = m.Deflate(3);
        var center = c.Center;
        double r = c.Width / 2;
        bool hover = IsPointerOver;
        if (hover) g.DrawEllipse(new SolidColorBrush(P.Text, .08), null, m.Center, m.Width / 2, m.Height / 2);
        void Draw(string s, double pt, Color col)
        {
            var ft = Glyph1(s, pt, col);
            g.DrawText(ft, new Point(center.X - ft.Width / 2, center.Y - ft.Height / 2));
        }
        if (Testing)
        {
            g.DrawEllipse(null, new Pen(new SolidColorBrush(P.Orange), 2), center, r - 1, r - 1);
            Draw(G.Clock, 9, P.Orange);
            return;
        }
        switch (Status)
        {
            case LastStatus.Ok:
                g.DrawEllipse(new SolidColorBrush(P.Green), null, center, r, r);
                Draw(G.Check, 9.5, Colors.White);
                break;
            case LastStatus.Failed:
                g.DrawEllipse(new SolidColorBrush(P.Red), null, center, r, r);
                Draw(G.Cancel, 8.5, Colors.White);
                break;
            default:
                var pen = new Pen(new SolidColorBrush(hover ? P.Dim : P.BorderStrong), 1.6) { DashStyle = new DashStyle(new double[] { 3, 1 }, 0) };
                g.DrawEllipse(null, pen, center, r, r);
                if (hover) Draw(G.Check, 8.5, P.Dim);
                break;
        }
    }
}

/// <summary>
/// Rate + session total inside a speed tile: the total (right-aligned) is dropped when the window gets so narrow that
/// the live rate would no longer fit "888.8 MB/s" (WinForms v1.5.1 rule). Children: [0] rate, [1] total, [2] sample.
/// </summary>
public class TileTextPanel : Panel
{
    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var c in Children) c.Measure(Size.Infinity);
        return new Size(0, Children.Count > 0 ? Children[0].DesiredSize.Height : 0);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        if (Children.Count < 3) return finalSize;
        Control rate = Children[0], total = Children[1], sample = Children[2];
        double W = finalSize.Width, H = finalSize.Height;
        double totW = total.DesiredSize.Width + 2;
        // WinForms: available = right − 20 − totW − textX, tile text starts at textX; the panel spans textX … right − 12
        bool showTotal = W - 8 - totW >= sample.DesiredSize.Width;
        sample.Arrange(new Rect(-10000, 0, sample.DesiredSize.Width, sample.DesiredSize.Height));
        if (showTotal) total.Arrange(new Rect(W - totW, (H - total.DesiredSize.Height) / 2, totW, total.DesiredSize.Height));
        else { total.Arrange(new Rect(-10000, 0, totW, total.DesiredSize.Height)); totW = 0; }
        double avail = Math.Max(20, W - 8 - totW);
        rate.Arrange(new Rect(0, (H - rate.DesiredSize.Height) / 2, avail, rate.DesiredSize.Height));
        return finalSize;
    }

    public TileTextPanel() { ClipToBounds = true; }
}
