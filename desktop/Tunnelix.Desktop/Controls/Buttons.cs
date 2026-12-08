using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Media;
using Tunnelix.Desktop.Anim;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;

namespace Tunnelix.Desktop.Controls;

public enum ButtonKind { Secondary, Primary, Ghost, Danger, Success }

/// <summary>
/// Rounded button with an optional icon glyph (WinForms <c>FlatButton</c>). Layout lives in the control theme;
/// the face / text colours are blended here from the eased hover / press amounts with the same formulas as before.
/// </summary>
public class FlatButton : Button
{
    public static readonly StyledProperty<string?> TextProperty = AvaloniaProperty.Register<FlatButton, string?>(nameof(Text));
    public static readonly StyledProperty<string?> GlyphProperty = AvaloniaProperty.Register<FlatButton, string?>(nameof(Glyph));
    public static readonly StyledProperty<ButtonKind> KindProperty = AvaloniaProperty.Register<FlatButton, ButtonKind>(nameof(Kind));
    public static readonly StyledProperty<double> IconSizeProperty = AvaloniaProperty.Register<FlatButton, double>(nameof(IconSize), 13.333);
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<FlatButton, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<FlatButton, double>(nameof(PressT));
    public static readonly StyledProperty<IBrush?> FaceProperty = AvaloniaProperty.Register<FlatButton, IBrush?>(nameof(Face));
    public static readonly StyledProperty<IBrush?> OverlayProperty = AvaloniaProperty.Register<FlatButton, IBrush?>(nameof(Overlay));
    public static readonly StyledProperty<IBrush?> StrokeProperty = AvaloniaProperty.Register<FlatButton, IBrush?>(nameof(Stroke));
    public static readonly StyledProperty<IBrush?> InkProperty = AvaloniaProperty.Register<FlatButton, IBrush?>(nameof(Ink));

    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }
    public string? Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }
    public ButtonKind Kind { get => GetValue(KindProperty); set => SetValue(KindProperty, value); }
    public double IconSize { get => GetValue(IconSizeProperty); set => SetValue(IconSizeProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }
    /// <summary>Background fill (solid or the accent gradient).</summary>
    public IBrush? Face { get => GetValue(FaceProperty); set => SetValue(FaceProperty, value); }
    /// <summary>Primary hover wash (white, alpha 30 × hover).</summary>
    public IBrush? Overlay { get => GetValue(OverlayProperty); set => SetValue(OverlayProperty, value); }
    public IBrush? Stroke { get => GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    /// <summary>Text / icon colour.</summary>
    public IBrush? Ink { get => GetValue(InkProperty); set => SetValue(InkProperty, value); }

    public FlatButton()
    {
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        ActualThemeVariantChanged += (_, _) => Recolor();
        UpdateParts();
        Recolor();
    }

    protected override Type StyleKeyOverride => typeof(FlatButton);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TextProperty || change.Property == GlyphProperty) UpdateParts();
        else if (change.Property == HoverTProperty || change.Property == PressTProperty || change.Property == KindProperty ||
                 change.Property == IsEffectivelyEnabledProperty) Recolor();
    }

    void UpdateParts()
    {
        bool t = !string.IsNullOrEmpty(Text), g = !string.IsNullOrEmpty(Glyph);
        PseudoClasses.Set(":hastext", t);
        PseudoClasses.Set(":hasglyph", g);
        PseudoClasses.Set(":both", t && g);
    }

    void Recolor()
    {
        var P = Palette.Of(this);
        double h = HoverT, p = PressT;
        bool en = IsEffectivelyEnabled;
        IBrush? overlay = null, stroke = null;
        IBrush face;
        Color ink;
        switch (Kind)
        {
            case ButtonKind.Primary:
                if (en)
                    face = new LinearGradientBrush
                    {
                        StartPoint = new RelativePoint(0, .5, RelativeUnit.Relative), EndPoint = new RelativePoint(1, .5, RelativeUnit.Relative),
                        GradientStops =
                        {
                            new GradientStop(Palette.Mix(P.Accent, Colors.Black, .15 * p), 0),
                            new GradientStop(Palette.Mix(P.Accent2, Colors.Black, .15 * p), 1),
                        },
                    };
                else face = new SolidColorBrush(Palette.WithAlpha(P.Accent, 90));
                if (en && h > 0.01) overlay = new SolidColorBrush(Palette.WithAlpha(Colors.White, (int)(30 * h * (1 - p))));
                ink = P.OnAccent;
                break;
            case ButtonKind.Danger:
            case ButtonKind.Success:
                var c = Kind == ButtonKind.Danger ? P.Red : P.Green;
                face = new SolidColorBrush(Palette.WithAlpha(c, (int)(38 + 22 * h)));
                ink = c;
                break;
            case ButtonKind.Ghost:
                face = new SolidColorBrush(Palette.WithAlpha(P.AccentSoft, (int)(P.AccentSoft.A * h)));
                ink = en ? P.Accent : P.Faint;
                break;
            default:
                face = new SolidColorBrush(Palette.Mix(P.Card2, P.Text, .05 * h + .04 * p));
                stroke = new SolidColorBrush(P.Border);
                ink = en ? P.Text : P.Faint;
                break;
        }
        Face = face; Overlay = overlay; Stroke = stroke; Ink = new SolidColorBrush(ink);
    }
}

/// <summary>Sidebar navigation entry (WinForms <c>NavItem</c>).</summary>
public class NavItem : Button
{
    public static readonly StyledProperty<string?> TextProperty = AvaloniaProperty.Register<NavItem, string?>(nameof(Text));
    public static readonly StyledProperty<string?> GlyphProperty = AvaloniaProperty.Register<NavItem, string?>(nameof(Glyph));
    public static readonly StyledProperty<bool> SelectedProperty = AvaloniaProperty.Register<NavItem, bool>(nameof(Selected));
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<NavItem, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<NavItem, double>(nameof(PressT));
    public static readonly StyledProperty<double> SelTProperty = AvaloniaProperty.Register<NavItem, double>(nameof(SelT));

    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }
    public string? Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }
    public bool Selected { get => GetValue(SelectedProperty); set => SetValue(SelectedProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }
    public double SelT { get => GetValue(SelTProperty); set => SetValue(SelTProperty, value); }

    protected override Type StyleKeyOverride => typeof(NavItem);

    readonly Tween sel;
    /// <summary>v2.0: the selection face / bar is drawn by one shared sliding indicator (MainWindow) – this item only draws its hover wash.</summary>
    public bool SharedIndicator { get; set; }
    TextBlock? icon, label;
    Border? bar, face;

    public NavItem()
    {
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        sel = Tween.For(this, SelTProperty);
        ActualThemeVariantChanged += (_, _) => Recolor();
    }

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);
        icon = e.NameScope.Find<TextBlock>("PART_Icon");
        label = e.NameScope.Find<TextBlock>("PART_Text");
        bar = e.NameScope.Find<Border>("PART_Bar");
        face = e.NameScope.Find<Border>("PART_Face");
        Recolor();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SelectedProperty)
        {
            bool v = Selected;
            PseudoClasses.Set(":selected", v);
            if (IsEffectivelyVisible && VisualRoot != null) sel.To(v ? 1 : 0, v ? 320 : 200); else { sel.Set(v ? 1 : 0); SelT = v ? 1 : 0; }
        }
        else if (change.Property == SelTProperty || change.Property == HoverTProperty || change.Property == BoundsProperty) Recolor();
    }

    void Recolor()
    {
        var P = Palette.Of(this);
        double st = SelT, h = HoverT;
        var bg = P.Sidebar;
        var hoverFace = Palette.Mix(bg, P.Text, .05 * h);
        if (SharedIndicator)
        {
            if (face != null) face.Background = h > 0.01 ? new SolidColorBrush(P.Text, .05 * h * (1 - .4 * st)) : null;
        }
        else
        {
            var f = Palette.Mix(hoverFace, Palette.Over(P.AccentSoft, bg), st);
            if (face != null) face.Background = f == bg ? null : new SolidColorBrush(f);
        }
        var fg = Palette.Mix(Palette.Mix(P.Dim, P.Text, h), P.Accent, st);
        if (icon != null) icon.Foreground = new SolidColorBrush(fg);
        if (label != null)
        {
            label.Foreground = new SolidColorBrush(Palette.Mix(fg, P.Text, st));
            label.Margin = new Thickness(60 + (int)(3 * st), 0, 10, 0);
        }
        if (bar != null && SharedIndicator) bar.IsVisible = false;
        else if (bar != null)
        {
            bar.Height = Math.Max(1, (Bounds.Height - 28) * st);   // the indicator grows from the centre
            bar.IsVisible = st > 0.02;
        }
    }
}

/// <summary>Compact connection pill at the bottom of the sidebar (WinForms <c>MiniStatus</c>). Colours: control theme.</summary>
public class MiniStatus : Button
{
    public static readonly StyledProperty<VpnState> StateProperty = AvaloniaProperty.Register<MiniStatus, VpnState>(nameof(State));
    public static readonly StyledProperty<string?> Line1Property = AvaloniaProperty.Register<MiniStatus, string?>(nameof(Line1));
    public static readonly StyledProperty<string?> Line2Property = AvaloniaProperty.Register<MiniStatus, string?>(nameof(Line2));
    public VpnState State { get => GetValue(StateProperty); set => SetValue(StateProperty, value); }
    public string? Line1 { get => GetValue(Line1Property); set => SetValue(Line1Property, value); }
    public string? Line2 { get => GetValue(Line2Property); set => SetValue(Line2Property, value); }

    protected override Type StyleKeyOverride => typeof(MiniStatus);

    public MiniStatus() => UpdateState();

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == StateProperty) UpdateState();
    }

    void UpdateState()
    {
        PseudoClasses.Set(":connected", State == VpnState.Connected);
        PseudoClasses.Set(":busy", State is not (VpnState.Connected or VpnState.Disconnected));
    }
}
