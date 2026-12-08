using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Metadata;
using Tunnelix.Desktop.Anim;
using Tunnelix.Desktop.Theme;
using A = Tunnelix.Desktop.Anim.Anim;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// Vertical scroller with the WinForms <c>CardList</c> feel: mouse wheel / keys glide with an ease-out curve
/// (280 ms quint by default), a slim always-visible thumb (8 px, alpha 70 / 120 hover / 150 drag) in a 10 px gutter,
/// click on the track pages by 90 %, and content keeps a 14 px gap from the thumb only while it is scrollable.
/// A plain <see cref="ScrollViewer"/> with hidden bars does the clipping and virtualisation support.
/// </summary>
public class SmoothScroll : Panel
{
    public static readonly StyledProperty<Control?> ContentProperty = AvaloniaProperty.Register<SmoothScroll, Control?>(nameof(Content));
    public static readonly StyledProperty<double> WheelStepProperty = AvaloniaProperty.Register<SmoothScroll, double>(nameof(WheelStep), 84);
    public static readonly StyledProperty<int> DurationProperty = AvaloniaProperty.Register<SmoothScroll, int>(nameof(Duration), 280);

    [Content] public Control? Content { get => GetValue(ContentProperty); set => SetValue(ContentProperty, value); }
    /// <summary>Pixels per wheel notch (CardList: row height + gap).</summary>
    public double WheelStep { get => GetValue(WheelStepProperty); set => SetValue(WheelStepProperty, value); }
    public int Duration { get => GetValue(DurationProperty); set => SetValue(DurationProperty, value); }

    public readonly ScrollViewer Viewer = new()
    {
        VerticalScrollBarVisibility = ScrollBarVisibility.Hidden,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        IsScrollInertiaEnabled = false,
    };
    readonly Border thumb = new() { Width = 8, CornerRadius = new CornerRadius(4), HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Left, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Top };
    readonly Tween scroll;
    bool dragging, thumbHover; double dragStartY, dragStartOffset;
    const double Gutter = 10, Gap = 4;

    public SmoothScroll()
    {
        scroll = new Tween(0, () => SetOffset(scroll!.Value, false));
        Children.Add(Viewer);
        Children.Add(thumb);
        thumb.IsHitTestVisible = false;
        Focusable = true;
        Viewer.ScrollChanged += (_, _) => { if (!scroll.Running && !dragging) scroll.Set(Viewer.Offset.Y); InvalidateArrange(); };
        AddHandler(PointerWheelChangedEvent, OnWheel, RoutingStrategies.Tunnel);
        ActualThemeVariantChanged += (_, _) => RecolorThumb();
        Background = Brushes.Transparent;
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ContentProperty) Viewer.Content = Content;
    }

    double Max => Math.Max(0, Viewer.Extent.Height - Viewer.Viewport.Height);
    public bool CanScroll => Max > 0.5;

    void SetOffset(double y, bool jump)
    {
        y = Math.Clamp(y, 0, Max);
        if (jump) scroll.Set(y);
        Viewer.Offset = new Vector(Viewer.Offset.X, y);
    }

    double Target => scroll.Running ? scroll.Target : Viewer.Offset.Y;

    /// <summary>Glides to <paramref name="y"/> with the ease-out curve.</summary>
    public void SmoothScrollTo(double y)
    {
        y = Math.Clamp(y, 0, Max);
        scroll.Set(Viewer.Offset.Y);
        scroll.To(y, Duration, A.EaseOutQuint);
    }

    /// <summary>Brings a rectangle (in content coordinates) into view with a glide.</summary>
    public void ScrollIntoView(Rect r, double pad = 2)
    {
        double top = Viewer.Offset.Y, h = Viewer.Viewport.Height;
        if (r.Top < top) SmoothScrollTo(r.Top - pad);
        else if (r.Bottom > top + h) SmoothScrollTo(r.Bottom - h + pad);
    }

    void OnWheel(object? sender, PointerWheelEventArgs e)
    {
        if (!CanScroll || e.Delta.Y == 0) return;
        e.Handled = true;
        SmoothScrollTo(Target - e.Delta.Y * WheelStep);
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled || !CanScroll) return;
        double t = Target, h = Viewer.Viewport.Height;
        double d = e.Key switch
        {
            Key.Down => WheelStep, Key.Up => -WheelStep, Key.PageDown => h, Key.PageUp => -h,
            Key.Home => -t, Key.End => Max - t, _ => 0,
        };
        if (d != 0) { SmoothScrollTo(t + d); e.Handled = true; }
    }

    Rect ThumbRect(Size s)
    {
        if (!CanScroll) return default;
        double track = s.Height - 8;
        double th = Math.Max(36, track * s.Height / Math.Max(1, Viewer.Extent.Height));
        double ty = 4 + (track - th) * (Viewer.Offset.Y / Max);
        return new Rect(s.Width - Gutter, ty, Gutter - 2, th);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        // measure once without the gutter; if the content overflows, measure again leaving room for the thumb
        Viewer.Measure(availableSize);
        if (CanScroll && !double.IsInfinity(availableSize.Width))
            Viewer.Measure(new Size(Math.Max(0, availableSize.Width - Gutter - Gap), availableSize.Height));
        thumb.Measure(availableSize);
        return Viewer.DesiredSize;
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double w = CanScroll ? Math.Max(0, finalSize.Width - Gutter - Gap) : finalSize.Width;
        Viewer.Arrange(new Rect(0, 0, w, finalSize.Height));
        var t = ThumbRect(finalSize);
        thumb.IsVisible = t.Height > 0;
        thumb.Height = Math.Max(0, t.Height);
        thumb.Arrange(t.Height > 0 ? t : default);
        RecolorThumb();
        return finalSize;
    }

    void RecolorThumb()
    {
        var P = Palette.Of(this);
        thumb.Background = new SolidColorBrush(Palette.WithAlpha(P.Dim, dragging ? 150 : thumbHover ? 120 : 70));
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        if (dragging)
        {
            var tr = ThumbRect(Bounds.Size);
            double track = Bounds.Height - 8;
            SetOffset(dragStartOffset + (p.Y - dragStartY) * (Max / Math.Max(1, track - tr.Height)), true);
            return;
        }
        bool h = ThumbRect(Bounds.Size).Contains(p);
        if (h != thumbHover) { thumbHover = h; RecolorThumb(); }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (thumbHover && !dragging) { thumbHover = false; RecolorThumb(); }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        var p = e.GetPosition(this);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || !CanScroll || p.X < Bounds.Width - Gutter - 2) return;
        var t = ThumbRect(Bounds.Size);
        if (t.Contains(p))
        {
            dragging = true; dragStartY = p.Y; dragStartOffset = Viewer.Offset.Y;
            scroll.Set(Viewer.Offset.Y);
            e.Pointer.Capture(this);
            RecolorThumb();
        }
        else SmoothScrollTo(Target + (p.Y < t.Top ? -1 : 1) * Bounds.Height * 9 / 10);
        e.Handled = true;
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (!dragging) return;
        dragging = false;
        e.Pointer.Capture(null);
        RecolorThumb();
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        if (dragging) { dragging = false; RecolorThumb(); }
    }
}
