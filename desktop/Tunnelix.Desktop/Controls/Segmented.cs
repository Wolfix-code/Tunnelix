using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Tunnelix.Desktop.Anim;
using A = Tunnelix.Desktop.Anim.Anim;
using Tunnelix.Desktop.Theme;

namespace Tunnelix.Desktop.Controls;

public sealed record SegmentItem(string Text, string? Glyph);

/// <summary>
/// Segmented control with a gradient pill that glides between cells (WinForms <c>Segmented</c>):
/// pill 300 ms ease-out-quint, hover wash on the hovered cell, label colours follow how much of each cell the pill covers.
/// </summary>
public class Segmented : TemplatedControl
{
    public static readonly StyledProperty<IReadOnlyList<SegmentItem>> ItemsProperty =
        AvaloniaProperty.Register<Segmented, IReadOnlyList<SegmentItem>>(nameof(Items), Array.Empty<SegmentItem>());
    public static readonly StyledProperty<int> SelectedIndexProperty =
        AvaloniaProperty.Register<Segmented, int>(nameof(SelectedIndex), defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<double> PosProperty = AvaloniaProperty.Register<Segmented, double>(nameof(Pos));
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<Segmented, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<Segmented, double>(nameof(PressT));

    public IReadOnlyList<SegmentItem> Items { get => GetValue(ItemsProperty); set => SetValue(ItemsProperty, value); }
    public int SelectedIndex { get => GetValue(SelectedIndexProperty); set => SetValue(SelectedIndexProperty, value); }
    public double Pos { get => GetValue(PosProperty); set => SetValue(PosProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }

    readonly Tween pos;
    SegmentedPanel? panel;
    int hoverIndex = -1;
    internal int HoverIndex => hoverIndex;

    public Segmented()
    {
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        pos = Tween.For(this, PosProperty);
        Cursor = new Cursor(StandardCursorType.Hand);
        ActualThemeVariantChanged += (_, _) => panel?.Recolor();
    }

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);
        panel = e.NameScope.Find<SegmentedPanel>("PART_Panel");
        if (panel != null) { panel.Owner = this; panel.Rebuild(); }
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ItemsProperty) panel?.Rebuild();
        else if (change.Property == SelectedIndexProperty)
        {
            int v = SelectedIndex;
            if (IsEffectivelyVisible && VisualRoot != null && panel != null && panel.Bounds.Width > 0) pos.To(v, 300, A.EaseOutQuint);
            else { pos.Set(v); Pos = v; }
        }
        else if (change.Property == PosProperty || change.Property == HoverTProperty) { panel?.InvalidateArrange(); panel?.Recolor(); }
    }

    int At(Point p)
    {
        if (panel == null || Items.Count == 0) return -1;
        var q = this.TranslatePoint(p, panel) ?? p;
        return Math.Clamp((int)(q.X * Items.Count / Math.Max(1, panel.Bounds.Width)), 0, Items.Count - 1);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        int h = At(e.GetPosition(this));
        if (h != hoverIndex) { hoverIndex = h; panel?.InvalidateArrange(); panel?.Recolor(); }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        hoverIndex = -1;
        panel?.InvalidateArrange(); panel?.Recolor();
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (e.InitialPressMouseButton != MouseButton.Left) return;
        var p = e.GetPosition(this);
        if (p.X < 0 || p.Y < 0 || p.X > Bounds.Width || p.Y > Bounds.Height) return;
        SelectedIndex = At(p);
    }
}

/// <summary>Lays out the hover wash, the pill and the cells of a <see cref="Segmented"/>.</summary>
public class SegmentedPanel : Panel
{
    internal Segmented? Owner;
    readonly Border wash = new() { CornerRadius = new CornerRadius(9), IsHitTestVisible = false };
    readonly Border pill = new() { CornerRadius = new CornerRadius(9), IsHitTestVisible = false };
    readonly List<(TextBlock icon, TextBlock text, StackPanel cell)> cells = new();

    public SegmentedPanel()
    {
        wash.Classes.Add("segwash");
        pill.Classes.Add("segpill");
        Children.Add(wash);
        Children.Add(pill);
    }

    internal void Rebuild()
    {
        foreach (var c in cells) Children.Remove(c.cell);
        cells.Clear();
        if (Owner == null) return;
        foreach (var it in Owner.Items)
        {
            var icon = new TextBlock { Text = it.Glyph ?? "", Width = 22, TextAlignment = TextAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsVisible = it.Glyph != null };
            icon.Classes.Add("segicon");
            var text = new TextBlock { Text = it.Text, VerticalAlignment = VerticalAlignment.Center };
            text.Classes.Add("segtext");
            var cell = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
            cell.Children.Add(icon); cell.Children.Add(text);
            cells.Add((icon, text, cell));
            Children.Add(cell);
        }
        Recolor();
        InvalidateMeasure();
    }

    internal void Recolor()
    {
        if (Owner == null) return;
        var P = Palette.Of(Owner);
        double pos = Owner.Pos;
        int hover = Owner.HoverIndex;
        for (int i = 0; i < cells.Count; i++)
        {
            double onPill = Math.Clamp(1 - Math.Abs(i - pos), 0, 1);   // how much of this cell the pill covers
            var baseFg = i == hover ? P.Text : P.Dim;
            var brush = new SolidColorBrush(Palette.Mix(baseFg, P.OnAccent, onPill));
            cells[i].icon.Foreground = brush;
            cells[i].text.Foreground = brush;
        }
        wash.Opacity = Owner.HoverT;
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var c in Children) c.Measure(availableSize);
        return new Size(0, 0);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        int n = Math.Max(1, cells.Count);
        double w = finalSize.Width / n, h = finalSize.Height;
        int hover = Owner?.HoverIndex ?? -1, index = Owner?.SelectedIndex ?? 0;
        bool showWash = hover >= 0 && hover != index;
        wash.IsVisible = showWash;
        wash.Arrange(showWash ? new Rect(hover * w, 0, w, h) : default);
        pill.Arrange(new Rect((Owner?.Pos ?? 0) * w, 0, w, h));
        for (int i = 0; i < cells.Count; i++)
            cells[i].cell.Arrange(new Rect(i * w, 0, w, h));
        return finalSize;
    }
}
