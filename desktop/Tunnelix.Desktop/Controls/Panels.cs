using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Tunnelix.Desktop.ViewModels;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// Responsive toolbar (WinForms v1.5.1 <c>FlowBar</c>): keeps its items on one line when they fit and wraps them onto
/// more lines when they don't. Left items flow from the left; <see cref="RightProperty"/> items sit at the right end of
/// the last line. Stretchy items (<see cref="MinProperty"/> ≥ 0) take the spare room between their min and max width.
/// </summary>
public class FlowBar : Panel
{
    public static readonly AttachedProperty<double> MinProperty = AvaloniaProperty.RegisterAttached<FlowBar, Control, double>("Min", -1);
    public static readonly AttachedProperty<double> MaxProperty = AvaloniaProperty.RegisterAttached<FlowBar, Control, double>("Max", 0);
    public static readonly AttachedProperty<bool> RightProperty = AvaloniaProperty.RegisterAttached<FlowBar, Control, bool>("Right");
    public static readonly StyledProperty<double> GapProperty = AvaloniaProperty.Register<FlowBar, double>(nameof(Gap), 8);
    public static readonly StyledProperty<double> RowGapProperty = AvaloniaProperty.Register<FlowBar, double>(nameof(RowGap), 8);

    public static double GetMin(Control c) => c.GetValue(MinProperty);
    public static void SetMin(Control c, double v) => c.SetValue(MinProperty, v);
    public static double GetMax(Control c) => c.GetValue(MaxProperty);
    public static void SetMax(Control c, double v) => c.SetValue(MaxProperty, v);
    public static bool GetRight(Control c) => c.GetValue(RightProperty);
    public static void SetRight(Control c, bool v) => c.SetValue(RightProperty, v);
    public double Gap { get => GetValue(GapProperty); set => SetValue(GapProperty, value); }
    public double RowGap { get => GetValue(RowGapProperty); set => SetValue(RowGapProperty, value); }

    static FlowBar()
    {
        AffectsParentMeasure<FlowBar>(MinProperty, MaxProperty, RightProperty);
        AffectsMeasure<FlowBar>(GapProperty, RowGapProperty);
    }

    static bool Grows(Control c) => GetMin(c) >= 0;
    static double Pref(Control c, double w) => Math.Min(w, Grows(c) ? GetMin(c) : c.DesiredSize.Width);

    List<List<(Control c, double w)>> Rows(double w)
    {
        var vis = Children.Where(c => c.IsVisible).ToList();
        var rows = new List<List<(Control, double)>>();
        double gap = Gap;
        double one = vis.Sum(c => Pref(c, w)) + gap * Math.Max(0, vis.Count - 1);
        if (one <= w || vis.Count <= 1) { rows.Add(vis.Select(c => (c, Pref(c, w))).ToList()); return rows; }
        var cur = new List<(Control, double)>(); double x = 0;
        var rightGroup = vis.Where(GetRight).ToList();
        double rightW = rightGroup.Sum(c => Pref(c, w)) + gap * Math.Max(0, rightGroup.Count - 1);
        foreach (var c in vis)
        {
            double iw = Pref(c, w);
            // the right-hand group moves to a new line as a whole when it fits there
            bool firstRight = rightGroup.Count > 0 && c == rightGroup[0] && rightW <= w;
            if (cur.Count > 0 && (x + gap + iw > w || (firstRight && x + gap + rightW > w)))
            { rows.Add(cur); cur = new(); x = 0; }
            x += (cur.Count > 0 ? gap : 0) + iw;
            cur.Add((c, iw));
        }
        if (cur.Count > 0) rows.Add(cur);
        return rows;
    }

    static double RowHeight(List<(Control c, double w)> r) => r.Count == 0 ? 0 : r.Max(t => t.c.DesiredSize.Height);

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var c in Children) c.Measure(new Size(double.PositiveInfinity, availableSize.Height));
        double w = double.IsInfinity(availableSize.Width) ? Children.Where(c => c.IsVisible).Sum(c => c.DesiredSize.Width) : availableSize.Width;
        var rows = Rows(Math.Max(1, w));
        double h = rows.Sum(RowHeight) + RowGap * Math.Max(0, rows.Count - 1);
        return new Size(double.IsInfinity(availableSize.Width) ? w : 0, h);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double w = Math.Max(1, finalSize.Width), gap = Gap, y = 0;
        foreach (var r in Rows(w))
        {
            double rh = RowHeight(r);
            var widths = r.Select(t => t.w).ToArray();
            double spare = w - widths.Sum() - gap * Math.Max(0, r.Count - 1);
            // bounded stretchy items first, then the unbounded ones share the rest
            for (int k = 0; k < r.Count && spare > 0; k++)
                if (Grows(r[k].c) && GetMax(r[k].c) > 0) { double add = Math.Min(spare, Math.Max(0, GetMax(r[k].c) - widths[k])); widths[k] += add; spare -= add; }
            var free = Enumerable.Range(0, r.Count).Where(k => Grows(r[k].c) && GetMax(r[k].c) <= 0).ToList();
            if (free.Count > 0 && spare > 0) { double add = Math.Floor(spare / free.Count); foreach (var k in free) widths[k] += add; spare -= add * free.Count; }
            double x = 0;
            bool rightPlaced = false;
            for (int k = 0; k < r.Count; k++)
            {
                var c = r[k].c;
                if (GetRight(c) && !rightPlaced) { x += Math.Max(0, spare); rightPlaced = true; }
                double ch = c.DesiredSize.Height;
                c.Arrange(new Rect(x, y + (rh - ch) / 2, widths[k], ch));
                x += widths[k] + gap;
            }
            y += rh + RowGap;
        }
        return finalSize;
    }
}

/// <summary>
/// Middle part of a server card (WinForms row painter): name + details on the left, badges right-aligned, then the
/// "3 min ago" text. While the text column would get narrower than 200 px, the "ago" text and then the last badges
/// are dropped. Text is trimmed with an ellipsis.
/// </summary>
public class ServerInfo : Panel
{
    public static readonly StyledProperty<string?> TitleProperty = AvaloniaProperty.Register<ServerInfo, string?>(nameof(Title));
    public static readonly StyledProperty<string?> SubProperty = AvaloniaProperty.Register<ServerInfo, string?>(nameof(Sub));
    public static readonly StyledProperty<IReadOnlyList<BadgeInfo>?> BadgesProperty = AvaloniaProperty.Register<ServerInfo, IReadOnlyList<BadgeInfo>?>(nameof(Badges));
    public static readonly StyledProperty<string?> AgoProperty = AvaloniaProperty.Register<ServerInfo, string?>(nameof(Ago));
    public string? Title { get => GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string? Sub { get => GetValue(SubProperty); set => SetValue(SubProperty, value); }
    public IReadOnlyList<BadgeInfo>? Badges { get => GetValue(BadgesProperty); set => SetValue(BadgesProperty, value); }
    public string? Ago { get => GetValue(AgoProperty); set => SetValue(AgoProperty, value); }

    const double MinText = 200, BadgeGap = 6, AgoGap = 10, TextGap = 10, NameSubGap = 3;
    readonly TextBlock name = new() { TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
    readonly TextBlock sub = new() { TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
    readonly TextBlock ago = new();
    readonly List<Badge> badges = new();
    int shownBadges; bool showAgo; double textW;

    public ServerInfo()
    {
        name.Classes.Add("rowname"); sub.Classes.Add("rowsub"); ago.Classes.Add("rowago");
        Children.Add(name); Children.Add(sub); Children.Add(ago);
        ClipToBounds = true;
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TitleProperty) name.Text = Title;
        else if (change.Property == SubProperty) sub.Text = Sub;
        else if (change.Property == AgoProperty) ago.Text = Ago;
        else if (change.Property == BadgesProperty)
        {
            var list = Badges ?? Array.Empty<BadgeInfo>();
            while (badges.Count < list.Count) { var b = new Badge(); badges.Add(b); Children.Add(b); }
            while (badges.Count > list.Count) { Children.Remove(badges[^1]); badges.RemoveAt(badges.Count - 1); }
            for (int i = 0; i < list.Count; i++) badges[i].Info = list[i];
            InvalidateMeasure();
        }
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var b in badges) b.Measure(Size.Infinity);
        ago.Measure(Size.Infinity);
        double limit = double.IsInfinity(availableSize.Width) ? 10000 : availableSize.Width;
        shownBadges = badges.Count;
        showAgo = !string.IsNullOrEmpty(Ago);
        double Needed()
        {
            double w = 0;
            for (int i = 0; i < shownBadges; i++) w += badges[i].DesiredSize.Width + BadgeGap;
            if (showAgo) w += ago.DesiredSize.Width + AgoGap;
            return w;
        }
        while ((showAgo || shownBadges > 0) && limit - Needed() < MinText)
        {
            if (showAgo) showAgo = false; else shownBadges--;
        }
        // WinForms: x = limit − Needed() after placing everything right-aligned; tw = max(60, x − 10)
        textW = Math.Max(60, limit - Needed() - TextGap);
        name.Measure(new Size(textW, double.PositiveInfinity));
        sub.Measure(new Size(textW, double.PositiveInfinity));
        return new Size(0, name.DesiredSize.Height + NameSubGap + sub.DesiredSize.Height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double H = finalSize.Height, x = finalSize.Width;
        if (showAgo)
        {
            x -= ago.DesiredSize.Width;
            ago.Arrange(new Rect(x, (H - ago.DesiredSize.Height) / 2, ago.DesiredSize.Width, ago.DesiredSize.Height));
            x -= AgoGap;
        }
        else ago.Arrange(new Rect(-10000, 0, ago.DesiredSize.Width, ago.DesiredSize.Height));
        for (int i = badges.Count - 1; i >= 0; i--)
        {
            var b = badges[i];
            if (i >= shownBadges) { b.Arrange(new Rect(-10000, 0, b.DesiredSize.Width, b.DesiredSize.Height)); continue; }
            x -= b.DesiredSize.Width;
            b.Arrange(new Rect(x, (H - 20) / 2, b.DesiredSize.Width, 20));
            x -= BadgeGap;
        }
        // name / details block, vertically centred like the WinForms row: ty = (h − nameHeight − 20) / 2
        double nh = name.DesiredSize.Height;
        double ty = (H - nh - 20) / 2;
        name.Arrange(new Rect(0, ty, textW, nh));
        sub.Arrange(new Rect(0, ty + nh + NameSubGap, textW, sub.DesiredSize.Height));
        return finalSize;
    }
}
