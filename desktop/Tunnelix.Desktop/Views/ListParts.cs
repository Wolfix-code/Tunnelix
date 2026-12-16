using System.Collections;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Controls.Primitives;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using CommunityToolkit.Mvvm.ComponentModel;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Views;

public enum RowMark { None, Check, Radio, Icon }

/// <summary>One card of the Discover lists (VPN Gate servers, subscriptions).</summary>
public sealed partial class ListItem : ObservableObject
{
    public object? Source { get; init; }
    public RowMark Mark { get; init; }
    /// <summary>Icon shown instead of a flag (RowMark.Icon).</summary>
    public string Glyph { get; init; } = G.Link;
    [ObservableProperty] public partial string Title { get; set; } = "";
    [ObservableProperty] public partial string Sub { get; set; } = "";
    [ObservableProperty] public partial string CountryCode { get; set; } = "";
    [ObservableProperty] public partial IReadOnlyList<BadgeInfo> Badges { get; set; } = Array.Empty<BadgeInfo>();
    [ObservableProperty] public partial string Ago { get; set; } = "";
    [ObservableProperty] public partial bool On { get; set; }
    /// <summary>Subscription rows: refresh + more buttons on the right.</summary>
    public bool Buttons { get; init; }
}

/// <summary>Check box / radio indicator drawn like the WinForms rows (22 px rounded box with accent gradient, 20 px radio).</summary>
public sealed class CheckMark : Control
{
    public static readonly StyledProperty<bool> IsOnProperty = AvaloniaProperty.Register<CheckMark, bool>(nameof(IsOn));
    public bool IsOn { get => GetValue(IsOnProperty); set => SetValue(IsOnProperty, value); }
    public bool Radio { get; init; }
    static CheckMark() => AffectsRender<CheckMark>(IsOnProperty);

    public CheckMark() { ActualThemeVariantChanged += (_, _) => InvalidateVisual(); }

    public override void Render(DrawingContext g)
    {
        var P = Palette.Of(this);
        var r = new Rect(Bounds.Size).Deflate(0.8);
        if (Radio)
        {
            g.DrawEllipse(null, new Pen(new SolidColorBrush(IsOn ? P.Accent : P.BorderStrong), 1.6), r.Center, r.Width / 2, r.Height / 2);
            if (IsOn) g.DrawEllipse(new SolidColorBrush(P.Accent), null, r.Center, r.Width / 2 - 5, r.Height / 2 - 5);
            return;
        }
        if (!IsOn) { g.DrawRectangle(null, new Pen(new SolidColorBrush(P.BorderStrong), 1.6), r, 6, 6); return; }
        var grad = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(P.Accent, 0), new GradientStop(P.Accent2, 1) },
        };
        g.DrawRectangle(grad, null, new Rect(Bounds.Size), 6, 6);
        var ft = new FormattedText(G.Check, System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            new Typeface(this.TryFindResource("Font.Icon", out var f) && f is FontFamily ff ? ff : FontFamily.Default), 11.5, Brushes.White);
        g.DrawText(ft, new Point((Bounds.Width - ft.Width) / 2, (Bounds.Height - ft.Height) / 2));
    }
}

/// <summary>The visual of a <see cref="ListItem"/> (recycled by the virtualizing list).</summary>
public sealed class ListRowView : Panel
{
    public event Action<ListItem, Control>? MoreClicked, UpdateClicked;
    // the "Panel.listrow" card styles in Forms.axaml match on the Panel style key
    protected override Type StyleKeyOverride => typeof(Panel);

    public ListRowView(ListItem first, double height)
    {
        Height = height;
        Classes.Add("listrow");
        Margin = new Thickness(0, 0, 0, 8);
        Background = Brushes.Transparent;
        Children.Add(new Border { Classes = { "row" } });
        double x = 18;
        if (first.Mark is RowMark.Check or RowMark.Radio)
        {
            var cm = new CheckMark { Radio = first.Mark == RowMark.Radio, Width = first.Mark == RowMark.Radio ? 20 : 22, Height = first.Mark == RowMark.Radio ? 20 : 22, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(x, 0, 0, 0) };
            cm.Bind(CheckMark.IsOnProperty, new Binding(nameof(ListItem.On)));
            Children.Add(cm);
            x += cm.Width + 16;
        }
        if (first.Mark == RowMark.Icon)
        {
            var ic = new Panel { Width = 34, Height = 34, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(x, 0, 0, 0) };
            ic.Children.Add(new Avalonia.Controls.Shapes.Ellipse().Res(Avalonia.Controls.Shapes.Shape.FillProperty, "B.EmptyCircle"));
            ic.Children.Add(new TextBlock { Classes = { "icon" }, Text = first.Glyph, FontSize = 14, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }.Res(TextBlock.ForegroundProperty, "B.Accent"));
            Children.Add(ic);
            x += 34 + 14;
        }
        else
        {
            var flag = new FlagView { Width = 39, Height = 26, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(x, 0, 0, 0) };
            flag.Bind(FlagView.CodeProperty, new Binding(nameof(ListItem.CountryCode)));
            Children.Add(flag);
            x += 39 + 16;
        }
        var info = new ServerInfo { Margin = new Thickness(x, 0, first.Buttons ? 100 : 18, 0) };
        info.Bind(ServerInfo.TitleProperty, new Binding(nameof(ListItem.Title)));
        info.Bind(ServerInfo.SubProperty, new Binding(nameof(ListItem.Sub)));
        info.Bind(ServerInfo.BadgesProperty, new Binding(nameof(ListItem.Badges)));
        info.Bind(ServerInfo.AgoProperty, new Binding(nameof(ListItem.Ago)));
        Children.Add(info);
        if (first.Buttons)
        {
            var sp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
            Button Round(string glyph, string tip, Action<ListItem, Control> click)
            {
                var b = new Button { Content = glyph, Classes = { "rowmore" } };
                if (Application.Current?.TryFindResource("RowMoreButton", out var th) == true) b.Theme = th as Avalonia.Styling.ControlTheme;
                ToolTip.SetTip(b, tip);
                b.Click += (_, _) => { if (DataContext is ListItem li) click(li, b); };
                return b;
            }
            sp.Children.Add(Round(G.Refresh, "Update now", (li, b) => UpdateClicked?.Invoke(li, b)));
            sp.Children.Add(Round(G.More, "More", (li, b) => MoreClicked?.Invoke(li, b)));
            Children.Add(sp);
        }
        this.Bind(OnClassProperty, new Binding(nameof(ListItem.On)));
    }

    static readonly StyledProperty<bool> OnClassProperty = AvaloniaProperty.Register<ListRowView, bool>("OnClass");

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == OnClassProperty) Classes.Set("checked", change.GetNewValue<bool>());
    }
}

/// <summary>
/// WinForms <c>CardList</c>: virtualised list of <see cref="ListRowView"/> cards with smooth wheel scrolling, the
/// thin themed scrollbar and an empty-state placeholder.
/// </summary>
public sealed class CardListHost : Panel
{
    public readonly SmoothScroll Scroll = new() { WheelStep = 76 };
    public readonly ItemsControl List = new();
    readonly StackPanel empty;
    readonly TextBlock emptyTitle, emptyHint;
    public event Action<ListItem, PointerReleasedEventArgs>? RowClicked;
    public event Action<ListItem>? RowDoubleClicked;
    public event Action<ListItem, Control>? MoreClicked, UpdateClicked;

    public CardListHost(double rowHeight, string glyph, string emptyText, string emptyHintText)
    {
        List.ItemsPanel = new FuncTemplate<Panel?>(() => new VirtualizingStackPanel());
        List.Margin = new Thickness(2, 2, 2, -8);
        List.ItemTemplate = new FuncDataTemplate<ListItem>((item, _) =>
        {
            var v = new ListRowView(item ?? new ListItem(), rowHeight);
            v.MoreClicked += (li, b) => MoreClicked?.Invoke(li, b);
            v.UpdateClicked += (li, b) => UpdateClicked?.Invoke(li, b);
            return v;
        }, supportsRecycling: true);
        Scroll.Content = List;
        Children.Add(Scroll);
        empty = UiKit.Empty(glyph, emptyText, emptyHintText, out emptyTitle, out emptyHint);
        Children.Add(empty);
        List.AddHandler(PointerReleasedEvent, (_, e) =>
        {
            if (OnButton(e.Source) || ItemOf(e.Source) is not { } li) return;
            RowClicked?.Invoke(li, e);
        }, RoutingStrategies.Bubble, true);
        List.AddHandler(DoubleTappedEvent, (_, e) =>
        {
            if (OnButton(e.Source) || ItemOf(e.Source) is not { } li) return;
            RowDoubleClicked?.Invoke(li);
        }, RoutingStrategies.Bubble, true);
    }

    public IEnumerable? Items
    {
        get => List.ItemsSource;
        set { List.ItemsSource = value; UpdateEmpty(); if (value is System.Collections.Specialized.INotifyCollectionChanged n) n.CollectionChanged += (_, _) => UpdateEmpty(); }
    }

    public void SetEmpty(string title, string? hint = null) { emptyTitle.Text = title; if (hint != null) emptyHint.Text = hint; }

    void UpdateEmpty() => empty.IsVisible = List.ItemCount == 0 && (List.ItemsSource is not ICollection c || c.Count == 0);

    static ListItem? ItemOf(object? source) =>
        (source as Visual)?.GetSelfAndVisualAncestors().OfType<Control>().Select(c => c.DataContext).OfType<ListItem>().FirstOrDefault();

    static bool OnButton(object? source) => (source as Visual)?.GetSelfAndVisualAncestors().Any(v => v is Button) == true;
}

/// <summary>
/// v1.5.1 PageScroller: the page fills the viewport but never gets smaller than its minimum – below that it scrolls
/// (thin themed scrollbars) instead of cutting controls off. <c>MinHeight = 0</c> → natural height (Settings).
/// </summary>
public sealed class PageScroller : ScrollViewer
{
    /// <summary>
    /// v2.0: the page host has only a 6 px right margin; pages that scroll keep this much right padding so the scroll bar sits next to the window
    /// border; the page keeps the same width because it gets the same amount as right padding (the bar lies over it).
    /// </summary>
    public const double EdgeReach = 24;
    readonly Control page;
    readonly Border pad;
    readonly double minW;
    double minH;
    bool syncing;
    protected override Type StyleKeyOverride => typeof(ScrollViewer);

    /// <summary>What the view puts on screen: this scroller plus the standard (themed) scroll bars laid over its edges.</summary>
    public readonly Panel Host = new();
    public readonly ScrollBar VBar = new() { Orientation = Orientation.Vertical, AllowAutoHide = false, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 0, 1, 0), SmallChange = 48 };
    public readonly ScrollBar HBar = new() { Orientation = Orientation.Horizontal, AllowAutoHide = false, VerticalAlignment = VerticalAlignment.Bottom, SmallChange = 48 };

    /// <summary>0 = natural height (scrolls when taller than the window); otherwise the page fills the viewport but never gets smaller than this.</summary>
    public double MinPageHeight { get => minH; set { minH = value; Fit(Bounds.Size); } }

    public PageScroller(Control page, double minWidth, double minHeight)
    {
        this.page = page; minW = minWidth; minH = minHeight;
        // the built-in bars stay hidden (no layout space → no width / height feedback loop); the overlay bars mirror them
        HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Hidden;
        VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Hidden;
        pad = new Border { Child = page, Padding = new Thickness(0, 0, EdgeReach, 0), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top };
        Content = pad;
        Host.Children.Add(this); Host.Children.Add(VBar); Host.Children.Add(HBar);
        SizeChanged += (_, e) => Fit(e.NewSize);
        ScrollChanged += (_, _) => Sync();
        VBar.PropertyChanged += (_, e) => { if (e.Property == RangeBase.ValueProperty && !syncing) Offset = new Vector(Offset.X, VBar.Value); };
        HBar.PropertyChanged += (_, e) => { if (e.Property == RangeBase.ValueProperty && !syncing) Offset = new Vector(HBar.Value, Offset.Y); };
        Sync();
    }

    void Fit(Size s)
    {
        if (s.Width <= 0) return;
        pad.Width = Math.Max(minW + EdgeReach, s.Width);
        pad.Height = minH > 0 ? Math.Max(minH, s.Height) : double.NaN;
    }

    void Sync()
    {
        syncing = true;
        double vmax = Math.Max(0, Extent.Height - Viewport.Height), hmax = Math.Max(0, Extent.Width - Viewport.Width);
        VBar.Maximum = vmax; VBar.ViewportSize = Viewport.Height; VBar.LargeChange = Math.Max(48, Viewport.Height * .9); VBar.Value = Offset.Y;
        VBar.IsVisible = vmax > 0.5;
        HBar.Maximum = hmax; HBar.ViewportSize = Viewport.Width; HBar.LargeChange = Math.Max(48, Viewport.Width * .9); HBar.Value = Offset.X;
        HBar.IsVisible = hmax > 0.5;
        HBar.Margin = new Thickness(0, 0, EdgeReach, 0);
        syncing = false;
    }
}

/// <summary>
/// v2.3.1: measures its child at its natural height (no height limit) and reports it through <see cref="Measured"/> –
/// pages use it to grow their PageScroller minimum so docked content below never slides over it.
/// </summary>
public sealed class NaturalHeight : Decorator
{
    public Action<double>? Measured;
    double last = -1;

    protected override Size MeasureOverride(Size availableSize)
    {
        if (Child == null) return default;
        Child.Measure(new Size(availableSize.Width, double.PositiveInfinity));
        var d = Child.DesiredSize;
        if (Math.Abs(d.Height - last) > 0.5) { last = d.Height; Measured?.Invoke(d.Height); }
        return d;
    }
}
