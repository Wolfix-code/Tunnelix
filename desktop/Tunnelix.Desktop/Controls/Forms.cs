using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Tunnelix.Desktop.Anim;
using Tunnelix.Desktop.Theme;
using A = Tunnelix.Desktop.Anim.Anim;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// iOS-style switch (WinForms <c>ToggleSwitch</c>): 46 × 26 track that blends from BorderStrong (+6 % text on hover)
/// to Accent while the knob glides with a 260 ms ease-out-back; the knob stretches 2 px while pressed.
/// </summary>
public class ToggleSwitch : Control
{
    public static readonly StyledProperty<bool> IsCheckedProperty = AvaloniaProperty.Register<ToggleSwitch, bool>(nameof(IsChecked),
        defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<ToggleSwitch, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<ToggleSwitch, double>(nameof(PressT));
    public static readonly StyledProperty<double> KnobProperty = AvaloniaProperty.Register<ToggleSwitch, double>(nameof(Knob));

    public bool IsChecked { get => GetValue(IsCheckedProperty); set => SetValue(IsCheckedProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }
    /// <summary>0..1 animated knob position.</summary>
    public double Knob { get => GetValue(KnobProperty); set => SetValue(KnobProperty, value); }

    /// <summary>Raised after the user (or code) changed <see cref="IsChecked"/>.</summary>
    public event Action<bool>? Toggled;

    readonly Tween knob;

    static ToggleSwitch() => AffectsRender<ToggleSwitch>(HoverTProperty, PressTProperty, KnobProperty, IsEnabledProperty, IsFocusedProperty);

    public ToggleSwitch()
    {
        Width = 46; Height = 26;
        Focusable = true;
        Cursor = new Cursor(StandardCursorType.Hand);
        knob = Tween.For(this, KnobProperty);
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IsCheckedProperty)
        {
            bool on = change.GetNewValue<bool>();
            if (IsEffectivelyVisible && this.GetVisualRootSafe() != null && !A.Off) knob.To(on ? 1 : 0, 260, A.EaseOutBack);
            else { knob.Set(on ? 1 : 0); Knob = on ? 1 : 0; }
            Toggled?.Invoke(on);
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        knob.Set(IsChecked ? 1 : 0); Knob = IsChecked ? 1 : 0;
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e) { base.OnPointerPressed(e); if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) { Focus(NavigationMethod.Pointer); e.Handled = true; } }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (e.InitialPressMouseButton == MouseButton.Left && IsEnabled && new Rect(Bounds.Size).Contains(e.GetPosition(this))) { IsChecked = !IsChecked; e.Handled = true; }
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Key == Key.Space && IsEnabled) { IsChecked = !IsChecked; e.Handled = true; }
    }

    public override void Render(DrawingContext g)
    {
        var P = Palette.Of(this);
        double h = 26, w = 46;
        var r = new Rect(0, (Bounds.Height - h) / 2, w, h);
        double k01 = Math.Clamp(Knob, 0, 1);
        var track = Palette.Mix(Palette.Mix(P.BorderStrong, P.Text, .06 * HoverT), P.Accent, k01);
        if (!IsEnabled) track = Palette.WithAlpha(track, 128);
        g.DrawRectangle(new SolidColorBrush(track), null, r, h / 2, h / 2);
        double kd = h - 6 + 2 * PressT;
        double x = r.X + 3 + (w - kd - 6) * Knob;
        g.DrawEllipse(new SolidColorBrush(Color.FromArgb(40, 0, 0, 0)), null, new Rect(x, r.Y + 3 + 1, kd, h - 6));
        g.DrawEllipse(new SolidColorBrush(IsEnabled ? Colors.White : Color.FromArgb(200, 255, 255, 255)), null, new Rect(x, r.Y + 3, kd, h - 6));
        if (IsFocused && FocusVisible)
            g.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.WithAlpha(P.Accent, 120)), 1.5), r.Inflate(1), h / 2 + 1, h / 2 + 1);
    }

    bool FocusVisible => lastKeyboard;
    bool lastKeyboard;
    protected override void OnGotFocus(FocusChangedEventArgs e) { base.OnGotFocus(e); lastKeyboard = e.NavigationMethod == NavigationMethod.Tab; InvalidateVisual(); }
}

static class VisualExt
{
    public static Visual? GetVisualRootSafe(this Visual v) => TopLevel.GetTopLevel(v);
}

/// <summary>Card section heading: 28 px tinted tile with the icon, caps title (WinForms <c>SectionTitle</c>, 44 px).</summary>
public class SectionTitle : Panel
{
    public static readonly StyledProperty<string?> TextProperty = AvaloniaProperty.Register<SectionTitle, string?>(nameof(Text));
    public static readonly StyledProperty<string?> GlyphProperty = AvaloniaProperty.Register<SectionTitle, string?>(nameof(Glyph));
    public static readonly StyledProperty<string> TintProperty = AvaloniaProperty.Register<SectionTitle, string>(nameof(Tint), "Accent");
    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }
    public string? Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }
    /// <summary>Accent | Green | Orange | Red</summary>
    public string Tint { get => GetValue(TintProperty); set => SetValue(TintProperty, value); }

    readonly Border tile = new() { Width = 28, Height = 28, CornerRadius = new CornerRadius(8), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 9, 0, 0) };
    readonly TextBlock icon = new() { Classes = { "icon" }, FontSize = 13.333, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock text = new() { Classes = { "sectiontitle" }, Margin = new Thickness(40, 9, 0, 0), Height = 28, VerticalAlignment = VerticalAlignment.Top, TextTrimming = TextTrimming.CharacterEllipsis };

    public SectionTitle()
    {
        Height = 44;
        tile.Child = icon;
        Children.Add(tile);
        Children.Add(new Panel { Margin = new Thickness(40, 9, 0, 0), Height = 28, VerticalAlignment = VerticalAlignment.Top, Children = { text } });
        text.VerticalAlignment = VerticalAlignment.Center; text.Margin = default; text.Height = double.NaN;
        Apply();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TextProperty || change.Property == GlyphProperty || change.Property == TintProperty) Apply();
    }

    void Apply()
    {
        text.Text = Text?.ToUpperInvariant();
        icon.Text = Glyph;
        tile.Bind(Border.BackgroundProperty, this.GetResourceObservable("B." + Tint + "Section"));
        icon.Bind(TextBlock.ForegroundProperty, this.GetResourceObservable("B." + Tint));
    }
}

/// <summary>
/// Title + wrapping description on the left, a control on the right, a divider line on top (WinForms <c>SettingRow</c>):
/// min height 52 (60 with a description), text width = row − control − 20.
/// </summary>
public class SettingRow : Panel
{
    public static readonly StyledProperty<bool> DividerProperty = AvaloniaProperty.Register<SettingRow, bool>(nameof(Divider), true);
    public bool Divider { get => GetValue(DividerProperty); set => SetValue(DividerProperty, value); }
    public readonly TextBlock Title = new() { Classes = { "settitle" }, TextTrimming = TextTrimming.CharacterEllipsis };
    public readonly TextBlock Desc = new() { Classes = { "setdesc" }, TextWrapping = TextWrapping.Wrap };
    readonly Border line = new() { Height = 1, VerticalAlignment = VerticalAlignment.Top, Classes = { "divider" } };
    public Control? Control { get; private set; }

    public SettingRow() : this("", null, null) { }

    public SettingRow(string title, string? desc, Control? control)
    {
        Title.Text = title;
        Desc.Text = desc;
        Desc.IsVisible = !string.IsNullOrEmpty(desc);
        Children.Add(line);
        Children.Add(Title);
        Children.Add(Desc);
        if (control != null) { Control = control; control.VerticalAlignment = VerticalAlignment.Center; Children.Add(control); }
        IsEnabledChanged();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == DividerProperty) line.IsVisible = Divider;
        if (change.Property == IsEnabledProperty) IsEnabledChanged();
    }

    void IsEnabledChanged() => Title.Classes.Set("off", !IsEnabled);

    double TextWidth(double w) => Math.Max(20, w - (Control?.DesiredSize.Width ?? 0) - 20);

    protected override Size MeasureOverride(Size avail)
    {
        double w = double.IsInfinity(avail.Width) ? 600 : avail.Width;
        Control?.Measure(new Size(w, double.PositiveInfinity));
        line.Measure(avail);
        Title.Measure(new Size(TextWidth(w), double.PositiveInfinity));
        double dh = 0;
        if (Desc.IsVisible) { Desc.Measure(new Size(TextWidth(w), double.PositiveInfinity)); dh = Desc.DesiredSize.Height + 3; }
        double h = Math.Max(Desc.IsVisible ? 60 : 52, Title.DesiredSize.Height + dh + 26);
        if (Control != null) h = Math.Max(h, Control.DesiredSize.Height + 16);
        return new Size(w, h);
    }

    protected override Size ArrangeOverride(Size fs)
    {
        line.Arrange(new Rect(0, 0, fs.Width, 1));
        double tw = TextWidth(fs.Width);
        double th = Title.DesiredSize.Height, dh = Desc.IsVisible ? Desc.DesiredSize.Height + 3 : 0;
        double y = (fs.Height - th - dh) / 2;
        Title.Arrange(new Rect(0, y, tw, th));
        if (Desc.IsVisible) Desc.Arrange(new Rect(0, y + th + 3, tw, Desc.DesiredSize.Height));
        if (Control != null)
        {
            var cs = Control.DesiredSize;
            Control.Arrange(new Rect(fs.Width - cs.Width, (fs.Height - cs.Height) / 2, cs.Width, cs.Height));
        }
        return fs;
    }
}

/// <summary>Caps caption above an input (WinForms <c>FieldRow</c>): 26 px caption, field, 10 px bottom gap.</summary>
public class FieldRow : StackPanel
{
    public readonly TextBlock Caption = new() { Classes = { "fieldcap" }, Height = 18, Margin = new Thickness(2, 4, 0, 4) };
    public FieldRow(string caption, Control field)
    {
        Caption.Text = caption.ToUpperInvariant();
        Children.Add(Caption);
        if (field is not TextBox { AcceptsReturn: true }) field.Height = 40;
        Children.Add(field);
        Margin = new Thickness(0, 0, 0, 10);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IsEnabledProperty) Caption.Classes.Set("off", !IsEnabled);
    }
}

/// <summary>Side-by-side fields with a 12 px gap that stack when the card gets narrow (WinForms <c>RowOf</c>).</summary>
public class RowOf : Panel
{
    public double StackBelow { get; set; } = 360;
    public RowOf(params Control[] items) { foreach (var c in items) Children.Add(c); }

    bool Stacked(double w) => w < StackBelow && Children.Count > 1;

    protected override Size MeasureOverride(Size avail)
    {
        double w = double.IsInfinity(avail.Width) ? 600 : avail.Width;
        if (Stacked(w))
        {
            double h = 0;
            foreach (var c in Children) { c.Measure(new Size(w, double.PositiveInfinity)); h += c.DesiredSize.Height; }
            return new Size(w, h);
        }
        double cw = (w - 12 * (Children.Count - 1)) / Children.Count, mh = 0;
        foreach (var c in Children) { c.Measure(new Size(cw, double.PositiveInfinity)); mh = Math.Max(mh, c.DesiredSize.Height); }
        return new Size(w, mh);
    }

    protected override Size ArrangeOverride(Size fs)
    {
        if (Stacked(fs.Width))
        {
            double y = 0;
            foreach (var c in Children) { c.Arrange(new Rect(0, y, fs.Width, c.DesiredSize.Height)); y += c.DesiredSize.Height; }
            return fs;
        }
        double cw = (fs.Width - 12 * (Children.Count - 1)) / Children.Count, x = 0;
        foreach (var c in Children) { c.Arrange(new Rect(x, 0, cw, c.DesiredSize.Height)); x += cw + 12; }
        return fs;
    }
}

/// <summary>
/// Sort chips (WinForms <c>ChipBar</c>): 34 px pills, the selected one AccentSoft with a 1.5 px Accent stroke and
/// ↓ / ↑; clicking it again flips the direction. Wraps onto more lines when narrow.
/// </summary>
public class ChipBar : WrapPanel
{
    readonly string[] chips;
    readonly List<Button> buttons = new();
    int index;
    public bool Descending { get; set; } = true;
    public event Action? Changed;

    public ChipBar(params string[] chips)
    {
        this.chips = chips;
        ItemSpacing = 8; LineSpacing = 8;
        for (int i = 0; i < chips.Length; i++)
        {
            int k = i;
            var b = new Button { Classes = { "chip" } };
            b.Click += (_, _) => Click(k);
            buttons.Add(b);
            Children.Add(b);
        }
        Apply();
    }

    public int SelectedIndex { get => index; set { index = value; Apply(); } }

    void Click(int i)
    {
        if (i == index) Descending = !Descending;
        else { index = i; Descending = i != chips.Length - 1 && chips[i] != "Ping"; }
        Apply();
        Changed?.Invoke();
    }

    void Apply()
    {
        for (int i = 0; i < chips.Length; i++)
        {
            var b = buttons[i];
            bool sel = i == index;
            b.Classes.Set("selected", sel);
            // the width always reserves room for the arrow, so chips never jump when the selection moves
            b.Content = new Grid
            {
                Children =
                {
                    new TextBlock { Text = chips[i] + "  ↓", Opacity = 0, HorizontalAlignment = HorizontalAlignment.Center },
                    new TextBlock { Text = chips[i] + (sel ? (Descending ? "  ↓" : "  ↑") : ""), HorizontalAlignment = HorizontalAlignment.Center },
                },
            };
        }
    }
}

/// <summary>Drop-down choice (WinForms <c>ChoiceBox</c>): 40 px, radius 10, chevron; opens a themed menu with check marks.</summary>
public class ChoiceBox : Button
{
    public static readonly StyledProperty<IReadOnlyList<string>> ItemsProperty = AvaloniaProperty.Register<ChoiceBox, IReadOnlyList<string>>(nameof(Items), Array.Empty<string>());
    public static readonly StyledProperty<int> SelectedIndexProperty = AvaloniaProperty.Register<ChoiceBox, int>(nameof(SelectedIndex), -1,
        defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<string?> TextProperty = AvaloniaProperty.Register<ChoiceBox, string?>(nameof(Text));
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<ChoiceBox, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<ChoiceBox, double>(nameof(PressT));

    public IReadOnlyList<string> Items { get => GetValue(ItemsProperty); set => SetValue(ItemsProperty, value); }
    public int SelectedIndex { get => GetValue(SelectedIndexProperty); set => SetValue(SelectedIndexProperty, value); }
    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }

    public event Action<int>? SelectionChanged;

    public ChoiceBox()
    {
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        Click += (_, _) => Open();
    }

    public ChoiceBox(params string[] items) : this() { Items = items; }

    protected override Type StyleKeyOverride => typeof(ChoiceBox);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SelectedIndexProperty || change.Property == ItemsProperty)
        {
            Text = SelectedIndex >= 0 && SelectedIndex < Items.Count ? Items[SelectedIndex] : "";
            if (change.Property == SelectedIndexProperty) SelectionChanged?.Invoke(SelectedIndex);
        }
    }

    void Open()
    {
        var m = new MenuBuilder(checks: true);
        for (int i = 0; i < Items.Count; i++) { int k = i; m.Item(Items[i], () => SelectedIndex = k, check: i == SelectedIndex); }
        m.Menu.MinWidth = Bounds.Width;
        m.ShowBelow(this);
    }
}

/// <summary>
/// Read-only log console (WinForms <c>ConsoleBox</c>): monospace 9 pt on the console colour, every line coloured by
/// its level (<c>[E]</c> red, <c>[W]</c> orange, <c>[D]</c> dimmed) with a faded timestamp. Virtualised: only the
/// visible lines are formatted and drawn, so 10 000 lines scroll as smoothly as 10.
/// </summary>
public class ConsoleBox : Control
{
    readonly List<string> lines = new();
    double offset;   // in lines (fractional while gliding)
    readonly Tween glide;
    double lineH = 17;
    bool autoScroll = true;
    int selStart = -1, selEnd = -1;
    public bool AutoScroll { get => autoScroll; set { autoScroll = value; if (value) ScrollToEnd(); } }
    /// <summary>Optional per-line colouring (Requests view) – returns null for the default log colouring.</summary>
    public Func<string, Color?>? LineColor { get; set; }
    public int LevelIndex { get; set; } = 25;

    public ConsoleBox()
    {
        ClipToBounds = true;
        Focusable = true;
        Cursor = new Cursor(StandardCursorType.Ibeam);
        glide = new Tween(0, () => { offset = glide!.Value; InvalidateVisual(); ScrollChanged?.Invoke(); });
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    public int Count => lines.Count;
    // ---- v2.0: scroll state for the standard scroll bars of ConsoleView
    /// <summary>Raised when the line offset, the line count, the size or the horizontal offset changes.</summary>
    public event Action? ScrollChanged;
    public double VOffset => offset;
    public double VMax => MaxOff;
    public double VViewport => Visible;
    double hoff, charW = 7.2;
    int maxChars;
    public double HOffset => hoff;
    public double HMax => Math.Max(0, maxChars * charW + 28 - Bounds.Width);
    public double HViewport => Math.Max(1, Bounds.Width);
    public void ScrollToLine(double v) { glide.Set(Math.Clamp(v, 0, MaxOff)); offset = glide.Value; InvalidateVisual(); ScrollChanged?.Invoke(); }
    public void ScrollToX(double x) { hoff = Math.Clamp(x, 0, HMax); InvalidateVisual(); ScrollChanged?.Invoke(); }
    void MeasureLines(IEnumerable<string> ls) { foreach (var l in ls) if (l.Length > maxChars) maxChars = Math.Min(602, l.Length); }
    double MaxOff => Math.Max(0, lines.Count - Visible);
    double Visible => Math.Max(1, (Bounds.Height - 16) / lineH);
    bool AtEnd => offset >= MaxOff - 0.5;

    public void SetAll(IEnumerable<string> all)
    {
        lines.Clear();
        lines.AddRange(all);
        maxChars = 0; hoff = 0; MeasureLines(lines);
        selStart = selEnd = -1;
        if (autoScroll) Jump(MaxOff); else Jump(Math.Min(offset, MaxOff));
    }

    public void SetAll(string text) => SetAll(text.Length == 0 ? Array.Empty<string>() : text.Replace("\r\n", "\n").Split('\n'));

    public void Append(IEnumerable<string> more, int max = 10000)
    {
        bool end = AtEnd;
        var add = more as IList<string> ?? more.ToList();
        lines.AddRange(add);
        MeasureLines(add);
        int drop = lines.Count - max;
        if (drop > 0) { lines.RemoveRange(0, drop); offset = Math.Max(0, offset - drop); }
        if (autoScroll && end) Jump(MaxOff); else { InvalidateVisual(); ScrollChanged?.Invoke(); }
    }

    public void ScrollToEnd() => Jump(MaxOff);

    void Jump(double o) { glide.Set(Math.Clamp(o, 0, MaxOff)); offset = glide.Value; InvalidateVisual(); ScrollChanged?.Invoke(); }

    public string Text => string.Join(Environment.NewLine, lines);

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        hoff = Math.Clamp(hoff, 0, HMax);
        if (autoScroll) Jump(MaxOff); else ScrollChanged?.Invoke();
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        double dx = e.Delta.X != 0 ? e.Delta.X : e.KeyModifiers.HasFlag(KeyModifiers.Shift) ? e.Delta.Y : 0;
        if (dx != 0) { if (HMax > 0) { ScrollToX(hoff - dx * 48); e.Handled = true; } return; }
        if (MaxOff <= 0) return;
        double to = Math.Clamp((glide.Running ? glide.Target : offset) - e.Delta.Y * 3, 0, MaxOff);
        glide.Set(offset);
        glide.To(to, 220, A.EaseOutCubic);
        e.Handled = true;
    }

    int LineAt(Point p) => Math.Clamp((int)Math.Floor(offset + (p.Y - 8) / lineH), 0, Math.Max(0, lines.Count - 1));

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || lines.Count == 0) return;
        selStart = selEnd = LineAt(e.GetPosition(this));
        e.Pointer.Capture(this);
        InvalidateVisual();
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        if (selStart < 0 || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        selEnd = LineAt(e.GetPosition(this));
        InvalidateVisual();
    }

    protected override async void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyModifiers.HasFlag(KeyModifiers.Control) && e.Key == Key.A) { selStart = 0; selEnd = lines.Count - 1; InvalidateVisual(); e.Handled = true; }
        else if (e.KeyModifiers.HasFlag(KeyModifiers.Control) && e.Key == Key.C && selStart >= 0)
        {
            int a = Math.Min(selStart, selEnd), b = Math.Max(selStart, selEnd);
            var txt = string.Join(Environment.NewLine, lines.Skip(a).Take(b - a + 1));
            e.Handled = true;
            if (TopLevel.GetTopLevel(this)?.Clipboard is { } cb) await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(cb, txt);
        }
        else
        {
            double d = e.Key switch { Key.Up => -1, Key.Down => 1, Key.PageUp => -Visible, Key.PageDown => Visible, Key.Home => -lines.Count, Key.End => lines.Count, _ => 0 };
            if (d != 0) { glide.Set(offset); glide.To(Math.Clamp(offset + d, 0, MaxOff), 220, A.EaseOutCubic); e.Handled = true; }
        }
    }

    FontFamily Mono() => this.TryFindResource("Font.Mono", ActualThemeVariant, out var f) && f is FontFamily ff ? ff : FontFamily.Default;

    public override void Render(DrawingContext g)
    {
        var P = Palette.Of(this);
        var bounds = new Rect(Bounds.Size);
        g.DrawRectangle(new SolidColorBrush(P.Console), null, bounds);
        var tf = new Typeface(Mono());
        const double size = 12;
        lineH = Math.Ceiling(size * 1.42);
        var cw = new FormattedText("0000000000", System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, size, Brushes.White).WidthIncludingTrailingWhitespace / 10;
        if (Math.Abs(cw - charW) > 0.01) { charW = cw; Avalonia.Threading.Dispatcher.UIThread.Post(() => ScrollChanged?.Invoke()); }
        var dimC = Palette.Mix(P.ConsoleText, P.Console, .45);
        var tsC = Palette.Mix(P.ConsoleText, P.Console, .55);
        int first = Math.Max(0, (int)Math.Floor(offset));
        double y = 8 - (offset - first) * lineH;
        int a = Math.Min(selStart, selEnd), b = Math.Max(selStart, selEnd);
        using (g.PushClip(bounds.Deflate(new Thickness(0, 4))))
            for (int i = first; i < lines.Count && y < Bounds.Height; i++, y += lineH)
            {
                var line = lines[i];
                if (line.Length > 600) line = line[..600] + " …";
                if (selStart >= 0 && i >= a && i <= b) g.DrawRectangle(new SolidColorBrush(Palette.WithAlpha(P.Accent, 90)), null, new Rect(0, y, Bounds.Width, lineH));
                Color body = P.ConsoleText;
                if (LineColor?.Invoke(line) is { } lc) body = lc;
                else if (line.Length > LevelIndex + 1 && line[LevelIndex - 1] == '[' && line[LevelIndex + 1] == ']')
                    body = line[LevelIndex] switch { 'E' => P.Red, 'W' => P.Orange, 'D' => dimC, _ => P.ConsoleText };
                int split = LineColor == null && line.Length > LevelIndex + 1 && line[LevelIndex - 1] == '[' ? LevelIndex - 2 : 0;
                double x = 12 - hoff;
                if (split > 0)
                {
                    var ts = new FormattedText(line[..split], System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, size, new SolidColorBrush(tsC));
                    g.DrawText(ts, new Point(x, y));
                    x += ts.WidthIncludingTrailingWhitespace;
                }
                var ft = new FormattedText(line[split..], System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, size, new SolidColorBrush(body));
                g.DrawText(ft, new Point(x, y));
            }
    }
}

/// <summary>
/// v2.0: a <see cref="ConsoleBox"/> with Avalonia's standard (themed, auto-hiding) vertical and horizontal scroll bars
/// laid over its right / bottom edge, like a ScrollViewer.
/// </summary>
public sealed class ConsoleView : Panel
{
    public readonly ConsoleBox Box;
    readonly ScrollBar vbar = new() { AllowAutoHide = false, Orientation = Orientation.Vertical, HorizontalAlignment = HorizontalAlignment.Right, SmallChange = 3, Margin = new Thickness(0, 0, 0, 0) };
    readonly ScrollBar hbar = new() { AllowAutoHide = false, Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom, SmallChange = 48 };
    bool syncing;

    public ConsoleView(ConsoleBox box)
    {
        Box = box;
        Children.Add(box); Children.Add(vbar); Children.Add(hbar);
        box.ScrollChanged += Sync;
        vbar.PropertyChanged += (_, e) => { if (e.Property == RangeBase.ValueProperty && !syncing) Box.ScrollToLine(vbar.Value); };
        hbar.PropertyChanged += (_, e) => { if (e.Property == RangeBase.ValueProperty && !syncing) Box.ScrollToX(hbar.Value); };
        Sync();
    }

    void Sync()
    {
        syncing = true;
        vbar.Maximum = Box.VMax; vbar.ViewportSize = Box.VViewport; vbar.LargeChange = Math.Max(1, Box.VViewport - 1); vbar.Value = Box.VOffset;
        vbar.IsVisible = Box.VMax > 0;
        hbar.Maximum = Box.HMax; hbar.ViewportSize = Box.HViewport; hbar.LargeChange = Box.HViewport * .8; hbar.Value = Box.HOffset;
        hbar.IsVisible = Box.HMax > 0;
        hbar.Margin = new Thickness(0, 0, vbar.IsVisible ? 16 : 0, 0);
        syncing = false;
        // keep the text clear of the bars (the lanes are 16 px)
        var m = new Thickness(0, 0, vbar.IsVisible ? 12 : 0, hbar.IsVisible ? 14 : 0);
        if (Box.Margin != m) Box.Margin = m;
    }
}

/// <summary>An <see cref="ObservableCollection{T}"/> that can swap its whole content with one Reset notification.</summary>
public sealed class RangeCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> items)
    {
        Items.Clear();
        foreach (var i in items) Items.Add(i);
        OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new System.Collections.Specialized.NotifyCollectionChangedEventArgs(System.Collections.Specialized.NotifyCollectionChangedAction.Reset));
    }
}
