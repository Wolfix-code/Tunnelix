using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Markup.Xaml.MarkupExtensions;
using Avalonia.Media;
using Tunnelix.Desktop.Controls;

namespace Tunnelix.Desktop.Shell;

/// <summary>Small factory helpers for the pages that are built in code (Discover, Settings, Status, dialogs).</summary>
public static class UiKit
{
    public static T Res<T>(this T c, AvaloniaProperty p, string key) where T : Control { c[!p] = new DynamicResourceExtension(key); return c; }

    public static TextBox Input(string text, string placeholder, bool password = false)
    {
        var t = new TextBox { Text = text, PlaceholderText = placeholder };
        if (password) { t.PasswordChar = '•'; t.RevealPassword = false; }
        t.TextChanged += (_, _) => SetError(t, null);
        return t;
    }

    public static TextBox Multiline(this TextBox t, int lines)
    {
        t.AcceptsReturn = true; t.TextWrapping = TextWrapping.NoWrap;
        t.Height = 16 + lines * 19;
        t.FontFamily = Application.Current?.TryFindResource("Font.Mono", out var f) == true && f is FontFamily ff ? ff : t.FontFamily;
        t.FontSize = 12.5;
        return t;
    }

    /// <summary>Red frame + tooltip on a text box (WinForms <c>InputBox.Error</c>); null clears it.</summary>
    public static void SetError(TextBox t, string? error)
    {
        t.Classes.Set("error", error != null);
        ToolTip.SetTip(t, error);
    }

    public static TextBlock Hint(string text, bool accent = false)
    {
        var h = new TextBlock { Text = text, Classes = { "hint" } };
        if (accent) h.Res(TextBlock.ForegroundProperty, "B.Accent");
        return h;
    }

    /// <summary>Accent text that opens <paramref name="url"/> in the browser.</summary>
    public static TextBlock Link(string text, string url)
    {
        var t = new TextBlock { Text = text, Classes = { "hint" }, Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand), HorizontalAlignment = HorizontalAlignment.Left };
        t.Res(TextBlock.ForegroundProperty, "B.Accent");
        ToolTip.SetTip(t, url);
        t.PointerEntered += (_, _) => t.TextDecorations = TextDecorations.Underline;
        t.PointerExited += (_, _) => t.TextDecorations = null;
        t.PointerPressed += (_, e) => { e.Handled = true; Tunnelix.Desktop.Engine.Updater.OpenUrl(url); };
        return t;
    }

    public static TextBlock Info(string text) => new() { Text = text, Classes = { "info" }, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };

    public static Border Card(params Control[] rows)
    {
        var sp = new StackPanel { Spacing = 6 };
        foreach (var r in rows) sp.Children.Add(r);
        return new Border { Classes = { "card" }, Child = sp };
    }

    public static StackPanel CardStack(this Border card) => (StackPanel)card.Child!;

    public static Control PageHeader(string title, string sub, params Control[] right)
    {
        var dock = new DockPanel { Height = 78, LastChildFill = true };
        foreach (var r in right) { DockPanel.SetDock(r, Dock.Right); r.VerticalAlignment = VerticalAlignment.Top; r.Margin = new Thickness(10, 8, 0, 0); dock.Children.Add(r); }
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = title, FontSize = 26.667, FontWeight = FontWeight.Bold, Height = 40, TextTrimming = TextTrimming.CharacterEllipsis });
        var subText = new TextBlock { Text = sub, FontSize = 13, Height = 22, TextTrimming = TextTrimming.CharacterEllipsis }.Res(TextBlock.ForegroundProperty, "B.Dim");
        ToolTip.SetTip(subText, sub);   // narrow windows cut the line
        sp.Children.Add(subText);
        dock.Children.Add(sp);
        return dock;
    }

    public static FlatButton Button(string? text, string? glyph = null, ButtonKind kind = ButtonKind.Secondary, Action? click = null, string? tip = null)
    {
        var b = new FlatButton { Text = text, Glyph = glyph, Kind = kind };
        if (click != null) b.Click += (_, _) => click();
        if (tip != null) ToolTip.SetTip(b, tip);
        return b;
    }

    public static T Right<T>(this T c) where T : Control { FlowBar.SetRight(c, true); return c; }
    public static T Min<T>(this T c, double min, double max = 0) where T : Control { FlowBar.SetMin(c, min); if (max > 0) FlowBar.SetMax(c, max); return c; }

    public static FlowBar Bar(params Control[] items)
    {
        var f = new FlowBar();
        foreach (var c in items) f.Children.Add(c);
        return f;
    }

    public static Controls.ToggleSwitch Toggle(bool on, Action<bool>? changed = null)
    {
        var t = new Controls.ToggleSwitch { IsChecked = on };
        if (changed != null) t.Toggled += changed;
        return t;
    }

    public static Control Labeled(string text, Control toggle)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center, Height = 40 };
        sp.Children.Add(new TextBlock { Text = text, FontSize = 12.667, VerticalAlignment = VerticalAlignment.Center }.Res(TextBlock.ForegroundProperty, "B.Dim"));
        toggle.VerticalAlignment = VerticalAlignment.Center;
        sp.Children.Add(toggle);
        return sp;
    }

    public static TextBlock Title(string text, double size = 16) => new() { Text = text, FontSize = size, FontWeight = FontWeight.Bold, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };

    /// <summary>"Nothing here" placeholder: accent glyph in a soft circle, title and hint (CardList empty state).</summary>
    public static StackPanel Empty(string glyph, string title, string hint, out TextBlock titleBlock, out TextBlock hintBlock)
    {
        var sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(30, 0, 30, 23) };
        var circle = new Panel { Width = 60, Height = 60 };
        circle.Children.Add(new Avalonia.Controls.Shapes.Ellipse().Res(Avalonia.Controls.Shapes.Shape.FillProperty, "B.EmptyCircle"));
        circle.Children.Add(new TextBlock { Classes = { "icon" }, Text = glyph, FontSize = 24, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }.Res(TextBlock.ForegroundProperty, "B.Accent"));
        sp.Children.Add(circle);
        titleBlock = new TextBlock { Text = title, FontSize = 14.667, FontWeight = FontWeight.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 14, 0, 2) };
        hintBlock = new TextBlock { Text = hint, FontSize = 12.667, TextAlignment = TextAlignment.Center, TextWrapping = TextWrapping.Wrap }.Res(TextBlock.ForegroundProperty, "B.Dim");
        sp.Children.Add(titleBlock);
        sp.Children.Add(hintBlock);
        return sp;
    }

    public static int? ParseInt(TextBox b, int min, int max)
    {
        if (int.TryParse((b.Text ?? "").Trim(), out var v) && v >= min && v <= max) { SetError(b, null); return v; }
        SetError(b, $"{min}–{max}");
        return null;
    }

    public static string T(this TextBox b) => b.Text ?? "";
}
