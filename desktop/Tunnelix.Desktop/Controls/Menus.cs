using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// Builds the themed pop-up menus (WinForms <c>MenuRenderer</c>): card background, BorderStrong frame, AccentSoft
/// hover, red "danger" items, an accent check mark column when <c>checks</c> is on. Styling lives in Styles/Forms.axaml.
/// </summary>
public sealed class MenuBuilder
{
    public readonly ContextMenu Menu = new() { Classes = { "tx" } };
    readonly bool checks;

    public MenuBuilder(bool checks = false)
    {
        this.checks = checks;
        if (checks) Menu.Classes.Add("checks");
    }

    public MenuItem Item(string text, Action action, bool danger = false, bool check = false, bool enabled = true)
    {
        var it = new MenuItem { Header = text, IsEnabled = enabled, Theme = Res<Avalonia.Styling.ControlTheme>("TxMenuItem") };
        if (danger) it.Classes.Add("danger");
        if (checks) it.Icon = new TextBlock { Classes = { "icon", "menucheck" }, Text = Theme.Glyph.Check, IsVisible = check };
        it.Click += (_, _) => { Menu.Close(); Avalonia.Threading.Dispatcher.UIThread.Post(action); };
        Menu.Items.Add(it);
        return it;
    }

    public void Separator() => Menu.Items.Add(new Separator { Theme = Res<Avalonia.Styling.ControlTheme>("TxSeparator") });

    static T? Res<T>(string key) where T : class => Application.Current?.TryFindResource(key, out var v) == true ? v as T : null;

    public int Count => Menu.Items.Count;

    /// <summary>Opens under <paramref name="anchor"/>, left-aligned (WinForms <c>Show(b, (0, b.Height + 4))</c>).</summary>
    public void ShowBelow(Control anchor, bool alignRight = false)
    {
        Menu.Placement = alignRight ? PlacementMode.BottomEdgeAlignedRight : PlacementMode.BottomEdgeAlignedLeft;
        Menu.VerticalOffset = 4;
        Menu.HorizontalOffset = 0;
        Menu.PlacementTarget = anchor;
        Menu.Open(anchor);
    }

    /// <summary>Opens at the mouse pointer (right-click / row "more" button).</summary>
    public void ShowAtPointer(Control anchor)
    {
        Menu.Placement = PlacementMode.Pointer;
        Menu.PlacementTarget = anchor;
        Menu.Open(anchor);
    }
}
