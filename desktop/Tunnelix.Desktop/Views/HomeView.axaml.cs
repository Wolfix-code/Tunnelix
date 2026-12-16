using System.Collections.Specialized;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.ViewModels;

namespace Tunnelix.Desktop.Views;

public partial class HomeView : UserControl
{
    MainViewModel? vm;

    public HomeView()
    {
        InitializeComponent();
        // v1.5.1: the tab strip shrinks with the window (300…520 px)
        TabRow.SizeChanged += (_, e) => Tabs.Width = Math.Min(520, Math.Max(300, e.NewSize.Width));
        foreach (var list in new[] { SstpList, V2List })
        {
            list.AddHandler(PointerReleasedEvent, OnRowReleased, RoutingStrategies.Bubble, true);
            list.AddHandler(DoubleTappedEvent, OnRowDoubleTapped, RoutingStrategies.Bubble, true);
            list.AddHandler(Button.ClickEvent, OnRowMore, RoutingStrategies.Bubble);
        }
        foreach (var sc in new Control[] { SstpScroll, V2Scroll }) sc.KeyDown += OnListKey;
        WireButtons();
        DataContextChanged += (_, _) => Attach(DataContext as MainViewModel);
        // v1.5.1 PageScroller: the page fills the viewport, but never gets smaller than 430 × 430 – below that it scrolls
        PageScroll.SizeChanged += (_, e) => FitPage(e.NewSize);
    }

    const double MinPage = 430;

    void FitPage(Size s)
    {
        PageGrid.Width = Math.Max(MinPage, s.Width);
        PageGrid.Height = Math.Max(MinPage, s.Height);
    }

    void Attach(MainViewModel? m)
    {
        if (vm != null) { vm.SstpServers.CollectionChanged -= OnLists; vm.V2Servers.CollectionChanged -= OnLists; }
        vm = m;
        if (vm == null) return;
        vm.SstpServers.CollectionChanged += OnLists;
        vm.V2Servers.CollectionChanged += OnLists;
        OnLists(null, null!);
    }

    void OnLists(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (vm == null) return;
        SstpEmpty.IsVisible = vm.SstpServers.Count == 0;
        V2Empty.IsVisible = vm.V2Servers.Count == 0;
    }

    static ServerRow? RowOf(object? source) =>
        (source as Visual)?.GetSelfAndVisualAncestors().OfType<Control>().Select(c => c.DataContext).OfType<ServerRow>().FirstOrDefault();

    static bool OnButton(object? source) =>
        (source as Visual)?.GetSelfAndVisualAncestors().Any(v => v is Button or StatusMark) == true;

    AppCore? Core => vm?.Core;

    void OnRowReleased(object? sender, PointerReleasedEventArgs e)
    {
        if (vm == null || RowOf(e.Source) is not { } row) return;
        var src = e.Source as Visual;
        // ✓ / ✗ mark: left = toggle, right = menu
        if (src?.GetSelfAndVisualAncestors().OfType<StatusMark>().FirstOrDefault() is { } mark)
        {
            if (Core == null) return;
            if (e.InitialPressMouseButton == MouseButton.Left) Core.MarkClicked(row);
            else if (e.InitialPressMouseButton == MouseButton.Right) Core.MarkMenu(row, mark);
            return;
        }
        if (OnButton(e.Source)) return;
        Select(row);
        if (e.InitialPressMouseButton == MouseButton.Right) Core?.RowMenu(row, (Control)sender!, true);
    }

    void Select(ServerRow row)
    {
        if (vm == null) return;
        var list = vm.IsV2Tab ? vm.V2Servers : vm.SstpServers;
        foreach (var r in list) r.Selected = r == row;
        vm.SelectRowFromList(row);
    }

    void OnRowMore(object? sender, RoutedEventArgs e)
    {
        if (e.Source is not Button { Classes: var cl } b || !cl.Contains("rowmore") || RowOf(b) is not { } row) return;
        e.Handled = true;
        if (Core == null) { Select(row); return; }
        Core.RowMenu(row, b, false);
    }

    void OnRowDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (vm == null || OnButton(e.Source) || RowOf(e.Source) is not { } row) return;
        if (Core != null) { Core.RowActivated(row); return; }
        if (vm.State == VpnState.Disconnected) vm.PowerCommand.Execute(null);
    }

    void OnListKey(object? sender, KeyEventArgs e)
    {
        if (vm == null || Core == null) return;
        var list = vm.IsV2Tab ? vm.V2Servers : vm.SstpServers;
        var sel = list.FirstOrDefault(r => r.Selected);
        int i = sel == null ? -1 : list.IndexOf(sel);
        switch (e.Key)
        {
            case Key.Delete when sel != null: Core.DeleteKey(sel); e.Handled = true; break;
            case Key.Enter when sel != null: Core.RowActivated(sel); e.Handled = true; break;
            case Key.Apps when sel != null:
                if (ContainerOf(sel) is { } c) Core.RowMenu(sel, c, false);
                e.Handled = true; break;
            case Key.Down or Key.Up when list.Count > 0:
                int n = Math.Clamp(i + (e.Key == Key.Down ? 1 : -1), 0, list.Count - 1);
                Select(list[n]); ScrollToRow(list[n]); e.Handled = true; break;
        }
    }

    Control? ContainerOf(ServerRow row)
    {
        var ic = vm?.IsV2Tab == true ? V2List : SstpList;
        int i = (ic.ItemsSource as IList<ServerRow>)?.IndexOf(row) ?? -1;
        return i < 0 ? null : ic.ContainerFromIndex(i);
    }

    /// <summary>Brings a row into view (smooth when it is off-screen), e.g. after adding a server.</summary>
    public void ScrollToRow(ServerRow row)
    {
        bool v2 = vm?.V2Servers.Contains(row) == true;
        var ic = v2 ? V2List : SstpList;
        var sc = v2 ? V2Scroll : SstpScroll;
        int i = v2 ? vm!.V2Servers.IndexOf(row) : vm?.SstpServers.IndexOf(row) ?? -1;
        if (i < 0) return;
        double h = v2 ? 78 : 84;
        sc.ScrollIntoView(new Rect(0, 2 + i * h, 10, h - 8));
    }

    public void FocusQuickAdd() { if (vm != null && !vm.IsV2Tab) { QuickAddBox.Focus(); QuickAddBox.SelectAll(); } }
    public void FocusV2Paste() { V2PasteBox.Focus(); V2PasteBox.SelectAll(); }

    void WireButtons()
    {
        void On(Button b, Action<AppCore, Control> a) => b.Click += (_, _) => { if (Core != null) a(Core, b); };
        On(TestAllBtn, (c, b) => c.TestMenu(b));
        On(SortBtn, (c, b) => c.SortMenu(b));
        On(MoreBtn, (c, b) => c.MoreMenu(b));
        On(AddBtn, (c, _) => c.AddServerDialog());
        On(QuickAddBtn, (c, _) => c.QuickAdd());
        On(ImportBtn, (c, _) => { if (c.CurProto == TunnelProtocol.WireGuard) c.ImportWgFiles(); else c.ImportOvpnFile(); });
        On(TestCancelBtn, (c, _) => c.CancelTest());
        On(V2PasteBtn, (c, _) => c.PasteV2FromClipboard());
        On(V2QrBtn, (c, b) => c.V2QrMenu(b));
        On(V2TestBtn, (c, b) => c.V2TestMenu(b));
        On(V2SortBtn, (c, b) => c.V2SortMenu(b));
        On(V2MoreBtn, (c, b) => c.V2MoreMenu(b));
        On(V2AddBtn, (c, _) => c.AddV2Text(V2PasteBox.Text ?? "", true));
        On(SubBtn, (c, b) => c.SubFilterMenu(b));
        On(ProtoBtn, (c, b) => c.ProtoFilterMenu(b));
        On(TransBtn, (c, b) => c.TransFilterMenu(b));
        On(CountryBtn, (c, b) => c.CountryFilterMenu(b));
        On(V2StopBtn, (c, _) => c.StopV2Test());
        QuickAddBox.KeyDown += (_, e) => { if (e.Key == Key.Enter && Core != null) { e.Handled = true; Core.QuickAdd(); } };
        V2PasteBox.KeyDown += (_, e) => { if (e.Key == Key.Enter && Core != null) { e.Handled = true; Core.AddV2Text(V2PasteBox.Text ?? "", true); } };
        V2SearchBox.KeyDown += (_, e) => { if (e.Key == Key.Escape) { V2SearchBox.Text = ""; e.Handled = true; } };
    }

    public void FocusList() => (vm?.IsV2Tab == true ? V2Scroll : SstpScroll).Focus();
}
