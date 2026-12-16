using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Tunnelix.Desktop.Anim;
using Tunnelix.Desktop.Controls;
using Tunnelix.Desktop.ViewModels;
using A = Tunnelix.Desktop.Anim.Anim;

namespace Tunnelix.Desktop.Views;

public partial class MainWindow : Window
{
    MainViewModel? vm;
    readonly Control[] pages;
    readonly NavItem[] nav;
    int page = -1;
    readonly Tween slide;
    readonly TranslateTransform slideT = new();
    Control? sliding;

    public MainWindow()
    {
        InitializeComponent();
        DevLink.PointerEntered += (_, _) => DevLink.TextDecorations = Avalonia.Media.TextDecorations.Underline;
        DevLink.PointerExited += (_, _) => DevLink.TextDecorations = null;
        DevLink.PointerPressed += (_, e) => { e.Handled = true; Updater.OpenUrl(Updater.AuthorUrl); };
        A.Host = this;
        pages = new Control[] { HomePage, DiscoverPage, SettingsPage, StatusPage, ScannerHost };
        nav = Nav.Children.OfType<NavItem>().ToArray();
        foreach (var n in nav) n.SharedIndicator = true;
        navSlide = new Tween(0, OnNavSlide);
        NavIndicator.RenderTransform = navT;
        NavIndicator.IsVisible = false;
        Nav.SizeChanged += (_, _) => PlaceIndicator(false);
        slide = new Tween(0, OnSlide);
        DataContextChanged += (_, _) => Attach(DataContext as MainViewModel);
        toastFade = new Tween(0, () => { ToastBox.Opacity = toastFade!.Value; ToastBox.IsVisible = toastFade.Value > 0.01; });
        toastTimer.Tick += (_, _) => { toastTimer.Stop(); toastFade.To(0, 260, A.EaseOutCubic); };
        SetupChrome();
    }

    readonly Tween toastFade;
    readonly Avalonia.Threading.DispatcherTimer toastTimer = new();

    /// <summary>Shows a short message at the bottom of the page area; fades out after 2.6–7 s depending on length.</summary>
    public void ShowToast(string msg)
    {
        ToastText.Text = msg;
        toastTimer.Stop();
        toastTimer.Interval = TimeSpan.FromMilliseconds(Math.Clamp(1800 + msg.Length * 45, 2600, 7000));
        toastTimer.Start();
        if (A.Off) { toastFade.Set(1); ToastBox.Opacity = 1; ToastBox.IsVisible = true; }
        else toastFade.To(1, 160, A.EaseOutCubic);
    }

    /// <summary>The visible page index (0 Home, 1 Discover, 2 Settings, 3 Status, 4 IP scanner).</summary>
    public int CurrentPage => page;

    void Attach(MainViewModel? m)
    {
        if (vm != null) vm.PropertyChanged -= OnVm;
        vm = m;
        if (vm == null) return;
        vm.PropertyChanged += OnVm;
        App.ApplyTheme(vm.Theme);
        ShowPage(vm.Page);
    }

    void OnVm(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (vm == null) return;
        if (e.PropertyName == nameof(MainViewModel.Page)) ShowPage(vm.Page);
        else if (e.PropertyName == nameof(MainViewModel.Theme)) App.ApplyTheme(vm.Theme);
    }

    /// <summary>
    /// Shows a page; the incoming page slides in from ±36 px over 220 ms (ease-out cubic), like the WinForms
    /// bitmap slide. The previous page is hidden at once.
    /// </summary>
    void ShowPage(int i)
    {
        if (i < 0 || i >= pages.Length) return;
        int prev = page;
        page = i;
        FinishSlide();
        for (int k = 0; k < pages.Length; k++) { pages[k].IsVisible = k == i; nav[k].Selected = k == i; }
        PlaceIndicator(prev >= 0 && prev != i && !A.Off && IsVisible && WindowState != WindowState.Minimized);
        if (prev >= 0 && prev != i && !A.Off && IsVisible && WindowState != WindowState.Minimized)
        {
            int dir = i > prev ? 1 : -1;
            sliding = pages[i];
            sliding.RenderTransform = slideT;
            slide.Set(dir);
            slideT.X = dir * 36;
            slide.To(0, 220, A.EaseOutCubic);
        }
        if (i == 0) HomePage.FocusList();
    }

    // ------------------------------------------------------------------ sliding selection pill
    readonly Tween navSlide;
    readonly TranslateTransform navT = new();
    double navFrom;

    double NavY(int i) => i >= 0 && i < nav.Length ? nav[i].Bounds.Y : 0;

    void PlaceIndicator(bool animate)
    {
        if (page < 0 || nav[page].Bounds.Height <= 0) { NavIndicator.IsVisible = false; return; }
        NavIndicator.IsVisible = true;
        NavIndicator.Height = nav[page].Bounds.Height;
        double to = NavY(page);
        if (animate)
        {
            navFrom = navT.Y;
            navSlide.Set(0);
            navSlide.To(1, 300, A.EaseOutCubic);
        }
        else { navSlide.Set(1); navFrom = to; navT.Y = to; NavIndicatorBar.Height = 18; }
    }

    void OnNavSlide()
    {
        double t = navSlide.Value, to = NavY(page);
        navT.Y = navFrom + (to - navFrom) * t;
        // the accent bar stretches a little while travelling and settles back to 18 px
        NavIndicatorBar.Height = 18 + 14 * Math.Sin(Math.PI * Math.Clamp(t, 0, 1)) * Math.Min(1, Math.Abs(to - navFrom) / 46);
    }

    void OnSlide()
    {
        if (sliding == null) return;
        slideT.X = slide.Value * 36;
        if (!slide.Running) FinishSlide();
    }

    void FinishSlide()
    {
        if (sliding != null) { sliding.RenderTransform = null; sliding = null; }
        slideT.X = 0;
        slide.Set(0);
    }
}
