using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Controls;
using Tunnelix.Desktop.Shell;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;
using Tunnelix.Desktop.Views;

namespace Tunnelix.Desktop;

public partial class App : Application
{
    /// <summary>Windows: Segoe UI + Segoe Fluent Icons (MDL2 on Windows 10), like the WinForms app. Elsewhere: bundled Noto + Fluent UI System Icons.</summary>
    public static void InstallFonts(Application app)
    {
        bool win = OperatingSystem.IsWindows();
        const string fonts = "avares://Tunnelix/Assets/Fonts";
        app.Resources["Font.Ui"] = win ? new FontFamily("Segoe UI") : new FontFamily($"{fonts}#Noto Sans");
        app.Resources["Font.Icon"] = win ? new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets") : new FontFamily($"{fonts}#FluentSystemIcons-Regular");
        app.Resources["Font.Mono"] = win ? new FontFamily("Cascadia Mono, Consolas") : new FontFamily($"{fonts}#Noto Sans Mono");
    }

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        Palette.Install(this);
        Tunnelix.Desktop.Controls.ScrollFade.Install();
        InstallFonts(this);
    }

    public static void ApplyTheme(ThemeMode mode)
    {
        if (Current is not { } app) return;
        app.RequestedThemeVariant = mode switch { ThemeMode.Dark => ThemeVariant.Dark, ThemeMode.Light => ThemeVariant.Light, _ => ThemeVariant.Default };
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var vm = new MainViewModel();
            if (Environment.GetEnvironmentVariable("TUNNELIX_DEMO") == "1") { vm.LoadDemo(); desktop.MainWindow = new MainWindow { DataContext = vm }; }
            else
            {
                var settings = AppSettings.Load();
                var core = new AppCore(vm, settings, V2Store.Load(), live: true);
                var w = new MainWindow { DataContext = vm };
                core.Attach(w);
                // closing the window hides it to the tray – only Exit (tray / menu) ends the app
                desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                if (!(Program.StartMinimized && settings.MinimizeToTray)) desktop.MainWindow = w;
                Program.ActivateRequested += core.ShowMain;
                desktop.ShutdownRequested += (_, _) => core.Shutdown();
                if (Program.WrongArchitecture() is { } msg)
                    w.Opened += (_, _) => Avalonia.Threading.DispatcherTimer.RunOnce(() => core.Toast(msg), TimeSpan.FromSeconds(1));
            }
        }
        base.OnFrameworkInitializationCompleted();
    }
}
