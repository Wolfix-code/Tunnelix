using System.IO.Pipes;
using System.Runtime.InteropServices;
using Avalonia;

namespace Tunnelix.Desktop;

internal static class Program
{
    /// <summary>Started with --minimized (Windows autostart / tray only).</summary>
    public static bool StartMinimized { get; private set; }
    /// <summary>Raised on the UI thread when a second copy of the app was started – bring the window to the front.</summary>
    public static event Action? ActivateRequested;
    static Mutex? instance;

    [STAThread]
    public static int Main(string[] args)
    {
        // Linux: the root half – TUN device, routes, nftables, xray in TUN mode (systemd: ExecStart=… --service)
        if (args.Contains("--service"))
        {
            if (!OperatingSystem.IsLinux()) { Console.Error.WriteLine("--service is only used on Linux."); return 2; }
            return Platform.Linux.TunnelService.Run();
        }
        if (OperatingSystem.IsLinux() && args.Contains("--install-service")) return Platform.Linux.TunnelService.Install();
        if (OperatingSystem.IsLinux() && args.Contains("--uninstall-service")) return Platform.Linux.TunnelService.Uninstall();
        if (args.Contains("--version")) { Console.WriteLine("Tunnelix " + typeof(Program).Assembly.GetName().Version?.ToString(3)); return 0; }
        StartMinimized = args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
        if (!args.Contains("--multi") && !ClaimInstance()) return 0;

        AppDomain.CurrentDomain.UnhandledException += (_, e) => Crash(e.ExceptionObject as Exception, true);
        TaskScheduler.UnobservedTaskException += (_, e) => { LogHub.Instance.W("Background task error: " + e.Exception.GetBaseException().Message); e.SetObserved(); };
        // Windows: remove a DNS-leak / kill-switch firewall rule left behind if the app was killed while connected
        // (on Linux the root service does this when it starts).
        if (OperatingSystem.IsWindows()) new Thread(Net.CleanupStale) { IsBackground = true }.Start();
        try { return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args); }
        catch (Exception e) { Crash(e, true); throw; }
        finally { instance?.Dispose(); }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .UseHarfBuzz()
            .With(new X11PlatformOptions { WmClass = "tunnelix" })
            .LogToTrace();

    static string PipeName => "Tunnelix.Activate." + Environment.UserName;

    /// <summary>
    /// One copy per user. A second start just pokes the first one through a named pipe (Windows) / Unix socket
    /// (Linux) so its window comes to the front, then exits.
    /// </summary>
    static bool ClaimInstance()
    {
        try
        {
            instance = new Mutex(true, (OperatingSystem.IsWindows() ? @"Local\" : "") + "Tunnelix.SingleInstance." + Environment.UserName, out bool first);
            if (!first)
            {
                try
                {
                    using var c = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
                    c.Connect(1500);
                    c.WriteByte(1);
                }
                catch { Console.Error.WriteLine("Tunnelix is already running (see the system tray)."); }
                return false;
            }
        }
        catch { return true; }   // no named mutex support – just run
        new Thread(ListenActivate) { IsBackground = true, Name = "activate-pipe" }.Start();
        return true;
    }

    static void ListenActivate()
    {
        while (true)
        {
            try
            {
                using var s = new NamedPipeServerStream(PipeName, PipeDirection.In, 1);
                s.WaitForConnection();
                s.ReadByte();
                Avalonia.Threading.Dispatcher.UIThread.Post(() => ActivateRequested?.Invoke());
            }
            catch { Thread.Sleep(1000); }
        }
    }

    public static void Crash(Exception? e, bool fatal)
    {
        try
        {
            LogHub.Instance.E("Unexpected error: " + e);
            Directory.CreateDirectory(AppSettings.Dir);
            File.AppendAllText(Path.Combine(AppSettings.Dir, "crash.log"),
                $"{DateTime.Now:u} {(fatal ? "FATAL" : "ERROR")} {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}{Environment.NewLine}{e}{Environment.NewLine}{Environment.NewLine}");
        }
        catch { }
    }

    /// <summary>
    /// Wintun can't be used from a 32-bit process on 64-bit Windows, nor from the x64 build on ARM64 Windows.
    /// Returns a message naming the right download, or null.
    /// </summary>
    public static string? WrongArchitecture()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var os = RuntimeInformation.OSArchitecture;
        var proc = RuntimeInformation.ProcessArchitecture;
        string? want = null;
        if (proc == Architecture.X86 && Environment.Is64BitOperatingSystem) want = os == Architecture.Arm64 ? "windows-arm64" : "windows-x64";
        else if (os == Architecture.Arm64 && proc != Architecture.Arm64) want = "windows-arm64";
        return want == null ? null
            : $"This is the {proc} build of Tunnelix, but your Windows is {os}. VPN mode will not work with this build (the Wintun network driver cannot be used from it); proxy mode still works. Please download Tunnelix-…-{want}.exe instead.";
    }
}
