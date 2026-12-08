using System.Diagnostics;
using Tunnelix.Desktop.Engine;

namespace Tunnelix.Desktop.Platform.Linux;

/// <summary>
/// Proxy mode "use as the system proxy" on Linux desktops: GNOME / Cinnamon / MATE / Budgie (gsettings
/// org.gnome.system.proxy) and KDE Plasma (kioslaverc via kwriteconfig5/6). The previous values are saved in
/// <see cref="AppSettings.ProxyBackup"/> exactly like the Windows registry values and restored on disconnect.
/// Runs in the user's session (proxy mode never needs the root service).
/// </summary>
internal static class LinuxProxy
{
    static bool Has(string exe) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "/usr/bin").Split(':').Any(d => File.Exists(Path.Combine(d, exe)));

    static string? Get(string exe, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd();
            p.WaitForExit(4000);
            return p.ExitCode == 0 ? o.Trim() : null;
        }
        catch { return null; }
    }

    static void Set(string exe, string args) => Get(exe, args);

    static string? KdeWriter => Has("kwriteconfig6") ? "kwriteconfig6" : Has("kwriteconfig5") ? "kwriteconfig5" : null;
    static string? KdeReader => Has("kreadconfig6") ? "kreadconfig6" : Has("kreadconfig5") ? "kreadconfig5" : null;
    static bool Kde => (Environment.GetEnvironmentVariable("XDG_CURRENT_DESKTOP") ?? "").Contains("KDE", StringComparison.OrdinalIgnoreCase) && KdeWriter != null;

    public static void Enable(AppSettings settings, string hostPort)
    {
        var (host, port) = (hostPort[..hostPort.LastIndexOf(':')], hostPort[(hostPort.LastIndexOf(':') + 1)..]);
        bool gnome = Has("gsettings"), kde = Kde;
        if (!gnome && !kde) throw new InvalidOperationException("no supported desktop proxy settings (GNOME gsettings / KDE) found");
        if (settings.ProxyBackup == null)
        {
            var b = new SystemProxyBackup();
            if (gnome)
            {
                b.Server = Get("gsettings", "get org.gnome.system.proxy mode");
                b.Override = Get("gsettings", "get org.gnome.system.proxy ignore-hosts");
            }
            if (kde && KdeReader is { } r)
            {
                b.AutoConfigUrl = Get(r, "--file kioslaverc --group \"Proxy Settings\" --key ProxyType");
                b.Enable = 1;
            }
            settings.ProxyBackup = b;
            settings.Save();
        }
        if (gnome)
        {
            foreach (var kind in new[] { "http", "https", "socks" })
            {
                Set("gsettings", $"set org.gnome.system.proxy.{kind} host '{host}'");
                Set("gsettings", $"set org.gnome.system.proxy.{kind} port {port}");
            }
            Set("gsettings", "set org.gnome.system.proxy ignore-hosts \"['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']\"");
            Set("gsettings", "set org.gnome.system.proxy mode 'manual'");
        }
        if (kde && KdeWriter is { } w)
        {
            Set(w, $"--file kioslaverc --group \"Proxy Settings\" --key httpProxy \"http://{host} {port}\"");
            Set(w, $"--file kioslaverc --group \"Proxy Settings\" --key httpsProxy \"http://{host} {port}\"");
            Set(w, $"--file kioslaverc --group \"Proxy Settings\" --key socksProxy \"socks://{host} {port}\"");
            Set(w, "--file kioslaverc --group \"Proxy Settings\" --key ProxyType 1");
            Set("dbus-send", "--type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:''");
        }
        LogHub.Instance.I($"Desktop proxy set to {hostPort}");
    }

    public static void Restore(AppSettings settings)
    {
        var b = settings.ProxyBackup;
        if (b == null) return;
        try
        {
            if (Has("gsettings"))
            {
                Set("gsettings", $"set org.gnome.system.proxy mode {(string.IsNullOrEmpty(b.Server) ? "'none'" : b.Server)}");
                if (!string.IsNullOrEmpty(b.Override)) Set("gsettings", $"set org.gnome.system.proxy ignore-hosts \"{b.Override}\"");
            }
            if (Kde && KdeWriter is { } w)
            {
                Set(w, $"--file kioslaverc --group \"Proxy Settings\" --key ProxyType {(string.IsNullOrEmpty(b.AutoConfigUrl) ? "0" : b.AutoConfigUrl)}");
                Set("dbus-send", "--type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:''");
            }
            LogHub.Instance.I("Desktop proxy settings restored");
        }
        catch (Exception e) { LogHub.Instance.W("Could not restore the desktop proxy: " + e.Message); }
        settings.ProxyBackup = null;
        settings.Save();
    }
}
