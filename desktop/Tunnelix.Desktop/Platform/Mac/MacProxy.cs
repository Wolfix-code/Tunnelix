using System.Diagnostics;
using Tunnelix.Desktop.Engine;

namespace Tunnelix.Desktop.Platform.Mac;

/// <summary>
/// macOS: proxy mode "use as the system proxy" through <c>networksetup</c> (web, secure web and SOCKS proxy of every
/// enabled network service). macOS builds support proxy mode only – there is no TUN / VPN mode yet.
/// </summary>
internal static class MacProxy
{
    const string Tool = "/usr/sbin/networksetup";

    static string? Run(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(Tool) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd();
            p.WaitForExit(5000);
            return p.ExitCode == 0 ? o : null;
        }
        catch { return null; }
    }

    /// <summary>Enabled network services ("Wi-Fi", "Ethernet", …). Disabled ones are listed with a leading '*'.</summary>
    static List<string> Services() =>
        (Run("-listallnetworkservices") ?? "").Split('\n').Skip(1).Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('*')).ToList();

    public static void Enable(AppSettings settings, string hostPort)
    {
        if (!File.Exists(Tool)) throw new InvalidOperationException("networksetup not found");
        var (host, port) = (hostPort[..hostPort.LastIndexOf(':')], hostPort[(hostPort.LastIndexOf(':') + 1)..]);
        var services = Services();
        if (services.Count == 0) throw new InvalidOperationException("no network service found");
        if (settings.ProxyBackup == null)
        {
            settings.ProxyBackup = new SystemProxyBackup { Server = string.Join("\n", services), Enable = 1 };
            settings.Save();
        }
        foreach (var s in services)
        {
            Run("-setwebproxy", s, host, port);
            Run("-setsecurewebproxy", s, host, port);
            Run("-setsocksfirewallproxy", s, host, port);
            Run("-setproxybypassdomains", s, "localhost", "127.0.0.1", "::1", "*.local", "169.254/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16");
        }
        LogHub.Instance.I($"macOS proxy set to {hostPort} ({string.Join(", ", services)})");
    }

    public static void Restore(AppSettings settings)
    {
        var b = settings.ProxyBackup;
        if (b == null) return;
        var services = (b.Server ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (services.Count == 0) services = Services();
        foreach (var s in services)
        {
            Run("-setwebproxystate", s, "off");
            Run("-setsecurewebproxystate", s, "off");
            Run("-setsocksfirewallproxystate", s, "off");
        }
        settings.ProxyBackup = null;
        settings.Save();
        LogHub.Instance.I("macOS proxy restored");
    }
}
