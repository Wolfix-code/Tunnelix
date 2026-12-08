using System.Net;
using Tunnelix.Core;
using Tunnelix.Desktop.Platform.Linux;

namespace Tunnelix.Desktop.Engine;

/// <summary>Virtual network adapter carrying the tunnel's IP packets (Wintun on Windows, /dev/net/tun on Linux).</summary>
public interface ITunDevice : IDisposable
{
    uint IfIndex { get; }
    string Name { get; }
    void StartReading(Action<byte[], int, int> onPacket);
    void Write(byte[] buf, int off, int len);
}

/// <summary>Addresses, routes, DNS and leak protection for one VPN-mode session; <see cref="Revert"/> undoes everything.</summary>
public interface INetSetup
{
    void Apply(uint idx, NegotiatedInfo info, BypassRules? bypass = null, bool blockDnsLeak = false);
    void Revert();
    /// <summary>Sees every packet from the server first (domain bypass rules learn addresses from DNS answers).</summary>
    void Observe(byte[] b, int o, int l);
}

/// <summary>Picks the OS implementation of the network layer.</summary>
public static class Net
{
    public static bool Windows => OperatingSystem.IsWindows();
    /// <summary>macOS builds run in proxy mode only: no TUN device, routes or firewall rules.</summary>
    public static bool Mac => OperatingSystem.IsMacOS();
    public static bool VpnSupported => !Mac;

    static PlatformNotSupportedException NoVpn() => new("VPN mode is not available on macOS yet – use proxy mode (Settings → Connection mode).");

    public static ITunDevice CreateTun(string name) => Windows ? new WintunTunnel(name) : Mac ? throw NoVpn() : new LinuxTun("tunnelix0");
    public static INetSetup CreateNetConfig() => Windows ? new NetConfig() : Mac ? throw NoVpn() : new LinuxNetConfig();

    public static bool EngageKillSwitch(IEnumerable<IPAddress> keep, bool serverSwitch = false) =>
        Windows ? NetConfig.EngageKillSwitch(keep, serverSwitch) : !Mac && LinuxNetConfig.EngageKillSwitch(keep, serverSwitch);

    public static void ReleaseKillSwitch(bool quiet = false)
    {
        if (Windows) NetConfig.ReleaseKillSwitch(quiet); else if (!Mac) LinuxNetConfig.ReleaseKillSwitch(quiet);
    }

    /// <summary>Removes leak / kill-switch rules left behind when the app (or service) was killed while connected.</summary>
    public static void CleanupStale()
    {
        if (Windows) NetConfig.CleanupStale(); else if (!Mac) LinuxNetConfig.CleanupStale();
    }
}

/// <summary>System proxy for proxy mode: Windows Internet Settings (registry) or the Linux desktop's proxy settings.</summary>
public static class SysProxy
{
    public static void Enable(AppSettings settings, string hostPort)
    {
        if (Net.Windows) SystemProxy.Enable(settings, hostPort);
        else if (Net.Mac) Tunnelix.Desktop.Platform.Mac.MacProxy.Enable(settings, hostPort);
        else LinuxProxy.Enable(settings, hostPort);
    }

    public static void Restore(AppSettings settings)
    {
        if (Net.Windows) SystemProxy.Restore(settings);
        else if (Net.Mac) Tunnelix.Desktop.Platform.Mac.MacProxy.Restore(settings);
        else LinuxProxy.Restore(settings);
    }
}
