using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Tunnelix.Desktop.Engine;

public sealed class SystemProxyBackup
{
    public int Enable { get; set; }
    public string? Server { get; set; }
    public string? Override { get; set; }
    public string? AutoConfigUrl { get; set; }
}

/// <summary>Points the Windows (WinINet / "Internet Options") proxy at the local Tunnelix proxy and restores it afterwards.</summary>
public static class SystemProxy
{
    const string Key = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    [DllImport("wininet.dll", SetLastError = true)] static extern bool InternetSetOption(IntPtr h, int option, IntPtr buf, int len);

    static void Notify()
    {
        try { InternetSetOption(IntPtr.Zero, 39 /*SETTINGS_CHANGED*/, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, 37 /*REFRESH*/, IntPtr.Zero, 0); } catch { }
    }

    public static void Enable(AppSettings settings, string hostPort)
    {
        using var k = Registry.CurrentUser.CreateSubKey(Key, true);
        if (settings.ProxyBackup == null)
        {
            settings.ProxyBackup = new SystemProxyBackup
            {
                Enable = k.GetValue("ProxyEnable") is int e ? e : 0,
                Server = k.GetValue("ProxyServer") as string,
                Override = k.GetValue("ProxyOverride") as string,
                AutoConfigUrl = k.GetValue("AutoConfigURL") as string,
            };
            settings.Save();
        }
        k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        k.SetValue("ProxyServer", hostPort, RegistryValueKind.String);
        k.SetValue("ProxyOverride", "<local>;localhost;127.*;10.*;172.16.*;192.168.*", RegistryValueKind.String);
        if (k.GetValue("AutoConfigURL") != null) k.DeleteValue("AutoConfigURL", false);
        Notify();
        LogHub.Instance.I($"Windows proxy set to {hostPort}");
    }

    /// <summary>Restores what was there before (no-op when nothing was changed).</summary>
    public static void Restore(AppSettings settings)
    {
        var b = settings.ProxyBackup;
        if (b == null) return;
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey(Key, true);
            k.SetValue("ProxyEnable", b.Enable, RegistryValueKind.DWord);
            if (b.Server != null) k.SetValue("ProxyServer", b.Server); else k.DeleteValue("ProxyServer", false);
            if (b.Override != null) k.SetValue("ProxyOverride", b.Override); else k.DeleteValue("ProxyOverride", false);
            if (b.AutoConfigUrl != null) k.SetValue("AutoConfigURL", b.AutoConfigUrl);
            Notify();
            LogHub.Instance.I("Windows proxy settings restored");
        }
        catch (Exception e) { LogHub.Instance.W("Could not restore the Windows proxy: " + e.Message); }
        settings.ProxyBackup = null;
        settings.Save();
    }
}
