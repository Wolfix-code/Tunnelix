using System.Text.RegularExpressions;

namespace Tunnelix.Core;

public enum SslVersionOption { Auto, Tls10, Tls11, Tls12, Tls13 }
public enum AuthMethod { Auto, MsChapV2, Pap, ChapMd5 }

public static class EnumLabels
{
    public static string Label(this SslVersionOption v) => v switch
    {
        SslVersionOption.Auto => "Auto (system default, TLS 1.2 / 1.3)",
        SslVersionOption.Tls10 => "TLS 1.0", SslVersionOption.Tls11 => "TLS 1.1",
        SslVersionOption.Tls12 => "TLS 1.2", _ => "TLS 1.3",
    };
    public static string Label(this AuthMethod a) => a switch
    {
        AuthMethod.Auto => "Auto (MS-CHAPv2 / PAP / CHAP)", AuthMethod.MsChapV2 => "MS-CHAPv2",
        AuthMethod.Pap => "PAP", _ => "CHAP-MD5",
    };
}

public sealed class VpnConfig
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
    public string Username { get; set; } = "vpn";
    public string Password { get; set; } = "vpn";
    public bool SniEnabled { get; set; }
    public List<string> SniList { get; set; } = new();
    public bool VerifyCert { get; set; }
    /// <summary>Server IP from the VPN Gate list – used when DNS for <see cref="Host"/> fails or is poisoned (filtered networks).</summary>
    public string FallbackIp { get; set; } = "";
    public SslVersionOption SslVersion { get; set; } = SslVersionOption.Auto;
    public AuthMethod AuthMethod { get; set; } = AuthMethod.Auto;
    public bool ProxyEnabled { get; set; }
    public string ProxyHost { get; set; } = "";
    public int ProxyPort { get; set; } = 8080;
    public string ProxyUser { get; set; } = "";
    public string ProxyPass { get; set; } = "";
    public int Mru { get; set; } = 1500;
    public int Mtu { get; set; } = 1400;
    public bool Ipv4 { get; set; } = true;
    public bool Ipv6 { get; set; }
    public bool CustomDnsEnabled { get; set; }
    public List<string> DnsServers { get; set; } = new();
    public int ConnectTimeoutMs { get; set; } = 15000;
    /// <summary>L2TP/IPsec pre-shared key (VPN Gate: "vpn").</summary>
    public string L2tpPsk { get; set; } = "vpn";

    public IEnumerable<string?> SniCandidates() =>
        SniEnabled && SniList.Count > 0 ? SniList.Select(s => (string?)s) : new string?[] { null };
}

public interface IVpnLogger { void Log(char level, string msg); }

public static class LoggerExt
{
    public static void I(this IVpnLogger l, string m) => l.Log('I', m);
    public static void W(this IVpnLogger l, string m) => l.Log('W', m);
    public static void E(this IVpnLogger l, string m) => l.Log('E', m);
    public static void D(this IVpnLogger l, string m) => l.Log('D', m);
}

public static class AddressParser
{
    public static (string host, int port)? Parse(string input, int defaultPort = 443)
    {
        string raw = input.Trim();
        string s = raw.Trim('*', '[', ']', '(', ')', '<', '>', '"', '\'', ' ');
        var md = Regex.Match(raw.Trim('*'), @"^\[?([^\]]+)\]\(.*\)$");
        if (md.Success) s = md.Groups[1].Value.Trim('*', ' ');
        s = Regex.Replace(s, @"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "");
        int cut = s.IndexOfAny(new[] { '/', '?', '#' });
        if (cut >= 0) s = s[..cut];
        if (s.Contains('@')) s = s[(s.LastIndexOf('@') + 1)..];
        if (s.Length == 0) return null;
        if (s.StartsWith("["))
        {
            int end = s.IndexOf(']'); if (end < 0) return null;
            var h = s[1..end]; var rest = s[(end + 1)..].TrimStart(':');
            int p = rest.Length == 0 ? defaultPort : int.TryParse(rest, out var pp) ? pp : -1;
            return p is >= 1 and <= 65535 ? (h, p) : null;
        }
        int colons = s.Count(c => c == ':');
        if (colons == 1)
        {
            var h = s[..s.IndexOf(':')];
            if (!int.TryParse(s[(s.IndexOf(':') + 1)..], out var p) || h.Length == 0 || p < 1 || p > 65535) return null;
            return (h, p);
        }
        return (s, defaultPort);
    }

    public static bool IsIpLiteral(string s) =>
        Regex.IsMatch(s, @"^\d{1,3}(\.\d{1,3}){3}$") || (s.Contains(':') && Regex.IsMatch(s, @"^[0-9a-fA-F:.]+$"));
}
