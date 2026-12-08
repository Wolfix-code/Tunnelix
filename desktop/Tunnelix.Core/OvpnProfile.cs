using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

/// <summary>One <c>remote</c> line of an OpenVPN profile.</summary>
public sealed record OvpnRemote(string Host, int Port, bool Tcp)
{
    public override string ToString() => $"{Host}:{Port}/{(Tcp ? "TCP" : "UDP")}";
}

/// <summary>
/// The subset of an OpenVPN client profile (.ovpn) that the built-in client understands.
/// Unsupported directives that would change the wire protocol make <see cref="Parse"/> throw with a readable reason.
/// </summary>
public sealed class OvpnProfile
{
    public List<OvpnRemote> Remotes { get; init; } = new();
    public string Cipher { get; init; } = "BF-CBC";
    public List<string> DataCiphers { get; init; } = new();
    public string Auth { get; init; } = "SHA1";
    public string? Ca { get; init; }
    public string? Cert { get; init; }
    public string? Key { get; init; }
    /// <summary>256-byte OpenVPN static key for tls-auth, or null.</summary>
    public byte[]? TlsAuth { get; init; }
    public int? KeyDirection { get; init; }
    /// <summary>256-byte OpenVPN static key for tls-crypt, or null.</summary>
    public byte[]? TlsCrypt { get; init; }
    public bool AuthUserPass { get; init; }
    public string? InlineUser { get; init; }
    public string? InlinePass { get; init; }
    /// <summary>"lzo", "stub", "stub-v2", "lz4", "lz4-v2" or null.</summary>
    public string? Compression { get; init; }
    public int? TunMtu { get; init; }
    public string? TlsVersionMin { get; init; }
    public List<string> Warnings { get; init; } = new();

    public OvpnRemote FirstRemote => Remotes[0];
    public bool HasClientCert => Cert != null && Key != null;

    public string Describe()
    {
        var sb = new StringBuilder(string.Join(", ", Remotes));
        sb.Append(" · ").Append(DataCiphers.FirstOrDefault() ?? Cipher);
        if (TlsCrypt != null) sb.Append(" · tls-crypt"); else if (TlsAuth != null) sb.Append(" · tls-auth");
        if (AuthUserPass) sb.Append(" · user/password");
        return sb.ToString();
    }

    public static readonly string[] SupportedCiphers = { "AES-256-GCM", "AES-128-GCM", "AES-192-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-128-CBC", "AES-192-CBC" };
    public static readonly string[] SupportedAuth = { "SHA1", "SHA256", "SHA384", "SHA512", "MD5" };

    /// <summary>Quick check used by import: does this text look like an OpenVPN profile at all?</summary>
    public static bool LooksLike(string text) => Regex.IsMatch(text, @"(?m)^\s*remote\s+\S+") &&
        (text.Contains("<ca>") || Regex.IsMatch(text, @"(?m)^\s*(client|tls-client|dev\s+tun)"));

    public static OvpnProfile Parse(string text)
    {
        var blocks = new Dictionary<string, string>();
        var lines = new List<string>();
        string? cur = null;
        var sb = new StringBuilder();
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var l = raw.Trim();
            if (cur != null)
            {
                if (l.Equals($"</{cur}>", StringComparison.OrdinalIgnoreCase)) { blocks[cur] = sb.ToString().Trim(); cur = null; sb.Clear(); }
                else sb.Append(raw).Append('\n');
                continue;
            }
            var open = Regex.Match(l, "^<([a-z0-9-]+)>$", RegexOptions.IgnoreCase);
            if (open.Success) { cur = open.Groups[1].Value.ToLowerInvariant(); continue; }
            if (l.Length == 0 || l.StartsWith('#') || l.StartsWith(';')) continue;
            lines.Add(l);
        }
        var warnings = new List<string>();
        int defPort = 1194; bool defTcp = false;
        var rs = new List<(string host, int? port, bool? tcp)>();
        string cipher = "BF-CBC", auth = "SHA1";
        var dataCiphers = new List<string>();
        int? keyDir = null, tunMtu = null;
        bool aup = false;
        string? comp = null, tlsMin = null, caFile = null;
        static bool ProtoTcp(string p) => p.ToLowerInvariant().StartsWith("tcp");
        foreach (var l in lines)
        {
            var a = SplitArgs(l);
            if (a.Count == 0) continue;
            var v = a.Count > 1 ? a[1] : null;
            string? A(int i) => a.Count > i ? a[i] : null;
            switch (a[0].ToLowerInvariant())
            {
                case "remote":
                    if (v != null) rs.Add((v, int.TryParse(A(2), out var rp) ? rp : null, A(3) is { } pr ? ProtoTcp(pr) : null));
                    break;
                case "proto": if (v != null) defTcp = ProtoTcp(v); break;
                case "port": case "rport": if (int.TryParse(v, out var dp)) defPort = dp; break;
                case "cipher": if (v != null) cipher = v.ToUpperInvariant(); break;
                case "data-ciphers": case "ncp-ciphers":
                    if (v != null) dataCiphers = v.Split(':').Select(x => x.Trim().ToUpperInvariant()).Where(x => x.Length > 0).ToList();
                    break;
                case "auth": if (v != null) auth = v.ToUpperInvariant(); break;
                case "key-direction": keyDir = int.TryParse(v, out var kd) ? kd : null; break;
                case "auth-user-pass": aup = true; break;
                case "comp-lzo": comp = "lzo"; break;
                case "compress":
                    comp = v?.ToLowerInvariant() switch { null or "" => "stub", "stub" or "stub-v2" or "lz4" or "lz4-v2" or "lzo" => v!.ToLowerInvariant(), _ => "stub" };
                    break;
                case "tun-mtu": tunMtu = int.TryParse(v, out var tm) ? tm : null; break;
                case "tls-version-min": tlsMin = v; break;
                case "dev": if (v != null && v.ToLowerInvariant().StartsWith("tap")) throw new ArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'"); break;
                case "dev-type": if (v?.ToLowerInvariant() == "tap") throw new ArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'"); break;
                case "secret": throw new ArgumentException("Static-key (non-TLS) OpenVPN profiles are not supported");
                case "tls-auth":
                    if (v != null && v != "[inline]") warnings.Add($"tls-auth refers to an external file ({v}) – paste it inline as <tls-auth>");
                    if (int.TryParse(A(2), out var kd2)) keyDir = kd2;
                    break;
                case "tls-crypt": if (v != null && v != "[inline]") warnings.Add($"tls-crypt refers to an external file ({v}) – paste it inline as <tls-crypt>"); break;
                case "tls-crypt-v2": throw new ArgumentException("tls-crypt-v2 is not supported");
                case "ca": if (v != null && v != "[inline]") caFile = v; break;
                case "fragment": warnings.Add("'fragment' is ignored"); break;
                case "http-proxy": case "socks-proxy": warnings.Add($"'{a[0]}' in the profile is ignored – use the app's upstream proxy setting"); break;
            }
        }
        if (rs.Count == 0) throw new ArgumentException("No 'remote' line in the profile");
        if (blocks.ContainsKey("tls-crypt-v2")) throw new ArgumentException("tls-crypt-v2 is not supported");
        if (caFile != null && !blocks.ContainsKey("ca")) warnings.Add($"CA refers to an external file ({caFile}) – the server certificate cannot be verified");
        var remotes = rs.Select(r => new OvpnRemote(r.host, r.port ?? defPort, r.tcp ?? defTcp)).Distinct().ToList();
        blocks.TryGetValue("key", out var key);
        if (key != null && key.Contains("ENCRYPTED")) throw new ArgumentException("Password-protected private keys are not supported – export the key without a passphrase");
        var ciphers = dataCiphers.Append(cipher).Select(c => c == "CHACHA20POLY1305" ? "CHACHA20-POLY1305" : c).Distinct().ToList();
        if (!ciphers.Any(c => SupportedCiphers.Contains(c)))
            throw new ArgumentException($"Unsupported cipher: {string.Join(", ", ciphers)} (supported: {string.Join(", ", SupportedCiphers)})");
        if (!SupportedAuth.Contains(auth) && auth != "NONE") throw new ArgumentException($"Unsupported auth digest {auth}");
        var inline = blocks.TryGetValue("auth-user-pass", out var aupBlock)
            ? aupBlock.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0).ToList() : null;
        return new OvpnProfile
        {
            Remotes = remotes, Cipher = cipher, DataCiphers = ciphers.Where(c => SupportedCiphers.Contains(c)).ToList(), Auth = auth,
            Ca = blocks.GetValueOrDefault("ca"), Cert = blocks.GetValueOrDefault("cert"), Key = key,
            TlsAuth = blocks.TryGetValue("tls-auth", out var ta) ? StaticKey(ta) : null, KeyDirection = keyDir,
            TlsCrypt = blocks.TryGetValue("tls-crypt", out var tc) ? StaticKey(tc) : null,
            AuthUserPass = aup || inline != null, InlineUser = inline?.ElementAtOrDefault(0), InlinePass = inline?.ElementAtOrDefault(1),
            Compression = comp, TunMtu = tunMtu, TlsVersionMin = tlsMin, Warnings = warnings,
        };
    }

    /// <summary>Parses an "OpenVPN Static key V1" block (hex) into its 256 bytes.</summary>
    public static byte[] StaticKey(string block)
    {
        var hex = string.Concat(block.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("-----") && !x.StartsWith('#')));
        if (hex.Length < 512 || !hex.All(Uri.IsHexDigit)) throw new ArgumentException("Invalid OpenVPN static key");
        return Convert.FromHexString(hex[..512]);
    }

    static List<string> SplitArgs(string l)
    {
        var o = new List<string>(); var sb = new StringBuilder(); char? q = null;
        foreach (var c in l)
        {
            if (q != null) { if (c == q) q = null; else sb.Append(c); }
            else if (c == '"' || c == '\'') q = c;
            else if (char.IsWhiteSpace(c)) { if (sb.Length > 0) { o.Add(sb.ToString()); sb.Clear(); } }
            else sb.Append(c);
        }
        if (sb.Length > 0) o.Add(sb.ToString());
        return o;
    }
}

/// <summary>PEM helpers for OpenVPN profiles (inline &lt;ca&gt;, &lt;cert&gt;, &lt;key&gt;).</summary>
public static class Pem
{
    public static List<X509Certificate2> Certificates(string pem)
    {
        var o = new List<X509Certificate2>();
        foreach (Match m in Regex.Matches(pem, @"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----"))
            try { o.Add(X509Certificate2.CreateFromPem(m.Value)); } catch { }
        return o;
    }

    /// <summary>Client certificate with its private key, usable by SslStream on Windows.</summary>
    public static X509Certificate2 ClientCertificate(string certPem, string keyPem)
    {
        var first = Regex.Match(certPem, @"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----");
        if (!first.Success) throw new ArgumentException("<cert> contains no certificate");
        X509Certificate2 c;
        try { c = X509Certificate2.CreateFromPem(first.Value, keyPem); }
        catch (Exception e) { throw new ArgumentException("Cannot read the private key: " + e.Message, e); }
        // SChannel needs a persisted key: round-trip through PKCS#12
        return new X509Certificate2(c.Export(X509ContentType.Pkcs12), (string?)null, X509KeyStorageFlags.Exportable);
    }
}
