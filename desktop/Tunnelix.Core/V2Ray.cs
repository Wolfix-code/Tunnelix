using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

/// <summary>
/// One V2Ray-family server (VLESS / VMess / Trojan / Shadowsocks / Hysteria2) parsed from a share link.
/// The same model and link rules exist in Kotlin (android/core V2Ray.kt) – keep them in sync.
/// </summary>
public sealed class V2Server
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    /// <summary>vless | vmess | trojan | ss | hysteria2</summary>
    public string Protocol { get; set; } = "vless";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
    /// <summary>Hysteria2 port hopping range ("20000-30000,443"), empty = single port.</summary>
    public string Ports { get; set; } = "";
    /// <summary>UUID (vless/vmess) or password (trojan/ss/hy2).</summary>
    public string User { get; set; } = "";
    /// <summary>Shadowsocks cipher or VMess security ("auto").</summary>
    public string Method { get; set; } = "";
    public int AlterId { get; set; }
    public string Flow { get; set; } = "";
    public string Encryption { get; set; } = "none";
    /// <summary>tcp | ws | grpc | httpupgrade | xhttp | kcp | hysteria</summary>
    public string Network { get; set; } = "tcp";
    public string HeaderType { get; set; } = "";
    public string Path { get; set; } = "";
    public string HostHeader { get; set; } = "";
    public string ServiceName { get; set; } = "";
    public string Mode { get; set; } = "";
    public string Extra { get; set; } = "";
    public string Seed { get; set; } = "";
    /// <summary>none | tls | reality</summary>
    public string Security { get; set; } = "none";
    public string Sni { get; set; } = "";
    public string Alpn { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public bool Insecure { get; set; }
    public string PublicKey { get; set; } = "";
    public string ShortId { get; set; } = "";
    public string SpiderX { get; set; } = "";
    public string Mldsa65Verify { get; set; } = "";
    public string Ech { get; set; } = "";
    public string Obfs { get; set; } = "";
    public string ObfsPassword { get; set; } = "";
    /// <summary>Certificate pin (hex SHA-256, comma separated). Set from the link or learned on first use for "insecure" servers.</summary>
    public string PinSha256 { get; set; } = "";
    public string Link { get; set; } = "";

    // ---- metadata / test results
    public string CountryCode { get; set; } = "";
    public string Country { get; set; } = "";
    public string SubId { get; set; } = "";
    public int PingMs { get; set; } = -1;     // -1 untested, -2 failed
    public int DelayMs { get; set; } = -1;    // -1 untested, -2 failed
    public DateTime? TestedAt { get; set; }
    /// <summary>v2.2: measured download speed (kbit/s); -1 untested, -2 failed.</summary>
    public int DlKbps { get; set; } = -1;

    public string Key => $"{Protocol}|{Host.ToLowerInvariant()}|{Port}|{User}|{Network}|{Path}|{ServiceName}|{Sni.ToLowerInvariant()}|{Security}";
    public string Address => Host.Contains(':') ? $"[{Host}]:{Port}" : $"{Host}:{Port}";
    public string ProtocolLabel => Protocol switch { "vless" => "VLESS", "vmess" => "VMess", "trojan" => "Trojan", "ss" => "Shadowsocks", "hysteria2" => "Hysteria2", _ => Protocol };
    public string TransportLabel
    {
        get
        {
            var n = Network switch { "tcp" => HeaderType == "http" ? "TCP-HTTP" : "TCP", "ws" => "WS", "grpc" => "gRPC", "httpupgrade" => "HTTPUpgrade", "xhttp" => "XHTTP", "kcp" => "mKCP", "hysteria" => "QUIC", _ => Network.ToUpperInvariant() };
            var s = Security switch { "reality" => "REALITY", "tls" => "TLS", _ => "" };
            return s.Length > 0 ? n + " · " + s : n;
        }
    }
    public V2Server Clone() => (V2Server)MemberwiseClone();
}

/// <summary>Anti-filtering and runtime options that shape the generated Xray config.</summary>
public sealed class XrayOptions
{
    public bool Tun { get; set; }
    public string TunName { get; set; } = "Tunnelix V2";   // v1.5: never the same adapter name as the Wintun adapter of SSTP / L2TP / OpenVPN
    public int Mtu { get; set; } = 1500;
    /// <summary>Android passes the TUN fd itself (no routes from Xray).</summary>
    public bool AndroidTun { get; set; }
    public bool WfpBlockLeak { get; set; } = true;
    /// <summary>v2.0 Linux: let Xray point systemd-resolved at the TUN (autoSystemDnsToGateway) – only when resolved is running.</summary>
    public bool LinuxDnsToGateway { get; set; }
    public int ProxyPort { get; set; } = 10808;
    public bool ProxyLan { get; set; }
    public string ProxyUser { get; set; } = "";
    public string ProxyPass { get; set; } = "";
    public List<string> BypassDomains { get; set; } = new();
    public List<string> BypassCidrs { get; set; } = new();
    public bool Fragment { get; set; }
    public string FragmentLengths { get; set; } = "100-200";
    public string FragmentDelays { get; set; } = "10-20";
    public bool Mux { get; set; }
    public int MuxConcurrency { get; set; } = 8;
    /// <summary>uTLS fingerprint used when the link has none ("" = keep link / chrome).</summary>
    public string Fingerprint { get; set; } = "chrome";
    public bool ForceFingerprint { get; set; }
    /// <summary>DNS servers: IPs and/or DoH URLs (https://…).</summary>
    public List<string> Dns { get; set; } = new();
    public bool AccessLog { get; set; } = true;
    public string AccessLogPath { get; set; } = "";
    public int MetricsPort { get; set; }
    public bool IPv6 { get; set; }
    public string LogLevel { get; set; } = "warning";
    /// <summary>v1.5: custom SNI from the app settings – used only for plain TLS (never REALITY), "" = off.</summary>
    public string Sni { get; set; } = "";
    /// <summary>v1.5: TLS version from the app settings ("1.2", "1.3" or "" = automatic).</summary>
    public string TlsVersion { get; set; } = "";
    /// <summary>v1.5: upstream HTTP proxy that TCP transports dial through ("" = none).</summary>
    public string UpstreamHost { get; set; } = "";
    public int UpstreamPort { get; set; }
    public string UpstreamUser { get; set; } = "";
    public string UpstreamPass { get; set; } = "";
}

public static class V2Link
{
    public static readonly string[] Schemes = { "vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://" };
    public static readonly string[] Unsupported = { "tuic://", "hysteria://", "ssr://", "socks://", "http://", "https://" };

    public static bool LooksLikeLink(string s)
    {
        s = s.Trim();
        foreach (var p in Schemes) if (s.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>Parses every supported link in a blob of text (subscription body, clipboard…). Base64 bodies are decoded.</summary>
    public static (List<V2Server> ok, int unsupported, int bad) ParseMany(string text)
    {
        var body = text.Trim();
        if (body.Length > 0 && !body.Contains("://") && TryB64(body) is { } dec && dec.Contains("://")) body = dec;
        var ok = new List<V2Server>(); int uns = 0, bad = 0;
        foreach (var raw in body.Split('\n'))
        {
            var line = raw.Trim().Trim('\r', '\uFEFF');
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("//")) continue;
            if (!line.Contains("://")) continue;
            if (line.StartsWith("wireguard://", StringComparison.OrdinalIgnoreCase) || line.StartsWith("wg://", StringComparison.OrdinalIgnoreCase)) continue;   // v2.3: WireGuard list
            if (Unsupported.Any(u => line.StartsWith(u, StringComparison.OrdinalIgnoreCase))) { uns++; continue; }
            if (!LooksLikeLink(line)) { bad++; continue; }
            try { var s = Parse(line); if (s != null) ok.Add(s); else bad++; }
            catch (NotSupportedException) { uns++; }
            catch { bad++; }
        }
        return (ok, uns, bad);
    }

    public static V2Server? Parse(string link)
    {
        link = link.Trim();
        var lower = link.ToLowerInvariant();
        V2Server? s = null;
        if (lower.StartsWith("vmess://")) s = ParseVmess(link);
        else if (lower.StartsWith("vless://")) s = ParseStd(link, "vless");
        else if (lower.StartsWith("trojan://")) s = ParseStd(link, "trojan");
        else if (lower.StartsWith("hysteria2://") || lower.StartsWith("hy2://")) s = ParseStd(link, "hysteria2");
        else if (lower.StartsWith("ss://")) s = ParseSs(link);
        if (s == null || s.Host.Length == 0 || s.Port <= 0 || s.Port > 65535) return null;
        if (s.Protocol != "ss" && s.User.Length == 0) return null;
        if (s.Protocol is "vless" or "vmess" && !Guid.TryParse(s.User, out _) && Encoding.UTF8.GetByteCount(s.User) > 30) return null;
        if (s.Network is "none" or "") s.Network = "tcp";
        if (s.Network is "h2" or "http" or "quic") throw new NotSupportedException("transport removed from Xray");
        if (s.Network is not ("tcp" or "ws" or "grpc" or "httpupgrade" or "xhttp" or "kcp" or "hysteria")) throw new NotSupportedException("unknown transport " + s.Network);
        if (s.Security == "reality" && s.Network is not ("tcp" or "xhttp" or "grpc")) throw new NotSupportedException("REALITY over " + s.Network);
        if (s.Security == "reality" && !Regex.IsMatch(s.ShortId, "^([0-9a-fA-F]{2}){0,8}$")) return null;
        if (s.Protocol == "vless" && !ValidVlessEncryption(s.Encryption)) throw new NotSupportedException("unsupported VLESS encryption");
        if (s.PinSha256.Length > 0 && !Regex.IsMatch(s.PinSha256, "^[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*$")) s.PinSha256 = "";
        // Xray refuses plain-text VLESS / Trojan to public IP literals
        if (s.Security == "none" && (s.Protocol == "trojan" || s.Protocol == "vless" && s.Encryption == "none") && !IsPrivateIp(s.Host))
            throw new NotSupportedException("unencrypted VLESS/Trojan (refused by Xray)");
        s.Link = link;
        if (s.Name.Length == 0) s.Name = $"{s.ProtocolLabel} {s.Address}";
        s.CountryCode = FlagCode(s.Name) ?? "";
        // Windows/Android draw flag emoji as two letters – the app draws its own flag, so drop them from the name
        var clean = StripFlags(s.Name);
        if (clean.Length > 0) s.Name = clean;
        return s;
    }

    /// <summary>"none" or mlkem768x25519plus.(native|xorpub|random).(0rtt|1rtt)[.padding…].key[.key…] –
    /// keys are base64url X25519 (32 B → 43 chars) or ML-KEM-768 client keys (1184 B → 1579 chars). Xray rejects anything else.</summary>
    public static bool ValidVlessEncryption(string e)
    {
        if (e is "none" or "") return true;
        var p = e.Split('.');
        if (p.Length < 4 || p[0] != "mlkem768x25519plus" || p[1] is not ("native" or "xorpub" or "random") || p[2] is not ("0rtt" or "1rtt")) return false;
        static bool Key(string k) => (k.Length == 43 || k.Length == 1579) && Regex.IsMatch(k, "^[A-Za-z0-9_-]+$");
        if (!Key(p[^1])) return false;
        for (int i = 3; i < p.Length - 1; i++)
            if (!Key(p[i]) && !Regex.IsMatch(p[i], "^[0-9-]+$")) return false;
        return true;
    }

    static bool IsPrivateIp(string h)
    {
        if (!System.Net.IPAddress.TryParse(h, out var a)) return false;
        var b = a.GetAddressBytes();
        if (b.Length == 4) return (b[0] == 10 || b[0] == 127 || b[0] == 172 && b[1] >= 16 && b[1] < 32 || b[0] == 192 && b[1] == 168 || b[0] == 100 && b[1] >= 64 && b[1] < 128 || b[0] == 169 && b[1] == 254);
        return (a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || System.Net.IPAddress.IsLoopback(a) || (b[0] & 0xfe) == 0xfc);
    }

    // ---------------------------------------------------------------- helpers
    public static string? TryB64(string s)
    {
        try
        {
            var t = s.Trim().Replace('-', '+').Replace('_', '/').Replace("\r", "").Replace("\n", "").Replace(" ", "");
            t = t.TrimEnd('=');
            switch (t.Length % 4) { case 2: t += "=="; break; case 3: t += "="; break; case 1: return null; }
            return Encoding.UTF8.GetString(Convert.FromBase64String(t));
        }
        catch { return null; }
    }

    static string Dec(string s) { try { return Uri.UnescapeDataString(s.Replace("+", "%2B")); } catch { return s; } }
    static string DecQ(string s) { try { return Uri.UnescapeDataString(s); } catch { return s; } }

    static Dictionary<string, string> Query(string q)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int i = part.IndexOf('=');
            var k = i < 0 ? part : part[..i];
            var v = i < 0 ? "" : DecQ(part[(i + 1)..]);
            d[DecQ(k)] = v;
        }
        return d;
    }

    static (string host, int port, string ports)? HostPort(string hp)
    {
        hp = hp.Trim().TrimEnd('/');
        string host, portStr;
        if (hp.StartsWith('['))
        {
            int e = hp.IndexOf(']'); if (e < 0) return null;
            host = hp[1..e]; portStr = e + 1 < hp.Length && hp[e + 1] == ':' ? hp[(e + 2)..] : "";
        }
        else
        {
            int c = hp.LastIndexOf(':');
            if (c < 0) return null;
            host = hp[..c]; portStr = hp[(c + 1)..];
            if (host.Contains(':')) return null;
        }
        string ports = "";
        if (portStr.Contains(',') || portStr.Contains('-')) { ports = portStr; portStr = Regex.Match(portStr, @"\d+").Value; }
        if (!int.TryParse(portStr, out int port)) return null;
        return (host.Trim(), port, ports);
    }

    /// <summary>Removes flag emoji and other emoji/symbols from a remark (the app draws its own flag).</summary>
    public static string StripFlags(string name)
    {
        var sb = new StringBuilder(name.Length);
        for (int i = 0; i < name.Length; i++)
        {
            if (char.IsHighSurrogate(name[i]) && i + 1 < name.Length)
            {
                int cp = char.ConvertToUtf32(name[i], name[i + 1]);
                // flags + every other emoji (WinForms/GDI draws them as empty boxes)
                if (cp is >= 0x1F000 and <= 0x1FAFF) { i++; continue; }
            }
            char c = name[i];
            if (c is '\uFE0F' or '\uFE0E' or '\u200D' or '\u20E3' || c is >= '\u2600' and <= '\u27BF' || c is >= '\u2B00' and <= '\u2BFF') continue;
            sb.Append(c);
        }
        return Regex.Replace(sb.ToString(), @"\s{2,}", " ").Trim(' ', '|', '-', '_', '\u00B7');
    }

    public static string? FlagCode(string name)
    {
        for (int i = 0; i + 3 < name.Length; i++)
        {
            if (char.IsHighSurrogate(name[i]) && char.IsHighSurrogate(name[i + 2]))
            {
                int a = char.ConvertToUtf32(name[i], name[i + 1]), b = char.ConvertToUtf32(name[i + 2], name[i + 3]);
                if (a is >= 0x1F1E6 and <= 0x1F1FF && b is >= 0x1F1E6 and <= 0x1F1FF)
                    return new string(new[] { (char)('a' + a - 0x1F1E6), (char)('a' + b - 0x1F1E6) });
            }
        }
        return null;
    }

    static V2Server? ParseStd(string link, string proto)
    {
        var rest = link[(link.IndexOf("://") + 3)..];
        string name = "";
        int h = rest.IndexOf('#');
        if (h >= 0) { name = DecQ(rest[(h + 1)..]); rest = rest[..h]; }
        string q = "";
        int qi = rest.IndexOf('?');
        if (qi >= 0) { q = rest[(qi + 1)..]; rest = rest[..qi]; }
        int at = rest.LastIndexOf('@');
        if (at < 0) return null;
        var user = Dec(rest[..at]);
        var hpPart = rest[(at + 1)..];
        int slash = hpPart.IndexOf('/'); if (slash >= 0) hpPart = hpPart[..slash];
        var hp = HostPort(hpPart);
        if (hp == null) return null;
        var p = Query(q);
        string G(string k, string def = "") => p.TryGetValue(k, out var v) ? v : def;
        var s = new V2Server { Protocol = proto, Name = name.Trim(), Host = hp.Value.host, Port = hp.Value.port, Ports = hp.Value.ports, User = user };
        if (proto == "hysteria2")
        {
            s.Network = "hysteria"; s.Security = "tls";
            s.Sni = G("sni", G("peer"));
            s.Insecure = G("insecure") is "1" or "true";
            s.Obfs = G("obfs"); s.ObfsPassword = G("obfs-password", G("obfsParam"));
            s.PinSha256 = G("pinSHA256", G("pcs")).Replace(":", "");
            var mp = G("mport"); if (mp.Length > 0) s.Ports = mp;
            s.Alpn = G("alpn");
            return s;
        }
        s.Network = G("type", "tcp").ToLowerInvariant();
        if (s.Network is "raw") s.Network = "tcp";
        if (s.Network is "splithttp") s.Network = "xhttp";
        if (s.Network is "websocket") s.Network = "ws";
        s.Security = G("security", proto == "trojan" ? "tls" : "none").ToLowerInvariant();
        if (s.Security is "xtls") s.Security = "tls";
        if (s.Security is not ("tls" or "reality")) s.Security = "none";
        s.Encryption = G("encryption", "none");
        if (s.Encryption.Length == 0) s.Encryption = "none";
        s.Flow = G("flow");
        s.HeaderType = G("headerType");
        s.HostHeader = G("host");
        s.Path = G("path");
        s.ServiceName = G("serviceName");
        if (s.Network == "grpc" && s.ServiceName.Length == 0) s.ServiceName = s.Path;
        if (s.Network == "kcp") s.Seed = G("seed", s.Path);
        s.Mode = G("mode");
        s.Extra = G("extra");
        s.Sni = G("sni", G("peer"));
        s.Alpn = G("alpn");
        s.Fingerprint = G("fp");
        s.Insecure = G("allowInsecure", G("insecure")) is "1" or "true";
        s.PublicKey = G("pbk"); s.ShortId = G("sid"); s.SpiderX = G("spx"); s.Mldsa65Verify = G("pqv");
        s.Ech = G("ech");
        s.PinSha256 = G("pcs").Replace(":", "");
        if (s.Security == "reality" && s.PublicKey.Length == 0) return null;
        return s;
    }

    static V2Server? ParseVmess(string link)
    {
        var body = link[8..];
        int h = body.IndexOf('#'); string tail = "";
        if (h >= 0) { tail = DecQ(body[(h + 1)..]); body = body[..h]; }
        var json = TryB64(body);
        if (json == null || !json.TrimStart().StartsWith('{'))
            return ParseStd("vmess://" + body + (tail.Length > 0 ? "#" + tail : ""), "vmess");   // vmess in VLESS-style form
        var o = JsonNode.Parse(json)!.AsObject();
        string G(string k) => o[k] is JsonNode n ? (n.GetValueKind() == JsonValueKind.String ? n.GetValue<string>() : n.ToJsonString()).Trim() : "";
        int.TryParse(G("port"), out int port);
        int.TryParse(G("aid"), out int aid);
        var s = new V2Server
        {
            Protocol = "vmess", Name = (G("ps").Length > 0 ? G("ps") : tail).Trim(), Host = G("add"), Port = port, User = G("id"), AlterId = aid,
            Method = G("scy").Length > 0 ? G("scy") : "auto",
            Network = (G("net").Length > 0 ? G("net") : "tcp").ToLowerInvariant(), HeaderType = G("type"), HostHeader = G("host"), Path = G("path"),
            Security = G("tls") is "tls" or "reality" ? G("tls") : "none", Sni = G("sni"), Alpn = G("alpn"), Fingerprint = G("fp"),
            Insecure = G("allowInsecure") is "1" or "true", PublicKey = G("pbk"), ShortId = G("sid"), SpiderX = G("spx"), Mode = G("mode"),
        };
        if (s.HeaderType == "none") s.HeaderType = "";
        if (s.Network is "raw") s.Network = "tcp";
        if (s.Network is "splithttp") s.Network = "xhttp";
        if (s.Network == "grpc") { s.ServiceName = s.Path; if (s.Mode.Length == 0 && s.HeaderType == "multi") s.Mode = "multi"; }
        if (s.Network == "kcp") s.Seed = s.Path;
        return s;
    }

    static V2Server? ParseSs(string link)
    {
        var rest = link[5..];
        string name = "";
        int h = rest.IndexOf('#');
        if (h >= 0) { name = DecQ(rest[(h + 1)..]); rest = rest[..h]; }
        string q = "";
        int qi = rest.IndexOf('?');
        if (qi >= 0) { q = rest[(qi + 1)..]; rest = rest[..qi]; }
        rest = rest.TrimEnd('/');
        string method, pass, hostPort;
        int at = rest.LastIndexOf('@');
        if (at < 0)
        {
            var dec = TryB64(rest); if (dec == null) return null;
            at = dec.LastIndexOf('@'); if (at < 0) return null;
            var mp = dec[..at]; hostPort = dec[(at + 1)..];
            int c = mp.IndexOf(':'); if (c < 0) return null;
            method = mp[..c]; pass = mp[(c + 1)..];
        }
        else
        {
            var ui = rest[..at]; hostPort = rest[(at + 1)..];
            var u = DecQ(ui);
            if (!u.Contains(':')) { var d = TryB64(u); if (d == null) return null; u = d; }
            int c = u.IndexOf(':'); if (c < 0) return null;
            method = u[..c]; pass = u[(c + 1)..];
        }
        var p = Query(q);
        if (p.TryGetValue("plugin", out var plugin) && plugin.Length > 0 && !plugin.StartsWith("none")) return null;   // obfs plugins not supported by Xray
        var hp = HostPort(hostPort);
        if (hp == null) return null;
        method = method.Trim().ToLowerInvariant();
        if (method == "chacha20-poly1305") method = "chacha20-ietf-poly1305";
        if (!SsMethods.Contains(method)) return null;
        return new V2Server { Protocol = "ss", Name = name.Trim(), Host = hp.Value.host, Port = hp.Value.port, Method = method, User = pass, Network = "tcp", Security = "none" };
    }

    static readonly HashSet<string> SsMethods = new()
    {
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "xchacha20-poly1305", "none", "plain",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    };

    /// <summary>Removes duplicates (same endpoint + credentials + transport), keeping the first.</summary>
    public static List<V2Server> Dedup(IEnumerable<V2Server> list, IEnumerable<V2Server>? existing = null)
    {
        var seen = new HashSet<string>(existing?.Select(e => e.Key) ?? Enumerable.Empty<string>());
        var o = new List<V2Server>();
        foreach (var s in list) if (seen.Add(s.Key)) o.Add(s);
        return o;
    }

    // ---------------------------------------------------------------- share link (rebuilt from the model)
    public static string ToLink(V2Server s)
    {
        string E(string v) => Uri.EscapeDataString(v);
        string hp = s.Host.Contains(':') ? $"[{s.Host}]:{s.Port}" : $"{s.Host}:{s.Port}";
        string name = E(s.Name);
        if (s.Protocol == "vmess")
        {
            var o = new JsonObject
            {
                ["v"] = "2", ["ps"] = s.Name, ["add"] = s.Host, ["port"] = s.Port.ToString(), ["id"] = s.User, ["aid"] = s.AlterId.ToString(), ["scy"] = s.Method,
                ["net"] = s.Network, ["type"] = s.Network == "grpc" ? s.Mode : s.HeaderType.Length > 0 ? s.HeaderType : "none", ["host"] = s.HostHeader,
                ["path"] = s.Network == "grpc" ? s.ServiceName : s.Network == "kcp" ? s.Seed : s.Path, ["tls"] = s.Security == "none" ? "" : s.Security, ["sni"] = s.Sni, ["alpn"] = s.Alpn, ["fp"] = s.Fingerprint,
            };
            return "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(o.ToJsonString()));
        }
        if (s.Protocol == "ss")
            return $"ss://{Convert.ToBase64String(Encoding.UTF8.GetBytes(s.Method + ":" + s.User)).TrimEnd('=').Replace('+', '-').Replace('/', '_')}@{hp}#{name}";
        var q = new List<string>();
        void A(string k, string v) { if (!string.IsNullOrEmpty(v)) q.Add(k + "=" + E(v)); }
        if (s.Protocol == "hysteria2")
        {
            A("sni", s.Sni); if (s.Insecure) q.Add("insecure=1"); A("obfs", s.Obfs); A("obfs-password", s.ObfsPassword); A("pinSHA256", s.PinSha256); A("mport", s.Ports); A("alpn", s.Alpn);
            return $"hysteria2://{E(s.User)}@{hp}/?{string.Join("&", q)}#{name}";
        }
        if (s.Protocol == "vless") A("encryption", s.Encryption);
        A("type", s.Network); A("security", s.Security); A("flow", s.Flow); A("headerType", s.HeaderType); A("host", s.HostHeader);
        A("path", s.Network == "kcp" ? "" : s.Path); A("serviceName", s.ServiceName); A("mode", s.Mode); A("extra", s.Extra); A("seed", s.Seed);
        A("sni", s.Sni); A("alpn", s.Alpn); A("fp", s.Fingerprint); A("pbk", s.PublicKey); A("sid", s.ShortId); A("spx", s.SpiderX); A("pqv", s.Mldsa65Verify); A("ech", s.Ech);
        if (s.Insecure) q.Add("allowInsecure=1");
        return $"{s.Protocol}://{E(s.User)}@{hp}?{string.Join("&", q)}#{name}";
    }
}

/// <summary>Builds Xray-core JSON configs (outbound per server, full client config, multi-server test config).</summary>
public static class XrayConfig
{
    static JsonArray Arr(IEnumerable<string> xs) { var a = new JsonArray(); foreach (var x in xs) a.Add(x); return a; }
    static List<string> Csv(string s) => s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    public static JsonObject Outbound(V2Server s, XrayOptions o, string tag)
    {
        var ob = new JsonObject { ["tag"] = tag };
        switch (s.Protocol)
        {
            case "vless":
            {
                var u = new JsonObject { ["id"] = s.User, ["encryption"] = string.IsNullOrEmpty(s.Encryption) ? "none" : s.Encryption, ["level"] = 0 };
                if (s.Flow.Length > 0) u["flow"] = s.Flow;
                ob["protocol"] = "vless";
                ob["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject { ["address"] = s.Host, ["port"] = s.Port, ["users"] = new JsonArray(u) }) };
                break;
            }
            case "vmess":
                ob["protocol"] = "vmess";
                ob["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject { ["address"] = s.Host, ["port"] = s.Port,
                    ["users"] = new JsonArray(new JsonObject { ["id"] = s.User, ["alterId"] = s.AlterId, ["security"] = s.Method.Length > 0 ? s.Method : "auto", ["level"] = 0 }) }) };
                break;
            case "trojan":
                ob["protocol"] = "trojan";
                ob["settings"] = new JsonObject { ["servers"] = new JsonArray(new JsonObject { ["address"] = s.Host, ["port"] = s.Port, ["password"] = s.User, ["level"] = 0 }) };
                break;
            case "ss":
                ob["protocol"] = "shadowsocks";
                ob["settings"] = new JsonObject { ["servers"] = new JsonArray(new JsonObject { ["address"] = s.Host, ["port"] = s.Port, ["method"] = s.Method == "plain" ? "none" : s.Method, ["password"] = s.User, ["level"] = 0 }) };
                break;
            case "hysteria2":
                ob["protocol"] = "hysteria";
                ob["settings"] = new JsonObject { ["version"] = 2, ["address"] = s.Host, ["port"] = s.Port };
                break;
            default: throw new NotSupportedException("Unsupported protocol " + s.Protocol);
        }

        var ss = new JsonObject();
        var net = s.Protocol == "hysteria2" ? "hysteria" : s.Network;
        ss["network"] = net;
        switch (net)
        {
            case "tcp":
                if (s.HeaderType == "http")
                {
                    var req = new JsonObject { ["path"] = Arr(Csv(s.Path.Length > 0 ? s.Path : "/")) };
                    if (s.HostHeader.Length > 0) req["headers"] = new JsonObject { ["Host"] = Arr(Csv(s.HostHeader)) };
                    ss["tcpSettings"] = new JsonObject { ["header"] = new JsonObject { ["type"] = "http", ["request"] = req } };
                }
                break;
            case "ws":
            {
                var w = new JsonObject { ["path"] = s.Path.Length > 0 ? s.Path : "/" };
                if (s.HostHeader.Length > 0) w["host"] = s.HostHeader;
                ss["wsSettings"] = w;
                break;
            }
            case "httpupgrade":
            {
                var w = new JsonObject { ["path"] = s.Path.Length > 0 ? s.Path : "/" };
                if (s.HostHeader.Length > 0) w["host"] = s.HostHeader;
                ss["httpupgradeSettings"] = w;
                break;
            }
            case "grpc":
                ss["grpcSettings"] = new JsonObject { ["serviceName"] = s.ServiceName, ["multiMode"] = s.Mode == "multi" };
                break;
            case "xhttp":
            {
                var x = new JsonObject { ["path"] = s.Path.Length > 0 ? s.Path : "/", ["mode"] = s.Mode.Length > 0 ? s.Mode : "auto" };
                if (s.HostHeader.Length > 0) x["host"] = s.HostHeader;
                if (s.Extra.Length > 0) { try { if (JsonNode.Parse(s.Extra) is JsonObject ex) x["extra"] = IntegralNumbers(ex); } catch { } }
                ss["xhttpSettings"] = x;
                break;
            }
            case "kcp":
            {
                var k = new JsonObject { ["header"] = new JsonObject { ["type"] = s.HeaderType.Length > 0 ? s.HeaderType : "none" } };
                if (s.Seed.Length > 0) k["seed"] = s.Seed;
                ss["kcpSettings"] = k;
                break;
            }
            case "hysteria":
                ss["hysteriaSettings"] = new JsonObject { ["version"] = 2, ["auth"] = s.User };
                break;
        }

        string fp = o.ForceFingerprint || s.Fingerprint.Length == 0 ? o.Fingerprint : s.Fingerprint;
        if (s.Security == "tls")
        {
            var t = new JsonObject();
            var sni = o.Sni.Trim().Length > 0 ? o.Sni.Trim()
                : s.Sni.Length > 0 ? s.Sni : s.HostHeader.Length > 0 && net is "ws" or "httpupgrade" or "xhttp" ? s.HostHeader.Split(',')[0].Trim() : s.Host;
            t["serverName"] = sni;
            if (o.TlsVersion.Length > 0 && net != "hysteria") { t["minVersion"] = o.TlsVersion; t["maxVersion"] = o.TlsVersion; }
            if (s.Alpn.Length > 0) t["alpn"] = Arr(Csv(s.Alpn));
            else if (net == "hysteria") t["alpn"] = Arr(new[] { "h3" });
            if (net != "hysteria" && fp.Length > 0) t["fingerprint"] = fp;
            if (s.PinSha256.Length > 0) t["pinnedPeerCertSha256"] = s.PinSha256;
            if (s.Ech.Length > 0) t["echConfigList"] = s.Ech;
            ss["security"] = "tls";
            ss["tlsSettings"] = t;
        }
        else if (s.Security == "reality")
        {
            var r = new JsonObject { ["serverName"] = s.Sni, ["fingerprint"] = fp.Length > 0 ? fp : "chrome", ["publicKey"] = s.PublicKey, ["shortId"] = s.ShortId, ["spiderX"] = s.SpiderX };
            if (s.Mldsa65Verify.Length > 0) r["mldsa65Verify"] = s.Mldsa65Verify;
            ss["security"] = "reality";
            ss["realitySettings"] = r;
        }

        var fm = new JsonObject();
        if (net == "hysteria" && s.Obfs == "salamander" && s.ObfsPassword.Length > 0)
            fm["udp"] = new JsonArray(new JsonObject { ["type"] = "salamander", ["settings"] = new JsonObject { ["password"] = s.ObfsPassword } });
        if (o.Fragment && net is "tcp" or "ws" or "httpupgrade" or "grpc" or "xhttp" && s.Security is "tls" or "reality")
            fm["tcp"] = new JsonArray(new JsonObject { ["type"] = "fragment", ["settings"] = new JsonObject
            { ["packets"] = "tlshello", ["lengths"] = Arr(new[] { o.FragmentLengths }), ["delays"] = Arr(new[] { o.FragmentDelays }) } });
        if (net == "hysteria" && s.Ports.Length > 0)
        {
            // port hopping
            var udp = fm["udp"] as JsonArray ?? new JsonArray();
            udp.Add(new JsonObject { ["type"] = "udphop", ["settings"] = new JsonObject { ["mode"] = "intervallocal", ["interval"] = "5-10", ["remotePorts"] = s.Ports.Replace(" ", "").Replace(":", "-") } });
            fm["udp"] = udp;
        }
        if (fm.Count > 0) ss["finalmask"] = fm;
        if (o.UpstreamHost.Length > 0 && o.UpstreamPort > 0 && net is not ("hysteria" or "kcp"))
            ss["sockopt"] = new JsonObject { ["dialerProxy"] = UpstreamTag };
        ob["streamSettings"] = ss;

        bool muxOk = o.Mux && s.Flow.Length == 0 && net is not ("hysteria" or "xhttp") && s.Protocol != "ss";
        if (muxOk) ob["mux"] = new JsonObject { ["enabled"] = true, ["concurrency"] = Math.Clamp(o.MuxConcurrency, 1, 128), ["xudpConcurrency"] = 16, ["xudpProxyUDP443"] = "reject" };
        return ob;
    }

    public const string UpstreamTag = "upstream-http";

    /// <summary>v1.5: the HTTP proxy outbound that TCP transports dial through (Settings → HTTP proxy).</summary>
    static JsonObject? Upstream(XrayOptions o)
    {
        if (o.UpstreamHost.Length == 0 || o.UpstreamPort <= 0) return null;
        var srv = new JsonObject { ["address"] = o.UpstreamHost, ["port"] = o.UpstreamPort };
        if (o.UpstreamUser.Length > 0) srv["users"] = new JsonArray(new JsonObject { ["user"] = o.UpstreamUser, ["pass"] = o.UpstreamPass });
        return new JsonObject { ["tag"] = UpstreamTag, ["protocol"] = "http", ["settings"] = new JsonObject { ["servers"] = new JsonArray(srv) } };
    }

    /// <summary>Links often carry "20.0" where Xray wants an integer – rewrite integral doubles as integers.</summary>
    static JsonNode? IntegralNumbers(JsonNode? n)
    {
        switch (n)
        {
            case JsonObject o:
                foreach (var k in o.Select(kv => kv.Key).ToList()) o[k] = IntegralNumbers(o[k]?.DeepClone());
                return o;
            case JsonArray a:
                for (int i = 0; i < a.Count; i++) a[i] = IntegralNumbers(a[i]?.DeepClone());
                return a;
            case JsonValue v when v.GetValueKind() == JsonValueKind.Number:
                var d = v.GetValue<double>();
                return d == Math.Floor(d) && Math.Abs(d) < 9e15 ? JsonValue.Create((long)d) : JsonValue.Create(d);
            default: return n;
        }
    }

    static JsonObject Sniff() => new() { ["enabled"] = true, ["destOverride"] = Arr(new[] { "http", "tls", "quic" }), ["routeOnly"] = true };

    static JsonObject Dns(XrayOptions o)
    {
        var list = o.Dns.Where(d => d.Length > 0).ToList();
        if (list.Count == 0) list = new() { "1.1.1.1", "8.8.8.8" };
        var servers = new JsonArray();
        foreach (var d in list) servers.Add(d);
        return new JsonObject { ["servers"] = servers, ["queryStrategy"] = o.IPv6 ? "UseIP" : "UseIPv4" };
    }

    /// <summary>Full client config: TUN or mixed (SOCKS5 + HTTP) inbound → proxy, with bypass rules, stats and access log.</summary>
    public static string Build(V2Server s, XrayOptions o)
    {
        var root = new JsonObject();
        var log = new JsonObject { ["loglevel"] = o.LogLevel };
        if (o.AccessLog) log["access"] = o.AccessLogPath; else log["access"] = "none";
        root["log"] = log;
        var inbounds = new JsonArray();
        if (o.Tun)
        {
            var ts = new JsonObject { ["name"] = o.TunName, ["mtu"] = Math.Clamp(o.Mtu, 1280, 9000) };
            if (!o.AndroidTun)
            {
                var dnsIps = o.Dns.Where(d => System.Net.IPAddress.TryParse(d, out _)).ToList();
                if (dnsIps.Count == 0) dnsIps = new() { "1.1.1.1", "8.8.8.8" };
                ts["gateway"] = Arr(new[] { "172.19.0.1/30" });
                ts["dns"] = Arr(dnsIps);
                ts["autoSystemRoutingTable"] = Arr(o.IPv6 ? new[] { "0.0.0.0/0", "::/0" } : new[] { "0.0.0.0/0" });
                ts["autoOutboundsInterface"] = "auto";
                // v1.5.3: "misconfigtun" (blocks the IP version that has no TUN route – IPv6 when it is off) is always on;
                // only the DNS block follows the "DNS leak protection" setting. Before, turning that off also let IPv6 leak.
                if (OperatingSystem.IsWindows()) ts["autoSystemWfpBlockLeak"] = Arr(o.WfpBlockLeak ? new[] { "dns", "misconfigtun" } : new[] { "misconfigtun" });
                else if (o.LinuxDnsToGateway) ts["autoSystemDnsToGateway"] = true;   // v2.0 Linux: system DNS → Xray (needs the dns-out rule below)
            }
            inbounds.Add(new JsonObject { ["tag"] = "tun-in", ["protocol"] = "tun", ["settings"] = ts, ["sniffing"] = Sniff() });
        }
        else
        {
            var ms = new JsonObject { ["udp"] = true };
            if (o.ProxyLan && o.ProxyUser.Length > 0)
            {
                ms["auth"] = "password";
                ms["accounts"] = new JsonArray(new JsonObject { ["user"] = o.ProxyUser, ["pass"] = o.ProxyPass });
            }
            inbounds.Add(new JsonObject { ["tag"] = "mixed-in", ["protocol"] = "mixed", ["listen"] = o.ProxyLan ? "0.0.0.0" : "127.0.0.1", ["port"] = o.ProxyPort, ["settings"] = ms, ["sniffing"] = Sniff() });
        }
        root["inbounds"] = inbounds;
        root["outbounds"] = new JsonArray(Outbound(s, o, "proxy"),
            new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom", ["streamSettings"] = new JsonObject { ["sockopt"] = new JsonObject { ["domainStrategy"] = o.IPv6 ? "UseIP" : "UseIPv4" } } },
            new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" });
        if (Upstream(o) is { } up) ((JsonArray)root["outbounds"]!).Add(up);
        var rules = new JsonArray();
        bool dnsGw = o.Tun && !o.AndroidTun && o.LinuxDnsToGateway && !OperatingSystem.IsWindows();
        if (dnsGw)
        {
            // autoSystemDnsToGateway: queries to the TUN's port 53 must reach a dns outbound (Xray checks this before it starts)
            ((JsonArray)root["outbounds"]!).Add(new JsonObject { ["tag"] = "dns-out", ["protocol"] = "dns" });
            rules.Add(new JsonObject { ["type"] = "field", ["inboundTag"] = Arr(new[] { "tun-in" }), ["port"] = "53", ["outboundTag"] = "dns-out" });
        }
        // LAN + loopback always direct
        rules.Add(new JsonObject { ["type"] = "field", ["ip"] = Arr(new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10" }), ["outboundTag"] = "direct" });
        if (o.BypassDomains.Count > 0) rules.Add(new JsonObject { ["type"] = "field", ["domain"] = Arr(o.BypassDomains.Select(d => "domain:" + d)), ["outboundTag"] = "direct" });
        if (o.BypassCidrs.Count > 0) rules.Add(new JsonObject { ["type"] = "field", ["ip"] = Arr(o.BypassCidrs), ["outboundTag"] = "direct" });
        if (!o.IPv6 && o.Tun) rules.Add(new JsonObject { ["type"] = "field", ["ip"] = Arr(new[] { "::/0" }), ["outboundTag"] = "block" });
        root["routing"] = new JsonObject { ["domainStrategy"] = "AsIs", ["rules"] = rules };
        root["dns"] = Dns(o);
        if (o.MetricsPort > 0)
        {
            root["stats"] = new JsonObject();
            root["policy"] = new JsonObject { ["system"] = new JsonObject { ["statsOutboundUplink"] = true, ["statsOutboundDownlink"] = true } };
            root["metrics"] = new JsonObject { ["tag"] = "metrics", ["listen"] = $"127.0.0.1:{o.MetricsPort}" };
        }
        return root.ToJsonString(new JsonSerializerOptions(JsonSerializerOptions.Default) { WriteIndented = true });
    }

    /// <summary>One Xray instance testing many servers at once: SOCKS inbound basePort+i → outbound i.</summary>
    public static string BuildTest(IReadOnlyList<V2Server> list, int basePort, XrayOptions o)
    {
        var inb = new JsonArray(); var outb = new JsonArray(); var rules = new JsonArray();
        for (int i = 0; i < list.Count; i++)
        {
            inb.Add(new JsonObject { ["tag"] = "in" + i, ["protocol"] = "socks", ["listen"] = "127.0.0.1", ["port"] = basePort + i, ["settings"] = new JsonObject { ["udp"] = false } });
            try { outb.Add(Outbound(list[i], o, "out" + i)); }
            catch { outb.Add(new JsonObject { ["tag"] = "out" + i, ["protocol"] = "blackhole" }); }
            rules.Add(new JsonObject { ["type"] = "field", ["inboundTag"] = Arr(new[] { "in" + i }), ["outboundTag"] = "out" + i });
        }
        if (Upstream(o) is { } up) outb.Add(up);
        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning", ["access"] = "none" },
            ["inbounds"] = inb, ["outbounds"] = outb,
            ["routing"] = new JsonObject { ["rules"] = rules },
            ["dns"] = Dns(o),
        };
        return root.ToJsonString();
    }

    /// <summary>Single-server delay test config (Android MeasureOutboundDelay wants a full config with one outbound).</summary>
    public static string BuildSingle(V2Server s, XrayOptions o) => new JsonObject
    {
        ["log"] = new JsonObject { ["loglevel"] = "warning", ["access"] = "none" },
        ["outbounds"] = Upstream(o) is { } up ? new JsonArray(Outbound(s, o, "proxy"), up) : new JsonArray(Outbound(s, o, "proxy")),
        ["dns"] = Dns(o),
    }.ToJsonString();

    /// <summary>Parses one Xray access-log line: "2026/12/06 06:14:10.546062 from tcp:127.0.0.1:46668 accepted tcp:www.gstatic.com:80 [mixed-in >> proxy]".</summary>
    static readonly Regex AccessRx = new(@"^(\S+ \S+)\s+from\s+(\S+)\s+(accepted|rejected)\s+(\S+)\s+\[([^\]]+)\]", RegexOptions.Compiled);
    public static RequestEntry? ParseAccess(string line)
    {
        var m = AccessRx.Match(line);
        if (!m.Success) return null;
        var dest = m.Groups[4].Value; string proto = "TCP";
        if (dest.StartsWith("udp:")) { proto = "UDP"; dest = dest[4..]; }
        else if (dest.StartsWith("tcp:")) dest = dest[4..];
        else if (dest.StartsWith("//")) { proto = "HTTP"; dest = dest[2..]; }
        var route = m.Groups[5].Value;
        var parts = route.Split(new[] { "->", ">>" }, StringSplitOptions.TrimEntries);
        var outTag = parts.Length > 1 ? parts[^1] : "";
        var action = m.Groups[3].Value == "rejected" || outTag == "block" ? RequestAction.Blocked : outTag == "direct" ? RequestAction.Direct : RequestAction.Proxied;
        DateTime.TryParse(m.Groups[1].Value.Replace('/', '-'), out var t);
        return new RequestEntry(t == default ? DateTime.Now : t, dest, proto, action, parts[0]);
    }
}

public enum RequestAction { Proxied, Direct, Blocked }
public sealed record RequestEntry(DateTime Time, string Dest, string Proto, RequestAction Action, string Inbound);
