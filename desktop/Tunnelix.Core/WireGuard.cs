using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

// =====================================================================================================
// v2.3: WireGuard configuration – wg-quick .conf files (also AmneziaWG keys), wireguard:// share links
// (v2rayN / Hiddify / sing-box style, incl. the WARP "reserved" bytes and Hiddify's wnoise options).
// =====================================================================================================

public sealed class WgConfig
{
    public string Name { get; set; } = "";
    // [Interface]
    public string PrivateKey { get; set; } = "";
    public List<string> Addresses { get; set; } = new();
    public List<string> Dns { get; set; } = new();
    /// <summary>0 = automatic (1280 – safe on mobile networks and for WARP).</summary>
    public int Mtu { get; set; }
    // [Peer] (the first one – a client tunnel has one server)
    public string PublicKey { get; set; } = "";
    public string PresharedKey { get; set; } = "";
    public string Endpoint { get; set; } = "";
    public List<string> AllowedIps { get; set; } = new() { "0.0.0.0/0", "::/0" };
    public int Keepalive { get; set; }
    /// <summary>Cloudflare WARP's three "reserved" bytes (client id); null = 0,0,0.</summary>
    public byte[]? Reserved { get; set; }
    // AmneziaWG
    public int Jc { get; set; }
    public int Jmin { get; set; }
    public int Jmax { get; set; }
    public int S1 { get; set; }
    public int S2 { get; set; }
    public uint H1 { get; set; }
    public uint H2 { get; set; }
    public uint H3 { get; set; }
    public uint H4 { get; set; }
    /// <summary>AmneziaWG 1.5 "special junk" packets I1–I5 (&lt;b 0x..&gt; &lt;r n&gt; &lt;rc n&gt; &lt;rd n&gt; &lt;t&gt; &lt;c&gt;).</summary>
    public string[] I { get; set; } = new string[5];
    // Hiddify-style noise before every handshake
    public string NoiseMode { get; set; } = "";
    public string NoiseCount { get; set; } = "";
    public string NoiseSize { get; set; } = "";
    public string NoiseDelay { get; set; } = "";

    public const int DefaultMtu = 1280;
    /// <summary>The public key of Cloudflare WARP's WireGuard endpoints.</summary>
    public const string WarpPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    public int EffectiveMtu => Mtu is >= 576 and <= 9000 ? Mtu : DefaultMtu;
    /// <summary>True when the packet format is AmneziaWG's (needs an AmneziaWG server).</summary>
    public bool IsAmnezia => S1 > 0 || S2 > 0 || (H1 | H2 | H3 | H4) != 0;
    public bool HasJunk => Jc > 0 || I.Any(s => !string.IsNullOrWhiteSpace(s)) || NoiseMode.Length > 0 || NoiseCount.Length > 0;

    public string Host
    {
        get { var (h, _) = SplitEndpoint(Endpoint); return h; }
    }
    public int Port
    {
        get { var (_, p) = SplitEndpoint(Endpoint); return p; }
    }

    public static (string host, int port) SplitEndpoint(string ep)
    {
        ep = (ep ?? "").Trim();
        if (ep.StartsWith('['))
        {
            int e = ep.IndexOf(']');
            if (e > 0) return (ep[1..e], int.TryParse(ep[(e + 1)..].TrimStart(':'), out var p6) ? p6 : 51820);
        }
        int c = ep.LastIndexOf(':');
        if (c > 0 && ep.IndexOf(':') == c && int.TryParse(ep[(c + 1)..], out var p)) return (ep[..c], p);
        return (ep, 51820);
    }
    public static string JoinEndpoint(string host, int port) => (host.Contains(':') ? $"[{host}]" : host) + ":" + port;

    public WgConfig Clone()
    {
        var c = (WgConfig)MemberwiseClone();
        c.Addresses = new(Addresses); c.Dns = new(Dns); c.AllowedIps = new(AllowedIps);
        c.Reserved = Reserved?.ToArray(); c.I = (string[])I.Clone();
        return c;
    }

    // ------------------------------------------------------------------ validation

    public static bool IsKey(string k)
    {
        try { return Convert.FromBase64String((k ?? "").Trim()).Length == 32; } catch { return false; }
    }
    public static byte[] Key(string k) => Convert.FromBase64String(k.Trim());

    /// <summary>Null when usable, otherwise the reason (English, shown in the editor).</summary>
    public string? Validate()
    {
        if (!IsKey(PrivateKey)) return "The private key is missing or not a WireGuard key (44 characters base64).";
        if (!IsKey(PublicKey)) return "The peer's public key is missing or invalid.";
        if (PresharedKey.Length > 0 && !IsKey(PresharedKey)) return "The preshared key is invalid.";
        var (h, p) = SplitEndpoint(Endpoint);
        if (h.Length == 0 || p is < 1 or > 65535) return "The endpoint must look like host:port (for example 162.159.192.1:2408).";
        if (Addresses.Count == 0) return "At least one interface address is needed (for example 172.16.0.2/32).";
        foreach (var a in Addresses) if (!TryCidr(a, out _, out _)) return $"\"{a}\" is not an address (use 10.0.0.2/32 or fd00::2/128).";
        foreach (var a in AllowedIps) if (!TryCidr(a, out _, out _)) return $"Allowed IPs: \"{a}\" is not a network.";
        if (Reserved != null && Reserved.Length != 3) return "Reserved needs exactly three numbers (0–255).";
        if (Jc is < 0 or > 128 || (Jc > 0 && (Jmin < 0 || Jmax < Jmin || Jmax > 1280))) return "AmneziaWG junk: Jc 0–128 and 0 ≤ Jmin ≤ Jmax ≤ 1280.";
        if (S1 is < 0 or > 1280 || S2 is < 0 or > 1280) return "AmneziaWG S1 / S2 must be 0–1280.";
        if (IsAmnezia && S1 + 56 == S2) return "AmneziaWG: S1 + 56 must not equal S2.";
        var hs = new[] { H1, H2, H3, H4 }.Where(x => x != 0).ToList();
        if (hs.Count is > 0 and < 4) return "AmneziaWG: set all of H1–H4 or none.";
        if (hs.Distinct().Count() != hs.Count) return "AmneziaWG: H1–H4 must be different.";
        return null;
    }

    public static bool TryCidr(string s, out IPAddress ip, out int bits)
    {
        s = (s ?? "").Trim(); bits = -1;
        var slash = s.IndexOf('/');
        var a = slash >= 0 ? s[..slash] : s;
        if (!IPAddress.TryParse(a, out ip!)) return false;
        int max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        if (slash < 0) { bits = max; return true; }
        return int.TryParse(s[(slash + 1)..], out bits) && bits >= 0 && bits <= max;
    }

    // ------------------------------------------------------------------ parsing

    static readonly Regex LinkRx = new(@"(?:wireguard|wg)://[^\s""'<>]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Every config in <paramref name="text"/>: wireguard:// links, or one or more [Interface] blocks (.conf).</summary>
    public static List<WgConfig> ParseMany(string text, List<string>? errors = null)
    {
        var list = new List<WgConfig>();
        text ??= "";
        if (text.Contains("[Interface]", StringComparison.OrdinalIgnoreCase))
        {
            var blocks = Regex.Split(text, @"(?=^\s*\[Interface\])", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            string carry = "";      // a "# Name = …" line written just above [Interface] belongs to the next block
            foreach (var b in blocks)
            {
                if (!b.Contains("[Interface]", StringComparison.OrdinalIgnoreCase)) { carry = b; continue; }
                var nameLine = carry.Split('\n').LastOrDefault(l => Regex.IsMatch(l, @"^\s*#\s*Name\s*=", RegexOptions.IgnoreCase)) ?? "";
                carry = "";
                try { list.Add(ParseConf(nameLine + "\n" + b)); } catch (Exception e) { errors?.Add(e.Message); }
            }
            return list;
        }
        var body = text;
        if (!LinkRx.IsMatch(body) && TryBase64(body.Trim()) is { } dec && LinkRx.IsMatch(dec)) body = dec;   // base64 subscription
        // two links glued together (“…#Name1wireguard://…”, e.g. lists joined without a newline)
        body = Regex.Replace(body, @"(?<=\S)(?=(?:wireguard|wg)://)", "\n", RegexOptions.IgnoreCase);
        foreach (Match m in LinkRx.Matches(body))
        {
            try { list.Add(ParseLink(m.Value)); } catch (Exception e) { errors?.Add(e.Message); }
        }
        return list;
    }

    static string? TryBase64(string s)
    {
        if (s.Length < 16 || s.Contains(' ')) return null;
        try
        {
            s = s.Replace('-', '+').Replace('_', '/').Replace("\r", "").Replace("\n", "");
            s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch { return null; }
    }

    static List<string> SplitList(string v) => v.Split(new[] { ',', ' ', ';', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    static string WithPrefix(string a)
    {
        a = a.Trim();
        if (a.Contains('/') || !IPAddress.TryParse(a, out var ip)) return a;
        return a + (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "/128" : "/32");
    }

    static byte[]? ParseReserved(string v)
    {
        v = Uri.UnescapeDataString(v.Trim());
        if (v.Length == 0) return null;
        var parts = v.Split(new[] { ',', ' ', '-' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 3 && parts.All(p => byte.TryParse(p, out _))) { var r = parts.Select(byte.Parse).ToArray(); return r.All(x => x == 0) ? null : r; }
        try { var b = Convert.FromBase64String(v.PadRight(v.Length + (4 - v.Length % 4) % 4, '=')); if (b.Length == 3) return b.All(x => x == 0) ? null : b; } catch { }
        throw new FormatException($"reserved \"{v}\" is not three bytes");
    }

    static uint ParseH(string v) => uint.TryParse(v.Trim().Split('-')[0], out var x) ? x : 0;   // AWG 2 ranges "a-b": the first value

    /// <summary>One wg-quick / AmneziaWG .conf. Unknown keys are ignored.</summary>
    public static WgConfig ParseConf(string text)
    {
        var c = new WgConfig { AllowedIps = new() };
        string section = ""; bool peerSeen = false;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("#") && line.Contains('=') && line.TrimStart('#', ' ').StartsWith("Name", StringComparison.OrdinalIgnoreCase))
            { c.Name = line[(line.IndexOf('=') + 1)..].Trim(); continue; }
            var hash = line.IndexOf('#'); if (hash >= 0) line = line[..hash].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('[')) { section = line.Trim('[', ']').Trim().ToLowerInvariant(); if (section == "peer") { if (peerSeen) section = "skip"; peerSeen = true; } continue; }
            int eq = line.IndexOf('=');
            if (eq < 0) continue;
            var k = line[..eq].Trim().ToLowerInvariant(); var v = line[(eq + 1)..].Trim();
            if (section == "interface")
            {
                switch (k)
                {
                    case "privatekey": c.PrivateKey = v; break;
                    case "address": c.Addresses.AddRange(SplitList(v).Select(WithPrefix)); break;
                    case "dns": c.Dns.AddRange(SplitList(v)); break;
                    case "mtu": c.Mtu = int.TryParse(v, out var mtu) ? mtu : 0; break;
                    case "jc": c.Jc = int.TryParse(v, out var jc) ? jc : 0; break;
                    case "jmin": c.Jmin = int.TryParse(v, out var jn) ? jn : 0; break;
                    case "jmax": c.Jmax = int.TryParse(v, out var jx) ? jx : 0; break;
                    case "s1": c.S1 = int.TryParse(v, out var s1) ? s1 : 0; break;
                    case "s2": c.S2 = int.TryParse(v, out var s2) ? s2 : 0; break;
                    case "h1": c.H1 = ParseH(v); break;
                    case "h2": c.H2 = ParseH(v); break;
                    case "h3": c.H3 = ParseH(v); break;
                    case "h4": c.H4 = ParseH(v); break;
                    case "i1": case "i2": case "i3": case "i4": case "i5": c.I[k[1] - '1'] = v; break;
                    case "reserved": c.Reserved = ParseReserved(v); break;
                    case "noise": case "wnoise": c.NoiseMode = v; break;
                    case "noisecount": case "wnoisecount": c.NoiseCount = v; break;
                    case "noisesize": case "wpayloadsize": c.NoiseSize = v; break;
                    case "noisedelay": case "wnoisedelay": c.NoiseDelay = v; break;
                }
            }
            else if (section == "peer")
            {
                switch (k)
                {
                    case "publickey": c.PublicKey = v; break;
                    case "presharedkey": c.PresharedKey = v; break;
                    case "endpoint": c.Endpoint = v; break;
                    case "allowedips": c.AllowedIps.AddRange(SplitList(v).Select(WithPrefix)); break;
                    case "persistentkeepalive": c.Keepalive = int.TryParse(v, out var ka) ? ka : 0; break;
                    case "reserved": c.Reserved = ParseReserved(v); break;
                }
            }
        }
        if (c.AllowedIps.Count == 0) c.AllowedIps = new() { "0.0.0.0/0", "::/0" };
        if (c.PrivateKey.Length == 0 && c.PublicKey.Length == 0) throw new FormatException("no WireGuard keys in this file");
        if (c.Name.Length == 0) c.Name = DefaultName(c);
        return c;
    }

    /// <summary>wireguard://PRIVATEKEY@host:port?publickey=…&amp;address=…&amp;reserved=…&amp;mtu=…#name (and the usual aliases).</summary>
    public static WgConfig ParseLink(string link)
    {
        var s = link.Trim();
        var scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) throw new FormatException("not a wireguard:// link");
        s = s[(scheme + 3)..];
        string name = "";
        var frag = s.IndexOf('#');
        if (frag >= 0) { name = Uri.UnescapeDataString(s[(frag + 1)..].Replace('+', ' ')).Trim(); s = s[..frag]; }
        string query = "";
        var q = s.IndexOf('?');
        if (q >= 0) { query = s[(q + 1)..]; s = s[..q]; }
        s = s.TrimEnd('/');
        var at = s.LastIndexOf('@');
        var c = new WgConfig { AllowedIps = new() };
        if (at >= 0) { c.PrivateKey = Uri.UnescapeDataString(s[..at]); s = s[(at + 1)..]; }
        c.Endpoint = s;
        foreach (var kv in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = kv.IndexOf('=');
            var k = (eq < 0 ? kv : kv[..eq]).ToLowerInvariant().Replace("-", "_");
            var v = eq < 0 ? "" : Uri.UnescapeDataString(kv[(eq + 1)..].Replace("+", "%2B"));
            switch (k)
            {
                case "publickey": case "public_key": case "peer_public_key": case "pubkey": case "peerpublickey": c.PublicKey = v; break;
                case "privatekey": case "private_key": case "secretkey": case "secret_key": c.PrivateKey = v; break;
                case "presharedkey": case "pre_shared_key": case "preshared_key": case "psk": c.PresharedKey = v; break;
                case "address": case "addresses": case "ip": case "local_address": case "localaddress": c.Addresses.AddRange(SplitList(v).Select(WithPrefix)); break;
                case "dns": c.Dns.AddRange(SplitList(v)); break;
                case "mtu": c.Mtu = int.TryParse(v, out var mtu) ? mtu : 0; break;
                case "allowedips": case "allowed_ips": c.AllowedIps.AddRange(SplitList(v).Select(WithPrefix)); break;
                case "keepalive": case "persistentkeepalive": case "persistent_keepalive": c.Keepalive = int.TryParse(v, out var ka) ? ka : 0; break;
                case "reserved": c.Reserved = ParseReserved(v); break;
                case "wnoise": case "noise": c.NoiseMode = v; break;
                case "wnoisecount": case "noisecount": c.NoiseCount = v; break;
                case "wpayloadsize": case "noisesize": c.NoiseSize = v; break;
                case "wnoisedelay": case "noisedelay": c.NoiseDelay = v; break;
                case "jc": c.Jc = int.TryParse(v, out var jc) ? jc : 0; break;
                case "jmin": c.Jmin = int.TryParse(v, out var jn) ? jn : 0; break;
                case "jmax": c.Jmax = int.TryParse(v, out var jx) ? jx : 0; break;
                case "s1": c.S1 = int.TryParse(v, out var s1) ? s1 : 0; break;
                case "s2": c.S2 = int.TryParse(v, out var s2) ? s2 : 0; break;
                case "h1": c.H1 = ParseH(v); break;
                case "h2": c.H2 = ParseH(v); break;
                case "h3": c.H3 = ParseH(v); break;
                case "h4": c.H4 = ParseH(v); break;
                case "i1": case "i2": case "i3": case "i4": case "i5": c.I[k[1] - '1'] = v; break;
            }
        }
        if (c.AllowedIps.Count == 0) c.AllowedIps = new() { "0.0.0.0/0", "::/0" };
        if (c.Addresses.Count == 0) c.Addresses.Add("172.16.0.2/32");     // the address WARP and most free configs use
        if (!IsKey(c.PublicKey)) throw new FormatException("link without the server's public key");
        c.Name = name.Length > 0 ? name : DefaultName(c);
        return c;
    }

    public static string DefaultName(WgConfig c) =>
        (c.PublicKey.Trim() == WarpPublicKey ? "WARP " : "WireGuard ") + (c.Endpoint.Length > 0 ? c.Endpoint : "");

    // ------------------------------------------------------------------ output

    /// <summary>wg-quick .conf. <paramref name="extras"/> adds AmneziaWG / reserved / noise keys (the official app rejects them).</summary>
    public string ToConf(bool extras = true)
    {
        var sb = new StringBuilder();
        if (Name.Length > 0) sb.Append("# Name = ").Append(Name).Append('\n');
        sb.Append("[Interface]\n");
        sb.Append("PrivateKey = ").Append(PrivateKey).Append('\n');
        if (Addresses.Count > 0) sb.Append("Address = ").Append(string.Join(", ", Addresses)).Append('\n');
        if (Dns.Count > 0) sb.Append("DNS = ").Append(string.Join(", ", Dns)).Append('\n');
        if (Mtu > 0) sb.Append("MTU = ").Append(Mtu).Append('\n');
        if (extras)
        {
            if (Jc > 0) sb.Append($"Jc = {Jc}\nJmin = {Jmin}\nJmax = {Jmax}\n");
            if (S1 > 0) sb.Append($"S1 = {S1}\n");
            if (S2 > 0) sb.Append($"S2 = {S2}\n");
            if ((H1 | H2 | H3 | H4) != 0) sb.Append($"H1 = {H1}\nH2 = {H2}\nH3 = {H3}\nH4 = {H4}\n");
            for (int i = 0; i < 5; i++) if (!string.IsNullOrWhiteSpace(I[i])) sb.Append($"I{i + 1} = {I[i]}\n");
            if (NoiseMode.Length > 0) sb.Append("Noise = ").Append(NoiseMode).Append('\n');
            if (NoiseCount.Length > 0) sb.Append("NoiseCount = ").Append(NoiseCount).Append('\n');
            if (NoiseSize.Length > 0) sb.Append("NoiseSize = ").Append(NoiseSize).Append('\n');
            if (NoiseDelay.Length > 0) sb.Append("NoiseDelay = ").Append(NoiseDelay).Append('\n');
        }
        sb.Append("\n[Peer]\n");
        sb.Append("PublicKey = ").Append(PublicKey).Append('\n');
        if (PresharedKey.Length > 0) sb.Append("PresharedKey = ").Append(PresharedKey).Append('\n');
        sb.Append("AllowedIPs = ").Append(string.Join(", ", AllowedIps.Count > 0 ? AllowedIps : new() { "0.0.0.0/0", "::/0" })).Append('\n');
        sb.Append("Endpoint = ").Append(Endpoint).Append('\n');
        if (Keepalive > 0) sb.Append("PersistentKeepalive = ").Append(Keepalive).Append('\n');
        if (extras && Reserved != null) sb.Append("Reserved = ").Append(string.Join(", ", Reserved)).Append('\n');
        return sb.ToString();
    }

    public string ToLink()
    {
        static string E(string s) => Uri.EscapeDataString(s);
        var p = new List<string> { "publickey=" + E(PublicKey) };
        if (Addresses.Count > 0) p.Add("address=" + E(string.Join(",", Addresses)));
        if (PresharedKey.Length > 0) p.Add("presharedkey=" + E(PresharedKey));
        if (Reserved != null) p.Add("reserved=" + E(string.Join(",", Reserved)));
        if (Mtu > 0) p.Add("mtu=" + Mtu);
        if (Dns.Count > 0) p.Add("dns=" + E(string.Join(",", Dns)));
        if (Keepalive > 0) p.Add("keepalive=" + Keepalive);
        var allowed = AllowedIps.OrderBy(x => x).ToList();
        if (!(allowed.Count == 2 && allowed[0] == "0.0.0.0/0" && allowed[1] == "::/0") && allowed.Count > 0) p.Add("allowedips=" + E(string.Join(",", AllowedIps)));
        if (NoiseMode.Length > 0) p.Add("wnoise=" + E(NoiseMode));
        if (NoiseCount.Length > 0) p.Add("wnoisecount=" + E(NoiseCount));
        if (NoiseDelay.Length > 0) p.Add("wnoisedelay=" + E(NoiseDelay));
        if (NoiseSize.Length > 0) p.Add("wpayloadsize=" + E(NoiseSize));
        if (Jc > 0) { p.Add("jc=" + Jc); p.Add("jmin=" + Jmin); p.Add("jmax=" + Jmax); }
        if (S1 > 0) p.Add("s1=" + S1);
        if (S2 > 0) p.Add("s2=" + S2);
        if ((H1 | H2 | H3 | H4) != 0) { p.Add("h1=" + H1); p.Add("h2=" + H2); p.Add("h3=" + H3); p.Add("h4=" + H4); }
        for (int i = 0; i < 5; i++) if (!string.IsNullOrWhiteSpace(I[i])) p.Add($"i{i + 1}=" + E(I[i]));
        return $"wireguard://{E(PrivateKey)}@{Endpoint}?{string.Join("&", p)}" + (Name.Length > 0 ? "#" + E(Name) : "");
    }

    /// <summary>Same server and keys (used to skip duplicates on import).</summary>
    public string DedupKey => $"{PublicKey.Trim()}|{Endpoint.Trim().ToLowerInvariant()}|{PrivateKey.Trim()}";
}
