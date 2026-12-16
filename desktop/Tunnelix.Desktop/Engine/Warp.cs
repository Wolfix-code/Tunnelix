using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tunnelix.Desktop.Engine;

// =====================================================================================================
// v2.3: free WireGuard configs for Discover – Cloudflare WARP (a free device registration, optional WARP+
// key) and public wireguard:// lists on GitHub. The private key is made here and never leaves the app;
// Cloudflare only receives the public key.
// =====================================================================================================

public sealed class WarpAccount
{
    public string DeviceId { get; set; } = "";
    public string Token { get; set; } = "";
    public string License { get; set; } = "";
    public string AccountType { get; set; } = "";
    public bool WarpPlus { get; set; }
}

public sealed record WgSource(string Name, string Url, string Hint);

public static class Warp
{
    const string Api = "https://api.cloudflareclient.com/v0a1922";

    /// <summary>Cloudflare's WARP edge (WireGuard): ranges for the endpoint list and the scanner.</summary>
    public static readonly string[] EndpointRanges =
    {
        "162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24",
        "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
        "2606:4700:d0::/48", "2606:4700:d1::/48",
    };

    /// <summary>UDP ports the WARP edge answers WireGuard on (2408 is the official one).</summary>
    public static readonly int[] Ports =
    {
        2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
        987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233,
        5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
    };

    public static readonly string DefaultEndpoint = "engage.cloudflareclient.com:2408";

    /// <summary>Public lists with complete wireguard:// links (updated hourly by their authors).</summary>
    public static readonly WgSource[] PublicSources =
    {
        new("hos2500", "https://raw.githubusercontent.com/hos2500/wg-config-fetcher/main/configs/wireguard_configs.txt", "WARP configs with anti-filter noise, from a public Telegram channel"),
        new("NVrabiei", "https://raw.githubusercontent.com/NVrabiei/wg-config-fetcher/main/configs/wireguard_configs.txt", "A second copy of the same kind of list"),
    };

    /// <summary>Anti-filter noise that many Iranian WARP configs use (Hiddify format).</summary>
    public static void ApplyDefaultNoise(WgConfig c)
    {
        c.NoiseMode = "random"; c.NoiseCount = "5"; c.NoiseDelay = "2-5"; c.NoiseSize = "10-40";
    }

    static HttpClient Client(IWebProxy? proxy)
    {
        var h = new SocketsHttpHandler
        {
            Proxy = proxy, UseProxy = proxy != null,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        };
        // the API answers 403 (error 1020) to TLS fingerprints other than the app's – TLS 1.2 like the official client
        h.SslOptions.EnabledSslProtocols = SslProtocols.Tls12;
        var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(25) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("okhttp/3.12.1");
        c.DefaultRequestHeaders.TryAddWithoutValidation("CF-Client-Version", "a-6.3-1922");
        return c;
    }

    static async Task<JsonNode> Call(HttpClient c, HttpMethod m, string path, object? body, string? token, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(m, Api + path);
        if (token != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body != null) req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        using var resp = await c.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var msg = (int)resp.StatusCode switch
            {
                429 => "Cloudflare is limiting new registrations – wait a minute and try again",
                403 => "Cloudflare refused the request (403) – the API may be filtered on this network; try again with a VPN or the fetch proxy",
                _ => $"HTTP {(int)resp.StatusCode}",
            };
            try { var e = JsonNode.Parse(text)?["errors"]?[0]?["message"]?.GetValue<string>(); if (!string.IsNullOrEmpty(e) && (int)resp.StatusCode != 429) msg += " – " + e; } catch { }
            throw new HttpRequestException(msg);
        }
        return JsonNode.Parse(text) ?? throw new HttpRequestException("empty answer from Cloudflare");
    }

    /// <summary>
    /// Registers a new free WARP device and returns a ready WireGuard config (+ the account, kept for WARP+ later).
    /// <paramref name="license"/>: optional WARP+ key; <paramref name="endpoint"/>: host:port to put in the config.
    /// </summary>
    public static async Task<(WgConfig cfg, WarpAccount acct)> RegisterAsync(string? license, string? endpoint, IWebProxy? proxy, CancellationToken ct = default)
    {
        using var c = Client(proxy);
        var priv = X25519.NewPrivateKey();
        var pub = Convert.ToBase64String(X25519.PublicKey(priv));
        var reg = await Call(c, HttpMethod.Post, "/reg", new Dictionary<string, object>
        {
            ["install_id"] = "", ["fcm_token"] = "", ["key"] = pub, ["locale"] = "en_US", ["model"] = "PC",
            ["tos"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"), ["type"] = "Android",
        }, null, ct).ConfigureAwait(false);
        var acct = new WarpAccount
        {
            DeviceId = reg["id"]?.GetValue<string>() ?? "",
            Token = reg["token"]?.GetValue<string>() ?? "",
            License = reg["account"]?["license"]?.GetValue<string>() ?? "",
            AccountType = reg["account"]?["account_type"]?.GetValue<string>() ?? "free",
            // "warp_plus" is true for every account; only the type says whether it is WARP+ (limited / unlimited)
            WarpPlus = (reg["account"]?["account_type"]?.GetValue<string>() ?? "free") is not "free",
        };
        if (acct.DeviceId.Length == 0 || acct.Token.Length == 0) throw new HttpRequestException("Cloudflare did not return a device");
        try { reg = await Call(c, new HttpMethod("PATCH"), "/reg/" + acct.DeviceId, new Dictionary<string, object> { ["warp_enabled"] = true }, acct.Token, ct).ConfigureAwait(false); }
        catch (HttpRequestException) { /* older devices work without it */ }
        if (!string.IsNullOrWhiteSpace(license))
        {
            await Call(c, HttpMethod.Put, $"/reg/{acct.DeviceId}/account", new Dictionary<string, object> { ["license"] = license.Trim() }, acct.Token, ct).ConfigureAwait(false);
            var a = await Call(c, HttpMethod.Get, $"/reg/{acct.DeviceId}/account", null, acct.Token, ct).ConfigureAwait(false);
            acct.License = a["license"]?.GetValue<string>() ?? license.Trim();
            acct.AccountType = a["account_type"]?.GetValue<string>() ?? acct.AccountType;
            acct.WarpPlus = acct.AccountType is not "free";
        }
        var cfgNode = reg["config"] ?? throw new HttpRequestException("Cloudflare did not return a config");
        var peer = cfgNode["peers"]?[0];
        var v4 = cfgNode["interface"]?["addresses"]?["v4"]?.GetValue<string>() ?? "172.16.0.2";
        var v6 = cfgNode["interface"]?["addresses"]?["v6"]?.GetValue<string>();
        var cfg = new WgConfig
        {
            PrivateKey = Convert.ToBase64String(priv),
            PublicKey = peer?["public_key"]?.GetValue<string>() ?? WgConfig.WarpPublicKey,
            Addresses = new() { v4 + "/32" },
            Dns = new() { "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111" },
            Mtu = 1280,
            Endpoint = string.IsNullOrWhiteSpace(endpoint) ? DefaultEndpoint : endpoint.Trim(),
        };
        if (!string.IsNullOrEmpty(v6)) cfg.Addresses.Add(v6 + "/128");
        var cid = cfgNode["client_id"]?.GetValue<string>();
        if (!string.IsNullOrEmpty(cid)) try { var r = Convert.FromBase64String(cid); if (r.Length == 3) cfg.Reserved = r; } catch { }
        cfg.Name = (acct.WarpPlus ? "WARP+ " : "WARP ") + cfg.Endpoint;
        return (cfg, acct);
    }

    /// <summary>Downloads one public list (plain or base64) and returns the usable configs.</summary>
    public static async Task<List<WgConfig>> FetchListAsync(string url, IWebProxy? proxy, CancellationToken ct = default)
    {
        using var h = new SocketsHttpHandler { Proxy = proxy, UseProxy = proxy != null, ConnectTimeout = TimeSpan.FromSeconds(10), AutomaticDecompression = DecompressionMethods.All };
        using var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(30) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Tunnelix");
        var text = await c.GetStringAsync(url, ct).ConfigureAwait(false);
        var list = WgConfig.ParseMany(text);
        return list.Where(x => x.Validate() == null).GroupBy(x => x.DedupKey).Select(g => g.First()).ToList();
    }

    /// <summary>"162.159.192.7:2408" style endpoints: <paramref name="count"/> random IPv4 addresses × the given ports.</summary>
    public static List<string> RandomEndpoints(int count, IReadOnlyList<int>? ports = null)
    {
        var p = ports is { Count: > 0 } ? ports : new[] { 2408 };
        var v4 = EndpointRanges.Where(r => !r.Contains(':')).ToArray();
        var o = new HashSet<string>();
        int guard = count * 20;
        while (o.Count < count && guard-- > 0)
        {
            var r = v4[Random.Shared.Next(v4.Length)];
            var baseIp = r[..r.LastIndexOf('.')];
            o.Add($"{baseIp}.{Random.Shared.Next(1, 255)}:{p[Random.Shared.Next(p.Count)]}");
        }
        return o.ToList();
    }
}
