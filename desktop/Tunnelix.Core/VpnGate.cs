using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

public sealed record VpnGateServer(
    string Country, string DdnsHost, string Ip, string IspHost, string SstpHost, int SstpPort,
    int Sessions, string Uptime, long TotalUsers, double SpeedMbps, int PingMs,
    string Transfers, string LoggingPolicy, string Operator, long Score, string CountryCode = "",
    bool HasSstp = true, bool HasL2tp = false, int OvpnTcpPort = 0, int OvpnUdpPort = 0,
    string OvpnSid = "", string OvpnHid = "", string Site = "")
{
    public string Address => $"{SstpHost}:{SstpPort}";
    public string IpAddress => $"{Ip}:{SstpPort}";
    public bool HasOpenVpn => OvpnTcpPort > 0 || OvpnUdpPort > 0;
    /// <summary>IP when known (works where *.opengw.net names are filtered), else the DDNS name.</summary>
    public string BestHost => Ip.Length > 0 ? Ip : DdnsHost.Length > 0 ? DdnsHost : SstpHost;
    public bool Supports(VpnGateProtocol p) => p switch
    {
        VpnGateProtocol.Sstp => HasSstp, VpnGateProtocol.L2tp => HasL2tp, _ => HasOpenVpn,
    };
}

public enum VpnGateProtocol { Sstp, L2tp, OpenVpn }

public static class VpnGateProtocolExt
{
    public static string Field(this VpnGateProtocol p) => p switch { VpnGateProtocol.Sstp => "C_SSTP", VpnGateProtocol.L2tp => "C_L2TP", _ => "C_OpenVPN" };
    public static string Label(this VpnGateProtocol p) => p switch { VpnGateProtocol.Sstp => "MS-SSTP", VpnGateProtocol.L2tp => "L2TP/IPsec", _ => "OpenVPN" };
}

/// <summary>
/// Scrapes a VPN Gate page (or mirror): ticks only the wanted protocol (MS-SSTP, L2TP/IPsec or OpenVPN), unticks the others, presses
/// "Refresh Servers List" (ASP.NET post-back) and parses every server table section of the result.
/// </summary>
public sealed record VpnGateMirror(string Url, string Location);

public static class VpnGateFetcher
{
    const string UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

    public static async Task<List<VpnGateServer>> FetchAsync(string url, IWebProxy? proxy = null, IVpnLogger? log = null, CancellationToken ct = default,
        VpnGateProtocol protocol = VpnGateProtocol.Sstp)
    {
        var target = NormalizeUrl(url);
        using var http = new HttpClient(Handler(proxy, cookies: true)) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UA);
        http.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,*/*");
        http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9");

        log?.I($"Fetch: GET {target}");
        using var r1 = await http.GetAsync(target, ct);
        await Check(r1, ct);
        var finalUrl = r1.RequestMessage?.RequestUri ?? new Uri(target);
        var page = await r1.Content.ReadAsStringAsync(ct);
        var fields = HiddenFields(page);
        var servers = new List<VpnGateServer>();
        if (fields.ContainsKey("__VIEWSTATE"))
        {
            var action = Regex.Match(page, "<form[^>]*action=\"([^\"]*)\"", RegexOptions.IgnoreCase) is { Success: true } m
                ? WebUtility.HtmlDecode(m.Groups[1].Value) : "./";
            var postUrl = new Uri(finalUrl, action);
            var body = new Dictionary<string, string>(fields)
            {
                [protocol.Field()] = "on",              // only the wanted protocol is checked; unchecked boxes are not sent
                ["Button3"] = "Refresh Servers List",
            };
            log?.I($"Fetch: POST {postUrl} (only {protocol.Label()} ticked, {string.Join(", ", Enum.GetValues<VpnGateProtocol>().Where(x => x != protocol).Select(x => x.Label()))} and SoftEther unticked → Refresh Servers List)");
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, postUrl) { Content = new FormUrlEncodedContent(body) };
                req.Headers.Referrer = finalUrl;
                using var r2 = await http.SendAsync(req, ct);
                await Check(r2, ct);
                servers = Parse(await r2.Content.ReadAsStringAsync(ct), finalUrl.ToString()).Where(x => x.Supports(protocol)).ToList();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log?.W($"Post-back failed ({e.Message}); falling back to the unfiltered list");
            }
        }
        if (servers.Count == 0) servers = Parse(page, finalUrl.ToString()).Where(x => x.Supports(protocol)).ToList();
        log?.I($"Fetch: found {servers.Count} {protocol.Label()} servers");
        return servers;
    }

    /// <summary>Short connect timeout: dead mirrors are dropped after 8 s instead of hanging the fetch.</summary>
    static SocketsHttpHandler Handler(IWebProxy? proxy, bool cookies) => new()
    {
        UseCookies = cookies, CookieContainer = new CookieContainer(), AllowAutoRedirect = true,
        AutomaticDecompression = DecompressionMethods.All, UseProxy = proxy != null, Proxy = proxy,
        ConnectTimeout = TimeSpan.FromSeconds(8),
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    };

    /// <summary>Like EnsureSuccessStatusCode, with a readable message for VPN Gate's anti-bot page.</summary>
    static async Task Check(HttpResponseMessage r, CancellationToken ct)
    {
        if (r.IsSuccessStatusCode) return;
        var host = r.RequestMessage?.RequestUri?.Authority ?? "?";
        string body = "";
        try { body = await r.Content.ReadAsStringAsync(ct); } catch { }
        if (body.Contains("Attack Detected", StringComparison.OrdinalIgnoreCase))
            throw new HttpRequestException($"{host}: blocked by VPN Gate's anti-bot filter (403 \"Attack Detected\")");
        throw new HttpRequestException($"HTTP {(int)r.StatusCode} from {host}");
    }

    /// <summary>
    /// Mirrors known at build time (from www.vpngate.net/en/sites.aspx, 2026-12-05). Used when the official site is
    /// filtered and nothing has been saved yet; any mirror that answers refreshes the list.
    /// </summary>
    public static readonly string[] SeedMirrors =
    {
        "http://150.40.105.16:33958/en/", "http://150.40.105.20:16086/en/", "http://150.40.105.9:26500/en/",
        "http://150.40.105.11:4917/en/", "http://150.40.105.8:61446/en/", "http://150.40.105.21:15326/en/",
        "http://v160-251-62-107.41z4.static.cnode.io:46080/en/",
    };

    /// <summary>Asks all <paramref name="urls"/> at once and returns the first site that delivers servers.</summary>
    public static Task<(string url, List<VpnGateServer> list)> FetchFirstAsync(IEnumerable<string> urls, IWebProxy? proxy = null, IVpnLogger? log = null, CancellationToken ct = default,
        VpnGateProtocol protocol = VpnGateProtocol.Sstp) =>
        RaceAsync(urls, TimeSpan.FromSeconds(45), log, ct, async (u, c) =>
        {
            var l = await FetchAsync(u, proxy, log, c, protocol);
            if (l.Count == 0) throw new IOException($"no {protocol.Label()} servers on the page");
            return l;
        });

    /// <summary>
    /// Downloads the OpenVPN profile of one server only (the same link as the "OpenVPN Config file" page), using the
    /// server's IP address so it works where the *.opengw.net names are filtered.
    /// </summary>
    public static async Task<string> DownloadOpenVpnAsync(VpnGateServer s, bool tcp, IWebProxy? proxy = null, IVpnLogger? log = null, CancellationToken ct = default)
    {
        int port = tcp ? s.OvpnTcpPort : s.OvpnUdpPort;
        if (port <= 0) throw new IOException($"This server has no OpenVPN {(tcp ? "TCP" : "UDP")} port");
        var host = s.Ip.Length > 0 ? s.Ip : s.DdnsHost;
        var p = tcp ? "tcp" : "udp";
        var site = new Uri(NormalizeUrl(s.Site.Length > 0 ? s.Site : "https://www.vpngate.net/en/"));
        var u = new Uri(site, $"/common/openvpn_download.aspx?sid={s.OvpnSid}&{p}=1&host={host}&port={port}&hid={s.OvpnHid}&/vpngate_{host}_{p}_{port}.ovpn");
        log?.I($"OpenVPN: downloading the profile of {host} ({p} {port})");
        using var http = new HttpClient(Handler(proxy, cookies: true)) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UA);
        using var r = await http.GetAsync(u, ct);
        await Check(r, ct);
        var body = await r.Content.ReadAsStringAsync(ct);
        if (!OvpnProfile.LooksLike(body)) throw new IOException("The site did not return an OpenVPN profile");
        return body;
    }

    /// <summary>Same for the mirror list (sites.aspx of each site).</summary>
    public static Task<(string url, List<VpnGateMirror> list)> FetchMirrorsFirstAsync(IEnumerable<string> sites, IWebProxy? proxy = null, IVpnLogger? log = null, CancellationToken ct = default) =>
        RaceAsync(sites, TimeSpan.FromSeconds(25), log, ct, async (u, c) =>
        {
            var l = await FetchMirrorsAsync(u, proxy, log, c);
            if (l.Count == 0) throw new IOException("no mirrors on the page");
            return l;
        });

    static async Task<(string, T)> RaceAsync<T>(IEnumerable<string> urlsIn, TimeSpan deadline, IVpnLogger? log, CancellationToken ct, Func<string, CancellationToken, Task<T>> job)
    {
        var urls = urlsIn.Select(u => u.Trim()).Where(u => u.Length > 0).DistinctBy(u => u.TrimEnd('/').ToLowerInvariant()).ToList();
        if (urls.Count == 0) throw new IOException("No address");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(deadline);
        var errors = new List<string>();
        bool won = false;
        var pending = urls.Select(u => Run(u)).ToList();
        async Task<(string, T)> Run(string u)
        {
            try { return (u, await job(u, cts.Token)); }
            catch (Exception e) when (!won)
            {
                string h; try { h = new Uri(NormalizeUrl(u)).Authority; } catch { h = u; }
                var m = e is TaskCanceledException or OperationCanceledException || e.InnerException is TimeoutException ? "no answer (timeout)" : e.Message;
                if (!m.StartsWith(h)) m = $"{h}: {m}";
                lock (errors) errors.Add(m);
                log?.D("Fetch: " + m);
                throw;
            }
        }
        while (pending.Count > 0)
        {
            var t = await Task.WhenAny(pending);
            pending.Remove(t);
            if (t.IsCompletedSuccessfully) { won = true; cts.Cancel(); return t.Result; }
        }
        ct.ThrowIfCancellationRequested();
        lock (errors) throw new IOException(errors.Count == 0 ? $"No site answered in {deadline.TotalSeconds:0} s" : string.Join("; ", errors.Take(4)));
    }

    /// <summary>
    /// v2.2: mirror test – is the site reachable and does it still serve a VPN Gate page? Returns the response time (ms);
    /// throws with a short reason (timeout, HTTP status, not a VPN Gate page) when it is unavailable.
    /// </summary>
    public static async Task<int> ProbeAsync(string url, IWebProxy? proxy = null, int timeoutMs = 12000, CancellationToken ct = default)
    {
        using var http = new HttpClient(Handler(proxy, cookies: false)) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UA);
        http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            using var r = await http.GetAsync(NormalizeUrl(url), HttpCompletionOption.ResponseHeadersRead, ct);
            await Check(r, ct);
            int ms = (int)sw.ElapsedMilliseconds;
            // the page title / logo is near the top: 256 KB is plenty and keeps the test light
            var buf = new byte[256 * 1024];
            int n = 0;
            await using (var st = await r.Content.ReadAsStreamAsync(ct))
                while (n < buf.Length) { int k = await st.ReadAsync(buf.AsMemory(n), ct); if (k == 0) break; n += k; }
            var text = System.Text.Encoding.UTF8.GetString(buf, 0, n);
            if (text.IndexOf("VPN Gate", StringComparison.OrdinalIgnoreCase) < 0 && text.IndexOf("vpngate", StringComparison.OrdinalIgnoreCase) < 0)
                throw new IOException("not a VPN Gate page");
            return Math.Max(1, ms);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException("timeout"); }
        catch (HttpRequestException e) when (e.InnerException is System.Net.Sockets.SocketException se)
        {
            throw new IOException(se.SocketErrorCode switch
            {
                System.Net.Sockets.SocketError.ConnectionRefused => "connection refused",
                System.Net.Sockets.SocketError.HostNotFound or System.Net.Sockets.SocketError.NoData => "host not found",
                System.Net.Sockets.SocketError.TimedOut => "timeout",
                _ => se.SocketErrorCode.ToString(),
            });
        }
    }

    /// <summary>`http://host:port/anything` -> `http://host:port/en/sites.aspx` (the mirror list page).</summary>
    public static string SitesUrl(string input)
    {
        var u = new Uri(NormalizeUrl(input));
        return $"{u.Scheme}://{u.Authority}/en/sites.aspx";
    }

    public static async Task<List<VpnGateMirror>> FetchMirrorsAsync(string url, IWebProxy? proxy = null, IVpnLogger? log = null, CancellationToken ct = default)
    {
        var target = SitesUrl(url);
        using var http = new HttpClient(Handler(proxy, cookies: false)) { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UA);
        http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9");
        log?.I($"Mirrors: GET {target}");
        using var r = await http.GetAsync(target, ct);
        await Check(r, ct);
        var list = ParseMirrors(await r.Content.ReadAsStringAsync(ct));
        log?.I($"Mirrors: found {list.Count} mirror sites");
        return list;
    }

    public static List<VpnGateMirror> ParseMirrors(string html)
    {
        var o = new Dictionary<string, VpnGateMirror>();
        var order = new List<string>();
        foreach (Match m in Regex.Matches(html, @"<li[^>]*>(.*?)</li>", RegexOptions.IgnoreCase | RegexOptions.Singleline))
        {
            var li = m.Groups[1].Value;
            if (li.IndexOf("Mirror location", StringComparison.OrdinalIgnoreCase) < 0) continue;
            var h = Regex.Match(li, @"href\s*=\s*['""](https?://[^'""]+)['""]", RegexOptions.IgnoreCase);
            if (!h.Success) continue;
            var link = h.Groups[1].Value.Trim();
            var t = Text(li);
            int i = t.IndexOf("Mirror location:", StringComparison.OrdinalIgnoreCase);
            var loc = i < 0 ? "" : t[(i + "Mirror location:".Length)..].Trim();
            if (loc.EndsWith(')')) loc = loc[..^1].Trim();
            loc = Regex.Replace(loc, @"\s*\(LOCAL Name:.*$", "", RegexOptions.IgnoreCase).Trim();
            if (!o.ContainsKey(link)) { o[link] = new VpnGateMirror(link, loc); order.Add(link); }
        }
        if (o.Count == 0)
            foreach (Match m in Regex.Matches(html, @"https?://\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}/[^'""<\s]*"))
                if (!o.ContainsKey(m.Value)) { o[m.Value] = new VpnGateMirror(m.Value, ""); order.Add(m.Value); }
        return order.Select(k => o[k]).ToList();
    }

    public static string NormalizeUrl(string u)
    {
        var s = u.Trim().Trim('*', '[', ']', '(', ')', '<', '>', ' ');
        var m = Regex.Match(u, @"\((https?://[^)]+)\)");
        if (m.Success) s = m.Groups[1].Value;
        if (!Regex.IsMatch(s, "^https?://", RegexOptions.IgnoreCase)) s = "http://" + s;
        return s;
    }

    public static Dictionary<string, string> HiddenFields(string html)
    {
        var o = new Dictionary<string, string>();
        foreach (Match m in Regex.Matches(html, @"<input\b[^>]*>", RegexOptions.IgnoreCase))
        {
            string? Attr(string n)
            {
                var a = Regex.Match(m.Value, $@"\b{n}\s*=\s*(""([^""]*)""|'([^']*)')", RegexOptions.IgnoreCase);
                return a.Success ? (a.Groups[2].Success && a.Groups[2].Length > 0 ? a.Groups[2].Value : a.Groups[3].Value) : null;
            }
            if (!string.Equals(Attr("type"), "hidden", StringComparison.OrdinalIgnoreCase)) continue;
            var name = Attr("name");
            if (name != null) o[name] = WebUtility.HtmlDecode(Attr("value") ?? "");
        }
        return o;
    }

    static string Text(string html)
    {
        var s = Regex.Replace(html, @"<br\s*/?>", "\n", RegexOptions.IgnoreCase);
        s = Regex.Replace(s, "</p>", "\n", RegexOptions.IgnoreCase);
        s = WebUtility.HtmlDecode(Regex.Replace(s, "<[^>]+>", ""));
        return string.Join("\n", s.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0));
    }

    static string? Num(string? s) => s?.Replace(",", "").Trim();

    public static List<VpnGateServer> Parse(string html, string site = "")
    {
        var o = new List<VpnGateServer>();
        var seen = new HashSet<string>();
        foreach (var rowRaw in Regex.Split(html, @"<tr[\s>]", RegexOptions.IgnoreCase))
        {
            int end = rowRaw.IndexOf("</tr>", StringComparison.OrdinalIgnoreCase);
            var row = end >= 0 ? rowRaw[..end] : rowRaw;
            bool sstp = row.Contains("SSTP Hostname", StringComparison.OrdinalIgnoreCase);
            bool l2tp = row.Contains("howto_l2tp", StringComparison.OrdinalIgnoreCase);
            var om = Regex.Match(row, @"do_openvpn\.aspx\?([^'""]+)", RegexOptions.IgnoreCase);
            if (!sstp && !l2tp && !om.Success) continue;
            var oq = new Dictionary<string, string>();
            if (om.Success)
                foreach (var kv in WebUtility.HtmlDecode(om.Groups[1].Value).Split('&'))
                { int eq = kv.IndexOf('='); if (eq > 0) oq[kv[..eq]] = kv[(eq + 1)..]; }
            var cells = Regex.Matches(row, @"<td\b[^>]*>(.*?)</td>", RegexOptions.IgnoreCase | RegexOptions.Singleline)
                .Select(m => m.Groups[1].Value).ToList();
            if (cells.Count < 4) continue;
            var hm = Regex.Match(row, @"SSTP Hostname\s*:?\s*(?:<[^>]*>\s*)*([A-Za-z0-9.\-:\[\]]+)", RegexOptions.IgnoreCase);
            var c1Text = Text(cells[1]); var c1 = c1Text.Split('\n');
            var ip = Regex.Match(c1Text, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b").Value;
            (string, int)? parsed = hm.Success ? AddressParser.Parse(hm.Groups[1].Value) : null;
            if (parsed == null && !sstp)
            {
                var h0 = c1.FirstOrDefault() is { } f && f.Contains('.') ? f : ip;
                if (h0.Length > 0) parsed = (h0, 443);
            }
            if (parsed == null) continue;
            var (sh, sp) = parsed.Value;
            var all = Text(row);
            var isp = c1.FirstOrDefault(l => l.StartsWith("("))?.Trim('(', ')') ?? "";
            var c2 = Text(cells[2]); var c2l = c2.Split('\n');
            var c3 = Text(cells[3]);
            double.TryParse(Num(Regex.Match(all, @"([\d.,]+)\s*Mbps", RegexOptions.IgnoreCase).Groups[1].Value), NumberStyles.Float, CultureInfo.InvariantCulture, out var speed);
            var pm = Regex.Match(all, @"Ping:\s*(\d+)", RegexOptions.IgnoreCase);
            int ping = pm.Success ? int.Parse(pm.Groups[1].Value) : -1;
            var transfers = Regex.Match(c3, @"([\d.,]+\s*[KMGTP]B)\b").Value;
            var logging = Regex.Match(c3, @"Logging policy:\s*\n?\s*([^\n]+)", RegexOptions.IgnoreCase).Groups[1].Value.Trim();
            int.TryParse(Num(Regex.Match(c2, @"([\d,]+)\s*sessions?", RegexOptions.IgnoreCase).Groups[1].Value), out var sessions);
            long.TryParse(Num(Regex.Match(c2, @"Total\s*([\d,]+)\s*users?", RegexOptions.IgnoreCase).Groups[1].Value), out var users);
            var uptime = c2l.Length > 1 && !c2l[1].StartsWith("Total", StringComparison.OrdinalIgnoreCase) ? c2l[1] : "";
            long.TryParse(Num(Text(cells[^1])), out var score);
            var op = cells.Count >= 10 ? Text(cells[^2]).Split('\n').FirstOrDefault() ?? "" : "";
            if (!seen.Add($"{sh}:{sp}/{ip}")) continue;
            o.Add(new VpnGateServer(Text(cells[0]).Split('\n').LastOrDefault() ?? "", c1.FirstOrDefault() ?? "", ip, isp, sh, sp,
                sessions, uptime, users, speed, ping, transfers, logging, op, score,
                Regex.Match(cells[0], @"flags/(?:\d+/)?([A-Za-z]{2})\.png") is { Success: true } fm ? fm.Groups[1].Value.ToUpperInvariant() : "",
                sstp, l2tp, int.TryParse(oq.GetValueOrDefault("tcp"), out var ot) ? ot : 0, int.TryParse(oq.GetValueOrDefault("udp"), out var ou) ? ou : 0,
                oq.GetValueOrDefault("sid") ?? "", oq.GetValueOrDefault("hid") ?? "", site));
        }
        return o;
    }
}
