using System.Collections.Concurrent;
using System.Net;
using Tunnelix.Core;

int failures = 0;
void Check(string name, bool ok) { Console.WriteLine((ok ? "[PASS] " : "[FAIL] ") + name); if (!ok) failures++; }
byte[] H(string s) => Convert.FromHexString(s.Replace(" ", ""));
string Hx(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

var mode = args.Length > 0 ? args[0] : "unit";
var logger = new ConsoleLogger();

if (mode == "unit")
{
    Check("MD4('')", Hx(Md4.Hash(Array.Empty<byte>())) == "31d6cfe0d16ae931b73c59d7e0c089c0");
    Check("MD4('abc')", Hx(Md4.Hash("abc"u8.ToArray())) == "a448017aaf21d8525fc10ae87aa6729d");
    // FIPS 81 / classic DES test vector
    Check("DES known vector", Hx(Des.EncryptBlock(H("133457799BBCDFF1"), H("0123456789ABCDEF"))) == "85e813540f0ab405");
    var authChal = H("5B5D7C7D7B3F2F3E3C2C602132262628"); var peer = H("21402324255E262A28295F2B3A337C7E");
    Check("ChallengeHash", Hx(MsChapV2.ChallengeHash(peer, authChal, "User")) == "d02e4386bce91226");
    var nt = MsChapV2.NtResponse(authChal, peer, "User", "clientPass");
    Check("NT-Response", Hx(nt) == "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df");
    Check("AuthenticatorResponse", MsChapV2.AuthenticatorResponse("clientPass", nt, peer, authChal, "User") == "S=407A5589115FD0D6209F510FE9C04566932CDA56");
    var mk = MsChapV2.MasterKey("clientPass", nt);
    Check("MPPE MasterKey", Hx(mk) == "fdece3717a8c838cb388e527ae3cdd31");
    Check("MPPE keys match Kotlin implementation", Hx(MsChapV2.ClientSendKey(mk)) == "d5f0e9521e3ea9589645e86051c82226" && Hx(MsChapV2.ClientRecvKey(mk)) == "8b7cdc149b993a1ba118cb153f56dccb");
    Check("AddressParser markdown", AddressParser.Parse("[**vpn154774581.opengw.net:1968**](http://vpn154774581.opengw.net:1968)") == ("vpn154774581.opengw.net", 1968));
    Check("AddressParser url", AddressParser.Parse("http://1.2.3.4:555/") == ("1.2.3.4", 555));
    Check("AddressParser default", AddressParser.Parse("public-vpn-1.opengw.net") == ("public-vpn-1.opengw.net", 443));
    if (args.Length > 1 && File.Exists(args[1]))
    {
        var list = VpnGateFetcher.Parse(File.ReadAllText(args[1]));
        Check($"Parser ({list.Count} servers)", list.Count > 0 && list.Any(s => s.SstpPort != 443));
        Check($"Country codes ({list.Count(s => s.CountryCode.Length == 2)}/{list.Count})", list.Count(s => s.CountryCode.Length == 2) >= list.Count * 9 / 10);
        foreach (var s in list.OrderByDescending(s => s.SpeedMbps).Take(3)) Console.WriteLine("  " + s);
    }
}
else if (mode == "v13")
{
    // ---- bypass rules
    var r = BypassRules.Parse("192.168*\n10.10.*, 1.2.3.0/24  5.6.7.8 # comment\n*.ir example.com *.10.10 300.1.*");
    uint Ip(string x) => BypassRules.ParseIpv4(x)!.Value;
    Check("192.168* matches 192.168.5.5", r.MatchIp(Ip("192.168.5.5")) && !r.MatchIp(Ip("192.169.0.1")));
    Check("10.10.* = 10.10.0.0/16", r.MatchIp(Ip("10.10.3.4")) && r.MatchIp(Ip("10.10.255.255")) && !r.MatchIp(Ip("10.11.0.0")) && !r.MatchIp(Ip("10.9.255.255")));
    Check("CIDR + single IP", r.MatchIp(Ip("1.2.3.200")) && !r.MatchIp(Ip("1.2.4.0")) && r.MatchIp(Ip("5.6.7.8")) && !r.MatchIp(Ip("5.6.7.9")));
    Check("*.ir domain rule", r.MatchHost("www.digikala.ir") && r.MatchHost("ir") && !r.MatchHost("irna.com") && !r.MatchHost("example.irx"));
    Check("example.com incl. sub-domains", r.MatchHost("example.com") && r.MatchHost("a.b.example.com") && !r.MatchHost("badexample.com"));
    Check("invalid tokens reported (*.10.10, 300.1.*)", r.Invalid.Contains("*.10.10") && r.Invalid.Contains("300.1.*") && r.Invalid.Count == 2);
    var cid = r.Cidrs();
    Check($"Cidrs(): {string.Join(" ", cid.Select(c => $"{BypassRules.ToIp(c.net)}/{c.prefix}"))}",
        cid.Any(c => BypassRules.ToIp(c.net).ToString() == "10.10.0.0" && c.prefix == 16) && cid.Any(c => BypassRules.ToIp(c.net).ToString() == "192.168.0.0" && c.prefix == 16) && cid.Count == 4);
    var ir = BypassRules.Parse("", iranPreset: true);
    Check($"Iran preset: {BypassRules.IranCidrs.Count} CIDRs embedded, {ir.IpRangeCount} merged ranges", BypassRules.IranCidrs.Count > 1500 && ir.MatchIp(Ip("2.144.10.1")) && ir.MatchIp(Ip("5.22.1.1")) && !ir.MatchIp(Ip("8.8.8.8")) && ir.MatchHost("shaparak.ir"));
    // random round-trip: CIDR expansion covers exactly the same addresses
    var rnd = new Random(1); var re = BypassRules.Parse(string.Join("\n", ir.Cidrs().Select(c => $"{BypassRules.ToIp(c.net)}/{c.prefix}")));
    bool same = true; for (int i = 0; i < 200000 && same; i++) { uint v = (uint)rnd.NextInt64(0, 1L << 32); same = ir.MatchIp(v) == re.MatchIp(v); }
    Check($"Iran CIDR round-trip (200k random IPs, {ir.Cidrs().Count} routes)", same);

    // ---- local proxy: auth + bypass routing
    var lanIp = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().UnicastAddresses)
        .Select(u => u.Address).First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
    var echo = new System.Net.Sockets.TcpListener(IPAddress.Any, 0); echo.Start();
    int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
    _ = Task.Run(async () => { while (true) { var c = await echo.AcceptTcpClientAsync(); _ = Task.Run(async () => { var ns = c.GetStream(); var b = new byte[4096]; int n; while ((n = await ns.ReadAsync(b)) > 0) await ns.WriteAsync(b.AsMemory(0, n)); c.Close(); }); } });
    var failing = new FailDialer();
    var px = new ProxyServer(failing, new SocketDialer(), BypassRules.Parse($"{lanIp}"), IPAddress.Any, 0, logger, "Tunnelix", new ProxyAuth("u", "p\u00e4ss"), privateOnly: true);
    px.Start();
    byte[] Xfer(IPAddress via, byte[] send, int expect)
    {
        using var c = new System.Net.Sockets.TcpClient(); c.Connect(via, px.Port); var ns = c.GetStream(); ns.ReadTimeout = 5000;
        ns.Write(send); var o = new List<byte>(); var b = new byte[4096];
        try { while (o.Count < expect) { int n = ns.Read(b); if (n <= 0) break; o.AddRange(b.Take(n)); } } catch (IOException) { }
        return o.ToArray();
    }
    byte[] Socks5Req(IPAddress dst, int port) => new byte[] { 5, 1, 0, 1 }.Concat(dst.GetAddressBytes()).Concat(new[] { (byte)(port >> 8), (byte)port }).ToArray();
    Check($"SOCKS5 from LAN ({lanIp}) without login is refused", Xfer(lanIp, new byte[] { 5, 1, 0 }, 2).SequenceEqual(new byte[] { 5, 0xFF }));
    var up = System.Text.Encoding.UTF8.GetBytes("u"); var pw = System.Text.Encoding.UTF8.GetBytes("p\u00e4ss");
    byte[] Login(byte[] p) => new byte[] { 5, 1, 2, 1, (byte)up.Length }.Concat(up).Concat(new[] { (byte)p.Length }).Concat(p).ToArray();
    var bad = Xfer(lanIp, Login("wrong"u8.ToArray()), 4);
    Check("SOCKS5 wrong password -> auth failure", bad.Length >= 4 && bad[2] == 1 && bad[3] == 1);
    var ok = Xfer(lanIp, Login(pw).Concat(Socks5Req(lanIp, echoPort)).Concat("hello"u8.ToArray()).ToArray(), 4 + 10 + 5);
    Check("SOCKS5 login OK + bypass rule -> direct connection, data echoed", ok.Length == 19 && ok[3] == 0 && ok[5] == 0 && System.Text.Encoding.ASCII.GetString(ok, 14, 5) == "hello");
    var tun = Xfer(lanIp, Login(pw).Concat(Socks5Req(IPAddress.Parse("93.184.216.34"), 80)).ToArray(), 14);
    Check($"Non-matching destination goes to the tunnel dialer (calls: {failing.Calls})", failing.Calls == 1 && tun.Length >= 6 && tun[5] != 0);
    var h407 = System.Text.Encoding.ASCII.GetString(Xfer(lanIp, System.Text.Encoding.ASCII.GetBytes($"CONNECT {lanIp}:{echoPort} HTTP/1.1\r\nHost: x\r\n\r\n"), 400));
    Check("HTTP CONNECT without login -> 407", h407.StartsWith("HTTP/1.1 407") && h407.Contains("Proxy-Authenticate: Basic"));
    var basic = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("u:p\u00e4ss"));
    var h200 = System.Text.Encoding.ASCII.GetString(Xfer(lanIp, System.Text.Encoding.ASCII.GetBytes($"CONNECT {lanIp}:{echoPort} HTTP/1.1\r\nProxy-Authorization: Basic {basic}\r\n\r\nping"), 200));
    Check("HTTP CONNECT with Basic login -> 200 + data", h200.StartsWith("HTTP/1.1 200") && h200.EndsWith("ping"));
    var s4 = Xfer(lanIp, new byte[] { 4, 1, (byte)(echoPort >> 8), (byte)echoPort }.Concat(lanIp.GetAddressBytes()).Concat(new byte[] { 0 }).ToArray(), 8);
    Check("SOCKS4 (no login possible) refused for LAN clients", s4.Length == 0);
    var loop = Xfer(IPAddress.Loopback, new byte[] { 5, 1, 0 }, 2);
    Check("Loopback client needs no login", loop.SequenceEqual(new byte[] { 5, 0 }));
    Check("Public client address is not private", !ProxyAuth.IsPrivateClient(IPAddress.Parse("8.8.8.8")) && ProxyAuth.IsPrivateClient(IPAddress.Parse("192.168.1.5")) && ProxyAuth.IsPrivateClient(IPAddress.Parse("100.64.0.1")));
    px.Stop();

    // ---- F2: DNS failure -> listed IP
    var cap = new CaptureLogger();
    var cfgF = new VpnConfig { Host = "no-such-host.invalid", Port = echoPort, FallbackIp = "127.0.0.1", ConnectTimeoutMs = 3000 };
    try { new SstpClient(cfgF, cap).Connect(); } catch { }
    Check("DNS failure -> falls back to the listed IP", cap.Lines.Any(l => l.Contains("using the listed IP 127.0.0.1")) && cap.Lines.Any(l => l.Contains("TCP connected")));
    var cap2 = new CaptureLogger();
    var cfgL = new VpnConfig { Host = "localhost", Port = echoPort, FallbackIp = lanIp.ToString(), ConnectTimeoutMs = 3000 };
    try { new SstpClient(cfgL, cap2).Connect(); } catch { }
    Check("Fake/private DNS answer (127.0.0.1) -> listed IP", cap2.Lines.Any(l => l.Contains("looks filtered/fake")));
}
else if (mode == "fetchrace")
{
    var sw = System.Diagnostics.Stopwatch.StartNew();
    var (u, list) = await VpnGateFetcher.FetchFirstAsync(args.Skip(1), null, logger);
    Check($"FetchFirst: {list.Count} servers from {u} in {sw.Elapsed.TotalSeconds:0.0}s", list.Count > 0);
    sw.Restart();
    var (mu, ml) = await VpnGateFetcher.FetchMirrorsFirstAsync(args.Skip(1), null, logger);
    Check($"FetchMirrorsFirst: {ml.Count} mirrors from {mu} in {sw.Elapsed.TotalSeconds:0.0}s", ml.Count > 0);
}
else if (mode == "fetch")
{
    var list = await VpnGateFetcher.FetchAsync(args[1], null, logger);
    Check($"Live fetch ({list.Count})", list.Count > 0);
    foreach (var s in list.OrderByDescending(s => s.SpeedMbps).Take(5)) Console.WriteLine($"  {s.Address} {s.Ip} {s.SpeedMbps} Mbps ping {s.PingMs} {s.Country} log={s.LoggingPolicy}");
}
else if (mode == "live")
{
    var (h, p) = AddressParser.Parse(args[1])!.Value;
    var ex = args.Skip(2).ToDictionary(a => a.Split('=')[0], a => a.Split('=', 2)[1]);
    var cfg = new VpnConfig
    {
        Host = h, Port = p, Mru = 1400, Mtu = 1400,
        SniEnabled = ex.ContainsKey("sni"), SniList = ex.TryGetValue("sni", out var sn) ? sn.Split(',').ToList() : new(),
        AuthMethod = ex.TryGetValue("auth", out var au) ? Enum.Parse<AuthMethod>(au) : AuthMethod.Auto,
        SslVersion = ex.TryGetValue("tls", out var tl) ? Enum.Parse<SslVersionOption>(tl) : SslVersionOption.Auto,
        Ipv6 = ex.ContainsKey("ipv6"),
        ProxyEnabled = ex.ContainsKey("proxy"), ProxyHost = ex.GetValueOrDefault("proxy", ":").Split(':')[0],
        ProxyPort = ex.ContainsKey("proxy") ? int.Parse(ex["proxy"].Split(':')[1]) : 0,
        ProxyUser = ex.GetValueOrDefault("puser", ""), ProxyPass = ex.GetValueOrDefault("ppass", ""),
    };
    var c = new SstpClient(cfg, logger);
    var q = new BlockingCollection<byte[]>();
    c.PacketSink = (b, o, l) => q.Add(b[o..(o + l)]);
    var sw = System.Diagnostics.Stopwatch.StartNew();
    try
    {
        var info = c.Connect();
        Console.WriteLine($"  connected in {sw.ElapsedMilliseconds} ms ip={info.LocalIPv4} dns={string.Join(",", info.DnsServers)} tls={info.TlsProtocol} {info.CipherSuite} auth={info.Auth} sni={info.Sni}");
        Check("Live connect", info.LocalIPv4 != null);
        var pkt = DnsPacket(info.LocalIPv4!.GetAddressBytes(), info.DnsServers.First(d => d.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).GetAddressBytes(), "example.com");
        c.SendIpPacket(pkt, 0, pkt.Length);
        bool got = false;
        var until = DateTime.UtcNow.AddSeconds(8);
        while (!got && DateTime.UtcNow < until)
            if (q.TryTake(out var r, 500) && r.Length > 28 && r[9] == 17 && r[21] == 53) { got = true; Console.WriteLine($"  DNS reply via tunnel: {r.Length} bytes, answers={(r[34] << 8) | r[35]}"); }
        Check("DNS through SSTP tunnel", got);
        c.Disconnect();
    }
    catch (Exception e) { Check("Live connect: " + e.Message, false); }
}
else if (mode == "mirrors")
{
    var list = args[1].StartsWith("http") ? await VpnGateFetcher.FetchMirrorsAsync(args[1], log: logger) : VpnGateFetcher.ParseMirrors(File.ReadAllText(args[1]));
    foreach (var m in list) Console.WriteLine($"  {m.Url}  ({m.Location})");
    Check($"Mirror list parsed ({list.Count})", list.Count >= 3 && list.All(m => m.Url.StartsWith("http")));
    Check("SitesUrl", VpnGateFetcher.SitesUrl("150.40.105.17:50406/en/") == "http://150.40.105.17:50406/en/sites.aspx"
        && VpnGateFetcher.SitesUrl("https://www.vpngate.net/ja/") == "https://www.vpngate.net/en/sites.aspx");
}
else if (mode == "measure")
{
    int port0 = int.Parse(args[1]), n = int.Parse(args[2]);
    System.Threading.Tasks.Parallel.For(0, n, i =>
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string res;
        try
        {
            using var h = new System.Net.Http.SocketsHttpHandler { Proxy = new WebProxy($"socks5://127.0.0.1:{port0 + i}"), UseProxy = true, ConnectTimeout = TimeSpan.FromMilliseconds(8000) };
            using var c = new System.Net.Http.HttpClient(h) { Timeout = TimeSpan.FromMilliseconds(8000) };
            using var r = c.GetAsync("http://www.gstatic.com/generate_204", System.Net.Http.HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
            res = ((int)r.StatusCode).ToString();
        }
        catch (Exception e) { res = e.GetType().Name + ": " + e.Message + " / " + e.InnerException?.Message; }
        Console.WriteLine($"{port0 + i}: {res} {sw.ElapsedMilliseconds}ms");
    });
}
else if (mode == "v2")
{
    // V2Ray link parser + Xray config generator. args: v2 <subs.txt> <outdir>
    var vless = V2Link.Parse("vless://bc5e3e6c-1c3e-4a59-9e2e-1c6b5e7a9f10@[2001:db8::1]:8443?type=xhttp&security=reality&pbk=Ckp7lwUw8NlOIfn2K4bwvGyEd9oRfaztVZ0Ug5hNTF0&sid=ab&sni=a.com&fp=firefox&mode=packet-up&path=%2Fx#%F0%9F%87%A9%F0%9F%87%AA%20Test");
    Check("vless ipv6 + reality + xhttp", vless != null && vless.Host == "2001:db8::1" && vless.Port == 8443 && vless.Network == "xhttp" && vless.Security == "reality" && vless.Path == "/x" && vless.Mode == "packet-up");
    Check("flag from remark", vless?.CountryCode == "de" && vless.Name == "Test");
    Check("emoji stripped from names", V2Link.StripFlags("@AZARBAYJB1\u2764\uFE0F 2 \U0001F680") == "@AZARBAYJB1 2" && V2Link.StripFlags("Japan \u00B7 Tokyo") == "Japan \u00B7 Tokyo");
    var vm = V2Link.Parse("vmess://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"v\":\"2\",\"ps\":\"vm\",\"add\":\"1.2.3.4\",\"port\":443,\"id\":\"bc5e3e6c-1c3e-4a59-9e2e-1c6b5e7a9f10\",\"aid\":\"0\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"h.com\",\"path\":\"/p\",\"tls\":\"tls\"}")).TrimEnd('='));
    Check("vmess json (numeric port, no padding)", vm != null && vm.Port == 443 && vm.Network == "ws" && vm.HostHeader == "h.com" && vm.Security == "tls");
    var ss1 = V2Link.Parse("ss://YWVzLTI1Ni1nY206cGFzcw@5.6.7.8:8388#ss1");
    var ss2 = V2Link.Parse("ss://" + Convert.ToBase64String("chacha20-ietf-poly1305:p@ss@9.9.9.9:443"u8.ToArray()) + "#ss2");
    var ss3 = V2Link.Parse("ss://2022-blake3-aes-128-gcm:a2V5%3D@1.1.1.1:80#ss3");
    Check("ss SIP002 base64 userinfo", ss1 != null && ss1.Method == "aes-256-gcm" && ss1.User == "pass" && ss1.Port == 8388);
    Check("ss legacy full base64 (password with @)", ss2 != null && ss2.User == "p@ss" && ss2.Host == "9.9.9.9");
    Check("ss plain userinfo", ss3 != null && ss3.User == "a2V5=");
    var hy = V2Link.Parse("hy2://pw%40x@h.example.com:443/?sni=s.com&obfs=salamander&obfs-password=ob&insecure=1&mport=20000-30000#h");
    Check("hy2 link", hy != null && hy.Protocol == "hysteria2" && hy.User == "pw@x" && hy.Obfs == "salamander" && hy.Insecure && hy.Ports == "20000-30000");
    Check("tuic skipped", V2Link.ParseMany("tuic://a@b:1#x\nvless://bad").unsupported == 1);
    foreach (var s0 in new[] { vless, vm, ss1, ss2, ss3, hy })
    {
        var re = V2Link.Parse(V2Link.ToLink(s0!));
        Check($"share link round trip {s0!.Protocol}", re != null && re.Key == s0.Key && re.Name == s0.Name);
    }
    var acc = XrayConfig.ParseAccess("2026/12/06 06:14:10.546062 from tcp:127.0.0.1:46668 accepted tcp:www.gstatic.com:80 [mixed-in >> proxy]");
    Check("access log line", acc != null && acc.Dest == "www.gstatic.com:80" && acc.Action == RequestAction.Proxied && acc.Proto == "TCP");
    var acc2 = XrayConfig.ParseAccess("2026/12/06 06:14:10.558559 from 127.0.0.1:46670 accepted //example.org:443 [mixed-in -> block]");
    Check("access log blocked", acc2 != null && acc2.Action == RequestAction.Blocked && acc2.Dest == "example.org:443");
    {
        // v1.5: shared settings → Xray (custom SNI only for plain TLS, TLS version, upstream HTTP proxy via dialerProxy)
        var tlsLink = V2Link.Parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=orig.example.com&type=ws&path=%2Fp#t");
        var realLink = V2Link.Parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.microsoft.com&pbk=Xn1Ac0Lr3F7HhZ6Zl7mVvP1a2b3c4d5e6f7g8h9i0jA&sid=ab12&type=tcp&fp=chrome#r");
        var o15 = new XrayOptions { Sni = "cover.example.net", TlsVersion = "1.3", UpstreamHost = "10.0.0.5", UpstreamPort = 3128, UpstreamUser = "u", UpstreamPass = "p" };
        var j1 = XrayConfig.Build(tlsLink!, o15);
        Check("v1.5 custom SNI on plain TLS", j1.Contains("\"serverName\": \"cover.example.net\"") && j1.Contains("\"minVersion\": \"1.3\""));
        Check("v1.5 upstream proxy outbound", j1.Contains("\"dialerProxy\": \"upstream-http\"") && j1.Contains("\"protocol\": \"http\"") && j1.Contains("3128"));
        var j2 = XrayConfig.Build(realLink!, o15);
        Check("v1.5 REALITY keeps its own SNI", j2.Contains("\"serverName\": \"www.microsoft.com\"") && !j2.Contains("cover.example.net"));
        Check("v1.5 TUN name differs from Wintun adapter", new XrayOptions().TunName != "Tunnelix");
    }
    if (args.Length > 2)
    {
        var (ok, uns, bad) = V2Link.ParseMany(File.ReadAllText(args[1]));
        var dd = V2Link.Dedup(ok);
        Console.WriteLine($"parsed {ok.Count}, unique {dd.Count}, unsupported {uns}, bad {bad}");
        foreach (var g in dd.GroupBy(x => x.Protocol)) Console.WriteLine($"  {g.Key}: {g.Count()}");
        Console.WriteLine($"  with flag: {dd.Count(x => x.CountryCode.Length == 2)}");
        Directory.CreateDirectory(args[2]);
        var o = new XrayOptions { Fragment = true, Mux = true, Dns = new() { "https://1.1.1.1/dns-query", "8.8.8.8" } };
        for (int i = 0, n = 0; i < dd.Count; i += 400, n++)
            File.WriteAllText(Path.Combine(args[2], $"t{n:00}.json"), XrayConfig.BuildTest(dd.Skip(i).Take(400).ToList(), 20000, o));
        var full = new XrayOptions { Tun = true, Fragment = true, Mux = true, MetricsPort = 11111, BypassDomains = new() { "ir" }, BypassCidrs = new() { "2.144.0.0/14" }, Dns = new() { "1.1.1.1" } };
        File.WriteAllText(Path.Combine(args[2], "full-tun.json"), XrayConfig.Build(dd[0], full));
        full.Tun = false; full.ProxyLan = true; full.ProxyUser = "u"; full.ProxyPass = "p";
        File.WriteAllText(Path.Combine(args[2], "full-proxy.json"), XrayConfig.Build(dd.First(x => x.Protocol == "hysteria2"), full));
        File.WriteAllText(Path.Combine(args[2], "links.txt"), string.Join("\n", dd.Select(V2Link.ToLink)));
    }
}
else if (mode == "proxy")
{
    var (h, p) = AddressParser.Parse(args[1])!.Value;
    var ex = args.Skip(2).ToDictionary(a => a.Split('=')[0], a => a.Split('=', 2)[1]);
    var c = new SstpClient(new VpnConfig { Host = h, Port = p, Mru = 1400, Mtu = 1400 }, logger);
    try
    {
        var info = c.Connect();
        Console.WriteLine($"  connected ip={info.LocalIPv4} dns={string.Join(",", info.DnsServers)} mtu={info.Mtu}");
        var stack = new NetStack(info.LocalIPv4!, info.Mtu, (b, o, l) => c.SendIpPacket(b, o, l), logger);
        c.PacketSink = stack.Input;
        var dns = new TunnelDns(stack, info.DnsServers);
        int port = ex.TryGetValue("port", out var ps) ? int.Parse(ps) : 10809;
        var proxy = new ProxyServer(stack, dns, IPAddress.Loopback, port, logger);
        proxy.Start();
        var ips = dns.Resolve("example.com");
        Console.WriteLine($"  DNS example.com -> {string.Join(",", ips)}");
        Check("DNS through user-space stack", ips.Count > 0);
        async Task<string?> Get(string url, string proxyUri)
        {
            try
            {
                using var hc = new HttpClient(new HttpClientHandler { Proxy = new WebProxy(proxyUri), UseProxy = true }) { Timeout = TimeSpan.FromSeconds(40) };
                return (await hc.GetStringAsync(url)).Trim();
            }
            catch (Exception e) { Console.WriteLine($"  GET {url} via {proxyUri} failed: {e.Message}"); return null; }
        }
        var ip1 = await Get("http://api.ipify.org", $"http://127.0.0.1:{port}");
        Console.WriteLine($"  exit IP (plain HTTP): {ip1}");
        Check("Plain HTTP via proxy", ip1 != null && System.Text.RegularExpressions.Regex.IsMatch(ip1, @"^\d+\.\d+\.\d+\.\d+$"));
        var ip2 = await Get("https://api.ipify.org", $"http://127.0.0.1:{port}");
        Check("HTTPS via HTTP CONNECT", ip2 != null && ip2 == ip1);
        var ip3 = await Get("https://api.ipify.org", $"socks5://127.0.0.1:{port}");
        Check("HTTPS via SOCKS5", ip3 != null && ip3 == ip1);
        if (ex.TryGetValue("mb", out var mbs))
        {
            int mb = int.Parse(mbs);
            var sw2 = System.Diagnostics.Stopwatch.StartNew();
            long n = 0;
            try
            {
                using var hc = new HttpClient(new HttpClientHandler { Proxy = new WebProxy($"socks5://127.0.0.1:{port}"), UseProxy = true }) { Timeout = TimeSpan.FromSeconds(90) };
                using var st = await hc.GetStreamAsync($"https://speed.cloudflare.com/__down?bytes={mb * 1000000}");
                var b = new byte[65536]; int k; while ((k = await st.ReadAsync(b)) > 0) n += k;
            }
            catch (Exception e) { Console.WriteLine("  download error " + e.Message); }
            Console.WriteLine($"  downloaded {n} bytes in {sw2.Elapsed.TotalSeconds:F1} s = {n / sw2.Elapsed.TotalSeconds / 1e6 * 8:F2} Mbit/s");
            Check($"Bulk download {mb} MB", n == mb * 1000000L);
        }
        if (ex.TryGetValue("hold", out var hs)) { Console.WriteLine($"  holding proxy {hs}s on 127.0.0.1:{port}"); Thread.Sleep(int.Parse(hs) * 1000); }
        Console.WriteLine($"  stack connections left: {stack.ConnectionCount}, proxy total={proxy.Total}");
        proxy.Stop(); stack.Close(); c.Disconnect();
    }
    catch (Exception e) { Check("Proxy test: " + e.Message, false); }
}
else if (mode == "gate15")
{
    // v1.5: per-protocol VPN Gate list + probe; args: <site> <sstp|l2tp|ovpn> [n]
    var proto = args[2] switch { "l2tp" => VpnGateProtocol.L2tp, "ovpn" => VpnGateProtocol.OpenVpn, _ => VpnGateProtocol.Sstp };
    var list = await VpnGateFetcher.FetchAsync(args[1], null, logger, default, proto);
    Check($"{proto} list not empty", list.Count > 0);
    int n = args.Length > 3 ? int.Parse(args[3]) : 5;
    foreach (var s in list.OrderByDescending(x => x.SpeedMbps).Take(n))
    {
        string probe;
        try
        {
            probe = proto == VpnGateProtocol.L2tp ? $"IKE {IpsecTransport.Probe(s.BestHost)} ms"
                : proto == VpnGateProtocol.OpenVpn ? (s.OvpnUdpPort > 0 ? $"UDP {OpenVpnClient.Probe(s.BestHost, s.OvpnUdpPort, false)} ms" : $"TCP {OpenVpnClient.Probe(s.BestHost, s.OvpnTcpPort, true)} ms")
                : "-";
        }
        catch (Exception e) { probe = "probe failed: " + e.Message; }
        Console.WriteLine($"  {s.BestHost} {s.CountryCode} {s.SpeedMbps} Mbps tcp={s.OvpnTcpPort} udp={s.OvpnUdpPort} l2tp={s.HasL2tp} sid={s.OvpnSid.Length > 0} -> {probe}");
    }
    if (proto == VpnGateProtocol.OpenVpn && args.Length > 4)
    {
        bool wantTcp = args.Length > 5 && args[5] == "tcp";
        int idx = args.Length > 6 ? int.Parse(args[6]) : 0;
        var s = list.OrderByDescending(x => x.SpeedMbps).Where(x => wantTcp ? x.OvpnTcpPort > 0 : x.OvpnUdpPort > 0).ElementAt(idx);
        var text = await VpnGateFetcher.DownloadOpenVpnAsync(s, wantTcp, null, logger);
        File.WriteAllText(args[4], text);
        var pr = OvpnProfile.Parse(text);
        Console.WriteLine("  profile: " + pr.Describe());
        Check("Download + parse .ovpn", pr.Remotes.Count > 0);
    }
}
else if (mode == "tunnel")
{
    // v1.5: tunnel ovpn=<file>|l2tp=<host> [auth=Pap] [mb=10]
    var ex = args.Skip(1).ToDictionary(a => a.Split('=')[0], a => a.Split('=', 2)[1]);
    var cfg = new VpnConfig { Mru = 1400, Mtu = 1400, AuthMethod = ex.TryGetValue("auth", out var au) ? Enum.Parse<AuthMethod>(au) : AuthMethod.Auto };
    IIpTunnel c;
    if (ex.TryGetValue("ovpn", out var of))
    {
        var pr = OvpnProfile.Parse(File.ReadAllText(of));
        if (ex.TryGetValue("tcp", out var tcpf))
        {
            var tp = OvpnProfile.Parse(File.ReadAllText(tcpf));
            pr = tp;
        }
        var oc = new OpenVpnClient(pr, cfg, logger, "linux");
        if (ex.TryGetValue("cred", out var cr)) oc.SendCredentials = cr == "1";
        if (ex.TryGetValue("lport", out var lps)) OpenVpnClient.ForcedLocalPort = int.Parse(lps);
        if (ex.TryGetValue("user", out var us)) { cfg.Username = us; cfg.Password = ex.GetValueOrDefault("pass", ""); }
        c = oc;
    }
    else { cfg.Host = ex["l2tp"]; c = new L2tpClient(cfg, logger); }
    var sw = System.Diagnostics.Stopwatch.StartNew();
    try
    {
        var info = c.Connect();
        Console.WriteLine($"  connected in {sw.ElapsedMilliseconds} ms ip={info.LocalIPv4} dns={string.Join(",", info.DnsServers)} mtu={info.Mtu} {info.TlsProtocol} {info.CipherSuite} auth={info.Auth}");
        Check("Tunnel connect", info.LocalIPv4 != null);
        var stack = new NetStack(info.LocalIPv4!, info.Mtu, (b, o, l) => c.SendIpPacket(b, o, l), logger);
        c.PacketSink = stack.Input;
        var dns = new TunnelDns(stack, info.DnsServers);
        var ips = dns.Resolve("example.com");
        Check("DNS through tunnel", ips.Count > 0);
        var proxy = new ProxyServer(stack, dns, IPAddress.Loopback, 10819, logger);
        proxy.Start();
        try
        {
            using var hc = new HttpClient(new HttpClientHandler { Proxy = new WebProxy("socks5://127.0.0.1:10819"), UseProxy = true }) { Timeout = TimeSpan.FromSeconds(40) };
            var ip = (await hc.GetStringAsync("https://api.ipify.org")).Trim();
            Console.WriteLine($"  exit IP: {ip}");
            Check("HTTPS through tunnel", ip.Length > 6);
            if (ex.TryGetValue("mb", out var mbs))
            {
                var sw2 = System.Diagnostics.Stopwatch.StartNew(); long n = 0;
                using var st = await hc.GetStreamAsync("https://proof.ovh.net/files/10Mb.dat");
                var b = new byte[65536]; int k; while ((k = await st.ReadAsync(b)) > 0) n += k;
                Console.WriteLine($"  downloaded {n} bytes in {sw2.Elapsed.TotalSeconds:F1} s = {n / sw2.Elapsed.TotalSeconds / 1e6 * 8:F2} Mbit/s rx={c.RxBytes} tx={c.TxBytes}");
                Check("Bulk download", n >= 10_000_000);
            }
        }
        catch (Exception e) { Check("HTTPS: " + e.Message, false); }
        if (ex.TryGetValue("idle", out var idle)) { Thread.Sleep(int.Parse(idle) * 1000); Check("Still up after idle", !c.IsClosed); }
        proxy.Stop(); stack.Close(); c.Disconnect();
    }
    catch (Exception e) { Check("Tunnel: " + e.Message, false); }
}
Console.WriteLine(failures == 0 ? "ALL OK" : $"{failures} FAILURE(S)");
return failures == 0 ? 0 : 1;

static byte[] DnsPacket(byte[] src, byte[] dst, string name)
{
    var q = new List<byte> { 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    foreach (var l in name.Split('.')) { q.Add((byte)l.Length); q.AddRange(System.Text.Encoding.ASCII.GetBytes(l)); }
    q.AddRange(new byte[] { 0, 0, 1, 0, 1 });
    int udpLen = 8 + q.Count, total = 20 + udpLen;
    var p = new byte[total];
    p[0] = 0x45; p[2] = (byte)(total >> 8); p[3] = (byte)total; p[8] = 64; p[9] = 17;
    src.CopyTo(p, 12); dst.CopyTo(p, 16);
    uint s = 0; for (int i = 0; i < 20; i += 2) s += (uint)((p[i] << 8) | p[i + 1]);
    while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
    s = ~s & 0xFFFF; p[10] = (byte)(s >> 8); p[11] = (byte)s;
    p[20] = 0x9C; p[21] = 0x40; p[23] = 53; p[24] = (byte)(udpLen >> 8); p[25] = (byte)udpLen;
    q.ToArray().CopyTo(p, 28);
    return p;
}

class CaptureLogger : IVpnLogger { public readonly List<string> Lines = new(); public void Log(char level, string msg) { lock (Lines) Lines.Add(msg); Console.WriteLine($"  [{level}] {msg}"); } }
class FailDialer : IDialer { public int Calls; public IProxyConn Open(string host, int port) { Interlocked.Increment(ref Calls); throw new IOException("tunnel not available in test"); } }
class ConsoleLogger : IVpnLogger { public void Log(char level, string msg) => Console.WriteLine($"  [{level}] {msg}"); }
