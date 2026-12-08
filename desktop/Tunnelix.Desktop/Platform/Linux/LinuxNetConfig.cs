using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Tunnelix.Desktop.Engine;

namespace Tunnelix.Desktop.Platform.Linux;

/// <summary>
/// Linux counterpart of <see cref="NetConfig"/> (runs inside the root service): addresses / MTU with <c>ip</c>, the
/// server host route + two /1 default routes, bypass routes via the original gateway, DNS through systemd-resolved
/// (or /etc/resolv.conf when resolved is not running) and DNS-leak / kill-switch rules in an nftables table.
/// </summary>
internal sealed partial class LinuxNetConfig : INetSetup
{
    readonly IVpnLogger log = LogHub.Instance;
    const string Table = "tunnelix", KillTable = "tunnelix_ks";
    const string ResolvBackup = "/run/tunnelix/resolv.conf.bak";
    string? ifName;
    (string gw, string dev)? physical;
    BypassRules rules = BypassRules.Empty;
    readonly List<string> addedRoutes = new();          // "ip route" arguments to delete on Revert
    readonly HashSet<uint> dnsRouted = new();
    bool dnsTableAdded, resolvedUsed, resolvWritten;
    readonly BlockingCollection<string> routeQueue = new();
    Thread? routeWorker;

    // ------------------------------------------------------------------ helpers

    [GeneratedRegex(@"via (\S+) dev (\S+)")] private static partial Regex ViaDev();
    [GeneratedRegex(@"dev (\S+)")] private static partial Regex DevOnly();

    /// <summary>Gateway + interface of the current route to <paramref name="addr"/> (before the tunnel routes exist).</summary>
    static (string gw, string dev)? RouteTo(IPAddress addr)
    {
        var o = Output("ip", $"-4 route get {addr}");
        if (o == null) return null;
        var m = ViaDev().Match(o);
        if (m.Success) return (m.Groups[1].Value, m.Groups[2].Value);
        var d = DevOnly().Match(o);
        return d.Success ? ("", d.Groups[1].Value) : null;
    }

    static string Via((string gw, string dev) r) => (r.gw.Length > 0 ? $"via {r.gw} " : "") + $"dev {r.dev}";

    public static bool ResolvedActive() =>
        File.Exists("/run/systemd/resolve/io.systemd.Resolve") || Output("systemctl", "is-active systemd-resolved")?.Trim() == "active";

    // ------------------------------------------------------------------ apply / revert

    public void Apply(uint idx, NegotiatedInfo info, BypassRules? bypass = null, bool blockDnsLeak = false)
    {
        ifName = IfName(idx);
        rules = bypass ?? BypassRules.Empty;
        physical = RouteTo(IPAddress.Parse("1.1.1.1"));
        if (physical is { } ph0 && ph0.dev == ifName) physical = null;

        // 1) keep the tunnel connection itself on the physical network
        var srv = info.ServerAddress;
        if (srv != null && srv.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(srv))
        {
            if (RouteTo(srv) is { } best && best.dev != ifName)
            {
                if (Ip($"route replace {srv}/32 {Via(best)}")) addedRoutes.Add($"{srv}/32 {Via(best)}");
                log.D($"Host route for {(info.ViaProxy ? "proxy" : "server")} {srv} via {(best.gw.Length > 0 ? best.gw : "on-link")} ({best.dev})");
            }
            else log.W($"Could not determine the physical route to {srv}");
        }

        // 2) addresses, MTU, link up
        Ip($"link set dev {ifName} mtu {info.Mtu} up");
        if (info.LocalIPv4 != null) Ip($"-4 addr replace {info.LocalIPv4}/32 dev {ifName}");
        if (info.LocalIPv6 != null) Ip($"-6 addr replace {info.LocalIPv6}/64 dev {ifName}");

        // 3) default routes through the tunnel (two /1 routes override the physical default route)
        if (info.LocalIPv4 != null)
        {
            Ip($"-4 route replace 0.0.0.0/1 dev {ifName}");
            Ip($"-4 route replace 128.0.0.0/1 dev {ifName}");
        }
        if (srv == null || srv.AddressFamily == AddressFamily.InterNetwork)
        {
            // IPv6 into the tunnel too – without IPv6 inside it, it is dropped there instead of leaking outside
            Ip($"-6 route replace ::/1 dev {ifName}", quiet: true);
            Ip($"-6 route replace 8000::/1 dev {ifName}", quiet: true);
            if (info.LocalIPv6 == null && info.LocalIPv4 != null) log.I("IPv6 is not available in the tunnel – IPv6 traffic is blocked to prevent leaks");
        }

        // 4) bypass list: IP ranges keep using the original gateway (one ip -batch call – the Iran preset has thousands)
        if (rules.HasIps)
        {
            if (physical is not { } ph) log.W("Bypass: original gateway not found – IP rules not applied");
            else
            {
                var sb = new StringBuilder();
                int n = 0;
                foreach (var (net, prefix) in rules.Cidrs())
                {
                    if (prefix == 0) continue;
                    var r = $"{BypassRules.ToIp(net)}/{prefix} {Via(ph)}";
                    sb.Append("route replace ").Append(r).Append('\n');
                    addedRoutes.Add(r); n++;
                }
                bool ok = Batch(sb.ToString());
                log.I($"Bypass: {n} IP range(s) routed directly via {(ph.gw.Length > 0 ? ph.gw : ph.dev)}" + (ok ? "" : " (some failed)"));
            }
        }
        if (rules.HasDomains)
        {
            log.I("Bypass: domain rules active – addresses are learned from DNS answers (apps using DNS-over-HTTPS are not covered)");
            routeWorker = new Thread(RouteWorker) { IsBackground = true, Name = "bypass-routes" };
            routeWorker.Start();
        }
        if (rules.Invalid.Count > 0) log.W("Bypass: ignored invalid entries: " + string.Join(", ", rules.Invalid.Take(8)));

        // 5) DNS
        var dns = info.DnsServers.ToList();
        if (dns.Count > 0) SetDns(dns);

        // 6) DNS leak protection: port 53 only through the tunnel (and loopback for the local resolver stub)
        if (blockDnsLeak) AddDnsLeakRule();
        log.I($"Linux network configured on '{ifName}'");
    }

    void SetDns(List<IPAddress> dns)
    {
        if (ResolvedActive())
        {
            resolvedUsed = true;
            Run("resolvectl", $"dns {ifName} {string.Join(' ', dns)}");
            Run("resolvectl", $"domain {ifName} ~.");                 // route every lookup to the tunnel link
            Run("resolvectl", $"default-route {ifName} true", quiet: true);
            Run("resolvectl", "flush-caches", quiet: true);
            log.D($"systemd-resolved: DNS {string.Join(", ", dns)} on {ifName}");
            return;
        }
        // no systemd-resolved: replace /etc/resolv.conf for the session (restored on disconnect / service start)
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(ResolvBackup)!);
            if (!File.Exists(ResolvBackup) && File.Exists("/etc/resolv.conf"))
                File.WriteAllText(ResolvBackup, File.ReadAllText("/etc/resolv.conf"));
            File.WriteAllText("/etc/resolv.conf.tunnelix", "# written by Tunnelix while connected\n" + string.Concat(dns.Select(d => $"nameserver {d}\n")));
            File.Move("/etc/resolv.conf.tunnelix", "/etc/resolv.conf", true);
            resolvWritten = true;
            log.D("DNS: /etc/resolv.conf replaced for this session");
        }
        catch (Exception e) { log.W("DNS: could not update /etc/resolv.conf: " + e.Message); }
    }

    static void RestoreResolvConf()
    {
        try
        {
            if (!File.Exists(ResolvBackup)) return;
            File.WriteAllText("/etc/resolv.conf", File.ReadAllText(ResolvBackup));
            File.Delete(ResolvBackup);
        }
        catch { }
    }

    void AddDnsLeakRule()
    {
        Nft($"delete table inet {Table}", quiet: true);
        var script = $$"""
            table inet {{Table}} {
              chain out {
                type filter hook output priority 0; policy accept;
                oifname { "lo", "{{ifName}}" } accept
                udp dport 53 drop
                tcp dport 53 drop
              }
            }
            """;
        if (NftScript(script)) { dnsTableAdded = true; log.I("DNS leak protection: DNS queries outside the tunnel are blocked (nftables table \"" + Table + "\")"); }
        else log.W("DNS leak protection: the nftables rule could not be added (is nft installed?)");
    }

    public void Revert()
    {
        routeQueue.CompleteAdding();
        try { routeWorker?.Join(2000); } catch { }
        if (dnsTableAdded) { Nft($"delete table inet {Table}", quiet: true); dnsTableAdded = false; }
        if (resolvedUsed && ifName != null) { Run("resolvectl", $"revert {ifName}", quiet: true); Run("resolvectl", "flush-caches", quiet: true); }
        if (resolvWritten) { RestoreResolvConf(); resolvWritten = false; }
        // routes through the TUN device disappear with it; the ones via the physical gateway must be removed
        List<string> del;
        lock (addedRoutes) { del = addedRoutes.ToList(); addedRoutes.Clear(); dnsRouted.Clear(); }
        if (del.Count > 0) Batch(string.Concat(del.Select(r => $"route del {r}\n")), quiet: true);
    }

    // ------------------------------------------------------------------ bypass: DNS observation (domain rules)

    public void Observe(byte[] b, int o, int l)
    {
        if (!rules.HasDomains || physical == null || l < 28 || routeQueue.IsAddingCompleted) return;
        if ((b[o] >> 4) != 4 || b[o + 9] != 17) return;
        int ihl = (b[o] & 0x0F) * 4;
        int u = o + ihl;
        if (u + 8 > o + l || ((b[u] << 8) | b[u + 1]) != 53) return;
        try
        {
            var (name, ips) = NetConfig.DnsAnswer(b, u + 8, o + l);
            if (name == null || ips.Count == 0 || !rules.MatchDomain(name)) return;
            foreach (var ip in ips)
            {
                lock (addedRoutes)
                {
                    if (rules.MatchIp(ip) || !dnsRouted.Add(ip)) continue;
                    var r = $"{BypassRules.ToIp(ip)}/32 {Via(physical.Value)}";
                    addedRoutes.Add(r);
                    routeQueue.TryAdd(r);
                    log.D($"bypass: {name} -> {BypassRules.ToIp(ip)} direct");
                }
            }
        }
        catch { }
    }

    void RouteWorker()
    {
        try { foreach (var r in routeQueue.GetConsumingEnumerable()) Ip($"route replace {r}", quiet: true); }
        catch { }
    }

    // ------------------------------------------------------------------ kill switch (nftables)

    static readonly string[] LanV4 = { "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32" };

    public static bool EngageKillSwitch(IEnumerable<IPAddress> keep, bool serverSwitch = false)
    {
        var log = LogHub.Instance;
        Nft($"delete table inet {KillTable}", quiet: true);
        var v4 = LanV4.Concat(keep.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct().Select(a => a + "/32")).ToList();
        var v6 = new[] { "fe80::/10", "fc00::/7", "ff00::/8" }.Concat(keep.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6).Distinct().Select(a => a + "/128")).ToList();
        var script = $$"""
            table inet {{KillTable}} {
              chain out {
                type filter hook output priority -10; policy accept;
                oifname "lo" accept
            {{string.Concat(v4.Select(a => $"    ip daddr {a} accept\n"))}}
            {{string.Concat(v6.Select(a => $"    ip6 daddr {a} accept\n"))}}
                meta nfproto ipv4 reject
                meta nfproto ipv6 reject
              }
            }
            """;
        // one rule per range: overlapping ranges in one anonymous set would make nft refuse the whole table
        bool ok = NftScript(script);
        if (ok && serverSwitch) log.I("Server switch: internet blocked until the new tunnel is up (local network stays reachable)");
        else if (ok) log.W("Kill switch ON: internet blocked until the VPN is back or you press Disconnect (local network stays reachable)");
        else log.E("Kill switch: the nftables rule could not be added (is nft installed?)");
        return ok;
    }

    public static void ReleaseKillSwitch(bool quiet = false)
    {
        Nft($"delete table inet {KillTable}", quiet: true);
        if (!quiet) LogHub.Instance.I("Kill switch released – internet unblocked");
    }

    /// <summary>Service start: rules / DNS left behind when the service was killed while connected.</summary>
    public static void CleanupStale()
    {
        Nft($"delete table inet {Table}", quiet: true);
        Nft($"delete table inet {KillTable}", quiet: true);
        RestoreResolvConf();
    }

    // ------------------------------------------------------------------ process helpers

    static string IfName(uint idx)
    {
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                if (ni.Name == "tunnelix0" || ni.GetIPProperties().GetIPv4Properties()?.Index == idx) return ni.Name;
        }
        catch { }
        return "tunnelix0";
    }

    static bool Ip(string args, bool quiet = false) => Run("ip", args, quiet);
    static bool Nft(string args, bool quiet = false) => Run("nft", args, quiet);
    static bool NftScript(string script) => Run("nft", "-f -", stdin: script);
    static bool Batch(string lines, bool quiet = false) => lines.Length == 0 || Run("ip", "-force -batch -", quiet, lines);

    static string? Output(string exe, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd();
            p.WaitForExit(5000);
            return p.ExitCode == 0 ? o : null;
        }
        catch { return null; }
    }

    static bool Run(string exe, string args, bool quiet = false, string? stdin = null)
    {
        var log = LogHub.Instance;
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = stdin != null,
            };
            using var p = Process.Start(psi)!;
            if (stdin != null) { p.StandardInput.Write(stdin); p.StandardInput.Close(); }
            var err = p.StandardError.ReadToEndAsync();
            p.StandardOutput.ReadToEnd();
            if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } log.W($"{exe} {args}: timed out"); return false; }
            if (p.ExitCode != 0) { if (!quiet) log.W($"{exe} {args} -> exit {p.ExitCode}: {err.Result.Trim()}"); return false; }
            if (!quiet) log.D($"{exe} {args}");
            return true;
        }
        catch (Exception e) { if (!quiet) log.E($"{exe} {args} failed: {e.Message}"); return false; }
    }
}
