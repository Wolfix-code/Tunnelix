using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Tunnelix.Core;

namespace Tunnelix.Desktop.Engine;

/// <summary>Configures IP address, MTU, DNS and routes for the tunnel interface and restores them afterwards.</summary>
internal sealed class NetConfig : INetSetup
{
    [StructLayout(LayoutKind.Sequential)]
    struct MIB_IPFORWARDROW
    {
        public uint dwForwardDest, dwForwardMask, dwForwardPolicy, dwForwardNextHop, dwForwardIfIndex, dwForwardType,
            dwForwardProto, dwForwardAge, dwForwardNextHopAS, dwForwardMetric1, dwForwardMetric2, dwForwardMetric3,
            dwForwardMetric4, dwForwardMetric5;
    }
    [DllImport("iphlpapi.dll")] static extern int GetBestRoute(uint dest, uint src, out MIB_IPFORWARDROW row);

    readonly IVpnLogger log = LogHub.Instance;
    string? hostRouteCmd;
    (IPAddress nextHop, uint ifIndex)? physical;     // original default route (for bypass routes)
    BypassRules rules = BypassRules.Empty;
    readonly List<IntPtr> bypassRoutes = new();
    readonly HashSet<uint> dnsRouted = new();
    bool dnsRuleAdded;
    const string DnsRuleName = "Tunnelix DNS leak protection";

    /// <summary>Finds the current physical route to <paramref name="addr"/> (must run before the tunnel routes exist).</summary>
    public (IPAddress nextHop, uint ifIndex)? BestRoute(IPAddress addr)
    {
        if (addr.AddressFamily != AddressFamily.InterNetwork) return null;
        uint dest = BitConverter.ToUInt32(addr.GetAddressBytes(), 0);
        if (GetBestRoute(dest, 0, out var row) != 0) return null;
        return (new IPAddress(BitConverter.GetBytes(row.dwForwardNextHop)), row.dwForwardIfIndex);
    }

    public void Apply(uint idx, NegotiatedInfo info, BypassRules? bypass = null, bool blockDnsLeak = false)
    {
        string ifName = ResolveAlias(idx);
        string q(string s) => "\"" + s + "\"";
        rules = bypass ?? BypassRules.Empty;
        physical = BestRoute(IPAddress.Parse("1.1.1.1"));
        if (physical is { } phys && phys.ifIndex == idx) physical = null;

        // 1) keep the SSTP connection itself on the physical network
        var srv = info.ServerAddress;
        if (srv != null && srv.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(srv))
        {
            var best = BestRoute(srv);
            if (best != null && best.Value.ifIndex != idx)
            {
                var (nh, bif) = best.Value;
                Netsh($"interface ipv4 add route prefix={srv}/32 interface={bif} nexthop={nh} metric=1 store=active");
                hostRouteCmd = $"interface ipv4 delete route prefix={srv}/32 interface={bif} nexthop={nh} store=active";
                log.D($"Host route for {(info.ViaProxy ? "proxy" : "server")} {srv} via {nh} (if {bif})");
            }
            else log.W($"Could not determine the physical route to {srv}");
        }

        // 2) addresses, MTU, metric
        if (info.LocalIPv4 != null)
        {
            if (!Netsh($"interface ipv4 set address name={q(ifName)} source=static address={info.LocalIPv4} mask=255.255.255.255 gateway=none"))
                Netsh($"interface ipv4 set address name={q(ifName)} source=static address={info.LocalIPv4} mask=255.255.255.0 gateway=none");
            Netsh($"interface ipv4 set subinterface {q(ifName)} mtu={info.Mtu} store=active");
            Netsh($"interface ipv4 set interface {q(ifName)} metric=1");
        }
        if (info.LocalIPv6 != null)
        {
            Netsh($"interface ipv6 add address interface={q(ifName)} address={info.LocalIPv6}/64 store=active");
            Netsh($"interface ipv6 set subinterface {q(ifName)} mtu={Math.Max(1280, info.Mtu)} store=active");
            Netsh($"interface ipv6 set interface {q(ifName)} metric=1");
        }

        // 3) DNS (only on the tunnel interface; it has the lowest metric so Windows prefers it)
        var v4dns = info.DnsServers.Where(d => d.AddressFamily == AddressFamily.InterNetwork).ToList();
        var v6dns = info.DnsServers.Where(d => d.AddressFamily == AddressFamily.InterNetworkV6).ToList();
        for (int i = 0; i < v4dns.Count; i++)
            Netsh(i == 0 ? $"interface ipv4 set dnsservers name={q(ifName)} source=static address={v4dns[i]} register=none validate=no"
                         : $"interface ipv4 add dnsservers name={q(ifName)} address={v4dns[i]} index={i + 1} validate=no");
        for (int i = 0; i < v6dns.Count; i++)
            Netsh(i == 0 ? $"interface ipv6 set dnsservers name={q(ifName)} source=static address={v6dns[i]} register=none validate=no"
                         : $"interface ipv6 add dnsservers name={q(ifName)} address={v6dns[i]} index={i + 1} validate=no");

        // 4) default routes through the tunnel (two /1 routes override the physical default route)
        if (info.LocalIPv4 != null)
        {
            Netsh($"interface ipv4 add route prefix=0.0.0.0/1 interface={idx} nexthop=0.0.0.0 metric=1 store=active");
            Netsh($"interface ipv4 add route prefix=128.0.0.0/1 interface={idx} nexthop=0.0.0.0 metric=1 store=active");
        }
        if (info.LocalIPv6 != null && (srv == null || srv.AddressFamily == AddressFamily.InterNetwork))
        {
            Netsh($"interface ipv6 add route prefix=::/1 interface={idx} metric=1 store=active");
            Netsh($"interface ipv6 add route prefix=8000::/1 interface={idx} metric=1 store=active");
        }
        else if (info.LocalIPv4 != null && (srv == null || srv.AddressFamily == AddressFamily.InterNetwork))
        {
            // No IPv6 inside the tunnel: route IPv6 into the tunnel anyway (where it is dropped) so that
            // applications fall back to IPv4 through the VPN instead of leaking over the physical network.
            Netsh($"interface ipv6 add route prefix=::/1 interface={idx} metric=1 store=active");
            Netsh($"interface ipv6 add route prefix=8000::/1 interface={idx} metric=1 store=active");
            log.I("IPv6 is not available in the tunnel – IPv6 traffic is blocked to prevent leaks");
        }
        // 5) bypass list: IP ranges keep using the original gateway
        if (rules.HasIps)
        {
            if (physical is not { } ph) log.W("Bypass: original gateway not found – IP rules not applied");
            else
            {
                int ok = 0, fail = 0;
                foreach (var (net, prefix) in rules.Cidrs())
                {
                    if (prefix == 0) { fail++; continue; }
                    if (AddRoute(net, prefix, ph.nextHop, ph.ifIndex) is { } h) { bypassRoutes.Add(h); ok++; } else fail++;
                }
                log.I($"Bypass: {ok} IP range(s) routed directly via {ph.nextHop} (if {ph.ifIndex})" + (fail > 0 ? $", {fail} failed" : ""));
            }
        }
        if (rules.HasDomains) log.I("Bypass: domain rules active – addresses are learned from DNS answers (apps using DNS-over-HTTPS are not covered)");
        if (rules.Invalid.Count > 0) log.W("Bypass: ignored invalid entries: " + string.Join(", ", rules.Invalid.Take(8)));

        // 6) S4: stop Windows from also asking the ISP's DNS servers outside the tunnel (parallel / "smart" name resolution)
        if (blockDnsLeak) AddDnsLeakRule(info.DnsServers);

        Run("ipconfig", "/flushdns", quiet: true);
        log.I($"Windows network configured on '{ifName}' (ifIndex {idx})");
    }

    public void Revert()
    {
        lock (bypassRoutes)
        {
            foreach (var h in bypassRoutes) { try { DeleteIpForwardEntry2(h); } catch { } Marshal.FreeHGlobal(h); }
            bypassRoutes.Clear(); dnsRouted.Clear();
        }
        if (dnsRuleAdded) { RemoveDnsLeakRule(); dnsRuleAdded = false; }
        if (hostRouteCmd != null) { Netsh(hostRouteCmd); hostRouteCmd = null; }
        Run("ipconfig", "/flushdns", quiet: true);
    }

    // ------------------------------------------------------------------ bypass: DNS observation (domain rules)

    /// <summary>
    /// Called for every packet coming from the server before it is handed to Windows. When it is a DNS answer for a
    /// bypassed domain, /32 routes for the returned IPv4 addresses are added first, so the application's following
    /// connection already goes direct.
    /// </summary>
    public void Observe(byte[] b, int o, int l)
    {
        if (!rules.HasDomains || physical == null || l < 28) return;
        if ((b[o] >> 4) != 4 || b[o + 9] != 17) return;                 // IPv4 / UDP
        int ihl = (b[o] & 0x0F) * 4;
        int u = o + ihl;
        if (u + 8 > o + l || ((b[u] << 8) | b[u + 1]) != 53) return;     // source port 53
        try
        {
            var (name, ips) = DnsAnswer(b, u + 8, o + l);
            if (name == null || ips.Count == 0 || !rules.MatchDomain(name)) return;
            var ph = physical.Value;
            foreach (var ip in ips)
            {
                lock (bypassRoutes)
                {
                    if (rules.MatchIp(ip) || !dnsRouted.Add(ip)) continue;
                    if (AddRoute(ip, 32, ph.nextHop, ph.ifIndex) is { } h) { bypassRoutes.Add(h); log.D($"bypass: {name} -> {BypassRules.ToIp(ip)} direct"); }
                }
            }
        }
        catch { }
    }

    /// <summary>Question name + IPv4 answers of a DNS response.</summary>
    internal static (string? name, List<uint> ips) DnsAnswer(byte[] b, int start, int end)
    {
        var ips = new List<uint>();
        if (end - start < 12 || (b[start + 2] & 0x80) == 0) return (null, ips);
        int qd = (b[start + 4] << 8) | b[start + 5], an = (b[start + 6] << 8) | b[start + 7];
        if (qd != 1) return (null, ips);
        int p = start + 12;
        var sb = new System.Text.StringBuilder();
        while (p < end && b[p] != 0)
        {
            int n = b[p]; if ((n & 0xC0) != 0 || p + 1 + n > end) return (null, ips);
            if (sb.Length > 0) sb.Append('.');
            sb.Append(System.Text.Encoding.ASCII.GetString(b, p + 1, n)); p += 1 + n;
        }
        p += 5;                                                          // 0, QTYPE, QCLASS
        for (int i = 0; i < an && p < end; i++)
        {
            while (p < end) { int n = b[p]; if ((n & 0xC0) == 0xC0) { p += 2; break; } if (n == 0) { p++; break; } p += 1 + n; }
            if (p + 10 > end) break;
            int type = (b[p] << 8) | b[p + 1], rdl = (b[p + 8] << 8) | b[p + 9];
            p += 10;
            if (type == 1 && rdl == 4 && p + 4 <= end) ips.Add(((uint)b[p] << 24) | ((uint)b[p + 1] << 16) | ((uint)b[p + 2] << 8) | b[p + 3]);
            p += rdl;
        }
        return (sb.ToString(), ips);
    }

    // ------------------------------------------------------------------ IP Helper routes (fast; netsh would take minutes for 1,700 routes)

    [DllImport("iphlpapi.dll")] static extern void InitializeIpForwardEntry(IntPtr row);
    [DllImport("iphlpapi.dll")] static extern int CreateIpForwardEntry2(IntPtr row);
    [DllImport("iphlpapi.dll")] static extern int DeleteIpForwardEntry2(IntPtr row);

    /// <summary>Adds an IPv4 route (MIB_IPFORWARD_ROW2, 104 bytes, same layout on x86/x64/ARM64). Returns the row for deletion.</summary>
    IntPtr? AddRoute(uint net, int prefix, IPAddress nextHop, uint ifIndex)
    {
        var row = Marshal.AllocHGlobal(104);
        try
        {
            for (int i = 0; i < 104; i++) Marshal.WriteByte(row, i, 0);
            InitializeIpForwardEntry(row);
            Marshal.WriteInt64(row, 0, 0);                                // InterfaceLuid = 0 → use the index
            Marshal.WriteInt32(row, 8, (int)ifIndex);                     // InterfaceIndex
            Marshal.WriteInt16(row, 12, (short)AddressFamily.InterNetwork); // DestinationPrefix.Prefix.si_family
            Marshal.WriteInt32(row, 16, (int)(uint)IPAddress.HostToNetworkOrder((int)net)); // sin_addr
            Marshal.WriteByte(row, 40, (byte)prefix);                     // PrefixLength
            Marshal.WriteInt16(row, 44, (short)AddressFamily.InterNetwork); // NextHop.si_family
            var nh = nextHop.GetAddressBytes();
            for (int i = 0; i < 4; i++) Marshal.WriteByte(row, 48 + i, nh[i]);
            Marshal.WriteInt32(row, 84, 1);                               // Metric (added to the interface metric)
            Marshal.WriteInt32(row, 88, 3);                               // Protocol = MIB_IPPROTO_NETMGMT
            int r = CreateIpForwardEntry2(row);
            if (r == 0 || r == 5010 /* already exists */) return r == 0 ? row : Free(row);
            log.D($"route {BypassRules.ToIp(net)}/{prefix}: error {r}");
            return Free(row);
        }
        catch (Exception e) { log.D("route: " + e.Message); return Free(row); }
    }

    static IntPtr? Free(IntPtr p) { Marshal.FreeHGlobal(p); return null; }

    // ------------------------------------------------------------------ S4: DNS leak protection (Windows Firewall / WFP)

    void AddDnsLeakRule(IEnumerable<IPAddress> tunnelDns)
    {
        RemoveDnsLeakRule();
        // Block DNS (53) to every address except the tunnel's DNS servers and loopback. Routes already send the
        // tunnel DNS servers through the tunnel, so only queries to the ISP / router DNS outside the tunnel are dropped.
        var allow = new List<(uint s, uint e)> { (0x7F000000, 0x7FFFFFFF) };   // 127.0.0.0/8
        allow.AddRange(tunnelDns.Where(d => d.AddressFamily == AddressFamily.InterNetwork).Select(d => { var v = BypassRules.ToUInt(d); return (v, v); }));
        allow.Sort((a, b) => a.s.CompareTo(b.s));
        string ips = Complement(allow);   // skips 0.0.0.0
        bool ok = true;
        foreach (var proto in new[] { "UDP", "TCP" })
            ok &= Netsh($"advfirewall firewall add rule name=\"{DnsRuleName}\" dir=out action=block protocol={proto} remoteport=53 remoteip={ips}");
        // IPv6 has no route outside the tunnel while connected, but the router's link-local DNS (fe80::) is on-link
        foreach (var proto in new[] { "UDP", "TCP" })
            Netsh($"advfirewall firewall add rule name=\"{DnsRuleName}\" dir=out action=block protocol={proto} remoteport=53 remoteip=fe80::/10,fc00::/7,2000::/3");
        dnsRuleAdded = true;
        if (ok) log.I("DNS leak protection: DNS queries outside the tunnel are blocked (Windows Firewall rule \"" + DnsRuleName + "\")");
        else log.W("DNS leak protection: the firewall rule could not be added (is the Windows Firewall service running?)");
    }

    void RemoveDnsLeakRule() => Run("netsh", $"advfirewall firewall delete rule name=\"{DnsRuleName}\"", quiet: true);

    /// <summary>Removes DNS-leak / kill-switch rules left behind by a crash (otherwise the internet would stay blocked without VPN).</summary>
    public static void CleanupStale()
    {
        try { new NetConfig().Run("netsh", $"advfirewall firewall delete rule name=\"{DnsRuleName}\"", quiet: true, logFail: false); } catch { }
        try { new NetConfig().Run("netsh", $"advfirewall firewall delete rule name=\"{KillRuleName}\"", quiet: true, logFail: false); } catch { }
    }

    // ------------------------------------------------------------------ v1.4: kill switch (Windows Firewall)

    const string KillRuleName = "Tunnelix kill switch";

    /// <summary>Address ranges that stay reachable while the kill switch blocks: local network, link-local, multicast.</summary>
    static readonly (uint s, uint e)[] KillAllowLan =
    {
        (0x0A000000, 0x0AFFFFFF),   // 10.0.0.0/8
        (0x7F000000, 0x7FFFFFFF),   // 127.0.0.0/8
        (0xA9FE0000, 0xA9FEFFFF),   // 169.254.0.0/16
        (0xAC100000, 0xAC1FFFFF),   // 172.16.0.0/12
        (0xC0A80000, 0xC0A8FFFF),   // 192.168.0.0/16
        (0xE0000000, 0xFFFFFFFF),   // multicast + broadcast (DHCP, mDNS, SSDP)
    };

    /// <summary>Comma-separated IPv4 ranges covering everything except <paramref name="allow"/> (and 0.0.0.0).</summary>
    internal static string Complement(IEnumerable<(uint s, uint e)> allowIn)
    {
        var allow = allowIn.OrderBy(a => a.s).ToList();
        var block = new List<string>(); ulong next = 1;
        foreach (var (s, e) in allow)
        {
            if (s > next) block.Add($"{BypassRules.ToIp((uint)next)}-{BypassRules.ToIp(s - 1)}");
            if (e + 1UL > next) next = e + 1UL;
        }
        if (next <= uint.MaxValue) block.Add($"{BypassRules.ToIp((uint)next)}-255.255.255.255");
        return string.Join(",", block);
    }

    /// <summary>
    /// Blocks all outgoing internet traffic (every program) except the local network and <paramref name="keep"/>
    /// (the VPN server / HTTP proxy, so the tunnel can come back). Block rules beat allow rules in Windows Firewall.
    /// </summary>
    public static bool EngageKillSwitch(IEnumerable<IPAddress> keep, bool serverSwitch = false)
    {
        var n = new NetConfig();
        n.Run("netsh", $"advfirewall firewall delete rule name=\"{KillRuleName}\"", quiet: true, logFail: false);
        var allow = KillAllowLan.ToList();
        foreach (var a in keep.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct())
        { var v = BypassRules.ToUInt(a); allow.Add((v, v)); }
        bool ok = n.Netsh($"advfirewall firewall add rule name=\"{KillRuleName}\" dir=out action=block remoteip={Complement(allow)}");
        // IPv6: block global unicast; link-local (fe80::/10) and ULA (fc00::/7) stay open for the LAN
        var v6keep = keep.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6).ToList();
        if (v6keep.Count == 0) n.Netsh($"advfirewall firewall add rule name=\"{KillRuleName}\" dir=out action=block remoteip=2000::/3");
        else n.log.W("Kill switch: the server has an IPv6 address – IPv6 is not blocked");
        if (ok && FirewallOff(n)) n.log.W("Kill switch: Windows Firewall is turned off for the current network profile – the block has no effect");
        if (ok && serverSwitch) n.log.I("Server switch: internet blocked until the new tunnel is up (local network stays reachable)");
        else if (ok) n.log.W("Kill switch ON: internet blocked until the VPN is back or you press Disconnect (local network stays reachable)");
        else n.log.E("Kill switch: the firewall rule could not be added (is the Windows Firewall service running?)");
        return ok;
    }

    public static void ReleaseKillSwitch(bool quiet = false)
    {
        var n = new NetConfig();
        n.Run("netsh", $"advfirewall firewall delete rule name=\"{KillRuleName}\"", quiet: true, logFail: false);
        if (!quiet) n.log.I("Kill switch released – internet unblocked");
    }

    static bool FirewallOff(NetConfig n)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh", "advfirewall show currentprofile state") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd(); p.WaitForExit(5000);
            return System.Text.RegularExpressions.Regex.IsMatch(o, @"State\s+OFF", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        catch { return false; }
    }

    string ResolveAlias(uint idx)
    {
        for (int i = 0; i < 50; i++)
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try { if (ni.GetIPProperties().GetIPv4Properties()?.Index == idx) return ni.Name; } catch { }
                    try { if (ni.GetIPProperties().GetIPv6Properties()?.Index == idx) return ni.Name; } catch { }
                }
            }
            catch { }
            Thread.Sleep(100);
        }
        log.W($"Interface alias for index {idx} not found; using the index");
        return idx.ToString();
    }

    bool Netsh(string args) => Run("netsh", args);

    bool Run(string exe, string args, bool quiet = false, bool logFail = true)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } log.W($"{exe} {args}: timed out"); return false; }
            if (p.ExitCode != 0) { if (logFail && !quiet) log.W($"{exe} {args} -> exit {p.ExitCode}: {output.Trim()}"); return false; }
            if (!quiet) log.D($"{exe} {args}");
            return true;
        }
        catch (Exception e) { log.E($"{exe} {args} failed: {e.Message}"); return false; }
    }
}
