using Tunnelix.Desktop.Platform.Linux;
using System.Net;

namespace Tunnelix.Desktop.Engine;

/// <summary>
/// What the window needs from a tunnel session. <see cref="TunnelManager"/> runs it in-process (Windows, and Linux
/// proxy mode); <see cref="RemoteTunnel"/> drives the TunnelManager inside the Linux root service (Linux VPN mode).
/// Events may be raised on worker threads.
/// </summary>
public interface ITunnel
{
    event Action? StateChanged;
    event Action<V2Server>? V2Updated;
    VpnState State { get; }
    ServerEntry? Server { get; }
    NegotiatedInfo? Info { get; }
    DateTime ConnectedSince { get; }
    string? LastError { get; }
    string? ProxyEndpoint { get; }
    ConnectionMode Mode { get; }
    bool KillSwitchActive { get; }
    long RxTotal { get; }
    long TxTotal { get; }
    bool IsActive { get; }
    V2Server? V2 { get; }
    bool IsV2 { get; }
    int ProxyClients { get; }
    Func<V2Server, V2Server?>? NextV2 { get; set; }
    void Connect(ServerEntry server, AppSettings settings);
    void ConnectV2(V2Server server, AppSettings settings);
    void Disconnect();
    void DisconnectAndWait(int ms);
    void Kick(string reason);
}

/// <summary>
/// Linux: VPN mode needs root (TUN device, routes, nftables) and runs in the Tunnelix service; proxy mode needs no
/// privileges and runs in the app. Windows: always the in-process manager (the app runs as administrator).
/// The window talks to this router only, so it never cares where the session lives.
/// </summary>
public sealed class TunnelRouter : ITunnel
{
    readonly TunnelManager local = new();
    readonly RemoteTunnel? remote;
    ITunnel cur;
    Func<V2Server, V2Server?>? nextV2;

    public event Action? StateChanged;
    public event Action<V2Server>? V2Updated;

    public TunnelRouter()
    {
        cur = local;
        local.StateChanged += () => { if (cur == local) StateChanged?.Invoke(); };
        local.V2Updated += s => V2Updated?.Invoke(s);
        if (OperatingSystem.IsLinux())
        {
            remote = new RemoteTunnel();
            remote.StateChanged += () => { if (cur == remote) StateChanged?.Invoke(); };
            remote.V2Updated += s => V2Updated?.Invoke(s);
        }
    }

    /// <summary>Linux: true when the root service answers (VPN mode is possible).</summary>
    public bool ServiceAvailable => remote?.Available ?? true;
    public RemoteTunnel? Remote => remote;

    ITunnel Pick(AppSettings s)
    {
        var want = remote != null && s.Mode == ConnectionMode.Vpn ? (ITunnel)remote : local;
        if (want != cur && cur.IsActive) cur.DisconnectAndWait(6000);   // switching between proxy (app) and VPN (service)
        cur = want;
        return cur;
    }

    public VpnState State => cur.State;
    public ServerEntry? Server => cur.Server;
    public NegotiatedInfo? Info => cur.Info;
    public DateTime ConnectedSince => cur.ConnectedSince;
    public string? LastError => cur.LastError;
    public string? ProxyEndpoint => cur.ProxyEndpoint;
    public ConnectionMode Mode => cur.Mode;
    public bool KillSwitchActive => cur.KillSwitchActive;
    public long RxTotal => cur.RxTotal;
    public long TxTotal => cur.TxTotal;
    public bool IsActive => cur.IsActive;
    public V2Server? V2 => cur.V2;
    public bool IsV2 => cur.IsV2;
    public int ProxyClients => cur.ProxyClients;

    public Func<V2Server, V2Server?>? NextV2
    {
        get => nextV2;
        set { nextV2 = value; local.NextV2 = value; if (remote != null) remote.NextV2 = value; }
    }

    public void Connect(ServerEntry server, AppSettings settings) => Pick(settings).Connect(server, settings);
    public void ConnectV2(V2Server server, AppSettings settings) => Pick(settings).ConnectV2(server, settings);
    public void Disconnect() => cur.Disconnect();
    public void DisconnectAndWait(int ms) => cur.DisconnectAndWait(ms);
    public void Kick(string reason) => cur.Kick(reason);
}

/// <summary>JSON shape of <see cref="NegotiatedInfo"/> (IPAddress has no JSON converter).</summary>
public sealed class InfoDto
{
    public string? LocalIPv4 { get; set; }
    public string? LocalIPv6 { get; set; }
    public List<string> Dns { get; set; } = new();
    public int Mtu { get; set; }
    public string? ServerAddress { get; set; }
    public bool ViaProxy { get; set; }
    public string? Sni { get; set; }
    public string TlsProtocol { get; set; } = "";
    public string CipherSuite { get; set; } = "";
    public string Auth { get; set; } = "";

    public static InfoDto? From(NegotiatedInfo? i) => i == null ? null : new InfoDto
    {
        LocalIPv4 = i.LocalIPv4?.ToString(), LocalIPv6 = i.LocalIPv6?.ToString(), Dns = i.DnsServers.Select(d => d.ToString()).ToList(),
        Mtu = i.Mtu, ServerAddress = i.ServerAddress?.ToString(), ViaProxy = i.ViaProxy, Sni = i.Sni,
        TlsProtocol = i.TlsProtocol, CipherSuite = i.CipherSuite, Auth = i.Auth,
    };

    static IPAddress? P(string? s) => s != null && IPAddress.TryParse(s, out var a) ? a : null;

    public NegotiatedInfo ToInfo() => new()
    {
        LocalIPv4 = P(LocalIPv4), LocalIPv6 = P(LocalIPv6), DnsServers = Dns.Select(P).OfType<IPAddress>().ToList(), Mtu = Mtu,
        ServerAddress = P(ServerAddress), ViaProxy = ViaProxy, Sni = Sni, TlsProtocol = TlsProtocol, CipherSuite = CipherSuite, Auth = Auth,
    };
}
