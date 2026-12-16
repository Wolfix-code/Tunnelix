namespace Tunnelix.Core;

/// <summary>
/// v2.3: how the protocol clients turn a server name into addresses. The app plugs in its encrypted-DNS resolver
/// (<c>Hook(host, protocol)</c>, protocol = "sstp", "l2tp", "ovpn"); without a hook the system DNS is used.
/// </summary>
public static class HostResolver
{
    public static Func<string, string, System.Net.IPAddress[]>? Hook { get; set; }

    public static System.Net.IPAddress[] Resolve(string host, string protocol)
    {
        if (System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip)) return new[] { ip };
        var h = Hook;
        return h != null ? h(host, protocol) : System.Net.Dns.GetHostAddresses(host);
    }
}

/// <summary>A connected IP tunnel (SSTP, L2TP/IPsec or OpenVPN). All three clients expose exactly this surface.</summary>
public interface IIpTunnel
{
    /// <summary>Called on the reader thread for every IP packet received from the tunnel.</summary>
    Action<byte[], int, int>? PacketSink { get; set; }
    /// <summary>Called once when an established session ends (reason, isError).</summary>
    Action<string, bool>? OnClosed { get; set; }
    long RxBytes { get; }
    long TxBytes { get; }
    bool IsClosed { get; }
    /// <summary>Blocks until the tunnel is ready (or throws).</summary>
    NegotiatedInfo Connect(CancellationToken ct = default);
    void Disconnect();
    /// <summary>Tears the session down as an error so the caller reconnects.</summary>
    void Abort(string reason);
    /// <summary>Sends one IP packet (IPv4 or IPv6). Must be called from a single thread.</summary>
    void SendIpPacket(byte[] buf, int off, int len);
}

public enum TunnelProtocol { Sstp, L2tp, OpenVpn, WireGuard }

/// <summary>TCP MSS clamping for packets entering a tunnel (like OpenVPN's mssfix).</summary>
public static class Mss
{
    public static void Clamp(byte[] b, int off, int len, int mtu)
    {
        if (len < 20) return;
        int ver = (b[off] >> 4) & 0xF, ipHdr, proto;
        if (ver == 4)
        {
            ipHdr = (b[off] & 0x0F) * 4; proto = b[off + 9];
            if (((b[off + 6] & 0x1F) | b[off + 7]) != 0) return;
        }
        else if (ver == 6) { ipHdr = 40; proto = b[off + 6]; }
        else return;
        if (proto != 6 || len < ipHdr + 20) return;
        int t = off + ipHdr;
        if ((b[t + 13] & 0x02) == 0) return;
        int maxMss = mtu - ipHdr - 20;
        int dataOff = ((b[t + 12] >> 4) & 0xF) * 4;
        int o = t + 20, end = Math.Min(t + dataOff, off + len);
        while (o < end)
        {
            int kind = b[o];
            if (kind == 0) break;
            if (kind == 1) { o++; continue; }
            if (o + 1 >= end) break;
            int l = b[o + 1];
            if (l < 2) break;
            if (kind == 2 && l == 4 && o + 3 < end)
            {
                int mss = (b[o + 2] << 8) | b[o + 3];
                if (mss > maxMss && maxMss > 500)
                {
                    int sum = ~((b[t + 16] << 8) | b[t + 17]) & 0xFFFF;
                    sum += ~mss & 0xFFFF; sum += maxMss;
                    while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
                    sum = ~sum & 0xFFFF;
                    b[o + 2] = (byte)(maxMss >> 8); b[o + 3] = (byte)maxMss;
                    b[t + 16] = (byte)(sum >> 8); b[t + 17] = (byte)sum;
                }
                return;
            }
            o += l;
        }
    }
}
