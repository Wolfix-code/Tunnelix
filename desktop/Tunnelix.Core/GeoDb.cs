using System.IO.Compression;
using System.Net;
using System.Net.Sockets;

namespace Tunnelix.Core;

/// <summary>
/// v1.5.3: offline IP → country lookup for server flags. Replaces the plain-HTTP ip-api.com requests, which told a
/// third party (and anyone on the path) every server address in the list. Data: DB-IP "IP to Country Lite"
/// (CC BY 4.0, https://db-ip.com), shared/geo-country.bin.gz built by tools/make-geo.py. Loaded on first use (~5 MB RAM).
/// </summary>
public static class GeoDb
{
    public const string Attribution = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0";

    sealed class Data
    {
        public string[] Cc = Array.Empty<string>();
        public uint[] V4 = Array.Empty<uint>(); public byte[] V4c = Array.Empty<byte>();
        public ulong[] V6 = Array.Empty<ulong>(); public byte[] V6c = Array.Empty<byte>();
        public int Date;
    }

    static readonly Lazy<Data?> data = new(Load);

    /// <summary>Build date of the database (yyyymmdd), 0 when it could not be loaded.</summary>
    public static int Date => data.Value?.Date ?? 0;

    static Data? Load()
    {
        try
        {
            using var res = typeof(GeoDb).Assembly.GetManifestResourceStream("geo-country.bin.gz");
            if (res == null) return null;
            using var gz = new GZipStream(res, CompressionMode.Decompress);
            using var ms = new MemoryStream();
            gz.CopyTo(ms);
            var b = ms.ToArray();
            int p = 0;
            if (b.Length < 10 || b[0] != 'T' || b[1] != 'X' || b[2] != 'G' || b[3] != '1') return null;
            p = 4;
            var d = new Data { Date = (int)U32(b, ref p) };
            int n = (b[p] << 8) | b[p + 1]; p += 2;
            d.Cc = new string[n];
            for (int i = 0; i < n; i++) { d.Cc[i] = $"{(char)b[p]}{(char)b[p + 1]}"; p += 2; }
            int n4 = (int)U32(b, ref p);
            d.V4 = new uint[n4]; d.V4c = new byte[n4];
            ulong acc = 0;
            for (int i = 0; i < n4; i++) { acc += VarInt(b, ref p); d.V4[i] = (uint)acc; d.V4c[i] = b[p++]; }
            int n6 = (int)U32(b, ref p);
            d.V6 = new ulong[n6]; d.V6c = new byte[n6];
            acc = 0;
            for (int i = 0; i < n6; i++) { acc += VarInt(b, ref p); d.V6[i] = acc; d.V6c[i] = b[p++]; }
            return d;
        }
        catch { return null; }
    }

    static uint U32(byte[] b, ref int p) { uint v = (uint)(b[p] << 24 | b[p + 1] << 16 | b[p + 2] << 8 | b[p + 3]); p += 4; return v; }

    static ulong VarInt(byte[] b, ref int p)
    {
        ulong v = 0; int shift = 0;
        while (true) { byte x = b[p++]; v |= (ulong)(x & 0x7F) << shift; if ((x & 0x80) == 0) return v; shift += 7; }
    }

    /// <summary>ISO country code (upper case) of <paramref name="ip"/>, or null (private / unknown / database missing).</summary>
    public static string? Country(IPAddress ip)
    {
        var d = data.Value;
        if (d == null) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var bytes = ip.GetAddressBytes();
        int i;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            uint v = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
            i = Floor(d.V4, v);
            return i < 0 ? null : Code(d, d.V4c[i]);
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            ulong v = 0; for (int k = 0; k < 8; k++) v = v << 8 | bytes[k];
            i = Floor(d.V6, v);
            return i < 0 ? null : Code(d, d.V6c[i]);
        }
        return null;
    }

    static string? Code(Data d, byte idx) { var c = d.Cc[idx]; return c == "--" || c == "ZZ" ? null : c; }

    static int Floor(uint[] a, uint v) { int i = Array.BinarySearch(a, v); return i >= 0 ? i : ~i - 1; }
    static int Floor(ulong[] a, ulong v) { int i = Array.BinarySearch(a, v); return i >= 0 ? i : ~i - 1; }

    /// <summary>Country of a host name or IP literal: resolves with the system resolver, then looks up offline.</summary>
    public static async Task<string?> CountryOfHostAsync(string host, int timeoutMs = 6000)
    {
        host = host.Trim().Trim('[', ']');
        if (host.Length == 0) return null;
        if (IPAddress.TryParse(host, out var ip)) return Country(ip);
        try
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            var addrs = await Dns.GetHostAddressesAsync(host, cts.Token).ConfigureAwait(false);
            foreach (var a in addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
                if (Country(a) is { } c) return c;
        }
        catch { }
        return null;
    }
}
