using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;

namespace Tunnelix.Desktop.Engine;

/// <summary>
/// v2.2: download speed test. Downloads a large file through a local proxy (the server under test) for up to
/// <see cref="MaxMs"/> and returns the average rate from the first received byte on, so the connection setup does not count.
/// </summary>
public static class SpeedTest
{
    /// <summary>Tried in order; the first one that answers is used.</summary>
    public static readonly string[] Urls =
    {
        "https://speed.cloudflare.com/__down?bytes=90000000",   // Cloudflare refuses ≥ 100 MB
        "https://proof.ovh.net/files/100Mb.dat",
    };
    public const int MaxMs = 10_000;
    const int MinBytes = 32 * 1024;

    /// <summary>Blocking. Returns kbit/s (≥ 1) or throws.</summary>
    public static int Measure(IWebProxy proxy, CancellationToken ct, int maxMs = MaxMs)
    {
        Exception? last = null;
        foreach (var u in Urls)
        {
            ct.ThrowIfCancellationRequested();
            try { return One(u, proxy, ct, maxMs); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e) { last = e; }
        }
        throw last ?? new IOException("No download address");
    }

    static int One(string url, IWebProxy proxy, CancellationToken ct, int maxMs)
    {
        using var h = new SocketsHttpHandler
        {
            Proxy = proxy, UseProxy = true, ConnectTimeout = TimeSpan.FromSeconds(12),
            AutomaticDecompression = DecompressionMethods.None, AllowAutoRedirect = true,
        };
        using var c = new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 Tunnelix-speed-test");
        using var headers = CancellationTokenSource.CreateLinkedTokenSource(ct);
        headers.CancelAfter(15000);
        using var r = c.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, headers.Token).GetAwaiter().GetResult();
        if (!r.IsSuccessStatusCode) throw new IOException($"HTTP {(int)r.StatusCode} from {new Uri(url).Host}");
        using var s = r.Content.ReadAsStream(ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stop.CancelAfter(maxMs + 500);
        var buf = new byte[64 * 1024];
        long total = 0;
        var sw = Stopwatch.StartNew();
        try
        {
            while (sw.ElapsedMilliseconds < maxMs)
            {
                int n = s.ReadAsync(buf, stop.Token).AsTask().GetAwaiter().GetResult();
                if (n <= 0) break;
                total += n;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }   // time is up while waiting for data
        double sec = Math.Max(0.05, sw.Elapsed.TotalSeconds);
        if (total < MinBytes) throw new IOException($"Only {total} bytes received");
        return (int)Math.Max(1, total * 8 / 1000.0 / sec);
    }

    public static string Format(int kbps) => kbps switch
    {
        >= 100_000 => (kbps / 1000.0).ToString("0", CultureInfo.InvariantCulture) + " Mbps",
        >= 1000 => (kbps / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " Mbps",
        _ => kbps + " kbps",
    };
}
