using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;

namespace Tunnelix.Desktop.Engine;

/// <summary>
/// Tests servers with a full SSTP + PPP handshake (TCP, TLS, auth, IPCP) and disconnects again.
/// Results update each server's ✓ / ✗ mark automatically. Events are raised on the UI thread.
/// </summary>
public sealed class ServerTester
{
    sealed class Quiet : IVpnLogger { public void Log(char level, string msg) { } }

    readonly AppSettings settings;
    readonly SynchronizationContext? ui;
    readonly ConcurrentDictionary<string, IIpTunnel> clients = new();
    CancellationTokenSource? cts;
    int generation;

    public readonly ConcurrentDictionary<string, byte> Running = new();
    public int Total { get; private set; }
    public int Done => done;
    public int Ok => ok;
    int done, ok;
    public bool Busy => Total > 0 && done < Total;
    public event Action? Changed;

    public ServerTester(AppSettings settings)
    {
        this.settings = settings;
        ui = SynchronizationContext.Current;
    }

    void Notify() { if (ui != null) ui.Post(_ => Changed?.Invoke(), null); else Changed?.Invoke(); }

    public void Test(IReadOnlyList<ServerEntry> servers)
    {
        if (servers.Count == 0) return;
        Cancel();
        int gen = ++generation;
        var c = new CancellationTokenSource();
        cts = c;
        Total = servers.Count; done = 0; ok = 0;
        var log = LogHub.Instance;
        log.I($"Testing {servers.Count} server(s)…");
        var queue = new ConcurrentQueue<ServerEntry>(servers.Select(s => s.Clone()));
        int workers = Math.Min(4, servers.Count);
        for (int w = 0; w < workers; w++)
        {
            new Thread(() =>
            {
                while (!c.IsCancellationRequested && queue.TryDequeue(out var s))
                {
                    Running[s.Id] = 1; Notify();
                    IIpTunnel? client = null;
                    var sw = Stopwatch.StartNew();
                    try
                    {
                        client = settings.CreateTunnel(s, new Quiet());
                        clients[s.Id] = client;
                        var info = client.Connect(c.Token);
                        if (gen == generation)
                        {
                            Interlocked.Increment(ref ok);
                            settings.SetStatus(s.Id, LastStatus.Ok, $"Test OK in {sw.ElapsedMilliseconds} ms · {info.TlsProtocol} · {info.Auth}");
                            log.I($"Test ✓ {s.Name} ({s.Address}) – {sw.ElapsedMilliseconds} ms");
                        }
                    }
                    catch (Exception e)
                    {
                        if (gen == generation && !c.IsCancellationRequested)
                        {
                            settings.SetStatus(s.Id, LastStatus.Failed, e.Message);
                            log.W($"Test ✗ {s.Name} ({s.Address}) – {e.Message}");
                        }
                    }
                    finally
                    {
                        try { client?.Disconnect(); } catch { }
                        clients.TryRemove(s.Id, out _);
                        Running.TryRemove(s.Id, out _);
                        if (gen == generation && Interlocked.Increment(ref done) == Total)
                            log.I($"Test finished: {ok}/{Total} servers working");
                        Notify();
                    }
                }
            }) { IsBackground = true, Name = "tester" }.Start();
        }
        Notify();
    }

    public void Cancel()
    {
        generation++;
        try { cts?.Cancel(); } catch { }
        cts = null;
        foreach (var c in clients.Values) ThreadPool.QueueUserWorkItem(_ => { try { c.Disconnect(); } catch { } });
        clients.Clear(); Running.Clear();
        Total = 0; done = 0;
        Notify();
    }
}

/// <summary>Finds the country of manually added servers (for the flag) – v1.5.3: built-in offline database, no lookup service.</summary>
public static class GeoIp
{
    static readonly ConcurrentDictionary<string, byte> pending = new();

    public static void Fill(AppSettings settings)
    {
        foreach (var s in settings.Servers.Where(s => string.IsNullOrEmpty(s.CountryCode)).ToList())
        {
            var code = Countries.CodeForName(s.Country);
            if (code != null) s.CountryCode = code;
            else Lookup(settings, s);
        }
    }

    public static void Lookup(AppSettings settings, ServerEntry s)
    {
        if (string.IsNullOrWhiteSpace(s.Host) || !pending.TryAdd(s.Id, 1)) return;
        string id = s.Id, host = s.Host;
        Task.Run(async () =>
        {
            try
            {
                var code = await GeoDb.CountryOfHostAsync(host);
                if (code != null) settings.SetLocation(id, Countries.NameForCode(code), code);
                else LogHub.Instance.D($"Location lookup for {host}: unknown");
            }
            catch (Exception e) { LogHub.Instance.D($"Location lookup for {host} failed: {e.Message}"); }
            finally { pending.TryRemove(id, out _); }
        });
    }
}
