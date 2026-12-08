using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tunnelix.Desktop.Engine;

namespace Tunnelix.Desktop.Platform.Linux;

/// <summary>
/// Linux VPN mode: <c>tunnelix --service</c> runs as root from the systemd unit <c>tunnelix.service</c> and owns the
/// <see cref="TunnelManager"/> (TUN device, routes, DNS, nftables). The desktop app (normal user) drives it over a
/// Unix socket with newline-delimited JSON. Only one app is served at a time; a new app connection replaces the old.
/// </summary>
internal static class Ipc
{
    public const string Socket = "/run/tunnelix/tunnelix.sock";
    public static JsonSerializerOptions Json => AppSettings.Json;

    public static void Send(Stream s, JsonObject msg, object gate)
    {
        var b = Encoding.UTF8.GetBytes(msg.ToJsonString() + "\n");
        lock (gate) { s.Write(b); s.Flush(); }
    }

    public static JsonNode? Node<T>(T v) => JsonSerializer.SerializeToNode(v, Json);
    public static T? Get<T>(JsonNode? n) => n == null ? default : n.Deserialize<T>(Json);
}

/// <summary>The root service side.</summary>
internal static class TunnelService
{
    public const string Unit = """
        [Unit]
        Description=Tunnelix VPN service (TUN device, routes and firewall for the Tunnelix app)
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        ExecStart=@EXEC@ --service
        RuntimeDirectory=tunnelix
        RuntimeDirectoryMode=0755
        StateDirectory=tunnelix
        Restart=on-failure
        RestartSec=2
        KillMode=mixed
        TimeoutStopSec=10

        [Install]
        WantedBy=multi-user.target
        """;

    /// <summary>
    /// <c>sudo tunnelix --install-service</c> (used by the AppImage – the .deb / .rpm ship the unit): writes
    /// /etc/systemd/system/tunnelix.service pointing at this executable (or the AppImage file) and starts it.
    /// </summary>
    public static int Install()
    {
        if (Environment.UserName != "root") { Console.Error.WriteLine("Run it with sudo: sudo " + Exe() + " --install-service"); return 1; }
        var path = "/etc/systemd/system/tunnelix.service";
        File.WriteAllText(path, Unit.Replace("@EXEC@", Exe()) + "\n");
        Console.WriteLine("Wrote " + path);
        return Sh("systemctl daemon-reload") | Sh("systemctl enable --now tunnelix.service");
    }

    public static int Uninstall()
    {
        if (Environment.UserName != "root") { Console.Error.WriteLine("Run it with sudo: sudo " + Exe() + " --uninstall-service"); return 1; }
        Sh("systemctl disable --now tunnelix.service");
        try { File.Delete("/etc/systemd/system/tunnelix.service"); } catch { }
        return Sh("systemctl daemon-reload");
    }

    static string Exe() => Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } ai ? ai : Environment.ProcessPath ?? "/usr/lib/tunnelix/Tunnelix";

    static int Sh(string cmd)
    {
        Console.WriteLine("$ " + cmd);
        try
        {
            var parts = cmd.Split(' ', 2);
            using var p = System.Diagnostics.Process.Start(parts[0], parts[1]);
            p.WaitForExit();
            return p.ExitCode == 0 ? 0 : 1;
        }
        catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }

    public static int Run()
    {
        var log = LogHub.Instance;
        if (Environment.UserName != "root") { Console.Error.WriteLine("tunnelix --service must run as root (systemd unit tunnelix.service)"); return 1; }
        LinuxNetConfig.CleanupStale();
        XrayCore.KillStale();
        RequestLog.Init();
        Directory.CreateDirectory(Path.GetDirectoryName(Ipc.Socket)!);
        try { File.Delete(Ipc.Socket); } catch { }
        var tunnel = new TunnelManager();
        Session? current = null;
        var gate = new object();

        log.LineAdded += l => { Console.WriteLine(l); current?.Ev("log", new JsonObject { ["line"] = l }); };
        tunnel.StateChanged += () => current?.State(tunnel);
        tunnel.V2Updated += s => current?.Ev("v2updated", new JsonObject { ["v2"] = Ipc.Node(s) });
        RequestLog.Added += e => current?.Ev("request", new JsonObject { ["e"] = Ipc.Node(e) });
        tunnel.NextV2 = failed => current?.AskNext(failed);
        // traffic counters while connected (the app shows rates / totals every second)
        new Thread(() => { while (true) { Thread.Sleep(1000); if (tunnel.IsActive) current?.State(tunnel); } }) { IsBackground = true, Name = "ipc-stats" }.Start();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => { try { tunnel.DisconnectAndWait(4000); LinuxNetConfig.ReleaseKillSwitch(true); File.Delete(Ipc.Socket); } catch { } };

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(Ipc.Socket));
        // any local desktop user may drive the VPN (like NetworkManager VPN connections on a single-user desktop)
        File.SetUnixFileMode(Ipc.Socket, (UnixFileMode)0b110_110_110);
        listener.Listen(4);
        log.I($"Tunnelix service {typeof(TunnelService).Assembly.GetName().Version} listening on {Ipc.Socket}");
        while (true)
        {
            var sock = listener.Accept();
            var sess = new Session(sock, tunnel);
            lock (gate) { current?.Close(); current = sess; }
            new Thread(() =>
            {
                sess.Loop();
                lock (gate) if (current == sess) current = null;
            }) { IsBackground = true, Name = "ipc-client" }.Start();
            sess.State(tunnel);
            sess.Ev("hello", new JsonObject { ["log"] = log.All() });
        }
    }

    sealed class Session
    {
        readonly Socket sock;
        readonly NetworkStream stream;
        readonly TunnelManager tunnel;
        readonly object gate = new();
        TaskCompletionSource<V2Server?>? next;
        bool closed;

        public Session(Socket s, TunnelManager t) { sock = s; stream = new NetworkStream(s, true); tunnel = t; }

        public void Close() { closed = true; try { sock.Shutdown(SocketShutdown.Both); } catch { } try { stream.Dispose(); } catch { } }

        public void Ev(string ev, JsonObject o)
        {
            if (closed) return;
            o["ev"] = ev;
            try { Ipc.Send(stream, o, gate); } catch { closed = true; }
        }

        public void State(TunnelManager t) => Ev("state", new JsonObject
        {
            ["state"] = t.State.ToString(), ["server"] = Ipc.Node(t.Server), ["info"] = Ipc.Node(InfoDto.From(t.Info)),
            ["since"] = t.ConnectedSince, ["error"] = t.LastError, ["proxy"] = t.ProxyEndpoint, ["mode"] = t.Mode.ToString(),
            ["ks"] = t.KillSwitchActive, ["rx"] = t.RxTotal, ["tx"] = t.TxTotal, ["active"] = t.IsActive,
            ["v2"] = Ipc.Node(t.V2), ["isV2"] = t.IsV2, ["clients"] = t.ProxyClients,
        });

        public V2Server? AskNext(V2Server failed)
        {
            var tcs = new TaskCompletionSource<V2Server?>();
            next = tcs;
            Ev("next", new JsonObject { ["v2"] = Ipc.Node(failed) });
            return tcs.Task.Wait(5000) ? tcs.Task.Result : null;
        }

        AppSettings Settings(JsonNode? n)
        {
            var s = Ipc.Get<AppSettings>(n) ?? new AppSettings();
            s.Detached = true;
            s.StatusSet += (id, st, note) => Ev("status", new JsonObject { ["id"] = id, ["st"] = st.ToString(), ["note"] = note });
            return s;
        }

        public void Loop()
        {
            try
            {
                using var r = new StreamReader(stream, Encoding.UTF8);
                string? line;
                while (!closed && (line = r.ReadLine()) != null)
                {
                    var m = JsonNode.Parse(line)!.AsObject();
                    switch ((string?)m["op"])
                    {
                        case "connect": tunnel.Connect(Ipc.Get<ServerEntry>(m["server"])!, Settings(m["settings"])); break;
                        case "connectV2": tunnel.ConnectV2(Ipc.Get<V2Server>(m["v2"])!, Settings(m["settings"])); break;
                        case "disconnect": tunnel.Disconnect(); break;
                        case "disconnectWait": tunnel.DisconnectAndWait((int?)m["ms"] ?? 5000); State(tunnel); Ev("done", new JsonObject { ["id"] = (int?)m["id"] ?? 0 }); break;
                        case "kick": tunnel.Kick((string?)m["reason"] ?? ""); break;
                        case "next": next?.TrySetResult(Ipc.Get<V2Server>(m["v2"])); break;
                    }
                }
            }
            catch (Exception e) when (!closed) { LogHub.Instance.D("IPC client: " + e.Message); }
            Close();
        }
    }
}

/// <summary>The app side of the Linux service (implements <see cref="ITunnel"/> for <see cref="TunnelRouter"/>).</summary>
public sealed class RemoteTunnel : ITunnel
{
    readonly object gate = new();
    Socket? sock;
    NetworkStream? stream;
    int waitId;
    readonly Dictionary<int, ManualResetEventSlim> waits = new();
    string lastLog = "";

    public event Action? StateChanged;
    public event Action<V2Server>? V2Updated;
    /// <summary>Raised when the service connection appears / disappears.</summary>
    public event Action<bool>? AvailabilityChanged;
    /// <summary>Status updates for the app's settings (the service has only a detached copy).</summary>
    public Action<string, LastStatus, string>? StatusSet;

    public VpnState State { get; private set; } = VpnState.Disconnected;
    public ServerEntry? Server { get; private set; }
    public NegotiatedInfo? Info { get; private set; }
    public DateTime ConnectedSince { get; private set; }
    public string? LastError { get; private set; }
    public string? ProxyEndpoint { get; private set; }
    public ConnectionMode Mode { get; private set; } = ConnectionMode.Vpn;
    public bool KillSwitchActive { get; private set; }
    public long RxTotal { get; private set; }
    public long TxTotal { get; private set; }
    public bool IsActive { get; private set; }
    public V2Server? V2 { get; private set; }
    public bool IsV2 { get; private set; }
    public int ProxyClients { get; private set; }
    public Func<V2Server, V2Server?>? NextV2 { get; set; }

    public bool Available => Ensure();

    public static bool Installed => File.Exists(Ipc.Socket);

    bool Ensure()
    {
        lock (gate)
        {
            if (sock is { Connected: true }) return true;
            try
            {
                var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                s.Connect(new UnixDomainSocketEndPoint(Ipc.Socket));
                sock = s; stream = new NetworkStream(s, true);
                var st = stream;
                new Thread(() => Read(st)) { IsBackground = true, Name = "ipc-reader" }.Start();
                AvailabilityChanged?.Invoke(true);
                return true;
            }
            catch { sock = null; stream = null; return false; }
        }
    }

    void Send(JsonObject m)
    {
        if (!Ensure()) throw new InvalidOperationException("The Tunnelix service is not running – install it with: sudo systemctl enable --now tunnelix");
        try { Ipc.Send(stream!, m, gate); }
        catch { lock (gate) { sock = null; } throw new InvalidOperationException("Lost the connection to the Tunnelix service"); }
    }

    void Read(NetworkStream st)
    {
        try
        {
            using var r = new StreamReader(st, Encoding.UTF8);
            string? line;
            while ((line = r.ReadLine()) != null)
            {
                var m = JsonNode.Parse(line)!.AsObject();
                switch ((string?)m["ev"])
                {
                    case "state": ApplyState(m); break;
                    case "log":
                        var l = (string?)m["line"] ?? "";
                        if (l != lastLog) LogHub.Instance.Append(l);
                        break;
                    case "hello":
                        // the service log of a session that was already running before the app (re)started
                        var all = ((string?)m["log"] ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(200).ToList();
                        if (IsActive) foreach (var x in all) LogHub.Instance.Append(x.TrimEnd('\r'));
                        lastLog = all.LastOrDefault()?.TrimEnd('\r') ?? "";
                        break;
                    case "v2updated": if (Ipc.Get<V2Server>(m["v2"]) is { } v) V2Updated?.Invoke(v); break;
                    case "request": if (Ipc.Get<RequestEntry>(m["e"]) is { } e) RequestLog.Add(e); break;
                    case "status":
                        if (Enum.TryParse<LastStatus>((string?)m["st"], out var ls)) StatusSet?.Invoke((string?)m["id"] ?? "", ls, (string?)m["note"] ?? "");
                        break;
                    case "next":
                        var failed = Ipc.Get<V2Server>(m["v2"]);
                        var nx = failed != null ? NextV2?.Invoke(failed) : null;
                        try { Send(new JsonObject { ["op"] = "next", ["v2"] = Ipc.Node(nx) }); } catch { }
                        break;
                    case "done":
                        lock (waits) if (waits.TryGetValue((int?)m["id"] ?? 0, out var w)) w.Set();
                        break;
                }
            }
        }
        catch { }
        lock (gate) { if (stream == st) { sock = null; stream = null; } }
        if (IsActive)
        {
            IsActive = false; State = VpnState.Disconnected; LastError = "Lost the connection to the Tunnelix service";
            try { StateChanged?.Invoke(); } catch { }
        }
        AvailabilityChanged?.Invoke(false);
    }

    void ApplyState(JsonObject m)
    {
        var before = (State, IsActive, KillSwitchActive, LastError, Server?.Id, V2?.Id);
        State = Enum.TryParse<VpnState>((string?)m["state"], out var s) ? s : VpnState.Disconnected;
        Server = Ipc.Get<ServerEntry>(m["server"]);
        Info = Ipc.Get<InfoDto>(m["info"])?.ToInfo();
        ConnectedSince = m["since"]?.GetValue<DateTime>() ?? default;
        LastError = (string?)m["error"];
        ProxyEndpoint = (string?)m["proxy"];
        Mode = Enum.TryParse<ConnectionMode>((string?)m["mode"], out var md) ? md : ConnectionMode.Vpn;
        KillSwitchActive = (bool?)m["ks"] ?? false;
        RxTotal = (long?)m["rx"] ?? 0; TxTotal = (long?)m["tx"] ?? 0;
        IsActive = (bool?)m["active"] ?? false;
        V2 = Ipc.Get<V2Server>(m["v2"]);
        IsV2 = (bool?)m["isV2"] ?? false;
        ProxyClients = (int?)m["clients"] ?? 0;
        // the 1 s stats pushes only change counters – don't re-render the whole UI for those
        if (before != (State, IsActive, KillSwitchActive, LastError, Server?.Id, V2?.Id)) { try { StateChanged?.Invoke(); } catch { } }
    }

    public void Connect(ServerEntry server, AppSettings settings)
    {
        // optimistic state so the UI reacts instantly; the service confirms within milliseconds
        Server = server; V2 = null; IsActive = true; State = VpnState.Connecting; LastError = null; Mode = settings.Mode;
        StateChanged?.Invoke();
        try { Send(new JsonObject { ["op"] = "connect", ["server"] = Ipc.Node(server), ["settings"] = Ipc.Node(settings) }); }
        catch (Exception e) { Fail(e.Message); }
    }

    public void ConnectV2(V2Server server, AppSettings settings)
    {
        Server = TunnelManager.Display(server); V2 = server.Clone(); IsActive = true; State = VpnState.Connecting; LastError = null; Mode = settings.Mode;
        StateChanged?.Invoke();
        try { Send(new JsonObject { ["op"] = "connectV2", ["v2"] = Ipc.Node(server), ["settings"] = Ipc.Node(settings) }); }
        catch (Exception e) { Fail(e.Message); }
    }

    void Fail(string msg)
    {
        LogHub.Instance.E(msg);
        IsActive = false; State = VpnState.Disconnected; LastError = msg;
        StateChanged?.Invoke();
    }

    public void Disconnect() { try { Send(new JsonObject { ["op"] = "disconnect" }); } catch { } }

    public void DisconnectAndWait(int ms)
    {
        var id = Interlocked.Increment(ref waitId);
        var w = new ManualResetEventSlim();
        lock (waits) waits[id] = w;
        try { Send(new JsonObject { ["op"] = "disconnectWait", ["ms"] = ms, ["id"] = id }); w.Wait(ms + 1000); }
        catch { }
        finally { lock (waits) waits.Remove(id); }
    }

    public void Kick(string reason) { try { Send(new JsonObject { ["op"] = "kick", ["reason"] = reason }); } catch { } }
}
