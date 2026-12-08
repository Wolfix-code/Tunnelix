using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Tunnelix.Core;

/// <summary>DNS over the tunnel (UDP through <see cref="NetStack"/>) with a TTL cache.</summary>
public sealed class TunnelDns
{
    readonly NetStack stack;
    readonly List<IPAddress> servers;
    readonly ConcurrentDictionary<string, (List<IPAddress> addrs, long expires)> cache = new();

    public TunnelDns(NetStack stack, IEnumerable<IPAddress> servers)
    {
        this.stack = stack;
        this.servers = servers.Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Concat(new[] { IPAddress.Parse("8.8.8.8"), IPAddress.Parse("1.1.1.1") }).Distinct().ToList();
    }

    public List<IPAddress> Resolve(string nameIn)
    {
        var name = nameIn.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(name, out var lit))
        {
            if (lit.AddressFamily == AddressFamily.InterNetwork) return new() { lit };
            throw new IOException("IPv6 targets are not supported in proxy mode");
        }
        if (name == "localhost") throw new IOException("Refusing to proxy to localhost");
        if (cache.TryGetValue(name, out var c) && c.expires > Environment.TickCount64) return c.addrs;
        string lastErr = "no answer";
        for (int attempt = 0; attempt < 2; attempt++)
            foreach (var srv in servers)
            {
                int id = RandomNumberGenerator.GetInt32(65536);
                var reply = stack.UdpRequest(srv, 53, Query(id, name), attempt == 0 ? 2000 : 3500);
                if (reply == null) continue;
                try
                {
                    var r = Parse(reply, id);
                    if (r == null) continue;
                    if (r.Value.addrs.Count == 0) { lastErr = "no IPv4 address for " + name; continue; }
                    cache[name] = (r.Value.addrs, Environment.TickCount64 + Math.Clamp(r.Value.ttl, 30, 3600) * 1000L);
                    return r.Value.addrs;
                }
                catch (IOException e) { lastErr = e.Message; }
            }
        throw new IOException($"DNS lookup failed for {name} ({lastErr})");
    }

    static byte[] Query(int id, string name)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        var idn = new IdnMapping();
        foreach (var label in name.Split('.'))
        {
            var b = Encoding.ASCII.GetBytes(idn.GetAscii(label));
            if (b.Length == 0 || b.Length > 63) throw new IOException("Bad host name: " + name);
            ms.WriteByte((byte)b.Length); ms.Write(b);
        }
        ms.Write(new byte[] { 0, 0, 1, 0, 1 });
        return ms.ToArray();
    }

    static (List<IPAddress> addrs, int ttl)? Parse(byte[] r, int id)
    {
        if (r.Length < 12 || NetStack.U16(r, 0) != id) return null;
        int rcode = r[3] & 0x0F;
        if (rcode == 3) throw new IOException("no such domain");
        if (rcode != 0) throw new IOException("DNS error code " + rcode);
        int qd = NetStack.U16(r, 4), an = NetStack.U16(r, 6), p = 12;
        for (int i = 0; i < qd; i++) p = SkipName(r, p) + 4;
        var res = new List<IPAddress>(); int ttl = int.MaxValue;
        for (int i = 0; i < an; i++)
        {
            p = SkipName(r, p);
            if (p + 10 > r.Length) break;
            int type = NetStack.U16(r, p), t = NetStack.S32(r, p + 4), rdl = NetStack.U16(r, p + 8);
            p += 10;
            if (type == 1 && rdl == 4 && p + 4 <= r.Length) { res.Add(new IPAddress(r.AsSpan(p, 4))); ttl = Math.Min(ttl, Math.Max(t, 0)); }
            p += rdl;
        }
        return (res, ttl == int.MaxValue ? 300 : ttl);
    }

    static int SkipName(byte[] r, int p)
    {
        while (p < r.Length)
        {
            int l = r[p];
            if (l == 0) return p + 1;
            if ((l & 0xC0) == 0xC0) return p + 2;
            p += l + 1;
        }
        throw new IOException("Malformed DNS reply");
    }
}

/// <summary>One outgoing proxied connection (through the tunnel or direct).</summary>
public interface IProxyConn
{
    int Read(byte[] dst, int off, int len);
    void Write(byte[] src, int off, int len);
    void ShutdownOutput();
    void Close();
    void Abort();
}

/// <summary>Opens outgoing connections for the proxy.</summary>
public interface IDialer { IProxyConn Open(string host, int port); }

/// <summary>Through the tunnel (user-space TCP over SSTP). Destinations whose resolved IP matches a bypass rule go via <c>direct</c>.</summary>
public sealed class TunnelDialer : IDialer
{
    readonly NetStack stack; readonly TunnelDns dns; readonly BypassRules rules; readonly IDialer? direct; readonly IVpnLogger? log;
    public TunnelDialer(NetStack stack, TunnelDns dns, BypassRules? rules = null, IDialer? direct = null, IVpnLogger? log = null)
    { this.stack = stack; this.dns = dns; this.rules = rules ?? BypassRules.Empty; this.direct = direct; this.log = log; }

    public IProxyConn Open(string host, int port)
    {
        var addrs = dns.Resolve(host);
        if (direct != null && rules.HasIps && addrs.Count > 0 && rules.MatchIp(addrs[0]))
        {
            log?.D($"bypass: {host} ({addrs[0]}) direct");
            return direct.Open(addrs[0].ToString(), port);
        }
        IOException? last = null;
        foreach (var a in addrs.Take(3))
        {
            try { return stack.Connect(a, port, 15000); } catch (IOException e) { last = e; log?.D($"{host} -> {a}:{port}: {e.Message}"); }
        }
        throw last ?? new IOException("Cannot connect to " + host);
    }
}

/// <summary>Plain OS socket (direct internet in proxy mode, or the system route).</summary>
public sealed class SocketDialer : IDialer
{
    readonly int timeoutMs; readonly Action<Socket>? prepare;
    public SocketDialer(int timeoutMs = 15000, Action<Socket>? prepare = null) { this.timeoutMs = timeoutMs; this.prepare = prepare; }

    public IProxyConn Open(string host, int port)
    {
        IPAddress[] all;
        try { all = IPAddress.TryParse(host, out var lit) ? new[] { lit } : Dns.GetHostAddresses(host); }
        catch (SocketException e) { throw new IOException("DNS: " + e.Message); }
        IOException? last = null;
        foreach (var a in all.OrderBy(x => x.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).Take(3))
        {
            var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                prepare?.Invoke(s);
                var t = s.ConnectAsync(new IPEndPoint(a, port));
                if (!t.Wait(timeoutMs)) throw new IOException("Connection timed out");
                return new SocketConn(s);
            }
            catch (Exception e)
            {
                s.Dispose();
                var m = (e as AggregateException)?.InnerException?.Message ?? e.Message;
                last = new IOException(m.Contains("refused", StringComparison.OrdinalIgnoreCase) ? "Connection refused" : m);
            }
        }
        throw last ?? new IOException("Cannot connect to " + host);
    }
}

public sealed class SocketConn : IProxyConn
{
    readonly Socket s;
    public SocketConn(Socket s) { this.s = s; }
    public int Read(byte[] dst, int off, int len) { int n = s.Receive(dst, off, len, SocketFlags.None); return n <= 0 ? -1 : n; }
    public void Write(byte[] src, int off, int len) { try { s.Send(src, off, len, SocketFlags.None); } catch (SocketException e) { throw new IOException(e.Message, e); } }
    public void ShutdownOutput() { try { s.Shutdown(SocketShutdown.Send); } catch { } }
    public void Close() { try { s.Close(); } catch { } }
    public void Abort() { try { s.LingerState = new LingerOption(true, 0); } catch { } Close(); }
}

/// <summary>
/// Local "mixed" proxy: SOCKS5, SOCKS4/4a and HTTP (CONNECT and absolute-URI requests) on one port.
/// Outgoing connections go through the tunnel (<see cref="TunnelDialer"/>); bypass-rule matches go direct.
/// With <see cref="ProxyAuth"/> set, every non-loopback client must log in (SOCKS5 RFC 1929 / HTTP Basic).
/// </summary>
public sealed class ProxyServer
{
    readonly IDialer tunnel;
    readonly IDialer? direct;
    readonly BypassRules rules;
    readonly ProxyAuth? auth;
    readonly bool privateOnly;
    readonly IPAddress bind;
    readonly IVpnLogger log;
    readonly string appName;
    Socket? server;
    readonly ConcurrentDictionary<Socket, byte> clients = new();
    volatile bool running;
    int active, total;
    public int Port { get; private set; }
    public int Active => Volatile.Read(ref active);
    public int Total => Volatile.Read(ref total);

    public ProxyServer(IDialer tunnel, IDialer? direct, BypassRules? rules, IPAddress bind, int port, IVpnLogger log,
                       string appName = "Tunnelix", ProxyAuth? auth = null, bool privateOnly = false)
    {
        this.tunnel = tunnel; this.direct = direct; this.rules = rules ?? BypassRules.Empty; this.auth = auth; this.privateOnly = privateOnly;
        this.bind = bind; Port = port; this.log = log; this.appName = appName;
    }

    public ProxyServer(NetStack stack, TunnelDns dns, IPAddress bind, int port, IVpnLogger log, string appName = "Tunnelix")
        : this(new TunnelDialer(stack, dns, null, null, log), null, null, bind, port, log, appName) { }

    [ThreadStatic] static bool needAuth;
    bool warnedPublic;

    public void Start()
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (OperatingSystem.IsWindows()) s.ExclusiveAddressUse = true;
            s.Bind(new IPEndPoint(bind, Port));
            s.Listen(128);
        }
        catch { s.Dispose(); throw; }
        server = s;
        running = true;
        new Thread(() => AcceptLoop(s)) { IsBackground = true, Name = "proxy-accept" }.Start();
        if (Port == 0 && s.LocalEndPoint is IPEndPoint ep) Port = ep.Port;
        log.I($"Proxy listening on {bind}:{Port} (SOCKS5 / SOCKS4 / HTTP{(auth != null ? ", login required for other devices" : "")})");
    }

    public void Stop()
    {
        running = false;
        try { server?.Close(); } catch { }
        foreach (var c in clients.Keys) { try { c.Close(); } catch { } }
        clients.Clear();
    }

    void AcceptLoop(Socket ss)
    {
        while (running)
        {
            Socket s;
            try { s = ss.Accept(); }
            catch (Exception e) { if (running) log.W("Proxy accept: " + e.Message); break; }
            clients[s] = 0;
            new Thread(() => Handle(s)) { IsBackground = true, Name = "proxy" }.Start();
        }
    }

    void Handle(Socket s)
    {
        Interlocked.Increment(ref active); Interlocked.Increment(ref total);
        try
        {
            s.NoDelay = true;
            s.ReceiveTimeout = 30000;
            var peer = (s.RemoteEndPoint as IPEndPoint)?.Address ?? IPAddress.None;
            if (privateOnly && !ProxyAuth.IsPrivateClient(peer))
            {
                if (!warnedPublic) { warnedPublic = true; log.W($"Proxy: refused connection from public address {peer} (only private networks may use the shared proxy)"); }
                return;
            }
            if (peer.IsIPv4MappedToIPv6) peer = peer.MapToIPv4();
            needAuth = auth != null && !IPAddress.IsLoopback(peer);
            using var ns = new NetworkStream(s, false);
            var ins = new PeekStream(ns);
            int first = ins.PeekByte();
            if (first < 0) return;
            if (first == 5) Socks5(s, ins, ns);
            else if (first == 4) Socks4(s, ins, ns);
            else Http(s, ins, ns);
        }
        catch (Exception e) { log.D("proxy: " + e.Message); }
        finally
        {
            try { s.Close(); } catch { }
            clients.TryRemove(s, out _);
            Interlocked.Decrement(ref active);
        }
    }

    static byte[] ReadN(Stream ins, int n)
    {
        var b = new byte[n]; int o = 0;
        while (o < n) { int k = ins.Read(b, o, n - o); if (k <= 0) throw new IOException("Unexpected EOF"); o += k; }
        return b;
    }

    /// <summary>Connection log for the "Requests" view (host:port, proxied or direct).</summary>
    public static event Action<RequestEntry>? Request;

    IProxyConn Open(string host, int port)
    {
        string dest = host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
        if (direct != null && rules.MatchHost(host))
        {
            log.D($"bypass: {host}:{port} direct");
            Request?.Invoke(new RequestEntry(DateTime.Now, dest, "TCP", RequestAction.Direct, "proxy"));
            return direct.Open(host, port);
        }
        Request?.Invoke(new RequestEntry(DateTime.Now, dest, "TCP", RequestAction.Proxied, "proxy"));
        return tunnel.Open(host, port);
    }

    void Socks5(Socket s, Stream ins, Stream o)
    {
        var hdr = ReadN(ins, 2);
        var methods = ReadN(ins, hdr[1]);
        if (needAuth)
        {
            // RFC 1929 username/password
            if (!methods.Contains((byte)2)) { o.Write(new byte[] { 5, 0xFF }); o.Flush(); log.D("SOCKS5 client offered no login method – refused"); return; }
            o.Write(new byte[] { 5, 2 }); o.Flush();
            var ver = ReadN(ins, 2);
            var u = Encoding.UTF8.GetString(ReadN(ins, ver[1]));
            var p = Encoding.UTF8.GetString(ReadN(ins, ReadN(ins, 1)[0]));
            bool ok = ver[0] == 1 && auth!.Check(u, p);
            o.Write(new byte[] { 1, (byte)(ok ? 0 : 1) }); o.Flush();
            if (!ok) { log.W($"Proxy: wrong login from {s.RemoteEndPoint}"); return; }
        }
        else
        {
            if (!methods.Contains((byte)0)) { o.Write(new byte[] { 5, 0xFF }); return; }
            o.Write(new byte[] { 5, 0 }); o.Flush();
        }
        var req = ReadN(ins, 4);
        int cmd = req[1], atyp = req[3];
        string host;
        switch (atyp)
        {
            case 1: host = new IPAddress(ReadN(ins, 4)).ToString(); break;
            case 3: host = Encoding.ASCII.GetString(ReadN(ins, ReadN(ins, 1)[0])); break;
            case 4: ReadN(ins, 18); Reply5(o, 8); return;
            default: Reply5(o, 8); return;
        }
        var pb = ReadN(ins, 2);
        int port = (pb[0] << 8) | pb[1];
        if (cmd != 1) { Reply5(o, 7); return; }
        IProxyConn conn;
        try { conn = Open(host, port); }
        catch (IOException e)
        {
            log.D($"SOCKS5 {host}:{port} failed: {e.Message}");
            Reply5(o, e.Message.Contains("refused") ? 5 : e.Message.Contains("DNS") ? 4 : 1); return;
        }
        Reply5(o, 0);
        Relay(s, ins, o, conn, $"{host}:{port}");
    }

    static void Reply5(Stream o, int rep) { o.Write(new byte[] { 5, (byte)rep, 0, 1, 0, 0, 0, 0, 0, 0 }); o.Flush(); }

    void Socks4(Socket s, Stream ins, Stream o)
    {
        if (needAuth) { log.D("SOCKS4 has no login – refused (use SOCKS5 or HTTP)"); return; }
        var h = ReadN(ins, 8);
        int cmd = h[1], port = (h[2] << 8) | h[3];
        ReadZ(ins);
        string host = h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] != 0 ? ReadZ(ins) : new IPAddress(h.AsSpan(4, 4)).ToString();
        void Reply(bool ok) { o.Write(new byte[] { 0, (byte)(ok ? 0x5A : 0x5B), 0, 0, 0, 0, 0, 0 }); o.Flush(); }
        if (cmd != 1) { Reply(false); return; }
        IProxyConn conn;
        try { conn = Open(host, port); } catch (IOException) { Reply(false); return; }
        Reply(true);
        Relay(s, ins, o, conn, $"{host}:{port}");
    }

    static string ReadZ(Stream ins)
    {
        var sb = new StringBuilder();
        while (sb.Length < 512) { int c = ins.ReadByte(); if (c <= 0) break; sb.Append((char)c); }
        return sb.ToString();
    }

    void Http(Socket s, Stream ins, Stream o)
    {
        var head = ReadHead(ins);
        if (head == null) return;
        var lines = head.Split("\r\n");
        var parts = lines[0].Split(' ');
        if (parts.Length < 3) { HttpError(o, 400, "Bad Request"); return; }
        string method = parts[0], target = parts[1], version = parts[2];
        if (needAuth && !HttpAuthOk(lines))
        {
            log.D($"HTTP proxy: login required ({s.RemoteEndPoint})");
            var b = "407 Proxy Authentication Required\n";
            o.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"{appName}\"\r\nContent-Type: text/plain\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n{b}"));
            o.Flush(); return;
        }
        if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            var hp = AddressParser.Parse(target, 443);
            if (hp == null) { HttpError(o, 400, "Bad Request"); return; }
            IProxyConn conn;
            try { conn = Open(hp.Value.host, hp.Value.port); } catch (IOException e) { HttpError(o, 502, "Bad Gateway", e.Message); return; }
            o.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 Connection established\r\nProxy-Agent: {appName}\r\n\r\n")); o.Flush();
            Relay(s, ins, o, conn, target);
            return;
        }
        if (!target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            if (target.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) { HttpError(o, 400, "Bad Request", "Use CONNECT for https"); return; }
            var body = $"<html><body style='font-family:sans-serif'><h2>{appName} proxy is running</h2><p>Use this address as an HTTP or SOCKS5 proxy. Active connections: {Active}</p></body></html>";
            var bb = Encoding.UTF8.GetBytes(body);
            o.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bb.Length}\r\nConnection: close\r\n\r\n"));
            o.Write(bb); o.Flush();
            return;
        }
        var rest = target[7..];
        int cut = rest.IndexOfAny(new[] { '/', '?' });
        var authority = cut < 0 ? rest : rest[..cut];
        var path = cut < 0 ? "/" : rest[cut..];
        if (path.StartsWith('?')) path = "/" + path;
        var hp2 = AddressParser.Parse(authority, 80);
        if (hp2 == null) { HttpError(o, 400, "Bad Request"); return; }
        var sb = new StringBuilder($"{method} {path} {version}\r\n");
        bool hasHost = false;
        foreach (var l in lines.Skip(1))
        {
            if (l.Length == 0) continue;
            var name = l.Split(':')[0].Trim().ToLowerInvariant();
            if (name.StartsWith("proxy-") || name == "connection" || name == "keep-alive") continue;
            if (name == "host") hasHost = true;
            sb.Append(l).Append("\r\n");
        }
        if (!hasHost) sb.Append("Host: ").Append(authority).Append("\r\n");
        sb.Append("Connection: close\r\n\r\n");
        IProxyConn c2;
        try { c2 = Open(hp2.Value.host, hp2.Value.port); } catch (IOException e) { HttpError(o, 502, "Bad Gateway", e.Message); return; }
        var reqBytes = Encoding.Latin1.GetBytes(sb.ToString());
        try { c2.Write(reqBytes, 0, reqBytes.Length); } catch (IOException e) { c2.Abort(); HttpError(o, 502, "Bad Gateway", e.Message); return; }
        Relay(s, ins, o, c2, authority);
    }

    bool HttpAuthOk(string[] lines)
    {
        foreach (var l in lines.Skip(1))
        {
            int c = l.IndexOf(':'); if (c < 0) continue;
            if (!l[..c].Trim().Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase)) continue;
            var v = l[(c + 1)..].Trim();
            if (!v.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return false;
            try
            {
                var dec = Encoding.UTF8.GetString(Convert.FromBase64String(v[6..].Trim()));
                int k = dec.IndexOf(':'); if (k < 0) return false;
                return auth!.Check(dec[..k], dec[(k + 1)..]);
            }
            catch { return false; }
        }
        return false;
    }

    static string? ReadHead(Stream ins)
    {
        var buf = new MemoryStream();
        int state = 0;
        while (buf.Length < 65536)
        {
            int c = ins.ReadByte();
            if (c < 0) return null;
            buf.WriteByte((byte)c);
            state = c == '\r' && (state == 0 || state == 2) ? state + 1 : c == '\n' && (state == 1 || state == 3) ? state + 1 : 0;
            if (state == 4)
            {
                var s = Encoding.Latin1.GetString(buf.ToArray());
                return s[..^4];
            }
        }
        return null;
    }

    static void HttpError(Stream o, int code, string text, string? detail = null)
    {
        var body = $"{code} {text}{(detail != null ? ": " + detail : "")}\n";
        o.Write(Encoding.UTF8.GetBytes($"HTTP/1.1 {code} {text}\r\nContent-Type: text/plain\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}"));
        o.Flush();
    }

    void Relay(Socket s, Stream ins, Stream o, IProxyConn conn, string label)
    {
        s.ReceiveTimeout = 0;
        var up = new Thread(() =>
        {
            var b = new byte[16 * 1024];
            try
            {
                while (true) { int n = ins.Read(b, 0, b.Length); if (n <= 0) break; conn.Write(b, 0, n); }
                conn.ShutdownOutput();
            }
            catch { conn.Abort(); }
        }) { IsBackground = true, Name = "proxy-up" };
        up.Start();
        var buf = new byte[32 * 1024];
        try
        {
            while (true) { int n = conn.Read(buf, 0, buf.Length); if (n <= 0) break; o.Write(buf, 0, n); }
            o.Flush();
            try { s.Shutdown(SocketShutdown.Send); } catch { }
            up.Join(30000);
        }
        catch (Exception e) { log.D($"relay {label}: {e.Message}"); }
        finally
        {
            conn.Close();
            try { s.Close(); } catch { }
            up.Join(2000);
        }
    }

    /// <summary>Stream wrapper that allows peeking one byte without losing it.</summary>
    sealed class PeekStream : Stream
    {
        readonly Stream inner; int peeked = -2;
        public PeekStream(Stream inner) { this.inner = inner; }
        public int PeekByte() { if (peeked == -2) peeked = inner.ReadByte(); return peeked; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            if (peeked >= 0) { buffer[offset] = (byte)peeked; peeked = -2; return 1 + (count > 1 && (inner is NetworkStream ns && ns.DataAvailable) ? inner.Read(buffer, offset + 1, count - 1) : 0); }
            if (peeked == -1) return 0;
            return inner.Read(buffer, offset, count);
        }
        public override int ReadByte() { if (peeked != -2) { int p = peeked; if (p >= 0) peeked = -2; return p; } return inner.ReadByte(); }
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
