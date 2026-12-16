using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Tunnelix.Core;

// =====================================================================================================
// v2.3: WireGuard client (protocol version 1, Noise_IKpsk2) as an IIpTunnel like SSTP / L2TP / OpenVPN,
// so VPN mode, proxy mode, kill switch and reconnects work the same. Extras for filtered networks:
// Cloudflare WARP "reserved" bytes, AmneziaWG (Jc/Jmin/Jmax, S1/S2, H1–H4, I1–I5) and Hiddify-style noise.
// =====================================================================================================

/// <summary>Transport keys of one handshake.</summary>
sealed class WgKeys : IDisposable
{
    public readonly uint LocalIndex, RemoteIndex;
    public readonly WgAead Send, Recv;
    public readonly long Created = Environment.TickCount64;
    public long SendCounter = -1;
    // replay window (2048 packets)
    const int W = 2048;
    readonly ulong[] bits = new ulong[W / 64];
    ulong maxCtr; bool any;

    public WgKeys(uint local, uint remote, byte[] send, byte[] recv)
    { LocalIndex = local; RemoteIndex = remote; Send = new WgAead(send); Recv = new WgAead(recv); }

    public long Age => Environment.TickCount64 - Created;

    /// <summary>True the first time a counter is seen (and it is inside the window).</summary>
    public bool Accept(ulong c)
    {
        lock (bits)
        {
            if (c >= (ulong)WireGuardClient.RejectAfterMessages) return false;
            if (!any || c > maxCtr)
            {
                ulong from = any ? maxCtr + 1 : 0;
                if (c - from >= W) Array.Clear(bits);
                else for (ulong i = from; i < c; i++) bits[(int)(i % W) / 64] &= ~(1UL << (int)(i % 64));
                maxCtr = c; any = true;
                bits[(int)(c % W) / 64] |= 1UL << (int)(c % 64);
                return true;
            }
            if (maxCtr - c >= W) return false;
            ref ulong word = ref bits[(int)(c % W) / 64];
            ulong m = 1UL << (int)(c % 64);
            if ((word & m) != 0) return false;
            word |= m;
            return true;
        }
    }

    public void Dispose() { Send.Dispose(); Recv.Dispose(); }
}

/// <summary>The initiator side of the WireGuard handshake + the packet framing (shared by the client and the probe).</summary>
public sealed class WgHandshaker
{
    static readonly byte[] C0 = Blake2s.Hash(Encoding.ASCII.GetBytes("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"));
    static readonly byte[] H0 = Blake2s.Hash(C0, Encoding.ASCII.GetBytes("WireGuard v1 zx2c4 Jason@zx2c4.com"));
    public const int InitSize = 148, RespSize = 92, CookieSize = 64, DataMin = 32;

    readonly WgConfig cfg;
    readonly byte[] sPriv, sPub, peerPub, psk, ss, hPeer, mac1Key, cookieKey;
    readonly bool hasH;
    readonly uint t1, t2, t3, t4;
    byte[]? cookie; long cookieAt;
    byte[]? ePriv; byte[] C = Array.Empty<byte>(), H = Array.Empty<byte>();
    readonly byte[] lastMac1 = new byte[16];
    long lastTai; uint junkCounter;
    public uint LocalIndex { get; private set; }

    public WgHandshaker(WgConfig cfg)
    {
        this.cfg = cfg;
        sPriv = WgConfig.Key(cfg.PrivateKey);
        sPub = X25519.PublicKey(sPriv);
        peerPub = WgConfig.Key(cfg.PublicKey);
        psk = cfg.PresharedKey.Length > 0 ? WgConfig.Key(cfg.PresharedKey) : new byte[32];
        ss = X25519.Dh(sPriv, peerPub);
        hPeer = Blake2s.Hash(H0, peerPub);
        mac1Key = Blake2s.Hash(Encoding.ASCII.GetBytes("mac1----"), peerPub);
        cookieKey = Blake2s.Hash(Encoding.ASCII.GetBytes("cookie--"), peerPub);
        hasH = (cfg.H1 | cfg.H2 | cfg.H3 | cfg.H4) != 0;
        (t1, t2, t3, t4) = hasH ? (cfg.H1, cfg.H2, cfg.H3, cfg.H4) : (1u, 2u, 3u, 4u);
    }

    public string PublicKeyBase64 => Convert.ToBase64String(sPub);

    static byte[][] Kdf(byte[] key, byte[] input, int n)
    {
        var t0 = Blake2s.Hmac(key, input);
        var o = new byte[n][]; var prev = Array.Empty<byte>();
        for (int i = 0; i < n; i++) { prev = Blake2s.Hmac(t0, prev, new[] { (byte)(i + 1) }); o[i] = prev; }
        return o;
    }

    byte[] Tai64n()
    {
        long ns = (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;
        if (ns <= lastTai) ns = lastTai + 1;
        lastTai = ns;
        var b = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(b, 0x400000000000000AUL + (ulong)(ns / 1_000_000_000));
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(8), (uint)(ns % 1_000_000_000));
        return b;
    }

    /// <summary>Message type field: one byte (+3 reserved) normally, a 32-bit magic with AmneziaWG H1–H4.</summary>
    void WriteType(byte[] b, int off, uint t)
    {
        if (hasH) BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(off), t);
        else { b[off] = (byte)t; b[off + 1] = b[off + 2] = b[off + 3] = 0; }
    }
    /// <summary>WARP's client id in the reserved bytes – written after the MACs (the server ignores them there).</summary>
    public void ApplyReserved(byte[] b, int off)
    {
        if (!hasH && cfg.Reserved is { Length: 3 } r) { b[off + 1] = r[0]; b[off + 2] = r[1]; b[off + 3] = r[2]; }
    }
    public void WriteDataHeader(byte[] b, uint receiver, ulong counter)
    {
        WriteType(b, 0, t4); ApplyReserved(b, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), receiver);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), counter);
    }

    /// <summary>A fresh handshake initiation (with the S1 junk prefix when set).</summary>
    public byte[] Initiation()
    {
        lock (this)
        {
            LocalIndex = BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(4));
            ePriv = X25519.NewPrivateKey();
            var ePub = X25519.PublicKey(ePriv);
            var c = Kdf(C0, ePub, 1)[0];
            var h = Blake2s.Hash(hPeer, ePub);
            var k = Kdf(c, X25519.Dh(ePriv, peerPub), 2); c = k[0];
            byte[] encStatic; using (var a = new WgAead(k[1])) encStatic = a.Seal(0, sPub, h);
            h = Blake2s.Hash(h, encStatic);
            k = Kdf(c, ss, 2); c = k[0];
            byte[] encTs; using (var a = new WgAead(k[1])) encTs = a.Seal(0, Tai64n(), h);
            h = Blake2s.Hash(h, encTs);
            C = c; H = h;

            var m = new byte[InitSize];
            WriteType(m, 0, t1);
            BinaryPrimitives.WriteUInt32LittleEndian(m.AsSpan(4), LocalIndex);
            ePub.CopyTo(m, 8); encStatic.CopyTo(m, 40); encTs.CopyTo(m, 88);
            var mac1 = Blake2s.Mac(mac1Key, m.AsSpan(0, 116));
            mac1.CopyTo(m, 116); mac1.CopyTo(lastMac1, 0);
            if (cookie != null && Environment.TickCount64 - cookieAt < 120_000) Blake2s.Mac(cookie, m.AsSpan(0, 132)).CopyTo(m, 132);
            ApplyReserved(m, 0);
            if (cfg.S1 <= 0) return m;
            var p = new byte[cfg.S1 + InitSize];
            RandomNumberGenerator.Fill(p.AsSpan(0, cfg.S1));
            m.CopyTo(p, cfg.S1);
            return p;
        }
    }

    /// <summary>Logical type of a received datagram (2 response, 3 cookie, 4 data, 0 other) and where the message starts.</summary>
    public int Classify(byte[] b, int len, out int off)
    {
        off = 0;
        uint T(int o) => hasH ? BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o)) : b[o];
        if (cfg.S2 > 0 && len == cfg.S2 + RespSize && T(cfg.S2) == t2) { off = cfg.S2; return 2; }
        if (len < 4) return 0;
        uint t = T(0);
        if (t == t4 && len >= DataMin) return 4;
        if (t == t2 && len == RespSize && cfg.S2 == 0) return 2;
        if (t == t3 && len == CookieSize) return 3;
        return 0;
    }

    /// <summary>Completes the handshake from a response; null when it is not ours or does not authenticate.</summary>
    internal WgKeys? ConsumeResponse(byte[] b, int off)
    {
        lock (this)
        {
            if (ePriv == null || BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(off + 8)) != LocalIndex) return null;
            try
            {
                uint remote = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(off + 4));
                var eR = b.AsSpan(off + 12, 32).ToArray();
                var encNothing = b.AsSpan(off + 44, 16);
                var c = Kdf(C, eR, 1)[0];
                var h = Blake2s.Hash(H, eR);
                c = Kdf(c, X25519.Dh(ePriv, eR), 1)[0];
                c = Kdf(c, X25519.Dh(sPriv, eR), 1)[0];
                var k3 = Kdf(c, psk, 3); c = k3[0];
                h = Blake2s.Hash(h, k3[1]);
                using (var a = new WgAead(k3[2])) if (a.Open(0, encNothing, h) == null) return null;
                var tk = Kdf(c, Array.Empty<byte>(), 2);
                ePriv = null;
                return new WgKeys(LocalIndex, remote, tk[0], tk[1]);
            }
            catch (CryptographicException) { return null; }
        }
    }

    /// <summary>Stores the cookie of a cookie reply (the server is under load); the next initiation carries mac2.</summary>
    public bool ConsumeCookie(byte[] b)
    {
        lock (this)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4)) != LocalIndex) return false;
            var ck = WgAead.XOpen(cookieKey, b.AsSpan(8, 24), b.AsSpan(32, 32), lastMac1);
            if (ck == null) return false;
            cookie = ck; cookieAt = Environment.TickCount64;
            return true;
        }
    }

    // ------------------------------------------------------------------ junk before a handshake

    /// <summary>Packets to send before each initiation: AmneziaWG I1–I5, Jc junk, then Hiddify noise (data, delay ms).</summary>
    public List<(byte[] data, int delayMs)> Junk()
    {
        var o = new List<(byte[], int)>();
        foreach (var spec in cfg.I) if (!string.IsNullOrWhiteSpace(spec)) { var p = Tagged(spec); if (p.Length > 0) o.Add((p, 0)); }
        if (cfg.Jc > 0 && cfg.Jmax > 0)
            for (int i = 0; i < cfg.Jc; i++) o.Add((RandomNumberGenerator.GetBytes(Math.Max(1, RandomNumberGenerator.GetInt32(cfg.Jmin, cfg.Jmax + 1))), 0));
        if (cfg.NoiseMode.Length > 0 || cfg.NoiseCount.Length > 0)
        {
            var mode = cfg.NoiseMode.Trim().ToLowerInvariant();
            int count = Range(cfg.NoiseCount, 3, 5, 1, 50);
            for (int i = 0; i < count; i++)
            {
                int size = Range(cfg.NoiseSize, 20, 80, 1, 1200);
                byte[] p;
                if (mode == "quic")
                {
                    // looks like a QUIC v1 long-header Initial packet
                    p = RandomNumberGenerator.GetBytes(Math.Max(size, 24));
                    p[0] = (byte)(0xC0 | (p[0] & 0x0F)); p[1] = 0; p[2] = 0; p[3] = 0; p[4] = 1; p[5] = 8;
                }
                else if (mode.StartsWith("hex:") || mode.StartsWith("<")) p = mode.StartsWith("<") ? Tagged(cfg.NoiseMode) : Convert.FromHexString(mode[4..]);
                else p = RandomNumberGenerator.GetBytes(size);
                o.Add((p, Range(cfg.NoiseDelay, 1, 5, 0, 1000)));
            }
        }
        return o;
    }

    /// <summary>"5" or "2-5" → a random value in the range (or the defaults).</summary>
    static int Range(string s, int dLo, int dHi, int min, int max)
    {
        s = (s ?? "").Trim();
        int lo = dLo, hi = dHi;
        if (s.Length > 0)
        {
            var parts = s.Split('-', 2, StringSplitOptions.TrimEntries);
            if (int.TryParse(parts[0], out var a)) { lo = a; hi = parts.Length > 1 && int.TryParse(parts[1], out var b) ? b : a; }
        }
        lo = Math.Clamp(lo, min, max); hi = Math.Clamp(hi, lo, max);
        return lo == hi ? lo : RandomNumberGenerator.GetInt32(lo, hi + 1);
    }

    /// <summary>AmneziaWG 1.5 / Xray noise tags: &lt;b 0x..&gt; bytes, &lt;r n&gt; random, &lt;rc n&gt; letters, &lt;rd n&gt; digits, &lt;t&gt; time, &lt;c&gt; counter.</summary>
    byte[] Tagged(string spec)
    {
        var o = new List<byte>();
        int i = 0;
        while (i < spec.Length)
        {
            int s = spec.IndexOf('<', i); if (s < 0) break;
            int e = spec.IndexOf('>', s); if (e < 0) break;
            var tag = spec[(s + 1)..e].Trim(); i = e + 1;
            var sp = tag.IndexOf(' ');
            var name = (sp < 0 ? tag : tag[..sp]).ToLowerInvariant();
            var arg = sp < 0 ? "" : tag[(sp + 1)..].Trim();
            try
            {
                switch (name)
                {
                    case "b": var hex = arg.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? arg[2..] : arg; o.AddRange(Convert.FromHexString(hex.Replace(" ", ""))); break;
                    case "r": o.AddRange(RandomNumberGenerator.GetBytes(Range(arg, 8, 8, 0, 1400))); break;
                    case "rc": for (int k = Range(arg, 8, 8, 0, 1400); k > 0; k--) o.Add((byte)"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[RandomNumberGenerator.GetInt32(52)]); break;
                    case "rd": for (int k = Range(arg, 8, 8, 0, 1400); k > 0; k--) o.Add((byte)('0' + RandomNumberGenerator.GetInt32(10))); break;
                    case "t": var tb = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(tb, (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds()); o.AddRange(tb); break;
                    case "c": var cb = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(cb, ++junkCounter); o.AddRange(cb); break;
                    case "n": o.AddRange(RandomNumberGenerator.GetBytes(8)); break;
                }
            }
            catch (FormatException) { }
        }
        return o.ToArray();
    }
}

public sealed class WireGuardClient : IIpTunnel
{
    public const long RejectAfterMessages = (1L << 60) - (1L << 13) - 1;   // ulong compare in WgKeys
    const int RekeyAfterMs = 120_000, RejectAfterMs = 180_000, RekeyAttemptMs = 90_000, RekeyTimeoutMs = 5_000, KeepaliveMs = 10_000;

    public Action<byte[], int, int>? PacketSink { get; set; }
    public Action<string, bool>? OnClosed { get; set; }
    long rx, tx;
    public long RxBytes => Interlocked.Read(ref rx);
    public long TxBytes => Interlocked.Read(ref tx);
    int closedFlag;
    public bool IsClosed => Volatile.Read(ref closedFlag) != 0;

    public int ConnectTimeoutMs { get; set; } = 15000;
    /// <summary>Resolves the endpoint host (DoH-aware resolver from the app); null = system DNS.</summary>
    public Func<string, CancellationToken, IPAddress>? Resolver { get; set; }
    /// <summary>Used instead of the configured endpoint (scanner / chosen WARP endpoint).</summary>
    public IPEndPoint? EndpointOverride { get; set; }
    /// <summary>Called right after the UDP socket is created (keeps it out of the tunnel where needed).</summary>
    public Action<Socket>? SocketCreated { get; set; }
    /// <summary>The app's “Custom DNS” setting: used instead of the config's DNS when set.</summary>
    public List<IPAddress>? CustomDns { get; set; }
    /// <summary>
    /// After the handshake a DNS query + ping go through the tunnel to the DNS server. Some networks let the handshake
    /// through but drop WireGuard data – without this check the app would show “Connected” with no internet.
    /// </summary>
    public bool DataCheck { get; set; } = true;
    /// <summary>False: a failed data check is only reported in <see cref="DataRttMs"/> (tests), true: Connect throws.</summary>
    public bool RequireData { get; set; } = true;
    /// <summary>Handshake time of the connection (ms).</summary>
    public int HandshakeMs { get; private set; } = -1;
    /// <summary>Round trip of the data check (ms); -1 not checked (split-tunnel config), -2 no answer.</summary>
    public int DataRttMs { get; private set; } = -1;

    /// <summary>Cloudflare DNS – used when a config has no DNS line (many shared WARP links have none).</summary>
    public static readonly IPAddress[] FallbackDns = { IPAddress.Parse("1.1.1.1"), IPAddress.Parse("1.0.0.1") };

    readonly WgConfig cfg;
    readonly IVpnLogger log;
    readonly WgHandshaker hs;
    readonly int mtu;
    Socket? sock;
    IPEndPoint? remote;
    readonly object keyLock = new(), sendLock = new();
    WgKeys? current, previous;
    long lastSent, lastRecv, lastDataRecv, firstUnanswered, handshakeStarted, lastHandshakeTry;
    volatile bool established;
    readonly ManualResetEventSlim handshakeDone = new(false);
    readonly byte[] sendBuf = new byte[65600], plainBuf = new byte[65600];
    Thread? reader, timer;

    public WireGuardClient(WgConfig cfg, IVpnLogger log)
    {
        var err = cfg.Validate();
        if (err != null) throw new ArgumentException(err);
        this.cfg = cfg; this.log = log;
        hs = new WgHandshaker(cfg);
        mtu = cfg.EffectiveMtu;
    }

    public static IPEndPoint ResolveEndpoint(WgConfig cfg, Func<string, CancellationToken, IPAddress>? resolver, CancellationToken ct)
    {
        var (host, port) = WgConfig.SplitEndpoint(cfg.Endpoint);
        if (IPAddress.TryParse(host, out var ip)) return new IPEndPoint(ip, port);
        if (resolver != null) return new IPEndPoint(resolver(host, ct), port);
        var all = HostResolver.Resolve(host, "wg");
        return new IPEndPoint(all.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? all.First(), port);
    }

    static Socket NewSocket(IPEndPoint ep)
    {
        var s = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (OperatingSystem.IsWindows())
            try { s.IOControl(unchecked((int)0x9800000C), new byte[4], null); } catch { }   // SIO_UDP_CONNRESET off: ICMP errors don't kill Receive
        s.ReceiveBufferSize = 1 << 20; s.SendBufferSize = 1 << 20;
        return s;
    }

    public NegotiatedInfo Connect(CancellationToken ct = default)
    {
        remote = EndpointOverride ?? ResolveEndpoint(cfg, Resolver, ct);
        sock = NewSocket(remote);
        SocketCreated?.Invoke(sock);
        sock.Connect(remote);
        var extras = new List<string>();
        if (cfg.Reserved != null) extras.Add("reserved " + string.Join(",", cfg.Reserved));
        if (cfg.IsAmnezia) extras.Add("AmneziaWG");
        if (cfg.HasJunk) extras.Add("noise");
        log.I($"WireGuard: handshake with {remote}" + (extras.Count > 0 ? " (" + string.Join(", ", extras) + ")" : "") + " …");
        reader = new Thread(ReadLoop) { IsBackground = true, Name = "wg-read" };
        reader.Start();
        var sw = Stopwatch.StartNew();
        handshakeStarted = Environment.TickCount64;
        try
        {
            while (true)
            {
                SendHandshake();
                int wait = Math.Min(sw.ElapsedMilliseconds < 4000 ? 2500 : RekeyTimeoutMs, Math.Max(1, ConnectTimeoutMs - (int)sw.ElapsedMilliseconds));
                if (handshakeDone.Wait(wait, ct)) break;
                if (IsClosed) throw new IOException("WireGuard: the connection was closed");
                if (sw.ElapsedMilliseconds >= ConnectTimeoutMs)
                    throw new TimeoutException($"No WireGuard handshake reply from {remote} in {ConnectTimeoutMs / 1000} s – the server is offline, the keys are wrong, or UDP to it is blocked" +
                        (cfg.HasJunk || cfg.IsAmnezia ? "" : ". On filtered networks try the anti-filter noise options."));
            }
        }
        catch
        {
            Shutdown("handshake failed", true, quiet: true);
            throw;
        }
        established = true;
        int ms = (int)sw.ElapsedMilliseconds;
        HandshakeMs = Math.Max(1, ms);
        timer = new Thread(TimerLoop) { IsBackground = true, Name = "wg-timer" };
        timer.Start();
        log.I($"WireGuard: handshake OK in {ms} ms (ChaCha20-Poly1305, {WgAead.Implementation})");

        var dns = EffectiveDns();
        try { if (DataCheck) CheckData(dns, ct); }
        catch
        {
            established = false;   // Connect fails – no OnClosed for a session that never started
            Shutdown("data check failed", true, quiet: true);
            throw;
        }

        var info = new NegotiatedInfo
        {
            LocalIPv4 = Addr(AddressFamily.InterNetwork),
            LocalIPv6 = Addr(AddressFamily.InterNetworkV6),
            DnsServers = dns,
            Mtu = mtu,
            ServerAddress = remote.Address,
            Auth = "WireGuard (Curve25519)",
            CipherSuite = "ChaCha20-Poly1305",
            TlsProtocol = cfg.IsAmnezia ? "AmneziaWG" : "WireGuard",
        };
        return info;
    }

    /// <summary>Custom DNS (app setting) → the config's DNS → Cloudflare.</summary>
    List<IPAddress> EffectiveDns()
    {
        if (CustomDns is { Count: > 0 }) return CustomDns.ToList();
        var l = cfg.Dns.Select(d => IPAddress.TryParse(d, out var ip) ? ip : null).OfType<IPAddress>().ToList();
        if (l.Count > 0) return l;
        l = FallbackDns.ToList();
        if (Addr(AddressFamily.InterNetworkV6) != null) l.Add(IPAddress.Parse("2606:4700:4700::1111"));
        log.I("WireGuard: the config has no DNS – using 1.1.1.1 / 1.0.0.1");
        return l;
    }

    // ------------------------------------------------------------------ data check

    readonly ManualResetEventSlim checkReply = new(false);
    long checkSentAt, checkUntil;

    /// <summary>The answer to a check packet: echo reply with id 0x7a7a, or the DNS answer to port 40000–40005 with id 0x4n7a.</summary>
    static bool IsCheckReply(byte[] p, int len)
    {
        int ihl = (p[0] & 15) * 4;
        if (len < ihl + 8) return false;
        if (p[9] == 1) return p[ihl] == 0 && p[ihl + 4] == 0x7a && p[ihl + 5] == 0x7a;
        if (p[9] != 17 || len < ihl + 12) return false;
        int sp = p[ihl] << 8 | p[ihl + 1], dp = p[ihl + 2] << 8 | p[ihl + 3];
        return sp == 53 && dp is >= 40000 and <= 40005 && (p[ihl + 8] & 0xF8) == 0x40 && p[ihl + 9] == 0x7a;
    }

    /// <summary>True when the config sends <paramref name="a"/> through the tunnel (AllowedIPs).</summary>
    bool Routed(IPAddress a)
    {
        var ab = a.GetAddressBytes();
        foreach (var r in cfg.AllowedIps.DefaultIfEmpty("0.0.0.0/0"))
        {
            if (!WgConfig.TryCidr(r, out var net, out int bits) || net.AddressFamily != a.AddressFamily) continue;
            var nb = net.GetAddressBytes();
            bool ok = true;
            for (int i = 0; i < nb.Length && ok; i++)
            {
                int take = Math.Clamp(bits - i * 8, 0, 8);
                if (take == 0) break;
                int mask = 0xFF << (8 - take) & 0xFF;
                ok = (nb[i] & mask) == (ab[i] & mask);
            }
            if (ok) return true;
        }
        return false;
    }

    void CheckData(List<IPAddress> dns, CancellationToken ct)
    {
        var src = Addr(AddressFamily.InterNetwork);
        var dst = dns.FirstOrDefault(d => d.AddressFamily == AddressFamily.InterNetwork && Routed(d));
        if (dst == null && Routed(FallbackDns[0])) dst = FallbackDns[0];
        if (src == null || dst == null) { log.D("WireGuard: data check skipped (no IPv4 DNS inside the tunnel)"); return; }
        for (int round = 0; round < 2; round++)
        {
            if (round == 1)
            {
                // a fresh session (with new noise) before giving up – the first one may have been flagged
                log.W("WireGuard: no data came back – trying a new handshake");
                Interlocked.Exchange(ref handshakeStarted, 0);
                var old = current;
                TriggerHandshake();
                var until = Environment.TickCount64 + 6000;
                while (current == old && Environment.TickCount64 < until && !IsClosed) { ct.ThrowIfCancellationRequested(); Thread.Sleep(50); }
            }
            checkReply.Reset();
            Volatile.Write(ref checkUntil, Environment.TickCount64 + 15000);
            for (int i = 0; i < 3 && !IsClosed; i++)
            {
                Interlocked.Exchange(ref checkSentAt, Stopwatch.GetTimestamp());
                var q = CheckPackets(src, dst, (ushort)(round * 3 + i));
                foreach (var p in q) SendIpPacket(p, 0, p.Length);
                if (checkReply.Wait(1300, ct)) break;
            }
            if (checkReply.IsSet)
            {
                log.I($"WireGuard: data OK – {dst} answered through the tunnel in {DataRttMs} ms");
                return;
            }
        }
        DataRttMs = -2;
        if (IsClosed) throw new IOException("WireGuard: the connection was closed");
        const string msg = "WireGuard: handshake OK, but no data comes back through the tunnel – this network (or the server) drops WireGuard data to this endpoint. " +
                           "Try another endpoint / port (IP scanner › WireGuard), other noise settings, or another config.";
        if (RequireData) throw new IOException(msg);
        log.W(msg);
    }

    /// <summary>A DNS query (A cloudflare.com) and a ping from the tunnel address to <paramref name="dst"/>.</summary>
    static byte[][] CheckPackets(IPAddress src, IPAddress dst, ushort seq)
    {
        var name = new List<byte> { (byte)(0x40 + seq), 0x7a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var l in new[] { "cloudflare", "com" }) { name.Add((byte)l.Length); name.AddRange(Encoding.ASCII.GetBytes(l)); }
        name.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        var udp = new byte[8 + name.Count];
        BinaryPrimitives.WriteUInt16BigEndian(udp, (ushort)(40000 + seq)); BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), 53);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length); name.CopyTo(udp, 8);   // UDP checksum 0 = none (allowed on IPv4)
        var icmp = new byte[16]; icmp[0] = 8; icmp[4] = 0x7a; icmp[5] = 0x7a; BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), seq);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(icmp, 0, icmp.Length));
        return new[] { Ip4(src, dst, 17, udp, seq), Ip4(src, dst, 1, icmp, seq) };
    }

    static byte[] Ip4(IPAddress src, IPAddress dst, byte proto, byte[] payload, ushort id)
    {
        var p = new byte[20 + payload.Length];
        p[0] = 0x45; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length); BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), (ushort)(0x7a00 + id));
        p[8] = 64; p[9] = proto;
        src.GetAddressBytes().CopyTo(p, 12); dst.GetAddressBytes().CopyTo(p, 16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10), Checksum(p, 0, 20));
        payload.CopyTo(p, 20);
        return p;
    }

    static ushort Checksum(byte[] b, int off, int len)
    {
        uint s = 0;
        for (int i = 0; i + 1 < len; i += 2) s += (uint)(b[off + i] << 8 | b[off + i + 1]);
        if ((len & 1) == 1) s += (uint)(b[off + len - 1] << 8);
        while (s >> 16 != 0) s = (s & 0xFFFF) + (s >> 16);
        return (ushort)~s;
    }

    /// <summary>
    /// v2.3: the full test for lists and the scanner – handshake plus the data check. (handshake ms, data ms or -2 /
    /// -1 when the config is split-tunnel). Throws when the handshake fails.
    /// </summary>
    public static Task<(int handshake, int data)> TestAsync(WgConfig cfg, IPEndPoint? ep, int timeoutMs, CancellationToken ct = default, Action<Socket>? socketCreated = null) =>
        Task.Run(() =>
        {
            var c = new WireGuardClient(cfg, new NullLog()) { EndpointOverride = ep, ConnectTimeoutMs = timeoutMs, RequireData = false, SocketCreated = socketCreated };
            using var reg = ct.Register(() => c.Abort("cancelled"));
            try { c.Connect(ct); return (c.HandshakeMs, c.DataRttMs); }
            finally { c.Disconnect(); }
        }, ct);

    sealed class NullLog : IVpnLogger { public void Log(char level, string msg) { } }

    IPAddress? Addr(AddressFamily f)
    {
        foreach (var a in cfg.Addresses)
            if (WgConfig.TryCidr(a, out var ip, out _) && ip.AddressFamily == f) return ip;
        return null;
    }

    public void Disconnect() => Shutdown("Disconnected by user", false);
    public void Abort(string reason) => Shutdown(reason, true);

    void Shutdown(string reason, bool error, bool quiet = false)
    {
        if (Interlocked.Exchange(ref closedFlag, 1) != 0) return;
        if (!quiet) { if (error) log.E(reason); else log.I(reason); }
        try { sock?.Dispose(); } catch { }
        lock (keyLock) { current?.Dispose(); previous?.Dispose(); current = previous = null; }
        handshakeDone.Set();
        if (established) { try { OnClosed?.Invoke(reason, error); } catch { } }
    }

    // ------------------------------------------------------------------ sending

    void Send(byte[] b, int len)
    {
        try { sock?.Send(b, 0, len, SocketFlags.None); }
        catch (ObjectDisposedException) { }
        catch (SocketException e) { if (!IsClosed) log.D("WireGuard send: " + e.SocketErrorCode); }
    }

    void SendHandshake()
    {
        if (IsClosed) return;
        lastHandshakeTry = Environment.TickCount64;
        try
        {
            foreach (var (data, delay) in hs.Junk())
            {
                Send(data, data.Length);
                if (delay > 0) Thread.Sleep(delay);
            }
            var init = hs.Initiation();
            Send(init, init.Length);
        }
        catch (Exception e) when (e is not ObjectDisposedException) { log.W("WireGuard handshake: " + e.Message); }
    }

    void TriggerHandshake()
    {
        if (Interlocked.CompareExchange(ref handshakeStarted, Environment.TickCount64, 0) != 0) return;
        SendHandshake();
    }

    public void SendIpPacket(byte[] buf, int off, int len)
    {
        if (IsClosed || len <= 0) return;
        var k = current;
        if (k == null || k.Age >= RejectAfterMs || k.SendCounter >= RejectAfterMessages - 1) { TriggerHandshake(); return; }
        if (k.Age >= RekeyAfterMs) TriggerHandshake();
        Mss.Clamp(buf, off, len, mtu);
        SendData(k, buf, off, len);
        Interlocked.Add(ref tx, len);
        Interlocked.CompareExchange(ref firstUnanswered, Environment.TickCount64, 0);
    }

    void SendData(WgKeys k, byte[] buf, int off, int len)
    {
        lock (sendLock)
        {
            int padded = Math.Min((len + 15) & ~15, Math.Max(len, mtu));
            Buffer.BlockCopy(buf, off, plainBuf, 0, len);
            if (padded > len) Array.Clear(plainBuf, len, padded - len);
            ulong ctr = (ulong)Interlocked.Increment(ref k.SendCounter);
            hs.WriteDataHeader(sendBuf, k.RemoteIndex, ctr);
            k.Send.Seal(ctr, plainBuf.AsSpan(0, padded), ReadOnlySpan<byte>.Empty, sendBuf.AsSpan(16, padded + 16));
            Send(sendBuf, 32 + padded);
            Volatile.Write(ref lastSent, Environment.TickCount64);
        }
    }

    void SendKeepalive()
    {
        var k = current;
        if (k == null || k.Age >= RejectAfterMs) return;
        SendData(k, Array.Empty<byte>(), 0, 0);
    }

    // ------------------------------------------------------------------ receiving

    void ReadLoop()
    {
        var buf = new byte[65600];
        var plain = new byte[65600];
        while (!IsClosed)
        {
            int n;
            try { n = sock!.Receive(buf); }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize or SocketError.TimedOut or SocketError.ConnectionRefused) { continue; }
            catch (Exception e)
            {
                if (!IsClosed) Shutdown("WireGuard: socket closed – " + e.Message, true);
                return;
            }
            try
            {
                switch (hs.Classify(buf, n, out int off))
                {
                    case 2:
                        var keys = hs.ConsumeResponse(buf, off);
                        if (keys != null) Install(keys);
                        break;
                    case 3:
                        if (hs.ConsumeCookie(buf)) { log.D("WireGuard: cookie reply (server under load) – retrying"); Interlocked.Exchange(ref lastHandshakeTry, 0); }
                        break;
                    case 4:
                        Data(buf, n, plain);
                        break;
                }
            }
            catch (Exception e) { if (!IsClosed) log.D("WireGuard packet: " + e.Message); }
        }
    }

    void Install(WgKeys k)
    {
        lock (keyLock)
        {
            previous?.Dispose();
            previous = current;
            current = k;
        }
        Interlocked.Exchange(ref handshakeStarted, 0);
        Volatile.Write(ref lastRecv, Environment.TickCount64);
        // the responder may only send once it got our first transport packet → confirm the session right away
        SendData(k, Array.Empty<byte>(), 0, 0);
        if (established) log.D("WireGuard: new session keys");
        handshakeDone.Set();
    }

    void Data(byte[] b, int n, byte[] plain)
    {
        uint idx = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4));
        ulong ctr = BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8));
        WgKeys? k;
        lock (keyLock) k = current?.LocalIndex == idx ? current : previous?.LocalIndex == idx ? previous : null;
        if (k == null || k.Age >= RejectAfterMs * 3) return;
        int clen = n - 16;
        if (!k.Recv.Open(ctr, b.AsSpan(16, clen), ReadOnlySpan<byte>.Empty, plain.AsSpan(0, clen - 16))) return;
        if (!k.Accept(ctr)) return;
        long now = Environment.TickCount64;
        Volatile.Write(ref lastRecv, now);
        Interlocked.Exchange(ref firstUnanswered, 0);
        int plen = clen - 16;
        if (plen == 0) return;                       // keepalive
        Volatile.Write(ref lastDataRecv, now);
        int ver = plain[0] >> 4, len;
        if (ver == 4 && plen >= 20) len = BinaryPrimitives.ReadUInt16BigEndian(plain.AsSpan(2));
        else if (ver == 6 && plen >= 40) len = BinaryPrimitives.ReadUInt16BigEndian(plain.AsSpan(4)) + 40;
        else return;
        if (len > plen || len < 20) return;
        if (ver == 4 && Environment.TickCount64 < Volatile.Read(ref checkUntil) && IsCheckReply(plain, len))
        {
            if (!checkReply.IsSet) { DataRttMs = Math.Max(1, (int)Stopwatch.GetElapsedTime(Interlocked.Read(ref checkSentAt)).TotalMilliseconds); checkReply.Set(); }
            return;   // late answers of the check are dropped, not given to the system
        }
        Interlocked.Add(ref rx, len);
        var pkt = plain.AsSpan(0, len).ToArray();
        try { PacketSink?.Invoke(pkt, 0, len); } catch (Exception e) { log.W("Tunnel write error: " + e.Message); }
    }

    // ------------------------------------------------------------------ timers

    void TimerLoop()
    {
        while (!IsClosed)
        {
            Thread.Sleep(250);
            if (IsClosed) return;
            long now = Environment.TickCount64;
            long started = Interlocked.Read(ref handshakeStarted);
            if (started != 0)
            {
                if (now - started > RekeyAttemptMs) { Shutdown($"WireGuard: no handshake reply from {remote} for {RekeyAttemptMs / 1000} s – connection lost", true); return; }
                if (now - Interlocked.Read(ref lastHandshakeTry) >= RekeyTimeoutMs) SendHandshake();
            }
            var k = current;
            if (k == null) continue;
            long sent = Volatile.Read(ref lastSent), dataRecv = Volatile.Read(ref lastDataRecv);
            // initiator re-keys after 2 minutes of use
            if (k.Age >= RekeyAfterMs && started == 0 && now - sent < KeepaliveMs) TriggerHandshake();
            // keys too old to use at all
            if (k.Age >= RejectAfterMs && started == 0) TriggerHandshake();
            // sent data but heard nothing for 15 s → the server may have lost our session
            long fu = Interlocked.Read(ref firstUnanswered);
            if (fu != 0 && now - fu > KeepaliveMs + RekeyTimeoutMs) { Interlocked.Exchange(ref firstUnanswered, 0); TriggerHandshake(); }
            // passive keepalive: got data, sent nothing for 10 s
            if (dataRecv > sent && now - dataRecv >= KeepaliveMs) SendKeepalive();
            // persistent keepalive from the config
            else if (cfg.Keepalive > 0 && now - sent >= cfg.Keepalive * 1000L) SendKeepalive();
        }
    }

    // ------------------------------------------------------------------ test

    /// <summary>
    /// Handshake test (WireGuard's "real delay"): a real initiation, ms until a valid, authenticated response.
    /// Proves the server is reachable over UDP *and* accepts these keys. Throws on timeout.
    /// </summary>
    public static async Task<int> ProbeAsync(WgConfig cfg, IPEndPoint ep, int timeoutMs = 5000, CancellationToken ct = default, Action<Socket>? socketCreated = null)
    {
        var hs = new WgHandshaker(cfg);
        using var s = NewSocket(ep);
        socketCreated?.Invoke(s);
        s.Connect(ep);
        var buf = new byte[2048];
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var sw = new Stopwatch();
        async Task SendInit()
        {
            foreach (var (data, delay) in hs.Junk()) { await s.SendAsync(data, SocketFlags.None, cts.Token).ConfigureAwait(false); if (delay > 0) await Task.Delay(delay, cts.Token).ConfigureAwait(false); }
            var init = hs.Initiation();
            sw.Restart();
            await s.SendAsync(init, SocketFlags.None, cts.Token).ConfigureAwait(false);
        }
        try
        {
            await SendInit().ConfigureAwait(false);
            int resent = 0;
            while (true)
            {
                using var step = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                step.CancelAfter(Math.Max(1000, timeoutMs / 2));
                int n;
                try { n = await s.ReceiveAsync(buf, SocketFlags.None, step.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!cts.IsCancellationRequested && resent++ < 1) { await SendInit().ConfigureAwait(false); continue; }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused) { throw new IOException("port closed (ICMP unreachable)"); }
                int t = hs.Classify(buf, n, out int off);
                if (t == 3 && hs.ConsumeCookie(buf) && resent++ < 2) { await SendInit().ConfigureAwait(false); continue; }
                if (t == 2 && hs.ConsumeResponse(buf, off) is { } keys)
                {
                    int ms = (int)sw.ElapsedMilliseconds;
                    keys.Dispose();
                    return Math.Max(1, ms);
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("no handshake reply");
        }
    }
}
