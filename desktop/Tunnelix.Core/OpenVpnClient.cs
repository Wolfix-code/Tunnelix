using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Tunnelix.Core;

/// <summary>
/// Built-in OpenVPN 2.x client (TLS mode, <c>dev tun</c>): UDP or TCP transport (TCP optionally through an HTTP proxy),
/// reliable control channel with optional tls-auth / tls-crypt, TLS via SslStream over an in-memory pipe, key-method 2,
/// PUSH_REQUEST, data channel AES-CBC+HMAC / AES-GCM / ChaCha20-Poly1305 (P_DATA_V1 and V2 with peer-id), pings,
/// compression framing (no compression is ever sent) and key renegotiation. Port of the Android client.
/// </summary>
public sealed class OpenVpnClient : IIpTunnel
{
    public const int P_HARD_RESET_SERVER_V1 = 2, P_SOFT_RESET = 3, P_CONTROL = 4, P_ACK = 5, P_DATA_V1 = 6,
        P_HARD_RESET_CLIENT_V2 = 7, P_HARD_RESET_SERVER_V2 = 8, P_DATA_V2 = 9;
    /// <summary>Test hook: always bind this local UDP port (0 = automatic).</summary>
    public static int ForcedLocalPort;

    /// <summary>OCC magic; followed by OCC_EXIT (6) it is OpenVPN's explicit-exit-notify.</summary>
    static readonly byte[] OCC_EXIT = { 0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c, 6 };
    static readonly byte[] PING = { 0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48 };

    readonly OvpnProfile profile;
    readonly VpnConfig cfg;
    readonly IVpnLogger log;
    readonly string platform;

    public Action<byte[], int, int>? PacketSink { get; set; }
    public Action<string, bool>? OnClosed { get; set; }
    long rx, tx;
    public long RxBytes => Interlocked.Read(ref rx);
    public long TxBytes => Interlocked.Read(ref tx);
    int closedFlag;
    public bool IsClosed => Volatile.Read(ref closedFlag) != 0;
    volatile Session? session;

    public OpenVpnClient(OvpnProfile profile, VpnConfig cfg, IVpnLogger log, string platform = "win")
    {
        this.profile = profile; this.cfg = cfg; this.log = log; this.platform = platform;
        // v1.5.1: VPN Gate profiles have "#auth-user-pass" commented out, yet many servers answer an empty login with
        // AUTH_FAILED and accept vpn / vpn – so the login is always sent when there is one (cert-only servers ignore it).
        SendCredentials = profile.AuthUserPass || !string.IsNullOrEmpty(cfg.Username);
    }

    /// <summary>Whether username/password go into key-method 2. On AUTH_FAILED the other choice is tried once.</summary>
    public bool SendCredentials { get; set; }


    public NegotiatedInfo Connect(CancellationToken ct = default)
    {
        Exception? last = null;
        foreach (var r in profile.Remotes)
        {
            // v1.5.1: VPN Gate (SoftEther) servers answer AUTH_FAILED now and then (busy, or an earlier session still held).
            // Retry the same server on a fresh socket: once with the other login choice, then after growing pauses.
            int[] waits = { 1500, 4000, 8000, 12000 };   // the server keeps a closed session for ~15–25 s
            for (int attempt = 1; attempt <= waits.Length + 1; attempt++)
            {
                if (IsClosed || ct.IsCancellationRequested) throw new IOException("Cancelled");
                var s = new Session(this, r);
                session = s;
                try
                {
                    using (ct.Register(() => s.Close("Cancelled", false))) return s.Run();
                }
                catch (Exception e)
                {
                    last = e;
                    s.Close(e.Message, true, quiet: true);
                    bool authFail = e.Message.StartsWith("OpenVPN authentication failed");
                    if (authFail && attempt <= waits.Length && !IsClosed && !ct.IsCancellationRequested)
                    {
                        // try the other login choice once (attempt 2), then go back to the default
                        if (attempt is 1 or 2 && !profile.AuthUserPass) SendCredentials = !SendCredentials;
                        int wait = waits[attempt - 1];
                        log.W($"OpenVPN: the server rejected the login – retrying in {wait / 1000.0:0.#} s" +
                              (profile.AuthUserPass ? "" : SendCredentials ? " (with username / password)" : " (without username / password)"));
                        if (ct.WaitHandle.WaitOne(wait)) throw new IOException("Cancelled");
                        continue;
                    }
                    if (profile.Remotes.Count > 1) log.W($"OpenVPN: {r} failed: {e.Message}");
                    break;
                }
            }
        }
        Interlocked.Exchange(ref closedFlag, 1);
        var msg = last?.Message ?? "OpenVPN connection failed";
        if (msg.StartsWith("OpenVPN authentication failed") && !profile.AuthUserPass)
            msg = "OpenVPN: the server kept rejecting the login (AUTH_FAILED) – it may be full or still holding an earlier session; try again in a minute or pick another server";
        throw new IOException(msg, last);
    }

    public void Disconnect() { Interlocked.Exchange(ref closedFlag, 1); session?.Close("Disconnected by user", false); }
    public void Abort(string reason) { Interlocked.Exchange(ref closedFlag, 1); session?.Close(reason, true); }
    public void SendIpPacket(byte[] buf, int off, int len) => session?.SendData(buf, off, len);

    // =============================================================== static helpers

    public static List<string> CiphersAvailable() =>
        OvpnProfile.SupportedCiphers.Where(c => c != "CHACHA20-POLY1305" || ChaCha20Poly1305.IsSupported).ToList();

    /// <summary>
    /// Liveness check without downloading a profile: sends P_CONTROL_HARD_RESET_CLIENT_V2 and waits for the server's
    /// reset reply. Returns the round-trip time in ms; throws when nothing answers.
    /// </summary>
    public static int Probe(string host, int port, bool tcp, int timeoutMs = 5000, OvpnProfile? profile = null)
    {
        var wrap = profile != null ? TlsWrapper.Of(profile) : null;
        var sid = RandomNumberGenerator.GetBytes(8);
        var plain = Cat(new[] { (byte)(P_HARD_RESET_CLIENT_V2 << 3) }, sid, new byte[5]);
        var pkt = wrap?.Wrap(plain) ?? plain;
        var addr = IPAddress.TryParse(host, out var ip) ? ip
            : HostResolver.Resolve(host, "ovpn").OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).First();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        int Check(byte[] r)
        {
            var p = wrap != null ? wrap.Unwrap(r) ?? throw new IOException("Bad reply") : r;
            int op = p[0] >> 3;
            if (op != P_HARD_RESET_SERVER_V2 && op != P_HARD_RESET_SERVER_V1) throw new IOException($"Unexpected reply (opcode {op})");
            return Math.Max(1, (int)sw.ElapsedMilliseconds);
        }
        if (tcp)
        {
            using var c = new TcpClient(addr.AddressFamily) { NoDelay = true };
            if (!c.ConnectAsync(addr, port).Wait(timeoutMs)) throw new IOException("TCP connect timed out");
            var ns = c.GetStream(); ns.ReadTimeout = timeoutMs; ns.WriteTimeout = timeoutMs;
            sw.Restart();
            ns.Write(Cat(new[] { (byte)(pkt.Length >> 8), (byte)pkt.Length }, pkt));
            var hl = new byte[2]; ReadFully(ns, hl, 2);
            var r = new byte[(hl[0] << 8) | hl[1]]; ReadFully(ns, r, r.Length);
            return Check(r);
        }
        using var s = new Socket(addr.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (OperatingSystem.IsWindows()) try { s.IOControl(-1744830452, new byte[] { 0 }, null); } catch { }
        s.ReceiveTimeout = timeoutMs / 2;
        var buf = new byte[2048];
        for (int i = 0; i < 2; i++)
        {
            s.SendTo(pkt, new IPEndPoint(addr, port));
            try
            {
                EndPoint ep = new IPEndPoint(addr.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
                int n = s.ReceiveFrom(buf, ref ep);
                return Check(buf[..n]);
            }
            catch (SocketException) { }
        }
        throw new IOException("No answer");
    }

    /// <summary>TLS 1.0 PRF (P_MD5 xor P_SHA1) used by OpenVPN's key-method 2 key expansion.</summary>
    public static byte[] Prf(byte[] secret, string label, byte[] seed, int len)
    {
        int half = (secret.Length + 1) / 2;
        var s1 = secret[..half]; var s2 = secret[(secret.Length - half)..];
        var ls = Cat(Encoding.ASCII.GetBytes(label), seed);
        var a = PHash(new HMACMD5(s1), ls, len); var b = PHash(new HMACSHA1(s2), ls, len);
        var o = new byte[len];
        for (int i = 0; i < len; i++) o[i] = (byte)(a[i] ^ b[i]);
        return o;
    }

    static byte[] PHash(HMAC mac, byte[] seed, int len)
    {
        using (mac)
        {
            var o = new MemoryStream();
            var a = seed;
            while (o.Length < len) { a = mac.ComputeHash(a); o.Write(mac.ComputeHash(Cat(a, seed))); }
            return o.ToArray()[..len];
        }
    }

    internal static HMAC NewHmac(string auth, byte[] key) => auth.ToUpperInvariant() switch
    {
        "MD5" => new HMACMD5(key), "SHA256" => new HMACSHA256(key), "SHA384" => new HMACSHA384(key), "SHA512" => new HMACSHA512(key), _ => new HMACSHA1(key),
    };
    internal static int HmacLen(string auth) => auth.ToUpperInvariant() switch { "MD5" => 16, "SHA256" => 32, "SHA384" => 48, "SHA512" => 64, _ => 20 };

    static byte[] Cat(params byte[][] parts)
    {
        var r = new byte[parts.Sum(p => p.Length)];
        int o = 0; foreach (var p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }
    static byte[] Be32(int v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    static int U32(byte[] b, int o) => (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    static void ReadFully(Stream s, byte[] b, int n)
    {
        int off = 0;
        while (off < n) { int r = s.Read(b, off, n - off); if (r <= 0) throw new EndOfStreamException("Server closed the connection"); off += r; }
    }

    // =============================================================== control-channel wrapping (tls-auth / tls-crypt)

    internal sealed class TlsWrapper
    {
        readonly bool crypt; readonly string alg; readonly int hlen;
        readonly byte[] outHmac, inHmac; readonly byte[]? outKey, inKey;
        int pid;

        TlsWrapper(bool crypt, string alg, int hlen, byte[] outHmac, byte[] inHmac, byte[]? outKey, byte[]? inKey)
        { this.crypt = crypt; this.alg = alg; this.hlen = hlen; this.outHmac = outHmac; this.inHmac = inHmac; this.outKey = outKey; this.inKey = inKey; }

        byte[] Mac(byte[] key, params byte[][] parts) { using var m = NewHmac(alg, key); return m.ComputeHash(Cat(parts)); }

        static byte[] Ctr(byte[] key, byte[] iv, byte[] data)
        {
            using var aes = Aes.Create(); aes.Key = key;
            var ctr = iv[..16];
            var o = new byte[data.Length];
            var ks = new byte[16];
            for (int i = 0; i < data.Length; i += 16)
            {
                aes.EncryptEcb(ctr, ks, PaddingMode.None);
                for (int j = 0; j < 16 && i + j < data.Length; j++) o[i + j] = (byte)(data[i + j] ^ ks[j]);
                for (int k = 15; k >= 0; k--) if (++ctr[k] != 0) break;
            }
            return o;
        }

        public byte[] Wrap(byte[] p)
        {
            lock (this)
            {
                var hdr = p[..9]; var rest = p[9..];
                pid++;
                int t = (int)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var pt = Cat(Be32(pid), Be32(t));
                if (!crypt) return Cat(hdr, Mac(outHmac, pt, hdr, rest), pt, rest);
                var tag = Mac(outHmac, hdr, pt, rest);
                return Cat(hdr, pt, tag, Ctr(outKey!, tag, rest));
            }
        }

        public byte[]? Unwrap(byte[] p)
        {
            try
            {
                if (p.Length < 9 + 8 + hlen) return null;
                var hdr = p[..9];
                if (!crypt)
                {
                    var h = p[9..(9 + hlen)]; var pt = p[(9 + hlen)..(17 + hlen)]; var rest = p[(17 + hlen)..];
                    return CryptographicOperations.FixedTimeEquals(h, Mac(inHmac, pt, hdr, rest)) ? Cat(hdr, rest) : null;
                }
                else
                {
                    var pt = p[9..17]; var tag = p[17..49]; var ct = p[49..];
                    var rest = Ctr(inKey!, tag, ct);
                    return CryptographicOperations.FixedTimeEquals(tag, Mac(inHmac, hdr, pt, rest)) ? Cat(hdr, rest) : null;
                }
            }
            catch { return null; }
        }

        public static TlsWrapper? Of(OvpnProfile pr)
        {
            if (pr.TlsCrypt is { } k)
                // client = KEY_DIRECTION_INVERSE: send with key[1], receive with key[0]
                return new TlsWrapper(true, "SHA256", 32, k[192..224], k[64..96], k[128..160], k[0..32]);
            if (pr.TlsAuth is not { } a) return null;
            int hl = HmacLen(pr.Auth);
            var (o, i) = pr.KeyDirection switch { 1 => (192, 64), 0 => (64, 192), _ => (64, 64) };
            return new TlsWrapper(false, pr.Auth, hl, a[o..(o + hl)], a[i..(i + hl)], null, null);
        }
    }

    // =============================================================== TLS over the control channel

    /// <summary>In-memory duplex stream: SslStream reads what the control channel delivers and writes into an outbox.</summary>
    sealed class TlsPipe : Stream
    {
        readonly object gate = new();
        readonly Queue<byte[]> inbox = new();
        byte[]? head; int headPos;
        bool closed;
        readonly MemoryStream outbox = new();
        public Action? OnOutput;

        public void Feed(byte[] b) { lock (gate) { inbox.Enqueue(b); Monitor.PulseAll(gate); } }
        public void Shutdown() { lock (gate) { closed = true; Monitor.PulseAll(gate); } }
        public byte[] TakeOutput() { lock (outbox) { var b = outbox.ToArray(); outbox.SetLength(0); return b; } }

        public override int Read(byte[] buffer, int offset, int count)
        {
            lock (gate)
            {
                while (head == null)
                {
                    if (inbox.Count > 0) { head = inbox.Dequeue(); headPos = 0; if (head.Length == 0) head = null; continue; }
                    if (closed) return 0;
                    Monitor.Wait(gate);
                }
                int n = Math.Min(count, head.Length - headPos);
                Buffer.BlockCopy(head, headPos, buffer, offset, n);
                headPos += n;
                if (headPos >= head.Length) head = null;
                return n;
            }
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (closed) throw new IOException("TLS pipe closed");
            lock (outbox) outbox.Write(buffer, offset, count);
            OnOutput?.Invoke();
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => Task.Run(() => Read(buffer, offset, count), ct);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            return new ValueTask<int>(Task.Run(() =>
            {
                var tmp = new byte[buffer.Length];
                int n = Read(tmp, 0, tmp.Length);
                tmp.AsSpan(0, n).CopyTo(buffer.Span);
                return n;
            }, ct));
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) { Write(buffer, offset, count); return Task.CompletedTask; }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) { Write(buffer.ToArray(), 0, buffer.Length); return ValueTask.CompletedTask; }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    // =============================================================== data channel keys

    sealed class DataKey
    {
        public readonly int KeyId;
        public volatile int PeerId;
        public readonly bool Aead;
        readonly bool chacha;
        readonly int hLen;
        readonly AesGcm? gcmEnc, gcmDec;
        readonly ChaCha20Poly1305? ccEnc, ccDec;
        readonly Aes? cbcEnc, cbcDec;
        readonly HMAC? encMac, decMac;
        readonly byte[] encIv, decIv;
        long pid;
        public readonly long CreatedAt = Environment.TickCount64;

        public DataKey(int keyId, string cipherName, string auth, byte[] kb, int peerId)
        {
            KeyId = keyId; PeerId = peerId;
            chacha = cipherName == "CHACHA20-POLY1305";
            Aead = cipherName.EndsWith("GCM") || chacha;
            int keyLen = chacha ? 32 : cipherName.StartsWith("AES-128") ? 16 : cipherName.StartsWith("AES-192") ? 24 : 32;
            var ek = kb[..keyLen]; var dk = kb[128..(128 + keyLen)];
            encIv = kb[64..72]; decIv = kb[192..200];
            hLen = HmacLen(auth);
            if (chacha) { ccEnc = new ChaCha20Poly1305(ek); ccDec = new ChaCha20Poly1305(dk); }
            else if (Aead) { gcmEnc = new AesGcm(ek, 16); gcmDec = new AesGcm(dk, 16); }
            else
            {
                cbcEnc = Aes.Create(); cbcEnc.Key = ek; cbcDec = Aes.Create(); cbcDec.Key = dk;
                encMac = NewHmac(auth, kb[64..(64 + hLen)]); decMac = NewHmac(auth, kb[192..(192 + hLen)]);
            }
        }

        byte[] Header() => PeerId >= 0
            ? new[] { (byte)((P_DATA_V2 << 3) | KeyId), (byte)(PeerId >> 16), (byte)(PeerId >> 8), (byte)PeerId }
            : new[] { (byte)((P_DATA_V1 << 3) | KeyId) };

        public byte[] Encrypt(byte[] data, int off, int len)
        {
            lock (this)
            {
                int p = (int)++pid;
                var pidB = Be32(p);
                var hdr = Header();
                if (Aead)
                {
                    var nonce = Cat(pidB, encIv);
                    var aad = PeerId >= 0 ? Cat(hdr, pidB) : pidB;
                    var o = new byte[hdr.Length + 4 + 16 + len];
                    Buffer.BlockCopy(hdr, 0, o, 0, hdr.Length); Buffer.BlockCopy(pidB, 0, o, hdr.Length, 4);
                    var tag = o.AsSpan(hdr.Length + 4, 16);
                    var ct = o.AsSpan(hdr.Length + 20, len);
                    if (chacha) ccEnc!.Encrypt(nonce, data.AsSpan(off, len), ct, tag, aad);
                    else gcmEnc!.Encrypt(nonce, data.AsSpan(off, len), ct, tag, aad);
                    return o;
                }
                var iv = RandomNumberGenerator.GetBytes(16);
                var pt = new byte[4 + len]; Buffer.BlockCopy(pidB, 0, pt, 0, 4); Buffer.BlockCopy(data, off, pt, 4, len);
                var c = cbcEnc!.EncryptCbc(pt, iv, PaddingMode.PKCS7);
                var h = encMac!.ComputeHash(Cat(iv, c));
                return Cat(hdr, h[..hLen], iv, c);
            }
        }

        /// <summary>Returns the plaintext payload (without packet-id) or null when authentication fails.</summary>
        public byte[]? Decrypt(byte[] p, int len)
        {
            lock (this)
            {
                try
                {
                    int op = p[0] >> 3;
                    int h = op == P_DATA_V2 ? 4 : 1;
                    if (Aead)
                    {
                        if (len < h + 20) return null;
                        var nonce = Cat(p[h..(h + 4)], decIv);
                        var aad = op == P_DATA_V2 ? p[..(h + 4)] : p[h..(h + 4)];
                        int ctLen = len - h - 20;
                        var pt = new byte[ctLen];
                        if (chacha) ccDec!.Decrypt(nonce, p.AsSpan(h + 20, ctLen), p.AsSpan(h + 4, 16), pt, aad);
                        else gcmDec!.Decrypt(nonce, p.AsSpan(h + 20, ctLen), p.AsSpan(h + 4, 16), pt, aad);
                        return pt;
                    }
                    if (len < h + hLen + 32) return null;
                    var mac = decMac!.ComputeHash(p, h + hLen, len - h - hLen);
                    if (!CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, hLen), p.AsSpan(h, hLen))) return null;
                    var plain = cbcDec!.DecryptCbc(p.AsSpan(h + hLen + 16, len - h - hLen - 16), p.AsSpan(h + hLen, 16), PaddingMode.PKCS7);
                    return plain.Length < 4 ? null : plain[4..];
                }
                catch { return null; }
            }
        }
    }

    // =============================================================== one connection attempt to one remote

    sealed class Session
    {
        readonly OpenVpnClient c;
        readonly OvpnRemote remote;
        OvpnProfile profile => c.profile;
        VpnConfig cfg => c.cfg;
        IVpnLogger log => c.log;

        readonly BlockingCollection<Action> queue = new();
        readonly List<Timer> timers = new();
        readonly ManualResetEventSlim ready = new(false);
        int doneFlag;
        bool Done => Volatile.Read(ref doneFlag) != 0;
        volatile bool established;
        volatile string? failure;
        Socket? udp;
        TcpClient? tcp;
        Stream? tcpStream;
        readonly object writeLock = new();
        IPAddress? serverAddr;
        readonly TlsWrapper? wrapper;
        readonly byte[] localSid = RandomNumberGenerator.GetBytes(8);
        byte[]? remoteSid;
        readonly Dictionary<int, KeyState> keys = new();
        int nextKeyId = 1;
        volatile DataKey? current, previous;
        string cipher;
        volatile string? compression;
        int peerId = -1, pingSec = 10, pingRestartSec = 60;
        long lastRx = Environment.TickCount64, lastTx = Environment.TickCount64;
        readonly List<string> pushParts = new();
        int pushTries;
        NegotiatedInfo? info;
        string tlsDesc = "";
        long renegAt;
        bool warnedComp;
        long keyHandshakeStart;

        sealed class Out { public int Op; public byte[] Payload = Array.Empty<byte>(); public long SentAt; public int Tries; public long Timeout = 2000; }

        sealed class KeyState
        {
            public readonly int Id;
            public int SendPid;
            public readonly SortedDictionary<int, Out> Unacked = new();
            public int RecvNext;
            public readonly Dictionary<int, (int op, byte[] payload)> RecvBuf = new();
            public readonly List<int> ToAck = new();
            public TlsPipe? Pipe;
            public SslStream? Ssl;
            public volatile bool HandshakeDone;
            public readonly MemoryStream Plain = new();
            public bool OurResetAcked, PeerResetSeen, KeySent, KeyDone;
            public byte[]? KeyBlock;
            public readonly byte[] PreMaster = RandomNumberGenerator.GetBytes(48), Cr1 = RandomNumberGenerator.GetBytes(32), Cr2 = RandomNumberGenerator.GetBytes(32);
            public int PlainPos;
            public readonly long Started = Environment.TickCount64;
            public KeyState(int id) { Id = id; }
        }

        public Session(OpenVpnClient c, OvpnRemote remote)
        {
            this.c = c; this.remote = remote;
            wrapper = TlsWrapper.Of(c.profile);
            var avail = CiphersAvailable();
            cipher = c.profile.DataCiphers.FirstOrDefault(x => avail.Contains(x)) ?? c.profile.Cipher;
            compression = c.profile.Compression;
        }

        // ------------------------------------------------------------ actor

        void ControlLoop()
        {
            try
            {
                foreach (var a in queue.GetConsumingEnumerable())
                {
                    try { a(); }
                    catch (Exception e) { Fail($"OpenVPN: {e.GetType().Name}: {e.Message}"); }
                }
            }
            catch (ObjectDisposedException) { }
        }

        void Post(Action a) { try { if (!queue.IsAddingCompleted) queue.Add(a); } catch (InvalidOperationException) { } }

        void Schedule(int ms, Action a)
        {
            lock (timers) { if (Done) return; timers.Add(new Timer(_ => Post(a), null, ms, Timeout.Infinite)); }
        }

        public NegotiatedInfo Run()
        {
            var tw = profile.TlsCrypt != null ? ", tls-crypt" : profile.TlsAuth != null ? ", tls-auth" : "";
            log.I($"OpenVPN: connecting to {remote} (cipher {(profile.DataCiphers.Count > 0 ? string.Join("/", profile.DataCiphers) : profile.Cipher)}, auth {profile.Auth}{tw})");
            OpenTransport();
            new Thread(ControlLoop) { IsBackground = true, Name = "ovpn-ctl" }.Start();
            new Thread(ReadLoop) { IsBackground = true, Name = "ovpn-rx" }.Start();
            Post(() =>
            {
                var ks = new KeyState(0); keys[0] = ks;
                SendCtl(ks, P_HARD_RESET_CLIENT_V2, Array.Empty<byte>());
                keyHandshakeStart = Environment.TickCount64;
            });
            lock (timers) timers.Add(new Timer(_ => Post(Timers), null, 300, 300));
            Schedule(remote.Tcp ? cfg.ConnectTimeoutMs + 25000 : 30000, () =>
            {
                if (!established && !Done) Fail(remoteSid == null ? $"No answer from the OpenVPN server at {remote}" : "OpenVPN negotiation timed out");
            });
            Schedule(12000, () => { if (remoteSid == null && !Done) Fail($"No answer from the OpenVPN server at {remote}"); });
            ready.Wait();
            if (!established) throw new IOException(failure ?? "Cancelled");
            return info!;
        }

        // ------------------------------------------------------------ transport

        static IPAddress Resolve(string h)
        {
            if (IPAddress.TryParse(h, out var ip)) return ip;
            var all = HostResolver.Resolve(h, "ovpn");
            return all.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? all.First();
        }

        void OpenTransport()
        {
            int timeout = cfg.ConnectTimeoutMs;
            if (remote.Tcp)
            {
                bool proxy = cfg.ProxyEnabled && !string.IsNullOrWhiteSpace(cfg.ProxyHost);
                IPAddress a = proxy ? Resolve(cfg.ProxyHost) : Resolve(remote.Host);
                int port = proxy ? cfg.ProxyPort : remote.Port;
                if (proxy) log.I($"OpenVPN: connecting through HTTP proxy {cfg.ProxyHost}:{cfg.ProxyPort}");
                var t = new TcpClient(a.AddressFamily) { NoDelay = true };
                tcp = t;
                try { if (!t.ConnectAsync(a, port).Wait(timeout)) throw new IOException("TCP connect timed out"); }
                catch (AggregateException ae) when (ae.InnerException != null) { throw new IOException(ae.InnerException.Message, ae.InnerException); }
                t.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                serverAddr = a;
                var ns = t.GetStream();
                ns.ReadTimeout = timeout;
                if (proxy) HttpConnect(ns);
                ns.ReadTimeout = Timeout.Infinite;
                tcpStream = ns;
                log.D($"OpenVPN: TCP connected {t.Client.LocalEndPoint} -> {t.Client.RemoteEndPoint}");
            }
            else
            {
                if (cfg.ProxyEnabled && !string.IsNullOrWhiteSpace(cfg.ProxyHost)) log.W("OpenVPN over UDP cannot use the HTTP proxy – connecting directly");
                var a = Resolve(remote.Host); serverAddr = a;
                var s = new Socket(a.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                if (OperatingSystem.IsWindows()) try { s.IOControl(-1744830452, new byte[] { 0 }, null); } catch { }
                s.ReceiveBufferSize = 1 << 20; s.SendBufferSize = 1 << 20;
                // Every attempt uses a fresh local port: SoftEther binds a UDP session to address:port and ignores the exit
                // notice, so reusing the previous port lands in the stale session (AUTH_FAILED / dead tunnel).
                int lp = ForcedLocalPort;
                if (lp > 0)
                {
                    try { s.Bind(new IPEndPoint(a.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, lp)); }
                    catch (SocketException) { log.D($"OpenVPN: local UDP port {lp} is busy – using a new one"); }
                }
                s.Connect(a, remote.Port);
                udp = s;
                log.D($"OpenVPN: UDP socket {s.LocalEndPoint} -> {a}:{remote.Port}");
            }
        }

        void HttpConnect(Stream s)
        {
            var target = (remote.Host.Contains(':') ? $"[{remote.Host}]" : remote.Host) + $":{remote.Port}";
            var sb = new StringBuilder($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Tunnelix\r\n");
            if (cfg.ProxyUser.Length > 0)
                sb.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cfg.ProxyUser}:{cfg.ProxyPass}"))).Append("\r\n");
            sb.Append("\r\n");
            s.Write(Encoding.Latin1.GetBytes(sb.ToString()));
            var head = new StringBuilder(); int st = 0;
            while (st < 4 && head.Length < 16384)
            {
                int ch = s.ReadByte(); if (ch < 0) throw new IOException("Proxy closed the connection");
                head.Append((char)ch);
                st = ch == 13 && (st == 0 || st == 2) ? st + 1 : ch == 10 && (st == 1 || st == 3) ? st + 1 : 0;
            }
            var status = head.ToString().Split('\n')[0].Trim();
            if (!Regex.IsMatch(status, @"^HTTP/\d(\.\d)? 200")) throw new IOException("Proxy refused CONNECT: " + status);
        }

        void SendRaw(byte[] p)
        {
            try
            {
                if (udp != null) udp.Send(p);
                else lock (writeLock)
                {
                    var o = tcpStream; if (o == null) return;
                    var f = new byte[p.Length + 2]; f[0] = (byte)(p.Length >> 8); f[1] = (byte)p.Length;
                    Buffer.BlockCopy(p, 0, f, 2, p.Length); o.Write(f, 0, f.Length);
                }
                Interlocked.Exchange(ref lastTx, Environment.TickCount64);
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
            {
                if (!Done) Post(() => Fail("Send failed: " + e.Message));
            }
        }

        void ReadLoop()
        {
            try
            {
                var buf = new byte[65536];
                if (udp != null)
                {
                    while (!Done)
                    {
                        int n;
                        try { n = udp.Receive(buf); }
                        catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize) { continue; }
                        OnPacket(buf, n);
                    }
                }
                else
                {
                    var inp = new BufferedStream(tcpStream!, 65536);
                    var hl = new byte[2];
                    while (!Done)
                    {
                        ReadFully(inp, hl, 2);
                        int n = (hl[0] << 8) | hl[1];
                        ReadFully(inp, buf, n);
                        OnPacket(buf, n);
                    }
                }
            }
            catch (Exception e)
            {
                if (!Done) Post(() => Fail("Connection lost: " + e.Message));
            }
        }

        void OnPacket(byte[] buf, int n)
        {
            if (n < 1) return;
            int op = buf[0] >> 3;
            Interlocked.Exchange(ref lastRx, Environment.TickCount64);
            if (op == P_DATA_V1 || op == P_DATA_V2) { OnData(buf, n); return; }
            var copy = buf[..n];
            Post(() => OnControl(copy));
        }

        // ------------------------------------------------------------ data channel

        void OnData(byte[] buf, int n)
        {
            int kid = buf[0] & 7;
            var k = current is { } cur && cur.KeyId == kid ? cur : previous is { } prev && prev.KeyId == kid ? prev : null;
            if (k == null) return;
            var pt = k.Decrypt(buf, n); if (pt == null) return;
            pt = Uncompress(pt); if (pt == null) return;
            if (pt.Length == 16 && pt.AsSpan().SequenceEqual(PING)) return;
            if (!established || pt.Length == 0) return;
            Interlocked.Add(ref c.rx, pt.Length);
            try { c.PacketSink?.Invoke(pt, 0, pt.Length); } catch (Exception e) { log.W("Tunnel write error: " + e.Message); }
        }

        byte[]? Uncompress(byte[] p)
        {
            var cm = compression;
            if (cm == null || p.Length == 0) return p;
            int b0 = p[0];
            switch (cm)
            {
                case "lzo": return b0 == 0xFA ? p[1..] : CompressedDrop(b0);
                case "stub-v2": case "lz4-v2":
                    return b0 == 0x50 ? (p.Length > 1 && p[1] == 0 ? p[2..] : CompressedDrop(b0)) : p;
                default:
                    return b0 switch
                    {
                        0xFB => p.Length == 1 ? Array.Empty<byte>() : Cat(new[] { p[^1] }, p[1..^1]),
                        0xFA => p[1..],
                        0x66 or 0x69 => CompressedDrop(b0),
                        _ => p,
                    };
            }
        }

        byte[]? CompressedDrop(int b)
        {
            if (!warnedComp) { warnedComp = true; log.W($"OpenVPN: the server sent a compressed packet (0x{b:x2}) – compression is not supported; set 'compress' off on the server"); }
            return null;
        }

        (byte[] b, int off, int len) Frame(byte[] b, int off, int len)
        {
            switch (compression)
            {
                case null: return (b, off, len);
                case "lzo": return (Cat(new byte[] { 0xFA }, b[off..(off + len)]), 0, len + 1);
                case "stub-v2": case "lz4-v2":
                    return len > 0 && b[off] == 0x50 ? (Cat(new byte[] { 0x50, 0 }, b[off..(off + len)]), 0, len + 2) : (b, off, len);
                default:
                    if (len == 0) return (new byte[] { 0xFB }, 0, 1);
                    var o = new byte[len + 1]; o[0] = 0xFB;
                    Buffer.BlockCopy(b, off + 1, o, 1, len - 1); o[len] = b[off];
                    return (o, 0, len + 1);
            }
        }

        public void SendData(byte[] buf, int off, int len)
        {
            if (!established || Done || len <= 0) return;
            int ver = (buf[off] >> 4) & 0xF;
            var inf = info!;
            if ((ver == 4 && inf.LocalIPv4 == null) || (ver == 6 && inf.LocalIPv6 == null)) return;
            var k = current; if (k == null) return;
            Mss.Clamp(buf, off, len, inf.Mtu);
            var (b, o, l) = Frame(buf, off, len);
            SendRaw(k.Encrypt(b, o, l));
            Interlocked.Add(ref c.tx, len);
        }

        /// <summary>UDP has no "connection closed" – tell the server we're leaving so it frees the session at once.</summary>
        void SendExitNotify()
        {
            try
            {
                var k = current; if (k == null || udp == null) return;
                var (b, o, l) = Frame(OCC_EXIT, 0, OCC_EXIT.Length);
                for (int i = 0; i < 2; i++) SendRaw(k.Encrypt(b, o, l));
            }
            catch { }
        }

        void SendPing()
        {
            var k = current; if (k == null) return;
            var (b, o, l) = Frame(PING, 0, PING.Length);
            SendRaw(k.Encrypt(b, o, l));
        }

        // ------------------------------------------------------------ control channel

        byte[] BuildCtl(KeyState ks, int op, int? pid, byte[] payload)
        {
            var o = new MemoryStream();
            o.WriteByte((byte)((op << 3) | ks.Id));
            o.Write(localSid);
            var acks = new List<int>();
            while (ks.ToAck.Count > 0 && acks.Count < 8) { acks.Add(ks.ToAck[0]); ks.ToAck.RemoveAt(0); }
            o.WriteByte((byte)acks.Count);
            foreach (var a in acks) o.Write(Be32(a));
            if (acks.Count > 0) o.Write(remoteSid ?? new byte[8]);
            if (pid != null) o.Write(Be32(pid.Value));
            o.Write(payload);
            var p = o.ToArray();
            return wrapper?.Wrap(p) ?? p;
        }

        void SendCtl(KeyState ks, int op, byte[] payload)
        {
            int pid = ks.SendPid++;
            var o = new Out { Op = op, Payload = payload, SentAt = Environment.TickCount64, Tries = 1 };
            ks.Unacked[pid] = o;
            SendRaw(BuildCtl(ks, op, pid, payload));
        }

        void FlushAcks(KeyState ks)
        {
            while (ks.ToAck.Count > 0) SendRaw(BuildCtl(ks, P_ACK, null, Array.Empty<byte>()));
        }

        void SendTls(KeyState ks)
        {
            var pipe = ks.Pipe; if (pipe == null) return;
            var data = pipe.TakeOutput();
            int max = remote.Tcp ? 1300 : 1100;
            for (int o = 0; o < data.Length; o += max)
                SendCtl(ks, P_CONTROL, data[o..Math.Min(data.Length, o + max)]);
        }

        void OnControl(byte[] raw)
        {
            if (Done) return;
            var p = wrapper != null ? wrapper.Unwrap(raw) : raw;
            if (p == null || p.Length < 10) return;
            int op = p[0] >> 3, kid = p[0] & 7;
            var sid = p[1..9];
            if (remoteSid == null)
            {
                if (op != P_HARD_RESET_SERVER_V2 && op != P_HARD_RESET_SERVER_V1) return;
                remoteSid = sid;
                log.I($"OpenVPN: server answered ({Environment.TickCount64 - keyHandshakeStart} ms); starting TLS");
            }
            else if (!sid.AsSpan().SequenceEqual(remoteSid)) return;
            int o = 9;
            int n = p[o++];
            if (p.Length < o + n * 4) return;
            var acks = new int[n];
            for (int i = 0; i < n; i++) acks[i] = U32(p, o + i * 4);
            o += n * 4;
            if (n > 0) o += 8;
            keys.TryGetValue(kid, out var ks);
            if (ks == null && op == P_SOFT_RESET)
            {
                log.I($"OpenVPN: server started key renegotiation (key {kid})");
                ks = new KeyState(kid); keys[kid] = ks;
                SendCtl(ks, P_SOFT_RESET, Array.Empty<byte>());
            }
            if (ks == null) return;
            foreach (var a in acks) { ks.Unacked.Remove(a); if (a == 0) ks.OurResetAcked = true; }
            if (op == P_ACK) { MaybeStartTls(ks); return; }
            if (p.Length < o + 4) return;
            int mpid = U32(p, o); o += 4;
            var payload = p[o..];
            ks.ToAck.Add(mpid);
            if (mpid >= ks.RecvNext && !ks.RecvBuf.ContainsKey(mpid)) ks.RecvBuf[mpid] = (op, payload);
            while (ks.RecvBuf.Remove(ks.RecvNext, out var e))
            {
                ks.RecvNext++;
                HandleOrdered(ks, e.op, e.payload);
                if (Done) return;
            }
            MaybeStartTls(ks);
            FlushAcks(ks);
        }

        void HandleOrdered(KeyState ks, int op, byte[] payload)
        {
            switch (op)
            {
                case P_HARD_RESET_SERVER_V2: case P_HARD_RESET_SERVER_V1: case P_SOFT_RESET: ks.PeerResetSeen = true; break;
                case P_CONTROL: ks.Pipe?.Feed(payload); break; // the TLS thread picks it up and posts AfterTls
            }
        }

        void MaybeStartTls(KeyState ks)
        {
            if (ks.Pipe != null || !ks.OurResetAcked || !ks.PeerResetSeen) return;
            var pipe = new TlsPipe();
            pipe.OnOutput = () => Post(() => SendTls(ks));
            ks.Pipe = pipe;
            var cas = profile.Ca != null ? Pem.Certificates(profile.Ca) : new List<X509Certificate2>();
            bool verify = cfg.VerifyCert;
            if (verify && cas.Count == 0 && ks.Id == 0) log.W("OpenVPN: the profile has no <ca> – the server certificate cannot be verified");
            var ssl = new SslStream(pipe, false, (_, cert, _, _) => !verify || cas.Count == 0 || VerifyAgainstCa(cert, cas));
            ks.Ssl = ssl;
            string? sni = remote.Tcp && cfg.SniEnabled ? cfg.SniList.FirstOrDefault(s => !string.IsNullOrWhiteSpace(s)) : null;
            var protos = cfg.SslVersion switch
            {
                SslVersionOption.Tls10 => SslProtocols.Tls, SslVersionOption.Tls11 => SslProtocols.Tls11,
                SslVersionOption.Tls12 => SslProtocols.Tls12, SslVersionOption.Tls13 => SslProtocols.Tls13,
                _ => SslProtocols.None,
            };
#pragma warning disable SYSLIB0039
            if (protos == SslProtocols.None && profile.TlsVersionMin != "1.2" && profile.TlsVersionMin != "1.3")
                protos = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12 | SslProtocols.Tls13;
#pragma warning restore SYSLIB0039
            var opts = new SslClientAuthenticationOptions
            {
                TargetHost = sni != null && !AddressParser.IsIpLiteral(sni) ? sni : "",
                EnabledSslProtocols = protos,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            };
            if (profile.HasClientCert)
            {
                var cc = Pem.ClientCertificate(profile.Cert!, profile.Key!);
                opts.ClientCertificates = new X509CertificateCollection { cc };
                opts.LocalCertificateSelectionCallback = (_, _, _, _, _) => cc;
            }
            new Thread(() => TlsThread(ks, ssl, opts)) { IsBackground = true, Name = $"ovpn-tls{ks.Id}" }.Start();
        }

        static bool VerifyAgainstCa(X509Certificate? cert, List<X509Certificate2> cas)
        {
            if (cert == null) return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(cas.ToArray());
            chain.ChainPolicy.ExtraStore.AddRange(cas.ToArray());
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
            return chain.Build(new X509Certificate2(cert));
        }

        void TlsThread(KeyState ks, SslStream ssl, SslClientAuthenticationOptions opts)
        {
            try
            {
                ssl.AuthenticateAsClient(opts);
                ks.HandshakeDone = true;
                Post(() => AfterTls(ks));
                var buf = new byte[16384];
                while (!Done)
                {
                    int n = ssl.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    var chunk = buf[..n];
                    Post(() => { ks.Plain.Write(chunk); AfterTls(ks); });
                }
            }
            catch (Exception e)
            {
                if (Done) return;
                var msg = e is AuthenticationException ? $"OpenVPN: TLS handshake failed – {Flatten(e)}" : $"OpenVPN: TLS error – {Flatten(e)}";
                Post(() =>
                {
                    if (ks.Id == 0 || ks.Id == current?.KeyId) Fail(msg);
                    else { log.W(msg); keys.Remove(ks.Id); }
                });
            }
        }

        static string Flatten(Exception e)
        {
            var parts = new List<string>();
            for (var x = e; x != null; x = x.InnerException) if (!parts.Contains(x.Message)) parts.Add(x.Message);
            return string.Join(" → ", parts);
        }

        void TlsWrite(KeyState ks, byte[] b)
        {
            try { ks.Ssl!.Write(b); } catch (Exception e) { Fail("OpenVPN: TLS write failed: " + e.Message); }
        }

        void AfterTls(KeyState ks)
        {
            if (Done || ks.Ssl == null) return;
            SendTls(ks);
            if (ks.HandshakeDone && !ks.KeySent)
            {
                ks.KeySent = true;
                if (ks.Id == 0)
                {
                    tlsDesc = $"{ks.Ssl.SslProtocol} {ks.Ssl.NegotiatedCipherSuite}";
                    log.I($"OpenVPN: TLS established ({tlsDesc})");
                }
                TlsWrite(ks, KeyMethod2(ks));
                SendTls(ks);
            }
            var buf = ks.Plain.GetBuffer();
            int size = (int)ks.Plain.Length;
            int pos = ks.PlainPos;
            if (!ks.KeyDone)
            {
                // server key-method-2: 4 zero bytes, method 2, random1[32], random2[32], options string
                if (size - pos < 71) return;
                if (buf[pos + 4] != 2) { Fail($"OpenVPN: unexpected key method {buf[pos + 4]}"); return; }
                int olen = (buf[pos + 69] << 8) | buf[pos + 70];
                if (size - pos < 71 + olen) return;
                var sr1 = buf[(pos + 5)..(pos + 37)]; var sr2 = buf[(pos + 37)..(pos + 69)];
                var opts = Encoding.UTF8.GetString(buf, pos + 71, Math.Max(0, olen - 1));
                pos += 71 + olen;
                ks.PlainPos = pos;
                var master = Prf(ks.PreMaster, "OpenVPN master secret", Cat(ks.Cr1, sr1), 48);
                ks.KeyBlock = Prf(master, "OpenVPN key expansion", Cat(ks.Cr2, sr2, localSid, remoteSid!), 256);
                ks.KeyDone = true;
                if (ks.Id == 0) { log.D($"OpenVPN: server options: {opts}"); SendPushRequest(); }
                else ActivateKey(ks);
            }
            while (true)
            {
                int end = Array.IndexOf(buf, (byte)0, pos, size - pos);
                if (end < 0) break;
                var msg = Encoding.UTF8.GetString(buf, pos, end - pos);
                pos = end + 1;
                ks.PlainPos = pos;
                if (msg.Length > 0) OnMessage(msg);
                if (Done) return;
            }
            if (pos > 65536)
            {
                var rest = buf[pos..size];
                ks.Plain.SetLength(0); ks.Plain.Write(rest); ks.PlainPos = 0;
            }
        }

        byte[] KeyMethod2(KeyState ks)
        {
            var o = new MemoryStream();
            void Str(string? s)
            {
                if (s == null) { o.WriteByte(0); o.WriteByte(0); return; }
                var b = Encoding.UTF8.GetBytes(s);
                o.WriteByte((byte)((b.Length + 1) >> 8)); o.WriteByte((byte)(b.Length + 1)); o.Write(b); o.WriteByte(0);
            }
            o.Write(new byte[4]); o.WriteByte(2);
            o.Write(ks.PreMaster); o.Write(ks.Cr1); o.Write(ks.Cr2);
            int keysize = cipher.StartsWith("AES-128") ? 128 : cipher.StartsWith("AES-192") ? 192 : 256;
            Str($"V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto {(remote.Tcp ? "TCPv4_CLIENT" : "UDPv4")},{(cipher.EndsWith("CBC") ? $"cipher {cipher},auth {profile.Auth},keysize {keysize}," : "")}key-method 2,tls-client");
            if (c.SendCredentials) { Str(profile.InlineUser ?? cfg.Username); Str(profile.InlinePass ?? cfg.Password); }
            else { Str(null); Str(null); }
            var avail = CiphersAvailable();
            var ciphers = profile.DataCiphers.Concat(avail).Distinct().Where(x => avail.Contains(x));
            Str($"IV_VER=2.6.12\nIV_PLAT={c.platform}\nIV_PROTO=2\nIV_NCP=2\nIV_CIPHERS={string.Join(":", ciphers)}\nIV_MTU=1600\nIV_TCPNL=1\n" +
                (profile.Compression != null ? "IV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n" : "") + "IV_GUI_VER=Tunnelix\n");
            return o.ToArray();
        }

        void SendPushRequest()
        {
            if (established || Done) return;
            if (!keys.TryGetValue(0, out var ks)) return;
            if (pushTries++ > 20) { Fail("OpenVPN: the server did not send its configuration (PUSH_REPLY)"); return; }
            TlsWrite(ks, Encoding.ASCII.GetBytes("PUSH_REQUEST\0"));
            SendTls(ks);
            Schedule(2000, () => { if (!established && pushParts.Count == 0) SendPushRequest(); });
        }

        void OnMessage(string msg)
        {
            if (msg.StartsWith("PUSH_REPLY"))
            {
                var body = msg["PUSH_REPLY".Length..].TrimStart(',');
                var parts = body.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
                pushParts.AddRange(parts);
                var cont = parts.FirstOrDefault(x => x.StartsWith("push-continuation"));
                if (cont != null && cont.Split(' ', 2).ElementAtOrDefault(1)?.Trim() == "2") return;
                if (!established) ApplyPush();
            }
            else if (msg.StartsWith("AUTH_FAILED"))
            {
                var r = msg["AUTH_FAILED".Length..].TrimStart(',', ' ');
                var why = "OpenVPN authentication failed" + (r.Length > 0 ? ": " + r : " (check the username/password)");
                log.W("OpenVPN: the server answered AUTH_FAILED" + (r.Length > 0 ? ": " + r : ""));
                Close(why, true, quiet: true);
            }
            else if (msg.StartsWith("RESTART")) Fail($"The OpenVPN server asked to reconnect ({msg["RESTART".Length..].TrimStart(',')})");
            else if (msg.StartsWith("HALT")) Fail($"The OpenVPN server shut the session down ({msg["HALT".Length..].TrimStart(',')})");
            else if (msg.StartsWith("AUTH_PENDING") || msg.StartsWith("INFO")) log.I("OpenVPN: " + msg);
            else log.D($"OpenVPN: control message '{msg}'");
        }

        void ApplyPush()
        {
            string? ip4 = null, mask = null, peer = null, ip6 = null, gw = null;
            string topology = "net30";
            var dns = new List<string>();
            int tunMtu = profile.TunMtu ?? 1500;
            var avail = CiphersAvailable();
            foreach (var o in pushParts)
            {
                var a = Regex.Split(o, @"\s+");
                string? A(int i) => a.Length > i ? a[i] : null;
                switch (a[0])
                {
                    case "ifconfig": ip4 = A(1); peer = A(2); break;
                    case "ifconfig-ipv6": ip6 = A(1); break;
                    case "topology": topology = A(1) ?? topology; break;
                    case "route-gateway": gw = A(1); break;
                    case "dhcp-option": if ((A(1) == "DNS" || A(1) == "DNS6") && a.Length > 2) dns.Add(a[2]); break;
                    case "peer-id": peerId = int.TryParse(A(1), out var pi) ? pi : -1; break;
                    case "cipher":
                        if (A(1) is { } cp) { var u = cp.ToUpperInvariant(); if (avail.Contains(u)) cipher = u; else log.W($"OpenVPN: server pushed unsupported cipher {u}"); }
                        break;
                    case "ping": if (int.TryParse(A(1), out var ps)) pingSec = Math.Clamp(ps, 1, 120); break;
                    case "ping-restart": if (int.TryParse(A(1), out var pr)) pingRestartSec = Math.Clamp(pr, 10, 600); break;
                    case "tun-mtu": if (int.TryParse(A(1), out var tm)) tunMtu = tm; break;
                    case "comp-lzo": compression = "lzo"; break;
                    case "compress": compression = A(1)?.ToLowerInvariant() ?? "stub"; break;
                }
            }
            if (topology == "subnet") { mask = peer; peer = gw; }
            _ = mask;
            if (ip4 == null && ip6 == null) { Fail("OpenVPN: the server assigned no IP address (PUSH_REPLY had no ifconfig)"); return; }
            if (!cipher.EndsWith("GCM") && cipher != "CHACHA20-POLY1305" && !cipher.EndsWith("CBC")) { Fail($"OpenVPN: unsupported data cipher {cipher}"); return; }
            var ks = keys[0];
            current = new DataKey(0, cipher, profile.Auth, ks.KeyBlock!, peerId);
            IPAddress? v4 = (cfg.Ipv4 || ip6 == null) && IPAddress.TryParse(ip4, out var a4) && a4.AddressFamily == AddressFamily.InterNetwork ? a4 : null;
            IPAddress? v6 = cfg.Ipv6 && ip6 != null && IPAddress.TryParse(ip6.Split('/')[0], out var a6) && a6.AddressFamily == AddressFamily.InterNetworkV6 ? a6 : null;
            if (v4 == null && v6 == null) { Fail($"OpenVPN: no usable IP address (IPv4={cfg.Ipv4}, IPv6={cfg.Ipv6})"); return; }
            if (cfg.Ipv6 && ip6 == null) log.W("IPv6 is not available on this server; continuing with IPv4 only");
            var dnsList = new List<IPAddress>();
            if (cfg.CustomDnsEnabled) foreach (var d in cfg.DnsServers) if (IPAddress.TryParse(d.Trim(), out var di)) dnsList.Add(di);
            if (dnsList.Count == 0) foreach (var d in dns) if (IPAddress.TryParse(d, out var di)) dnsList.Add(di);
            if (dnsList.Count == 0)
            {
                log.W("Server provided no DNS; falling back to 8.8.8.8 / 1.1.1.1");
                dnsList.Add(IPAddress.Parse("8.8.8.8")); dnsList.Add(IPAddress.Parse("1.1.1.1"));
            }
            int mtu = Math.Clamp(Math.Min(cfg.Mtu, tunMtu), 576, 1500);
            info = new NegotiatedInfo
            {
                LocalIPv4 = v4,
                RemoteIPv4 = IPAddress.TryParse(peer, out var pa) && pa.AddressFamily == AddressFamily.InterNetwork ? pa : null,
                LocalIPv6 = v6, DnsServers = dnsList, Mtu = mtu, ServerAddress = serverAddr,
                ViaProxy = remote.Tcp && cfg.ProxyEnabled && !string.IsNullOrWhiteSpace(cfg.ProxyHost),
                Sni = null,
                TlsProtocol = $"OpenVPN {(remote.Tcp ? "TCP" : "UDP")}", CipherSuite = cipher + (cipher.EndsWith("CBC") ? "+" + profile.Auth : ""),
                Auth = profile.AuthUserPass ? "certificate + password" : profile.HasClientCert ? "certificate" : "TLS",
            };
            log.I($"OpenVPN: configured – ip {ip4 ?? "-"}{(ip6 != null ? " / " + ip6 : "")}, cipher {cipher}{(cipher.EndsWith("CBC") ? "+" + profile.Auth : "")}, " +
                  $"peer-id {peerId}, ping {pingSec}/{pingRestartSec} s{(compression != null ? $", compression framing '{compression}'" : "")}");
            established = true;
            Interlocked.Exchange(ref lastRx, Environment.TickCount64);
            renegAt = Environment.TickCount64 + 3_500_000L;
            log.I($"Tunnel is up. MTU={mtu} DNS={string.Join(", ", dnsList)}");
            ready.Set();
        }

        void ActivateKey(KeyState ks)
        {
            var k = new DataKey(ks.Id, cipher, profile.Auth, ks.KeyBlock!, peerId);
            previous = current; current = k;
            renegAt = Environment.TickCount64 + 3_500_000L;
            log.I($"OpenVPN: new data-channel key {ks.Id} active");
            foreach (var id in keys.Keys.Where(x => x != ks.Id && x != previous?.KeyId).ToList()) DropKey(id);
        }

        void DropKey(int id)
        {
            if (keys.Remove(id, out var old)) { try { old.Pipe?.Shutdown(); } catch { } }
        }

        void Timers()
        {
            if (Done) return;
            long now = Environment.TickCount64;
            foreach (var ks in keys.Values.ToList())
            {
                foreach (var (pid, o) in ks.Unacked.ToList())
                {
                    if (now - o.SentAt < o.Timeout) continue;
                    if (o.Tries >= 10)
                    {
                        if (!established) Fail(remoteSid == null ? $"No answer from the OpenVPN server at {remote}" : "OpenVPN control channel timed out");
                        else if (ks.Id == current?.KeyId) Fail("OpenVPN control channel timed out");
                        else DropKey(ks.Id);
                        return;
                    }
                    o.Tries++; o.SentAt = now; o.Timeout = Math.Min(o.Timeout * 2, 8000);
                    SendRaw(BuildCtl(ks, o.Op, pid, o.Payload));
                }
                if (ks.Id != 0 && !ks.KeyDone && now - ks.Started > 60000) { log.W($"OpenVPN: renegotiation of key {ks.Id} timed out"); DropKey(ks.Id); }
            }
            if (!established) return;
            if (now - Interlocked.Read(ref lastTx) >= pingSec * 1000L) SendPing();
            long idle = now - Interlocked.Read(ref lastRx);
            if (idle > pingRestartSec * 1000L) { Fail($"Server is not responding (no data for {idle / 1000}s)"); return; }
            if (previous != null && now - (current?.CreatedAt ?? now) > 60000) previous = null;
            if (renegAt > 0 && renegAt <= now && keys.Count <= 2)
            {
                renegAt = 0;
                int kid = nextKeyId; nextKeyId = nextKeyId >= 7 ? 1 : nextKeyId + 1;
                if (keys.ContainsKey(kid)) return;
                log.I($"OpenVPN: renegotiating data-channel keys (key {kid})");
                var ks = new KeyState(kid); keys[kid] = ks;
                SendCtl(ks, P_SOFT_RESET, Array.Empty<byte>());
            }
        }

        void Fail(string reason) => Close(reason, true);

        public void Close(string reason, bool error, bool quiet = false)
        {
            if (established && Volatile.Read(ref doneFlag) == 0) SendExitNotify();
            if (Interlocked.Exchange(ref doneFlag, 1) != 0) return;
            if (error) { failure = reason; if (!quiet) log.E(reason); } else log.I(reason);
            try { udp?.Dispose(); } catch { }
            try { tcp?.Dispose(); } catch { }
            lock (timers) { foreach (var t in timers) t.Dispose(); timers.Clear(); }
            queue.CompleteAdding();
            try { foreach (var ks in keys.Values.ToList()) ks.Pipe?.Shutdown(); } catch { }
            bool was = established;
            ready.Set();
            if (was)
            {
                Interlocked.Exchange(ref c.closedFlag, 1);
                try { c.OnClosed?.Invoke(reason, error); } catch { }
            }
        }
    }
}
