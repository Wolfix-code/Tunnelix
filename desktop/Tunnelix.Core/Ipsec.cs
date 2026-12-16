using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;

namespace Tunnelix.Core;

/// <summary>
/// IKEv1 (Main Mode, pre-shared key) + ESP in UDP (NAT-T, RFC 3947/3948), transport mode, carrying L2TP (UDP 1701).
/// NAT traversal is always forced (a fake local NAT-D hash) so no raw ESP socket and no Windows IPsec service is needed.
/// Port of the Android IpsecTransport.
/// </summary>
public sealed class IpsecTransport
{
    readonly string host, psk;
    readonly IVpnLogger log;
    readonly int timeoutMs;

    /// <summary>Receives the L2TP payload of every inbound ESP packet (reader thread).</summary>
    public Action<byte[], int, int>? OnL2tp;
    /// <summary>Called once when the IPsec layer dies after it was established.</summary>
    public Action<string>? OnFail;
    public IPAddress? ServerAddress { get; private set; }
    public string Description { get; private set; } = "";

    int closedFlag;
    Socket sock = null!;
    IPAddress server = IPAddress.None;
    IPAddress localIp = IPAddress.None;
    bool floated, rfc, draft;

    readonly byte[] icky = RandomNumberGenerator.GetBytes(8);
    byte[] rcky = new byte[8];
    int encAlg = 7, encKeyLen = 16, hashAlg = 2, group = 2;
    byte[]? skeyid, skeyidD, skeyidA, encKey;
    byte[] p1Iv = new byte[16];
    int Bs => encAlg == 5 ? 8 : 16;

    sealed class EspSa
    {
        public int Spi, IcvLen, Bs, Seq;
        public string Cipher = "AES", AuthAlg = "SHA1";
        public byte[] EncKey = Array.Empty<byte>(), AuthKey = Array.Empty<byte>();
        public SymmetricAlgorithm Alg = null!;
        public HMAC Mac = null!;
    }
    volatile EspSa? outSa;
    readonly ConcurrentDictionary<int, EspSa> inSas = new();
    readonly BlockingCollection<byte[]> ikeQueue = new();
    int lifetimeSec = 3600;
    byte[]? qmLastReply, qmLastMsg3;

    public IpsecTransport(string host, string psk, IVpnLogger log, int timeoutMs = 15000)
    {
        this.host = host; this.psk = psk; this.log = log; this.timeoutMs = timeoutMs;
    }

    public bool IsClosed => Volatile.Read(ref closedFlag) != 0;

    static Socket NewUdp()
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        // Windows reports ICMP port-unreachable as WSAECONNRESET on the next receive – ignore it
        if (OperatingSystem.IsWindows()) try { s.IOControl(-1744830452 /* SIO_UDP_CONNRESET */, new byte[] { 0 }, null); } catch { }
        s.Bind(new IPEndPoint(IPAddress.Any, 0));
        return s;
    }

    public void Connect()
    {
        server = IPAddress.TryParse(host, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork ? ip
            : HostResolver.Resolve(host, "l2tp").FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
              ?? throw new IOException("L2TP/IPsec needs an IPv4 server address");
        ServerAddress = server;
        using (var t = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            t.Connect(server, 500);
            localIp = ((IPEndPoint)t.LocalEndPoint!).Address;
            if (localIp.Equals(IPAddress.Any)) localIp = IPAddress.Parse("10.0.0.2");
        }
        sock = NewUdp();
        sock.ReceiveBufferSize = 1 << 20; sock.SendBufferSize = 1 << 20;
        log.I($"IPsec: IKEv1 main mode with {server} (pre-shared key)");
        MainMode();
        var (i, o) = QuickMode();
        inSas[i.Spi] = i; outSa = o;
        Description = $"IPsec ESP {(o.Cipher == "3DES" ? "3DES" : $"AES-{o.EncKey.Length * 8}")}/{o.AuthAlg} · IKE {EncName()}/{HashName()}/MODP{GroupBits()}";
        log.I($"IPsec: ESP SA up (in 0x{i.Spi:x8}, out 0x{o.Spi:x8}) – {Description}");
        sock.ReceiveTimeout = 0;
        new Thread(ReadLoop) { IsBackground = true, Name = "ipsec-rx" }.Start();
        new Thread(Housekeeping) { IsBackground = true, Name = "ipsec-ka" }.Start();
    }

    public void Close()
    {
        if (Interlocked.Exchange(ref closedFlag, 1) != 0) return;
        try { SendDelete(); } catch { }
        try { sock?.Dispose(); } catch { }
    }

    /// <summary>Sends one L2TP packet inside ESP (transport mode, UDP 1701 → 1701).</summary>
    public void SendL2tp(byte[] data, int off, int len)
    {
        var sa = outSa; if (sa == null) return;
        int plainLen = 8 + len;
        int padLen = (sa.Bs - ((plainLen + 2) % sa.Bs)) % sa.Bs;
        var pt = new byte[plainLen + padLen + 2];
        pt[0] = 1701 >> 8; pt[1] = 1701 & 0xFF; pt[2] = 1701 >> 8; pt[3] = 1701 & 0xFF;
        pt[4] = (byte)(plainLen >> 8); pt[5] = (byte)plainLen;
        Buffer.BlockCopy(data, off, pt, 8, len);
        for (int i = 0; i < padLen; i++) pt[plainLen + i] = (byte)(i + 1);
        pt[^2] = (byte)padLen; pt[^1] = 17;
        byte[] outp;
        lock (sa)
        {
            var iv = RandomNumberGenerator.GetBytes(sa.Bs);
            var ct = sa.Alg.EncryptCbc(pt, iv, PaddingMode.None);
            outp = new byte[8 + iv.Length + ct.Length + sa.IcvLen];
            Put32(outp, 0, sa.Spi); Put32(outp, 4, ++sa.Seq);
            Buffer.BlockCopy(iv, 0, outp, 8, iv.Length); Buffer.BlockCopy(ct, 0, outp, 8 + iv.Length, ct.Length);
            var mac = sa.Mac.ComputeHash(outp, 0, 8 + iv.Length + ct.Length);
            Buffer.BlockCopy(mac, 0, outp, 8 + iv.Length + ct.Length, sa.IcvLen);
        }
        try { sock.SendTo(outp, new IPEndPoint(server, 4500)); }
        catch (Exception e) { if (!IsClosed) Fail("IPsec send failed: " + e.Message); }
    }

    // ------------------------------------------------------------------ IKE primitives

    string EncName() => encAlg == 5 ? "3DES" : $"AES-{encKeyLen * 8}";
    string HashName() => hashAlg switch { 1 => "MD5", 4 => "SHA256", 5 => "SHA384", 6 => "SHA512", _ => "SHA1" };
    int GroupBits() => group switch { 1 => 768, 2 => 1024, 5 => 1536, 14 => 2048, _ => 0 };

    byte[] Prf(byte[] key, params byte[][] parts)
    {
        var data = Cat(parts);
        return hashAlg switch
        {
            1 => HMACMD5.HashData(key, data), 4 => HMACSHA256.HashData(key, data),
            5 => HMACSHA384.HashData(key, data), 6 => HMACSHA512.HashData(key, data), _ => HMACSHA1.HashData(key, data),
        };
    }

    byte[] Hash(params byte[][] parts)
    {
        var data = Cat(parts);
        return hashAlg switch
        {
            1 => MD5.HashData(data), 4 => SHA256.HashData(data), 5 => SHA384.HashData(data), 6 => SHA512.HashData(data), _ => SHA1.HashData(data),
        };
    }

    static byte[] Cat(params byte[][] parts)
    {
        var r = new byte[parts.Sum(p => p.Length)];
        int o = 0; foreach (var p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }
    static void Put32(byte[] b, int o, int v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
    static byte[] Be32(int v) { var b = new byte[4]; Put32(b, 0, v); return b; }
    static byte[] Be16(int v) => new[] { (byte)(v >> 8), (byte)v };
    static int U16(byte[] b, int o) => (b[o] << 8) | b[o + 1];
    static int U32(byte[] b, int o) => (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    static byte[] B(params int[] v) => v.Select(x => (byte)x).ToArray();

    static byte[] Tv(int type, int v) => Cat(Be16(0x8000 | type), Be16(v));
    static byte[] Tlv(int type, byte[] v) => Cat(Be16(type), Be16(v.Length), v);
    static byte[] Payload(int np, byte[] body) => Cat(B(np, 0), Be16(4 + body.Length), body);

    byte[] Header(int np, int exch, int flags, int mid, int totalLen) =>
        Cat(icky, rcky, B(np, 0x10, exch, flags), Be32(mid), Be32(totalLen));

    record Pl(int Type, byte[] Body);

    static List<Pl> ParsePayloads(int first, byte[] b, int start)
    {
        var outp = new List<Pl>();
        int np = first, o = start;
        while (np != 0 && o + 4 <= b.Length)
        {
            int len = U16(b, o + 2);
            if (len < 4 || o + len > b.Length) break;
            outp.Add(new Pl(np, b[(o + 4)..(o + len)]));
            np = b[o]; o += len;
        }
        return outp;
    }

    SymmetricAlgorithm NewAlg(bool des, byte[] key)
    {
        SymmetricAlgorithm a = des ? TripleDES.Create() : Aes.Create();
        a.Key = key;
        return a;
    }

    byte[] Cipher(bool encrypt, byte[] key, byte[] iv, byte[] data)
    {
        using var a = NewAlg(encAlg == 5, key);
        return encrypt ? a.EncryptCbc(data, iv, PaddingMode.None) : a.DecryptCbc(data, iv, PaddingMode.None);
    }

    byte[] EncryptBody(byte[] plain, byte[] iv)
    {
        int pad = (Bs - plain.Length % Bs) % Bs;
        return Cipher(true, encKey!, iv, Cat(plain, new byte[pad]));
    }

    void SendIke(byte[] msg)
    {
        var data = floated ? Cat(new byte[4], msg) : msg;
        sock.SendTo(data, new IPEndPoint(server, floated ? 4500 : 500));
    }

    byte[]? RecvIke(long until, int? mid)
    {
        var buf = new byte[8192];
        while (true)
        {
            long left = until - Environment.TickCount64;
            if (left <= 0) return null;
            sock.ReceiveTimeout = (int)Math.Max(1, left);
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            int n;
            try { n = sock.ReceiveFrom(buf, ref ep); }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.TimedOut) { return null; }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset) { continue; }
            var d = buf[..n];
            if (((IPEndPoint)ep).Port == 4500) { if (d.Length < 4 || U32(d, 0) != 0) continue; d = d[4..]; }
            if (d.Length < 28 || !d.AsSpan(0, 8).SequenceEqual(icky)) continue;
            if (mid != null && U32(d, 20) != mid)
            {
                if (d[18] == 5) HandleInformational(d);
                continue;
            }
            return d;
        }
    }

    byte[] Exchange(byte[] msg, int? mid, string what)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        long wait = 2500;
        while (Environment.TickCount64 < deadline)
        {
            if (IsClosed) throw new IOException("Cancelled");
            SendIke(msg);
            var r = RecvIke(Math.Min(deadline, Environment.TickCount64 + wait), mid);
            if (r != null)
            {
                if (r[18] == 5 && mid == 0)
                {
                    var err = NotifyText(r);
                    if (err != null) throw new IOException($"IPsec: server refused {what} ({err})");
                    continue;
                }
                return r;
            }
            wait = Math.Min(wait * 2, 6000);
        }
        throw new IOException(what == "main mode 1" ? $"IPsec: no answer from {server} on UDP 500 (L2TP/IPsec blocked or server offline)" : $"IPsec: {what} timed out");
    }

    static string? NotifyText(byte[] m)
    {
        if ((m[19] & 1) != 0) return "encrypted notification";
        var n = ParsePayloads(m[16], m, 28).FirstOrDefault(p => p.Type == 11);
        if (n == null || n.Body.Length < 8) return null;
        int type = U16(n.Body, 6);
        return type switch
        {
            14 => "NO-PROPOSAL-CHOSEN", 24 => "AUTHENTICATION-FAILED (wrong pre-shared key?)", 18 => "INVALID-ID-INFORMATION",
            16 => "PAYLOAD-MALFORMED", _ => $"notify {type}",
        };
    }

    // ------------------------------------------------------------------ main mode

    static readonly byte[] vidRfc = Convert.FromHexString("4a131c81070358455c5728f20e95452f");
    static readonly byte[] vidDraft02 = Convert.FromHexString("cd60464335df21f87cfdb2fc68b6a448");
    static readonly byte[] vidDraft02n = Convert.FromHexString("90cb80913ebb696e086381b5ec427b1f");
    static readonly byte[] vidDraft03 = Convert.FromHexString("7d9419a65310ca6f2c179d9215529d56");

    static readonly int[][] P1Transforms =
    {
        new[] { 7, 256, 4, 14 }, new[] { 7, 128, 2, 14 }, new[] { 7, 256, 2, 2 }, new[] { 7, 128, 2, 2 },
        new[] { 7, 128, 2, 5 }, new[] { 5, 0, 2, 2 }, new[] { 7, 128, 1, 2 }, new[] { 5, 0, 1, 2 },
    };

    static byte[] Pad(byte[] b, int n) => b.Length == n ? b : b.Length > n ? b[^n..] : Cat(new byte[n - b.Length], b);

    void MainMode()
    {
        var ts = P1Transforms;
        var trans = new MemoryStream();
        for (int i = 0; i < ts.Length; i++)
        {
            var t = ts[i];
            var attrs = Cat(Tv(1, t[0]), Tv(2, t[2]), Tv(3, 1), Tv(4, t[3]), Tv(11, 1), Tlv(12, Be32(28800)));
            if (t[1] > 0) attrs = Cat(attrs, Tv(14, t[1]));
            trans.Write(Payload(i == ts.Length - 1 ? 0 : 3, Cat(B(i + 1, 1, 0, 0), attrs)));
        }
        var prop = Cat(B(1, 1, 0, ts.Length), trans.ToArray());
        var saBody = Cat(Be32(1), Be32(1), Payload(0, prop));
        var vids = new[] { vidRfc, vidDraft03, vidDraft02n, vidDraft02 };
        var pb = new MemoryStream();
        pb.Write(Payload(13, saBody));
        for (int i = 0; i < vids.Length; i++) pb.Write(Payload(i == vids.Length - 1 ? 0 : 13, vids[i]));
        var b1 = pb.ToArray();
        var m2 = Exchange(Cat(Header(1, 2, 0, 0, 28 + b1.Length), b1), 0, "main mode 1");
        rcky = m2[8..16];
        var pl2 = ParsePayloads(m2[16], m2, 28);
        var sa2 = pl2.FirstOrDefault(p => p.Type == 1) ?? throw new IOException("IPsec: no SA in the server's reply");
        ParseChosenP1(sa2.Body);
        foreach (var v in pl2.Where(p => p.Type == 13))
        {
            if (v.Body.SequenceEqual(vidRfc)) rfc = true;
            if (v.Body.SequenceEqual(vidDraft02) || v.Body.SequenceEqual(vidDraft02n) || v.Body.SequenceEqual(vidDraft03)) draft = true;
        }
        if (!rfc && !draft) log.W("IPsec: the server did not announce NAT traversal – trying anyway");
        log.D($"IPsec: IKE proposal accepted: {EncName()}, {HashName()}, MODP{GroupBits()}, NAT-T {(rfc ? "RFC 3947" : draft ? "draft" : "?")}");

        // MM3: KE, Ni, NAT-D x2
        var p = DhPrime(group);
        int glen = (int)((p.GetBitLength() + 7) / 8);
        var xb = RandomNumberGenerator.GetBytes(32); xb[0] |= 0x80;
        var x = new BigInteger(xb, isUnsigned: true, isBigEndian: true);
        var gx = Pad(BigInteger.ModPow(2, x, p).ToByteArray(isUnsigned: true, isBigEndian: true), glen);
        var ni = RandomNumberGenerator.GetBytes(32);
        int natdType = rfc || !draft ? 20 : 130;
        var natdRemote = Hash(icky, rcky, server.GetAddressBytes(), Be16(500));
        var natdLocal = RandomNumberGenerator.GetBytes(natdRemote.Length); // fake: forces UDP encapsulation
        var b3 = Cat(Payload(10, gx), Payload(natdType, ni), Payload(natdType, natdRemote), Payload(0, natdLocal));
        var m4 = Exchange(Cat(Header(4, 2, 0, 0, 28 + b3.Length), b3), 0, "main mode 3");
        var pl4 = ParsePayloads(m4[16], m4, 28);
        var gy = pl4.FirstOrDefault(q => q.Type == 4)?.Body ?? throw new IOException("IPsec: no key exchange in the server's reply");
        var nr = pl4.FirstOrDefault(q => q.Type == 10)?.Body ?? throw new IOException("IPsec: no nonce in the server's reply");
        var gxy = Pad(BigInteger.ModPow(new BigInteger(gy, isUnsigned: true, isBigEndian: true), x, p).ToByteArray(isUnsigned: true, isBigEndian: true), glen);

        skeyid = Prf(System.Text.Encoding.UTF8.GetBytes(psk), ni, nr);
        skeyidD = Prf(skeyid, gxy, icky, rcky, B(0));
        skeyidA = Prf(skeyid, skeyidD, gxy, icky, rcky, B(1));
        var skeyidE = Prf(skeyid, skeyidA, gxy, icky, rcky, B(2));
        int need = encAlg == 5 ? 24 : encKeyLen;
        if (skeyidE.Length >= need) encKey = skeyidE[..need];
        else
        {
            var ms = new MemoryStream(); var k = Prf(skeyidE, B(0)); ms.Write(k);
            while (ms.Length < need) { k = Prf(skeyidE, k); ms.Write(k); }
            encKey = ms.ToArray()[..need];
        }
        var iv = Hash(gx, gy)[..Bs];

        // MM5 (encrypted, float to 4500): IDii, HASH_I
        floated = true;
        var idBody = Cat(B(1, 17), Be16(500), localIp.GetAddressBytes());
        var hashI = Prf(skeyid, gx, gy, icky, rcky, saBody, idBody);
        var ct5 = EncryptBody(Cat(Payload(8, idBody), Payload(0, hashI)), iv);
        iv = ct5[^Bs..];
        var m6 = Exchange(Cat(Header(5, 2, 1, 0, 28 + ct5.Length), ct5), 0, "authentication (main mode 5)");
        if ((m6[19] & 1) == 0) throw new IOException("IPsec: server sent an unencrypted reply to the authentication");
        var ct6 = m6[28..];
        if (ct6.Length == 0 || ct6.Length % Bs != 0) throw new IOException("IPsec: malformed authentication reply");
        var pt6 = Cipher(false, encKey, iv, ct6);
        p1Iv = ct6[^Bs..];
        var pl6 = ParsePayloads(m6[16], pt6, 0);
        var idr = pl6.FirstOrDefault(q => q.Type == 5)?.Body;
        var hr = pl6.FirstOrDefault(q => q.Type == 8)?.Body;
        if (idr == null || hr == null) throw new IOException("IPsec: authentication failed – wrong pre-shared key? (unreadable reply)");
        var expect = Prf(skeyid, gy, gx, rcky, icky, saBody, idr);
        if (!CryptographicOperations.FixedTimeEquals(expect, hr)) throw new IOException("IPsec: server authentication failed – wrong pre-shared key");
        log.I($"IPsec: IKE SA established ({EncName()}/{HashName()}/MODP{GroupBits()})");
    }

    void ParseChosenP1(byte[] sa)
    {
        if (sa.Length < 24) throw new IOException("IPsec: malformed SA");
        int t = 16, o = t + 8, end = t + U16(sa, t + 2);
        encKeyLen = 16;
        while (o + 4 <= Math.Min(end, sa.Length))
        {
            int type = U16(sa, o);
            if ((type & 0x8000) != 0)
            {
                int v = U16(sa, o + 2);
                switch (type & 0x7FFF) { case 1: encAlg = v; break; case 2: hashAlg = v; break; case 4: group = v; break; case 14: encKeyLen = v / 8; break; }
                o += 4;
            }
            else
            {
                int l = U16(sa, o + 2);
                if (type == 12 && l == 4) lifetimeSec = U32(sa, o + 4);
                o += 4 + l;
            }
        }
        if (encAlg == 5) encKeyLen = 24;
    }

    static BigInteger DhPrime(int g)
    {
        const string h1024 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
        const string h1536 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";
        const string h2048 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
        var hex = g switch { 5 => h1536, 14 => h2048, _ => h1024 };
        return new BigInteger(Convert.FromHexString(hex), isUnsigned: true, isBigEndian: true);
    }

    // ------------------------------------------------------------------ quick mode

    byte[] QmIv(int mid) => Hash(p1Iv, Be32(mid))[..Bs];

    static int RandNonZero() { int v; do v = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue); while (v == 0); return v; }

    (EspSa, EspSa) QuickMode()
    {
        int mid = RandNonZero();
        int spiIn; do spiIn = RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue); while (((uint)spiIn >> 8) == 0);
        var ni = RandomNumberGenerator.GetBytes(16);
        int encap = rfc || !draft ? 4 : 61444;
        int[][] ts = { new[] { 12, 128, 2 }, new[] { 12, 256, 2 }, new[] { 12, 128, 5 }, new[] { 12, 256, 5 }, new[] { 3, 0, 2 }, new[] { 12, 128, 1 } };
        var trans = new MemoryStream();
        for (int i = 0; i < ts.Length; i++)
        {
            var t = ts[i];
            var attrs = Cat(Tv(1, 1), Tlv(2, Be32(3600)), Tv(4, encap), Tv(5, t[2]));
            if (t[1] > 0) attrs = Cat(attrs, Tv(6, t[1]));
            trans.Write(Payload(i == ts.Length - 1 ? 0 : 3, Cat(B(i + 1, t[0], 0, 0), attrs)));
        }
        var prop = Cat(B(1, 3, 4, ts.Length), Be32(spiIn), trans.ToArray());
        var saBody = Cat(Be32(1), Be32(1), Payload(0, prop));
        var idci = Cat(B(1, 17), Be16(1701), localIp.GetAddressBytes());
        var idcr = Cat(B(1, 17), Be16(1701), server.GetAddressBytes());
        int oaType = rfc || !draft ? 21 : 131;
        byte[] Oa(IPAddress a) => Cat(B(1, 0, 0, 0), a.GetAddressBytes());
        var rest = Cat(Payload(10, saBody), Payload(5, ni), Payload(5, idci), Payload(oaType, idcr), Payload(oaType, Oa(localIp)), Payload(0, Oa(server)));
        var h1 = Prf(skeyidA!, Be32(mid), rest);
        var ct1 = EncryptBody(Cat(Payload(1, h1), rest), QmIv(mid));
        var msg1 = Cat(Header(8, 32, 1, mid, 28 + ct1.Length), ct1);
        byte[] r;
        if (outSa == null) r = Exchange(msg1, mid, "quick mode");
        else
        {
            // rekey while the reader thread owns the socket: replies arrive through ikeQueue
            while (ikeQueue.TryTake(out _)) { }
            byte[]? got = null;
            for (int i = 0; i < 5 && got == null; i++)
            {
                SendIke(msg1);
                long until = Environment.TickCount64 + 3000;
                while (got == null)
                {
                    long left = until - Environment.TickCount64;
                    if (left <= 0 || !ikeQueue.TryTake(out var m, (int)left)) break;
                    if (U32(m, 20) == mid && m[18] == 32) got = m;
                }
            }
            r = got ?? throw new IOException("IPsec: rekey timed out");
        }
        var ct2 = r[28..];
        if (ct2.Length == 0 || ct2.Length % Bs != 0) throw new IOException("IPsec: malformed quick mode reply");
        var pt2 = Cipher(false, encKey!, ct1[^Bs..], ct2);
        var pls = ParsePayloads(r[16], pt2, 0);
        var h2 = pls.FirstOrDefault(q => q.Type == 8)?.Body ?? throw new IOException("IPsec: quick mode reply without hash");
        var sa = pls.FirstOrDefault(q => q.Type == 1)?.Body ?? throw new IOException("IPsec: quick mode reply without SA (proposal rejected?)");
        var nr = pls.FirstOrDefault(q => q.Type == 10)?.Body ?? throw new IOException("IPsec: quick mode reply without nonce");
        int hashLen = 4 + h2.Length;
        int endOfPayloads;
        { int np = r[16], o2 = 0; while (np != 0 && o2 + 4 <= pt2.Length) { int l = U16(pt2, o2 + 2); if (l < 4) break; np = pt2[o2]; o2 += l; } endOfPayloads = o2; }
        var expect = Prf(skeyidA!, Be32(mid), ni, pt2[hashLen..endOfPayloads]);
        if (!CryptographicOperations.FixedTimeEquals(expect, h2)) throw new IOException("IPsec: quick mode hash mismatch");
        const int p = 8;
        int spiSize = sa[p + 6];
        int spiOut = U32(sa, p + 8);
        int o = p + 8 + spiSize;
        int tId = sa[o + 5];
        int tEnd = o + U16(sa, o + 2);
        o += 8;
        int keyLen = 128, auth = 2;
        while (o + 4 <= Math.Min(tEnd, sa.Length))
        {
            int type = U16(sa, o);
            if ((type & 0x8000) != 0)
            {
                int v = U16(sa, o + 2);
                if ((type & 0x7FFF) == 5) auth = v; else if ((type & 0x7FFF) == 6) keyLen = v;
                o += 4;
            }
            else { int l = U16(sa, o + 2); if (type == 2 && l == 4) lifetimeSec = Math.Max(120, U32(sa, o + 4)); o += 4 + l; }
        }
        if (spiSize != 4) throw new IOException($"IPsec: unexpected SPI size {spiSize}");
        // QM3
        var h3 = Prf(skeyidA!, B(0), Be32(mid), ni, nr);
        var ct3 = EncryptBody(Payload(0, h3), ct2[^Bs..]);
        var msg3 = Cat(Header(8, 32, 1, mid, 28 + ct3.Length), ct3);
        SendIke(msg3);
        qmLastReply = r; qmLastMsg3 = msg3;
        bool des = tId == 3;
        int ekLen = des ? 24 : keyLen / 8;
        var (aAlg, akLen, icv) = auth switch { 1 => ("MD5", 16, 12), 5 => ("SHA256", 32, 16), _ => ("SHA1", 20, 12) };
        byte[] Keymat(int spi)
        {
            int needLen = ekLen + akLen;
            var seed = Cat(B(3), Be32(spi), ni, nr);
            var ms = new MemoryStream(); var k = Prf(skeyidD!, seed); ms.Write(k);
            while (ms.Length < needLen) { k = Prf(skeyidD!, k, seed); ms.Write(k); }
            return ms.ToArray();
        }
        EspSa Make(int spi, byte[] km)
        {
            var ek = km[..ekLen]; var ak = km[ekLen..(ekLen + akLen)];
            return new EspSa
            {
                Spi = spi, Cipher = des ? "3DES" : "AES", EncKey = ek, AuthAlg = aAlg, AuthKey = ak, IcvLen = icv, Bs = des ? 8 : 16,
                Alg = NewAlg(des, ek),
                Mac = aAlg switch { "MD5" => new HMACMD5(ak), "SHA256" => new HMACSHA256(ak), _ => new HMACSHA1(ak) },
            };
        }
        return (Make(spiIn, Keymat(spiIn)), Make(spiOut, Keymat(spiOut)));
    }

    // ------------------------------------------------------------------ runtime

    void ReadLoop()
    {
        var buf = new byte[65536];
        try
        {
            while (!IsClosed)
            {
                EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                int n;
                try { n = sock.ReceiveFrom(buf, ref ep); }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset || e.SocketErrorCode == SocketError.MessageSize) { continue; }
                if (n == 1 && buf[0] == 0xFF) continue; // NAT keepalive
                if (n >= 4 && U32(buf, 0) == 0)
                {
                    var m = buf[4..n];
                    if (m.Length >= 28 && m.AsSpan(0, 8).SequenceEqual(icky)) OnIke(m);
                    continue;
                }
                if (((IPEndPoint)ep).Port == 500) continue;
                EspIn(buf, n);
            }
        }
        catch (Exception e)
        {
            if (!IsClosed) Fail("IPsec connection lost: " + e.Message);
        }
    }

    void EspIn(byte[] b, int n)
    {
        if (n < 8 + 16 + 12) return;
        if (!inSas.TryGetValue(U32(b, 0), out var sa)) return;
        byte[] pt;
        lock (sa)
        {
            var mac = sa.Mac.ComputeHash(b, 0, n - sa.IcvLen);
            if (!CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, sa.IcvLen), b.AsSpan(n - sa.IcvLen, sa.IcvLen))) return;
            int ctLen = n - 8 - sa.Bs - sa.IcvLen;
            if (ctLen <= 0 || ctLen % sa.Bs != 0) return;
            pt = sa.Alg.DecryptCbc(b.AsSpan(8 + sa.Bs, ctLen), b.AsSpan(8, sa.Bs), PaddingMode.None);
        }
        int padLen = pt[^2], nh = pt[^1];
        int end = pt.Length - 2 - padLen;
        if (nh != 17 || end < 8) return;
        try { OnL2tp?.Invoke(pt, 8, end - 8); } catch (Exception e) { log.W("L2TP handler error: " + e.Message); }
    }

    void OnIke(byte[] m)
    {
        switch (m[18])
        {
            case 5: HandleInformational(m); break;
            case 32:
                var last = qmLastReply;
                if (last != null && m.AsSpan().SequenceEqual(last)) { if (qmLastMsg3 != null) SendIke(qmLastMsg3); return; }
                ikeQueue.Add(m);
                break;
            default: ikeQueue.Add(m); break;
        }
    }

    void HandleInformational(byte[] m)
    {
        if ((m[19] & 1) == 0 || encKey == null) return;
        try
        {
            int mid = U32(m, 20);
            var ct = m[28..];
            if (ct.Length == 0 || ct.Length % Bs != 0) return;
            var pt = Cipher(false, encKey, QmIv(mid), ct);
            foreach (var p in ParsePayloads(m[16], pt, 0))
            {
                if (p.Type == 11 && p.Body.Length >= 8)
                {
                    int type = U16(p.Body, 6);
                    if (type == 36136) // R-U-THERE
                    {
                        int spiSize = p.Body[5];
                        var seq = p.Body[(8 + spiSize)..Math.Min(p.Body.Length, 12 + spiSize)];
                        var body = Cat(Be32(1), B(1, 16), Be16(36137), icky, rcky, seq);
                        SendInformational(Payload(0, body), 11);
                    }
                }
                else if (p.Type == 12 && p.Body.Length >= 12)
                {
                    int proto = p.Body[4];
                    if (proto == 1) Fail("The server closed the IPsec session (IKE SA deleted)");
                    else if (proto == 3)
                    {
                        int spi = U32(p.Body, 8);
                        if (outSa?.Spi == spi || inSas.ContainsKey(spi)) log.W($"IPsec: the server deleted an ESP SA (0x{spi:x8})");
                    }
                }
            }
        }
        catch { }
    }

    void SendInformational(byte[] payloads, int firstType)
    {
        int mid = RandNonZero();
        var h = Prf(skeyidA!, Be32(mid), payloads);
        var ct = EncryptBody(Cat(Payload(firstType, h), payloads), QmIv(mid));
        SendIke(Cat(Header(8, 5, 1, mid, 28 + ct.Length), ct));
    }

    void SendDelete()
    {
        if (encKey == null || skeyidA == null) return;
        var sa = outSa;
        if (sa != null) SendInformational(Payload(0, Cat(Be32(1), B(3, 4), Be16(1), Be32(inSas.Keys.FirstOrDefault(sa.Spi)))), 12);
        SendInformational(Payload(0, Cat(Be32(1), B(1, 16), Be16(1), icky, rcky)), 12);
    }

    void Housekeeping()
    {
        long lastKa = Environment.TickCount64;
        long rekeyAt = Environment.TickCount64 + Math.Max(60_000L, lifetimeSec * 850L);
        while (!IsClosed)
        {
            Thread.Sleep(1000);
            long now = Environment.TickCount64;
            if (now - lastKa >= 20000)
            {
                lastKa = now;
                try { sock.SendTo(new byte[] { 0xFF }, new IPEndPoint(server, 4500)); } catch { }
            }
            if (now >= rekeyAt)
            {
                rekeyAt = long.MaxValue;
                try
                {
                    log.I("IPsec: rekeying the ESP SA");
                    var (i, o) = QuickMode();
                    var oldIn = inSas.Keys.ToList();
                    inSas[i.Spi] = i; outSa = o;
                    rekeyAt = Environment.TickCount64 + Math.Max(60_000L, lifetimeSec * 850L);
                    _ = Task.Delay(30000).ContinueWith(_t => { foreach (var k in oldIn) inSas.TryRemove(k, out var _s); });
                    log.I($"IPsec: new ESP SA (in 0x{i.Spi:x8}, out 0x{o.Spi:x8})");
                }
                catch (Exception e) { log.W($"IPsec: rekey failed ({e.Message}) – the server may drop the session when the old SA expires"); }
            }
        }
    }

    void Fail(string reason)
    {
        if (IsClosed) return;
        Close();
        try { OnFail?.Invoke(reason); } catch { }
    }

    sealed class Quiet : IVpnLogger { public void Log(char level, string msg) { } }

    /// <summary>Liveness probe: sends an IKE main-mode proposal to UDP 500 and returns the round-trip time in ms.</summary>
    public static int Probe(string host, int timeoutMs = 4000)
    {
        var addr = IPAddress.TryParse(host, out var ip) ? ip : HostResolver.Resolve(host, "l2tp").FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? throw new IOException("No IPv4 address");
        var t = new IpsecTransport(host, "probe", new Quiet(), timeoutMs);
        return t.ProbeOnce(addr, timeoutMs);
    }

    int ProbeOnce(IPAddress addr, int timeoutMs)
    {
        using var s = NewUdp();
        var attrs = Cat(Tv(1, 7), Tv(14, 128), Tv(2, 2), Tv(3, 1), Tv(4, 2), Tv(11, 1), Tlv(12, Be32(28800)));
        var prop = Cat(B(1, 1, 0, 1), Payload(0, Cat(B(1, 1, 0, 0), attrs)));
        var b = Payload(0, Cat(Be32(1), Be32(1), Payload(0, prop)));
        var msg = Cat(Header(1, 2, 0, 0, 28 + b.Length), b);
        s.ReceiveTimeout = timeoutMs / 2;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var buf = new byte[4096];
        for (int i = 0; i < 2; i++)
        {
            s.SendTo(msg, new IPEndPoint(addr, 500));
            try
            {
                EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                int n = s.ReceiveFrom(buf, ref ep);
                if (n >= 28 && buf.AsSpan(0, 8).SequenceEqual(icky)) return Math.Max(1, (int)sw.ElapsedMilliseconds);
            }
            catch (SocketException) { }
        }
        throw new IOException("No answer on UDP 500");
    }
}
