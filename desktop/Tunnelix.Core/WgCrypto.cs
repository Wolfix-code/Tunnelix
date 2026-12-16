using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Tunnelix.Core;

// =====================================================================================================
// v2.3: the primitives WireGuard needs (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s), in managed code so every
// OS behaves the same: X25519, BLAKE2s (+ keyed MAC and HMAC), ChaCha20-Poly1305 and XChaCha20-Poly1305.
// ChaCha20-Poly1305 uses the system implementation where .NET offers it (faster) and the managed one elsewhere.
// =====================================================================================================

/// <summary>Curve25519 Diffie-Hellman (RFC 7748). Field arithmetic after TweetNaCl (public domain): 16 limbs of 16 bits.</summary>
public static class X25519
{
    static readonly long[] K121665 = { 0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    static readonly byte[] Base = MakeBase();
    static byte[] MakeBase() { var b = new byte[32]; b[0] = 9; return b; }

    /// <summary>New random private key (already clamped, like `wg genkey`).</summary>
    public static byte[] NewPrivateKey()
    {
        var k = RandomNumberGenerator.GetBytes(32);
        k[0] &= 248; k[31] &= 127; k[31] |= 64;
        return k;
    }

    public static byte[] PublicKey(byte[] priv) => ScalarMult(priv, Base);

    /// <summary>Shared secret; throws when the result is all zero (a low-order point – invalid peer key).</summary>
    public static byte[] Dh(byte[] priv, byte[] pub)
    {
        var s = ScalarMult(priv, pub);
        int acc = 0; foreach (var b in s) acc |= b;
        if (acc == 0) throw new CryptographicException("invalid public key");
        return s;
    }

    public static byte[] ScalarMult(byte[] n, byte[] p)
    {
        var z = new byte[32];
        Array.Copy(n, z, 32);
        z[31] = (byte)((n[31] & 127) | 64); z[0] &= 248;
        var x = new long[16]; Unpack(x, p);
        long[] a = new long[16], b = new long[16], c = new long[16], d = new long[16], e = new long[16], f = new long[16];
        Array.Copy(x, b, 16);
        a[0] = d[0] = 1;
        for (int i = 254; i >= 0; --i)
        {
            long r = (z[i >> 3] >> (i & 7)) & 1;
            Sel(a, b, r); Sel(c, d, r);
            Add(e, a, c); Sub(a, a, c); Add(c, b, d); Sub(b, b, d);
            Mul(d, e, e); Mul(f, a, a); Mul(a, c, a); Mul(c, b, e);
            Add(e, a, c); Sub(a, a, c); Mul(b, a, a); Sub(c, d, f);
            Mul(a, c, K121665); Add(a, a, d); Mul(c, c, a); Mul(a, d, f);
            Mul(d, b, x); Mul(b, e, e);
            Sel(a, b, r); Sel(c, d, r);
        }
        Inv(c, c); Mul(a, a, c);
        var o = new byte[32]; Pack(o, a);
        return o;
    }

    static void Car(long[] o)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            long c = o[i] >> 16;
            if (i < 15) o[i + 1] += c - 1; else o[0] += 38 * (c - 1);
            o[i] -= c << 16;
        }
    }
    static void Sel(long[] p, long[] q, long b)
    {
        long c = ~(b - 1);
        for (int i = 0; i < 16; i++) { long t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
    }
    static void Pack(byte[] o, long[] n)
    {
        var m = new long[16]; var t = (long[])n.Clone();
        Car(t); Car(t); Car(t);
        for (int j = 0; j < 2; j++)
        {
            m[0] = t[0] - 0xffed;
            for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            long b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            Sel(t, m, 1 - b);
        }
        for (int i = 0; i < 16; i++) { o[2 * i] = (byte)t[i]; o[2 * i + 1] = (byte)(t[i] >> 8); }
    }
    static void Unpack(long[] o, byte[] n)
    {
        for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((long)n[2 * i + 1] << 8);
        o[15] &= 0x7fff;
    }
    static void Add(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
    static void Sub(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
    static void Mul(long[] o, long[] a, long[] b)
    {
        Span<long> t = stackalloc long[31];
        for (int i = 0; i < 16; i++) { long ai = a[i]; for (int j = 0; j < 16; j++) t[i + j] += ai * b[j]; }
        for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
        for (int i = 0; i < 16; i++) o[i] = t[i];
        Car(o); Car(o);
    }
    static void Inv(long[] o, long[] i)
    {
        var c = (long[])i.Clone();
        for (int a = 253; a >= 0; a--) { Mul(c, c, c); if (a != 2 && a != 4) Mul(c, c, i); }
        Array.Copy(c, o, 16);
    }
}

/// <summary>BLAKE2s (RFC 7693) with 1–32 byte output and an optional key (≤ 32 bytes).</summary>
public sealed class Blake2s
{
    static readonly uint[] IV = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };
    static readonly byte[,] Sigma =
    {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    };

    readonly uint[] h = new uint[8];
    readonly byte[] buf = new byte[64];
    readonly uint[] m = new uint[16];
    readonly uint[] v = new uint[16];
    int bufLen; ulong t; readonly int outLen;

    public Blake2s(int outLen = 32, ReadOnlySpan<byte> key = default)
    {
        if (outLen < 1 || outLen > 32 || key.Length > 32) throw new ArgumentException("BLAKE2s parameters");
        this.outLen = outLen;
        Array.Copy(IV, h, 8);
        h[0] ^= 0x01010000u ^ ((uint)key.Length << 8) ^ (uint)outLen;
        if (key.Length > 0) { key.CopyTo(buf); bufLen = 64; }
    }

    public Blake2s Update(ReadOnlySpan<byte> data)
    {
        while (data.Length > 0)
        {
            if (bufLen == 64) { t += 64; Compress(false); bufLen = 0; }
            int n = Math.Min(64 - bufLen, data.Length);
            data[..n].CopyTo(buf.AsSpan(bufLen));
            bufLen += n; data = data[n..];
        }
        return this;
    }

    public byte[] Final()
    {
        t += (ulong)bufLen;
        Array.Clear(buf, bufLen, 64 - bufLen);
        Compress(true);
        var o = new byte[32];
        for (int i = 0; i < 8; i++) BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(i * 4), h[i]);
        return outLen == 32 ? o : o[..outLen];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    static uint R(uint x, int n) => (x >> n) | (x << (32 - n));

    void Compress(bool last)
    {
        for (int i = 0; i < 16; i++) m[i] = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(i * 4));
        for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
        v[12] ^= (uint)t; v[13] ^= (uint)(t >> 32);
        if (last) v[14] = ~v[14];
        for (int r = 0; r < 10; r++)
        {
            G(0, 4, 8, 12, m[Sigma[r, 0]], m[Sigma[r, 1]]); G(1, 5, 9, 13, m[Sigma[r, 2]], m[Sigma[r, 3]]);
            G(2, 6, 10, 14, m[Sigma[r, 4]], m[Sigma[r, 5]]); G(3, 7, 11, 15, m[Sigma[r, 6]], m[Sigma[r, 7]]);
            G(0, 5, 10, 15, m[Sigma[r, 8]], m[Sigma[r, 9]]); G(1, 6, 11, 12, m[Sigma[r, 10]], m[Sigma[r, 11]]);
            G(2, 7, 8, 13, m[Sigma[r, 12]], m[Sigma[r, 13]]); G(3, 4, 9, 14, m[Sigma[r, 14]], m[Sigma[r, 15]]);
        }
        for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }

    void G(int a, int b, int c, int d, uint x, uint y)
    {
        v[a] = v[a] + v[b] + x; v[d] = R(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d]; v[b] = R(v[b] ^ v[c], 12);
        v[a] = v[a] + v[b] + y; v[d] = R(v[d] ^ v[a], 8);
        v[c] = v[c] + v[d]; v[b] = R(v[b] ^ v[c], 7);
    }

    public static byte[] Hash(params byte[][] parts) { var b = new Blake2s(); foreach (var p in parts) b.Update(p); return b.Final(); }
    /// <summary>Keyed BLAKE2s-128 (WireGuard's MAC).</summary>
    public static byte[] Mac(byte[] key, ReadOnlySpan<byte> data) => new Blake2s(16, key).Update(data).Final();

    public static byte[] Hmac(byte[] key, params byte[][] parts)
    {
        var k = new byte[64];
        (key.Length > 64 ? Hash(key) : key).CopyTo(k, 0);
        var ipad = new byte[64]; var opad = new byte[64];
        for (int i = 0; i < 64; i++) { ipad[i] = (byte)(k[i] ^ 0x36); opad[i] = (byte)(k[i] ^ 0x5c); }
        var inner = new Blake2s().Update(ipad);
        foreach (var p in parts) inner.Update(p);
        return new Blake2s().Update(opad).Update(inner.Final()).Final();
    }
}

/// <summary>ChaCha20-Poly1305 (RFC 8439) with WireGuard's nonce (4 zero bytes + 64-bit little-endian counter).</summary>
public sealed class WgAead : IDisposable
{
    public const int TagSize = 16;
    readonly ChaCha20Poly1305? sys;
    readonly uint[] key = new uint[8];

    static readonly bool SystemOk = Probe();
    static bool Probe()
    {
        try { if (!ChaCha20Poly1305.IsSupported) return false; using var c = new ChaCha20Poly1305(new byte[32]); var t = new byte[16]; c.Encrypt(new byte[12], ReadOnlySpan<byte>.Empty, Span<byte>.Empty, t); return true; }
        catch { return false; }
    }
    public static string Implementation => SystemOk ? "system" : "managed";

    public WgAead(ReadOnlySpan<byte> k)
    {
        if (k.Length != 32) throw new ArgumentException("key must be 32 bytes");
        if (SystemOk) sys = new ChaCha20Poly1305(k);
        for (int i = 0; i < 8; i++) key[i] = BinaryPrimitives.ReadUInt32LittleEndian(k[(i * 4)..]);
    }

    static void Nonce(Span<byte> n, ulong counter) { n[..4].Clear(); BinaryPrimitives.WriteUInt64LittleEndian(n[4..], counter); }

    /// <summary>dst must be plain.Length + 16 bytes.</summary>
    public void Seal(ulong counter, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        Span<byte> n = stackalloc byte[12]; Nonce(n, counter);
        if (sys != null) { sys.Encrypt(n, plain, dst[..plain.Length], dst.Slice(plain.Length, 16), ad); return; }
        ChaChaMan.Seal(key, n, plain, ad, dst);
    }

    /// <summary>dst must be cipher.Length − 16 bytes. False when the tag does not match.</summary>
    public bool Open(ulong counter, ReadOnlySpan<byte> cipher, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (cipher.Length < 16) return false;
        Span<byte> n = stackalloc byte[12]; Nonce(n, counter);
        if (sys != null)
        {
            try { sys.Decrypt(n, cipher[..^16], cipher[^16..], dst[..(cipher.Length - 16)], ad); return true; }
            catch (CryptographicException) { return false; }
        }
        return ChaChaMan.Open(key, n, cipher, ad, dst);
    }

    public byte[] Seal(ulong counter, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> ad) { var o = new byte[plain.Length + 16]; Seal(counter, plain, ad, o); return o; }
    public byte[]? Open(ulong counter, ReadOnlySpan<byte> cipher, ReadOnlySpan<byte> ad)
    {
        if (cipher.Length < 16) return null;
        var o = new byte[cipher.Length - 16]; return Open(counter, cipher, ad, o) ? o : null;
    }

    /// <summary>XChaCha20-Poly1305 (24-byte nonce) – only for WireGuard cookie replies.</summary>
    public static byte[]? XOpen(byte[] k, ReadOnlySpan<byte> nonce24, ReadOnlySpan<byte> cipher, ReadOnlySpan<byte> ad)
    {
        var sub = ChaChaMan.HChaCha20(k, nonce24[..16]);
        var kw = new uint[8];
        for (int i = 0; i < 8; i++) kw[i] = BinaryPrimitives.ReadUInt32LittleEndian(sub.AsSpan(i * 4));
        Span<byte> n = stackalloc byte[12]; n[..4].Clear(); nonce24[16..].CopyTo(n[4..]);
        if (cipher.Length < 16) return null;
        var o = new byte[cipher.Length - 16];
        return ChaChaMan.Open(kw, n, cipher, ad, o) ? o : null;
    }

    public void Dispose() => sys?.Dispose();
}

/// <summary>Managed ChaCha20 + Poly1305 (poly1305-donna, 26-bit limbs).</summary>
static class ChaChaMan
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    static uint L(uint x, int n) => (x << n) | (x >> (32 - n));

    static void Block(uint[] key, uint counter, ReadOnlySpan<byte> nonce, Span<uint> o)
    {
        uint x0 = 0x61707865, x1 = 0x3320646e, x2 = 0x79622d32, x3 = 0x6b206574;
        uint x4 = key[0], x5 = key[1], x6 = key[2], x7 = key[3], x8 = key[4], x9 = key[5], x10 = key[6], x11 = key[7];
        uint x12 = counter, x13 = BinaryPrimitives.ReadUInt32LittleEndian(nonce), x14 = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]), x15 = BinaryPrimitives.ReadUInt32LittleEndian(nonce[8..]);
        uint j4 = x4, j5 = x5, j6 = x6, j7 = x7, j8 = x8, j9 = x9, j10 = x10, j11 = x11, j12 = x12, j13 = x13, j14 = x14, j15 = x15;
        for (int i = 0; i < 10; i++)
        {
            x0 += x4; x12 = L(x12 ^ x0, 16); x8 += x12; x4 = L(x4 ^ x8, 12); x0 += x4; x12 = L(x12 ^ x0, 8); x8 += x12; x4 = L(x4 ^ x8, 7);
            x1 += x5; x13 = L(x13 ^ x1, 16); x9 += x13; x5 = L(x5 ^ x9, 12); x1 += x5; x13 = L(x13 ^ x1, 8); x9 += x13; x5 = L(x5 ^ x9, 7);
            x2 += x6; x14 = L(x14 ^ x2, 16); x10 += x14; x6 = L(x6 ^ x10, 12); x2 += x6; x14 = L(x14 ^ x2, 8); x10 += x14; x6 = L(x6 ^ x10, 7);
            x3 += x7; x15 = L(x15 ^ x3, 16); x11 += x15; x7 = L(x7 ^ x11, 12); x3 += x7; x15 = L(x15 ^ x3, 8); x11 += x15; x7 = L(x7 ^ x11, 7);
            x0 += x5; x15 = L(x15 ^ x0, 16); x10 += x15; x5 = L(x5 ^ x10, 12); x0 += x5; x15 = L(x15 ^ x0, 8); x10 += x15; x5 = L(x5 ^ x10, 7);
            x1 += x6; x12 = L(x12 ^ x1, 16); x11 += x12; x6 = L(x6 ^ x11, 12); x1 += x6; x12 = L(x12 ^ x1, 8); x11 += x12; x6 = L(x6 ^ x11, 7);
            x2 += x7; x13 = L(x13 ^ x2, 16); x8 += x13; x7 = L(x7 ^ x8, 12); x2 += x7; x13 = L(x13 ^ x2, 8); x8 += x13; x7 = L(x7 ^ x8, 7);
            x3 += x4; x14 = L(x14 ^ x3, 16); x9 += x14; x4 = L(x4 ^ x9, 12); x3 += x4; x14 = L(x14 ^ x3, 8); x9 += x14; x4 = L(x4 ^ x9, 7);
        }
        o[0] = x0 + 0x61707865; o[1] = x1 + 0x3320646e; o[2] = x2 + 0x79622d32; o[3] = x3 + 0x6b206574;
        o[4] = x4 + j4; o[5] = x5 + j5; o[6] = x6 + j6; o[7] = x7 + j7; o[8] = x8 + j8; o[9] = x9 + j9; o[10] = x10 + j10; o[11] = x11 + j11;
        o[12] = x12 + j12; o[13] = x13 + j13; o[14] = x14 + j14; o[15] = x15 + j15;
    }

    static void Xor(uint[] key, ReadOnlySpan<byte> nonce, uint counter, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        Span<uint> ks = stackalloc uint[16];
        Span<byte> kb = stackalloc byte[64];
        int off = 0;
        while (off < src.Length)
        {
            Block(key, counter++, nonce, ks);
            for (int i = 0; i < 16; i++) BinaryPrimitives.WriteUInt32LittleEndian(kb[(i * 4)..], ks[i]);
            int n = Math.Min(64, src.Length - off);
            for (int i = 0; i < n; i++) dst[off + i] = (byte)(src[off + i] ^ kb[i]);
            off += n;
        }
    }

    static void PolyKey(uint[] key, ReadOnlySpan<byte> nonce, Span<byte> pk)
    {
        Span<uint> ks = stackalloc uint[16];
        Block(key, 0, nonce, ks);
        for (int i = 0; i < 8; i++) BinaryPrimitives.WriteUInt32LittleEndian(pk[(i * 4)..], ks[i]);
    }

    public static void Seal(uint[] key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        Span<byte> pk = stackalloc byte[32]; PolyKey(key, nonce, pk);
        Xor(key, nonce, 1, plain, dst[..plain.Length]);
        Tag(pk, ad, dst[..plain.Length], dst.Slice(plain.Length, 16));
    }

    public static bool Open(uint[] key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> cipher, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        int n = cipher.Length - 16;
        Span<byte> pk = stackalloc byte[32]; PolyKey(key, nonce, pk);
        Span<byte> tag = stackalloc byte[16];
        Tag(pk, ad, cipher[..n], tag);
        if (!CryptographicOperations.FixedTimeEquals(tag, cipher[n..])) return false;
        Xor(key, nonce, 1, cipher[..n], dst[..n]);
        return true;
    }

    public static byte[] HChaCha20(byte[] k, ReadOnlySpan<byte> n16)
    {
        var x = new uint[16];
        x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) x[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(k.AsSpan(i * 4));
        for (int i = 0; i < 4; i++) x[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(n16[(i * 4)..]);
        for (int r = 0; r < 10; r++)
        {
            Q(x, 0, 4, 8, 12); Q(x, 1, 5, 9, 13); Q(x, 2, 6, 10, 14); Q(x, 3, 7, 11, 15);
            Q(x, 0, 5, 10, 15); Q(x, 1, 6, 11, 12); Q(x, 2, 7, 8, 13); Q(x, 3, 4, 9, 14);
        }
        var o = new byte[32];
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(i * 4), x[i]);
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(16 + i * 4), x[12 + i]);
        return o;
    }
    static void Q(uint[] x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = L(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = L(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = L(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = L(x[b] ^ x[c], 7);
    }

    // ---- Poly1305 over (ad | pad16 | ct | pad16 | len(ad) | len(ct))
    static void Tag(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ad, ReadOnlySpan<byte> ct, Span<byte> tag)
    {
        var p = new Poly(key);
        p.Pad16(ad); p.Pad16(ct);
        Span<byte> lens = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(lens, (ulong)ad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(lens[8..], (ulong)ct.Length);
        p.Blocks(lens, true);
        p.Finish(tag);
    }

    struct Poly
    {
        uint r0, r1, r2, r3, r4, s1, s2, s3, s4, h0, h1, h2, h3, h4, p0, p1, p2, p3;
        public Poly(ReadOnlySpan<byte> k)
        {
            r0 = BinaryPrimitives.ReadUInt32LittleEndian(k) & 0x3ffffff;
            r1 = (BinaryPrimitives.ReadUInt32LittleEndian(k[3..]) >> 2) & 0x3ffff03;
            r2 = (BinaryPrimitives.ReadUInt32LittleEndian(k[6..]) >> 4) & 0x3ffc0ff;
            r3 = (BinaryPrimitives.ReadUInt32LittleEndian(k[9..]) >> 6) & 0x3f03fff;
            r4 = (BinaryPrimitives.ReadUInt32LittleEndian(k[12..]) >> 8) & 0x00fffff;
            s1 = r1 * 5; s2 = r2 * 5; s3 = r3 * 5; s4 = r4 * 5;
            h0 = h1 = h2 = h3 = h4 = 0;
            p0 = BinaryPrimitives.ReadUInt32LittleEndian(k[16..]); p1 = BinaryPrimitives.ReadUInt32LittleEndian(k[20..]);
            p2 = BinaryPrimitives.ReadUInt32LittleEndian(k[24..]); p3 = BinaryPrimitives.ReadUInt32LittleEndian(k[28..]);
        }

        public void Pad16(ReadOnlySpan<byte> d)
        {
            int full = d.Length & ~15;
            if (full > 0) Blocks(d[..full], true);
            if (d.Length > full)
            {
                Span<byte> b = stackalloc byte[16]; b.Clear();
                d[full..].CopyTo(b);
                Blocks(b, true);          // AEAD pads with zeros – still a full block (hibit set)
            }
        }

        public void Blocks(ReadOnlySpan<byte> m, bool full)
        {
            uint hibit = full ? (1u << 24) : 0;
            while (m.Length >= 16)
            {
                h0 += BinaryPrimitives.ReadUInt32LittleEndian(m) & 0x3ffffff;
                h1 += (BinaryPrimitives.ReadUInt32LittleEndian(m[3..]) >> 2) & 0x3ffffff;
                h2 += (BinaryPrimitives.ReadUInt32LittleEndian(m[6..]) >> 4) & 0x3ffffff;
                h3 += (BinaryPrimitives.ReadUInt32LittleEndian(m[9..]) >> 6) & 0x3ffffff;
                h4 += (BinaryPrimitives.ReadUInt32LittleEndian(m[12..]) >> 8) | hibit;
                ulong d0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
                ulong d1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
                ulong d2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
                ulong d3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
                ulong d4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;
                uint c = (uint)(d0 >> 26); h0 = (uint)d0 & 0x3ffffff;
                d1 += c; c = (uint)(d1 >> 26); h1 = (uint)d1 & 0x3ffffff;
                d2 += c; c = (uint)(d2 >> 26); h2 = (uint)d2 & 0x3ffffff;
                d3 += c; c = (uint)(d3 >> 26); h3 = (uint)d3 & 0x3ffffff;
                d4 += c; c = (uint)(d4 >> 26); h4 = (uint)d4 & 0x3ffffff;
                h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
                m = m[16..];
            }
        }

        public void Finish(Span<byte> tag)
        {
            uint c = h1 >> 26; h1 &= 0x3ffffff;
            h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
            h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
            h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += c;
            uint g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
            uint g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
            uint g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
            uint g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
            uint g4 = h4 + c - (1u << 26);
            uint mask = (g4 >> 31) - 1;
            g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
            mask = ~mask;
            h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
            h0 = h0 | (h1 << 26); h1 = (h1 >> 6) | (h2 << 20); h2 = (h2 >> 12) | (h3 << 14); h3 = (h3 >> 18) | (h4 << 8);
            ulong f = (ulong)h0 + p0; h0 = (uint)f;
            f = (ulong)h1 + p1 + (f >> 32); h1 = (uint)f;
            f = (ulong)h2 + p2 + (f >> 32); h2 = (uint)f;
            f = (ulong)h3 + p3 + (f >> 32); h3 = (uint)f;
            BinaryPrimitives.WriteUInt32LittleEndian(tag, h0); BinaryPrimitives.WriteUInt32LittleEndian(tag[4..], h1);
            BinaryPrimitives.WriteUInt32LittleEndian(tag[8..], h2); BinaryPrimitives.WriteUInt32LittleEndian(tag[12..], h3);
        }
    }
}
