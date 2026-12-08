using System.Security.Cryptography;
using System.Text;

namespace Tunnelix.Core;

/// <summary>MD4 (RFC 1320) – not available in .NET, needed by MS-CHAPv2.</summary>
public static class Md4
{
    static uint Rotl(uint x, int s) => (x << s) | (x >> (32 - s));

    public static byte[] Hash(byte[] input)
    {
        long bitLen = (long)input.Length * 8;
        int padLen = ((56 - (input.Length + 1) % 64) + 64) % 64;
        var msg = new byte[input.Length + 1 + padLen + 8];
        Buffer.BlockCopy(input, 0, msg, 0, input.Length);
        msg[input.Length] = 0x80;
        for (int i = 0; i < 8; i++) msg[msg.Length - 8 + i] = (byte)(bitLen >> (8 * i));
        uint[] h = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
        int[] r2 = { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 };
        int[] r3 = { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };
        int[] s1 = { 3, 7, 11, 19 }, s2 = { 3, 5, 9, 13 }, s3 = { 3, 9, 11, 15 };
        var x = new uint[16];
        for (int blk = 0; blk < msg.Length / 64; blk++)
        {
            for (int i = 0; i < 16; i++) x[i] = BitConverter.ToUInt32(msg, blk * 64 + i * 4);
            var s = (uint[])h.Clone();
            for (int i = 0; i < 16; i++)
            {
                int t = (4 - (i & 3)) & 3; uint b = s[(t + 1) & 3], c = s[(t + 2) & 3], d = s[(t + 3) & 3];
                s[t] = Rotl(s[t] + ((b & c) | (~b & d)) + x[i], s1[i & 3]);
            }
            for (int i = 0; i < 16; i++)
            {
                int t = (4 - (i & 3)) & 3; uint b = s[(t + 1) & 3], c = s[(t + 2) & 3], d = s[(t + 3) & 3];
                s[t] = Rotl(s[t] + ((b & c) | (b & d) | (c & d)) + x[r2[i]] + 0x5A827999, s2[i & 3]);
            }
            for (int i = 0; i < 16; i++)
            {
                int t = (4 - (i & 3)) & 3; uint b = s[(t + 1) & 3], c = s[(t + 2) & 3], d = s[(t + 3) & 3];
                s[t] = Rotl(s[t] + (b ^ c ^ d) + x[r3[i]] + 0x6ED9EBA1, s3[i & 3]);
            }
            for (int i = 0; i < 4; i++) h[i] += s[i];
        }
        var o = new byte[16];
        for (int i = 0; i < 4; i++) BitConverter.GetBytes(h[i]).CopyTo(o, i * 4);
        return o;
    }
}

/// <summary>Single-block DES encryption (MS-CHAPv2 only). Own implementation so it works on every OS.</summary>
public static class Des
{
    static readonly int[] IP = {58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7};
    static readonly int[] FP = {40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25};
    static readonly int[] E = {32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1};
    static readonly int[] P = {16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25};
    static readonly int[] PC1 = {57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4};
    static readonly int[] PC2 = {14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32};
    static readonly int[] SHIFTS = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
    static readonly int[][] S = {
        new[]{14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13},
        new[]{15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9},
        new[]{10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12},
        new[]{7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14},
        new[]{2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3},
        new[]{12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13},
        new[]{4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12},
        new[]{13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}};

    static ulong Permute(ulong input, int inBits, int[] table)
    {
        ulong o = 0;
        foreach (var p in table) o = (o << 1) | ((input >> (inBits - p)) & 1UL);
        return o;
    }

    static ulong ToU64(byte[] b, int off) { ulong v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | (ulong)b[off + i]; return v; }

    public static byte[] EncryptBlock(byte[] key8, byte[] block8)
    {
        ulong k56 = Permute(ToU64(key8, 0), 64, PC1);
        ulong c = (k56 >> 28) & 0xFFFFFFF, d = k56 & 0xFFFFFFF;
        var sub = new ulong[16];
        for (int i = 0; i < 16; i++)
        {
            for (int r = 0; r < SHIFTS[i]; r++)
            {
                c = ((c << 1) | (c >> 27)) & 0xFFFFFFF;
                d = ((d << 1) | (d >> 27)) & 0xFFFFFFF;
            }
            sub[i] = Permute((c << 28) | d, 56, PC2);
        }
        ulong ip = Permute(ToU64(block8, 0), 64, IP);
        ulong l = ip >> 32, rr = ip & 0xFFFFFFFF;
        for (int i = 0; i < 16; i++)
        {
            ulong x = Permute(rr, 32, E) ^ sub[i];
            ulong so = 0;
            for (int j = 0; j < 8; j++)
            {
                int b = (int)((x >> (42 - 6 * j)) & 0x3F);
                int row = ((b & 0x20) >> 4) | (b & 1), col = (b >> 1) & 0xF;
                so = (so << 4) | (uint)S[j][row * 16 + col];
            }
            ulong nr = l ^ Permute(so, 32, P);
            l = rr; rr = nr;
        }
        ulong outv = Permute((rr << 32) | l, 64, FP);
        var o = new byte[8];
        for (int i = 0; i < 8; i++) o[i] = (byte)(outv >> (56 - 8 * i));
        return o;
    }

    public static byte[] ExpandKey(byte[] k7, int off)
    {
        var k = new byte[8];
        int U(int i) => k7[off + i];
        k[0] = (byte)(U(0) & 0xFE);
        for (int i = 1; i <= 6; i++) k[i] = (byte)(((U(i - 1) << (8 - i)) | (U(i) >> i)) & 0xFE);
        k[7] = (byte)((U(6) << 1) & 0xFE);
        return k;
    }
}

/// <summary>MS-CHAPv2 (RFC 2759), MPPE keys (RFC 3079) and the SSTP HLAK.</summary>
public static class MsChapV2
{
    static byte[] Sha1(params byte[][] parts)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        foreach (var p in parts) h.AppendData(p);
        return h.GetHashAndReset();
    }

    public static byte[] NtPasswordHash(string pw) => Md4.Hash(Encoding.Unicode.GetBytes(pw));
    public static byte[] ChallengeHash(byte[] peer, byte[] auth, string user) => Sha1(peer, auth, Encoding.UTF8.GetBytes(user))[..8];

    public static byte[] ChallengeResponse(byte[] chal8, byte[] pwHash)
    {
        var z = new byte[21]; Buffer.BlockCopy(pwHash, 0, z, 0, 16);
        var o = new byte[24];
        for (int i = 0; i < 3; i++) Des.EncryptBlock(Des.ExpandKey(z, i * 7), chal8).CopyTo(o, i * 8);
        return o;
    }

    public static byte[] NtResponse(byte[] authChal, byte[] peerChal, string user, string pw) =>
        ChallengeResponse(ChallengeHash(peerChal, authChal, user), NtPasswordHash(pw));

    public static string AuthenticatorResponse(string pw, byte[] nt, byte[] peer, byte[] auth, string user)
    {
        var hh = Md4.Hash(NtPasswordHash(pw));
        var d1 = Sha1(hh, nt, Encoding.ASCII.GetBytes("Magic server to client signing constant"));
        var d2 = Sha1(d1, ChallengeHash(peer, auth, user), Encoding.ASCII.GetBytes("Pad to make it do more than one iteration"));
        return "S=" + Convert.ToHexString(d2);
    }

    public static byte[] MasterKey(string pw, byte[] nt) =>
        Sha1(Md4.Hash(NtPasswordHash(pw)), nt, Encoding.ASCII.GetBytes("This is the MPPE Master Key"))[..16];

    static readonly byte[] Pad1 = new byte[40];
    static readonly byte[] Pad2 = Enumerable.Repeat((byte)0xF2, 40).ToArray();
    static readonly byte[] Magic2 = Encoding.ASCII.GetBytes("On the client side, this is the send key; on the server side, it is the receive key.");
    static readonly byte[] Magic3 = Encoding.ASCII.GetBytes("On the client side, this is the receive key; on the server side, it is the send key.");

    public static byte[] ClientSendKey(byte[] mk) => Sha1(mk, Pad1, Magic2, Pad2)[..16];
    public static byte[] ClientRecvKey(byte[] mk) => Sha1(mk, Pad1, Magic3, Pad2)[..16];

    public static byte[] Hlak(string pw, byte[] nt)
    {
        var mk = MasterKey(pw, nt);
        return ClientSendKey(mk).Concat(ClientRecvKey(mk)).ToArray();
    }
}
