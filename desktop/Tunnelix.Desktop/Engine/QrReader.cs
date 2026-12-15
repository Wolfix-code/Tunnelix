using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using ZXing;
using ZXing.Common;

namespace Tunnelix.Desktop.Engine;

/// <summary>v2.2: reads QR codes (share links) from an image file, a clipboard image or – on Windows – the screen.</summary>
internal static class QrReader
{
    /// <summary>All QR codes found in a 32-bit image (several codes in one picture are supported).</summary>
    public static List<string> Decode(byte[] pixels, int w, int h, bool rgba)
    {
        var src = new RGBLuminanceSource(pixels, w, h, rgba ? RGBLuminanceSource.BitmapFormat.RGBA32 : RGBLuminanceSource.BitmapFormat.BGRA32);
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { TryHarder = true, TryInverted = true, PossibleFormats = new[] { BarcodeFormat.QR_CODE } },
        };
        var found = new List<string>();
        try
        {
            foreach (var r in reader.DecodeMultiple(src) ?? Array.Empty<Result>())
                if (!string.IsNullOrWhiteSpace(r?.Text) && !found.Contains(r.Text)) found.Add(r.Text);
        }
        catch { }
        if (found.Count == 0 && reader.Decode(src) is { Text: { Length: > 0 } t }) found.Add(t);
        return found;
    }

    /// <summary>Decodes an Avalonia bitmap; very large pictures are scaled down first (phone photos).</summary>
    public static List<string> Decode(Bitmap bmp)
    {
        var size = bmp.PixelSize;
        Bitmap? scaled = null;
        const int Max = 2400;
        if (size.Width > Max || size.Height > Max)
        {
            double f = (double)Max / Math.Max(size.Width, size.Height);
            scaled = bmp.CreateScaledBitmap(new PixelSize(Math.Max(1, (int)(size.Width * f)), Math.Max(1, (int)(size.Height * f))), BitmapInterpolationMode.HighQuality);
            bmp = scaled;
            size = bmp.PixelSize;
        }
        try
        {
            // copy into a known format (Bgra8888, premultiplied doesn't matter for black/white codes)
            using var wb = new WriteableBitmap(size, new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Unpremul);
            using (var fb = wb.Lock())
            {
                bmp.CopyPixels(fb);
                var buf = new byte[fb.RowBytes * size.Height];
                Marshal.Copy(fb.Address, buf, 0, buf.Length);
                if (fb.RowBytes != size.Width * 4)
                {
                    var tight = new byte[size.Width * 4 * size.Height];
                    for (int y = 0; y < size.Height; y++) Buffer.BlockCopy(buf, y * fb.RowBytes, tight, y * size.Width * 4, size.Width * 4);
                    buf = tight;
                }
                return Decode(FlattenAlpha(buf), size.Width, size.Height, rgba: false);
            }
        }
        finally { scaled?.Dispose(); }
    }

    public static List<string> DecodeFile(string path)
    {
        using var bmp = new Bitmap(path);
        return Decode(bmp);
    }

    /// <summary>Transparent pixels (PNG screenshots of QR codes) become white, otherwise they read as black.</summary>
    static byte[] FlattenAlpha(byte[] p)
    {
        for (int i = 0; i + 3 < p.Length; i += 4)
        {
            int a = p[i + 3];
            if (a == 255) continue;
            for (int k = 0; k < 3; k++) p[i + k] = (byte)((p[i + k] * a + 255 * (255 - a)) / 255);
            p[i + 3] = 255;
        }
        return p;
    }

    // ------------------------------------------------------------------ Windows: whole virtual screen (all monitors)

    public static bool CanScanScreen => OperatingSystem.IsWindows();

    public static List<string> ScanScreen()
    {
        if (!OperatingSystem.IsWindows()) return new();
        int x = GetSystemMetrics(76), y = GetSystemMetrics(77), w = GetSystemMetrics(78), h = GetSystemMetrics(79);
        if (w <= 0 || h <= 0) return new();
        IntPtr screen = GetDC(IntPtr.Zero), mem = IntPtr.Zero, bmp = IntPtr.Zero, old = IntPtr.Zero;
        try
        {
            mem = CreateCompatibleDC(screen);
            bmp = CreateCompatibleBitmap(screen, w, h);
            old = SelectObject(mem, bmp);
            if (!BitBlt(mem, 0, 0, w, h, screen, x, y, 0x00CC0020 | 0x40000000)) return new();   // SRCCOPY | CAPTUREBLT
            SelectObject(mem, old); old = IntPtr.Zero;
            var bi = new BITMAPINFOHEADER { biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(), biWidth = w, biHeight = -h, biPlanes = 1, biBitCount = 32 };
            var px = new byte[w * h * 4];
            if (GetDIBits(mem, bmp, 0, (uint)h, px, ref bi, 0) == 0) return new();
            for (int i = 3; i < px.Length; i += 4) px[i] = 255;
            return Decode(px, w, h, rgba: false);
        }
        finally
        {
            if (old != IntPtr.Zero) SelectObject(mem, old);
            if (bmp != IntPtr.Zero) DeleteObject(bmp);
            if (mem != IntPtr.Zero) DeleteDC(mem);
            ReleaseDC(IntPtr.Zero, screen);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct BITMAPINFOHEADER
    {
        public uint biSize; public int biWidth, biHeight; public ushort biPlanes, biBitCount;
        public uint biCompression, biSizeImage; public int biXPelsPerMeter, biYPelsPerMeter; public uint biClrUsed, biClrImportant;
    }
    [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr hwnd);
    [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr hwnd, IntPtr dc);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleBitmap(IntPtr dc, int w, int h);
    [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr obj);
    [DllImport("gdi32.dll")] static extern bool BitBlt(IntPtr dst, int x, int y, int w, int h, IntPtr src, int sx, int sy, uint rop);
    [DllImport("gdi32.dll")] static extern int GetDIBits(IntPtr dc, IntPtr bmp, uint start, uint lines, byte[] bits, ref BITMAPINFOHEADER bi, uint usage);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr obj);
    [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
}
