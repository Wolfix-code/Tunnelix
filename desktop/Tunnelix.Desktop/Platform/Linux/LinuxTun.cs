using System.Runtime.InteropServices;
using Tunnelix.Desktop.Engine;

namespace Tunnelix.Desktop.Platform.Linux;

/// <summary>Linux TUN device (/dev/net/tun, IFF_TUN | IFF_NO_PI): raw IPv4 / IPv6 packets, needs CAP_NET_ADMIN (root service).</summary>
internal sealed class LinuxTun : ITunDevice
{
    [DllImport("libc", SetLastError = true)] static extern int open([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
    [DllImport("libc", SetLastError = true)] static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] static extern int ioctl(int fd, ulong request, byte[] ifr);
    [DllImport("libc", SetLastError = true)] static extern nint read(int fd, byte[] buf, nint count);
    [DllImport("libc", SetLastError = true)] static extern unsafe nint write(int fd, byte* buf, nint count);
    [DllImport("libc", SetLastError = true)] static extern int poll([In, Out] PollFd[] fds, ulong nfds, int timeout);
    [DllImport("libc")] static extern uint if_nametoindex([MarshalAs(UnmanagedType.LPStr)] string name);

    [StructLayout(LayoutKind.Sequential)] struct PollFd { public int fd; public short events, revents; }

    const int O_RDWR = 2, O_CLOEXEC = 0x80000;
    const ulong TUNSETIFF = 0x400454CA;
    const short IFF_TUN = 0x0001, IFF_NO_PI = 0x1000;

    readonly int fd;
    volatile bool closed;
    Thread? reader;
    public uint IfIndex { get; }
    public string Name { get; }

    public LinuxTun(string name)
    {
        fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
        if (fd < 0) throw new InvalidOperationException($"Cannot open /dev/net/tun (errno {Marshal.GetLastWin32Error()}) – is the Tunnelix service running as root?");
        var ifr = new byte[40];
        var nb = System.Text.Encoding.ASCII.GetBytes(name);
        Array.Copy(nb, ifr, Math.Min(15, nb.Length));
        BitConverter.GetBytes((short)(IFF_TUN | IFF_NO_PI)).CopyTo(ifr, 16);
        if (ioctl(fd, TUNSETIFF, ifr) < 0)
        {
            int err = Marshal.GetLastWin32Error();
            close(fd);
            throw new InvalidOperationException($"TUNSETIFF failed (errno {err})");
        }
        Name = System.Text.Encoding.ASCII.GetString(ifr, 0, 16).TrimEnd('\0');
        IfIndex = if_nametoindex(Name);
        LogHub.Instance.D($"TUN device {Name} created (ifindex {IfIndex})");
    }

    public void StartReading(Action<byte[], int, int> onPacket)
    {
        reader = new Thread(() =>
        {
            var buf = new byte[65536];
            var fds = new[] { new PollFd { fd = fd, events = 1 /* POLLIN */ } };
            while (!closed)
            {
                fds[0].revents = 0;
                int r = poll(fds, 1, 250);
                if (closed) break;
                if (r <= 0) continue;
                nint n = read(fd, buf, buf.Length);
                if (n <= 0) { if (closed) break; continue; }
                try { onPacket(buf, 0, (int)n); } catch (Exception e) { LogHub.Instance.D("tun: " + e.Message); }
            }
        }) { IsBackground = true, Name = "tun-read" };
        reader.Start();
    }

    public unsafe void Write(byte[] buf, int off, int len)
    {
        if (closed || len <= 0) return;
        fixed (byte* p = &buf[off]) write(fd, p, len);
    }

    public void Dispose()
    {
        if (closed) return;
        closed = true;
        try { reader?.Join(1000); } catch { }
        close(fd);
    }
}
