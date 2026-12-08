using System.Reflection;
using System.Runtime.InteropServices;

namespace Tunnelix.Desktop.Engine;

/// <summary>P/Invoke surface of wintun.dll (https://www.wintun.net) plus a few Win32 helpers.</summary>
internal static class WintunNative
{
    const string Dll = "wintun.dll";

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    public delegate void LoggerCallback(int level, ulong timestamp, [MarshalAs(UnmanagedType.LPWStr)] string message);

    [DllImport(Dll, CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid guid);
    [DllImport(Dll, CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr WintunOpenAdapter(string name);
    [DllImport(Dll, SetLastError = true)] public static extern void WintunCloseAdapter(IntPtr adapter);
    [DllImport(Dll)] public static extern void WintunGetAdapterLUID(IntPtr adapter, out ulong luid);
    [DllImport(Dll, SetLastError = true)] public static extern uint WintunGetRunningDriverVersion();
    [DllImport(Dll, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool WintunDeleteDriver();
    [DllImport(Dll)] public static extern void WintunSetLogger(LoggerCallback? cb);
    [DllImport(Dll, SetLastError = true)] public static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);
    [DllImport(Dll)] public static extern void WintunEndSession(IntPtr session);
    [DllImport(Dll)] public static extern IntPtr WintunGetReadWaitEvent(IntPtr session);
    [DllImport(Dll, SetLastError = true)] public static extern IntPtr WintunReceivePacket(IntPtr session, out uint size);
    [DllImport(Dll)] public static extern void WintunReleaseReceivePacket(IntPtr session, IntPtr packet);
    [DllImport(Dll, SetLastError = true)] public static extern IntPtr WintunAllocateSendPacket(IntPtr session, uint size);
    [DllImport(Dll)] public static extern void WintunSendPacket(IntPtr session, IntPtr packet);

    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("iphlpapi.dll")] public static extern int ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

    static bool resolverSet;
    static LoggerCallback? loggerKeepAlive;

    /// <summary>Extracts the embedded wintun.dll matching the process architecture and wires DllImport to it.</summary>
    public static void EnsureLoaded()
    {
        if (resolverSet) return;
        var arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "arm64", Architecture.X86 => "x86", _ => "amd64",
        };
        string path = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
        if (!File.Exists(path))
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Tunnelix", "bin", arch);
            Directory.CreateDirectory(dir);
            path = Path.Combine(dir, "wintun.dll");
            using var res = Assembly.GetExecutingAssembly().GetManifestResourceStream($"wintun-{arch}.dll")
                ?? throw new FileNotFoundException("Embedded wintun.dll not found");
            if (!File.Exists(path) || new FileInfo(path).Length != res.Length)
            {
                using var fs = File.Create(path);
                res.CopyTo(fs);
            }
        }
        var handle = NativeLibrary.Load(path);
        NativeLibrary.SetDllImportResolver(typeof(WintunNative).Assembly, (name, _, _) =>
            name.Equals(Dll, StringComparison.OrdinalIgnoreCase) || name.Equals("wintun", StringComparison.OrdinalIgnoreCase) ? handle : IntPtr.Zero);
        resolverSet = true;
        loggerKeepAlive = (level, _, msg) => LogHub.Instance.Log(level == 2 ? 'E' : level == 1 ? 'W' : 'D', "Wintun: " + msg);
        WintunSetLogger(loggerKeepAlive);
        LogHub.Instance.D($"Loaded wintun.dll ({arch}) from {path}");
    }
}

/// <summary>A Wintun virtual adapter with one packet session.</summary>
internal sealed class WintunTunnel : ITunDevice
{
    static Guid AdapterGuid = new("a3c4e9f1-6b2d-4c8e-9f3a-5d7e1b2c4a60");
    const int ERROR_NO_MORE_ITEMS = 259;

    IntPtr adapter, session, readEvent;
    readonly object sendLock = new();
    volatile bool closed;
    Thread? reader;
    public uint IfIndex { get; }
    public string Name { get; }

    /// <summary>
    /// v1.5: robust adapter creation. Up to 1.4 a fixed GUID was always requested; an orphaned adapter left behind by a
    /// crash/kill (or a damaged driver-store copy) then made Windows fail the device install with problem code 0x1F
    /// (CM_PROB_FAILED_ADD, "The system cannot find the file specified"). Now: reuse an existing adapter of that name,
    /// otherwise create it, and on failure retry with a fresh GUID, after reinstalling the driver, and with another name.
    /// </summary>
    static IntPtr OpenOrCreate(string name, out string usedName)
    {
        usedName = name;
        var log = LogHub.Instance;
        // 1) an adapter of this name still exists (previous session not cleaned up) – just use it
        var a = WintunNative.WintunOpenAdapter(name);
        if (a != IntPtr.Zero) { log.D($"Wintun: reusing existing adapter '{name}'"); return a; }
        int lastErr = 0;
        for (int attempt = 1; attempt <= 4; attempt++)
        {
            string n = attempt >= 4 ? name + " 2" : name;
            Guid g = attempt == 1 ? AdapterGuid : Guid.NewGuid();
            if (attempt >= 4) { a = WintunNative.WintunOpenAdapter(n); if (a != IntPtr.Zero) { usedName = n; return a; } }
            a = WintunNative.WintunCreateAdapter(n, "Tunnelix", ref g);
            if (a != IntPtr.Zero)
            {
                if (attempt > 1) log.I($"Wintun: adapter created on attempt {attempt}" + (n != name ? $" as '{n}'" : "") + " – the earlier failure was recovered");
                usedName = n;
                return a;
            }
            lastErr = Marshal.GetLastWin32Error();
            log.W($"Wintun: creating adapter '{n}' failed (attempt {attempt}/4, Win32 error {lastErr})");
            if (lastErr == 5) break; // access denied – not elevated, retrying won't help
            if (attempt == 2)
            {
                // a damaged/mismatched driver install: remove the driver package (only possible when no adapter uses it);
                // the next WintunCreateAdapter installs it again from our wintun.dll
                bool del = false;
                try { del = WintunNative.WintunDeleteDriver(); } catch { }
                log.D(del ? "Wintun: driver package removed – reinstalling" : "Wintun: driver package is in use or could not be removed");
            }
            Thread.Sleep(attempt * 1000);
        }
        string hint = lastErr switch
        {
            5 => "Run Tunnelix as Administrator.",
            2 or 0x102 => "Windows could not install the Wintun network adapter. Close other VPN apps that use Wintun (WireGuard, sing-box, v2rayN…), " +
                          "remove leftover 'Tunnelix' adapters in Device Manager → Network adapters (View → Show hidden devices), then try again or reboot.",
            _ => "Run the app as Administrator; if it keeps failing, reboot Windows.",
        };
        throw new IOException($"Failed to create Wintun adapter (Win32 error {lastErr}). {hint}");
    }

    public WintunTunnel(string name)
    {
        WintunNative.EnsureLoaded();
        adapter = OpenOrCreate(name, out var used);
        Name = used;
        WintunNative.WintunGetAdapterLUID(adapter, out var luid);
        if (WintunNative.ConvertInterfaceLuidToIndex(ref luid, out var idx) != 0) throw new IOException("Cannot resolve adapter interface index");
        IfIndex = idx;
        session = WintunNative.WintunStartSession(adapter, 0x400000);
        if (session == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            WintunNative.WintunCloseAdapter(adapter); adapter = IntPtr.Zero;
            throw new IOException($"Failed to start Wintun session (Win32 error {err})");
        }
        readEvent = WintunNative.WintunGetReadWaitEvent(session);
        var ver = WintunNative.WintunGetRunningDriverVersion();
        LogHub.Instance.I($"Wintun adapter '{Name}' ready (ifIndex {IfIndex}, driver {ver >> 16}.{ver & 0xFFFF})");
    }

    /// <summary>Starts the thread that pulls packets from Windows and hands them to <paramref name="onPacket"/>.</summary>
    public void StartReading(Action<byte[], int, int> onPacket)
    {
        reader = new Thread(() =>
        {
            var buf = new byte[65536];
            while (!closed)
            {
                var p = WintunNative.WintunReceivePacket(session, out var size);
                if (p != IntPtr.Zero)
                {
                    int n = (int)Math.Min(size, (uint)buf.Length);
                    Marshal.Copy(p, buf, 0, n);
                    WintunNative.WintunReleaseReceivePacket(session, p);
                    try { onPacket(buf, 0, n); } catch { }
                    continue;
                }
                int err = Marshal.GetLastWin32Error();
                if (err == ERROR_NO_MORE_ITEMS) { WintunNative.WaitForSingleObject(readEvent, 200); continue; }
                if (!closed) LogHub.Instance.W($"Wintun receive stopped (error {err})");
                break;
            }
        }) { IsBackground = true, Name = "wintun-rx", Priority = ThreadPriority.AboveNormal };
        reader.Start();
    }

    /// <summary>Delivers an IP packet received from the VPN to Windows.</summary>
    public void Write(byte[] buf, int off, int len)
    {
        lock (sendLock)
        {
            if (closed || len <= 0) return;
            var p = WintunNative.WintunAllocateSendPacket(session, (uint)len);
            if (p == IntPtr.Zero) return; // ring full – drop, TCP will retransmit
            Marshal.Copy(buf, off, p, len);
            WintunNative.WintunSendPacket(session, p);
        }
    }

    public void Dispose()
    {
        if (closed) return;
        closed = true;
        try { reader?.Join(2000); } catch { }
        lock (sendLock)
        {
            if (session != IntPtr.Zero) { WintunNative.WintunEndSession(session); session = IntPtr.Zero; }
            if (adapter != IntPtr.Zero) { WintunNative.WintunCloseAdapter(adapter); adapter = IntPtr.Zero; }
        }
        LogHub.Instance.D("Wintun adapter removed");
    }
}
