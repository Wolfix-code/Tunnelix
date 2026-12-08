using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Tunnelix.Desktop.Engine;

/// <summary>A published GitHub release and the download that fits this computer (null: open the release page).</summary>
public sealed record ReleaseInfo(string Version, string Notes, string PageUrl, string? AssetUrl, string? AssetName, long AssetSize);

/// <summary>
/// Update check against the project's GitHub releases. Windows: the new exe replaces the running one and Tunnelix
/// restarts. Linux AppImage: the AppImage file is replaced. macOS: the .dmg is downloaded and opened. Linux
/// .deb / .rpm / pacman installs: the release page opens (the package manager installs it).
/// </summary>
public static class Updater
{
    public const string Repo = "Wolfix-code/Tunnelix";
    public const string RepoUrl = "https://github.com/" + Repo;
    public const string AuthorUrl = "https://github.com/Wolfix-code";
    const string Api = "https://api.github.com/repos/" + Repo + "/releases/latest";
    public static readonly TimeSpan Snooze = TimeSpan.FromHours(24);

    public static string Current => typeof(Updater).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>Path of the running AppImage (set by the AppImage runtime), else null.</summary>
    public static string? AppImage => Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } p && File.Exists(p) ? p : null;

    /// <summary>True when the update can be installed from inside the app.</summary>
    public static bool CanInstall => OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() || AppImage != null;

    static int[] Parts(string v) => v.Trim().TrimStart('v', 'V').Split('-', '+')[0].Split('.').Select(x => int.TryParse(x, out var n) ? n : 0).ToArray();

    /// <summary>True when <paramref name="a"/> is a higher version than <paramref name="b"/>.</summary>
    public static bool Newer(string a, string b)
    {
        var x = Parts(a); var y = Parts(b);
        for (int i = 0; i < Math.Max(x.Length, y.Length); i++)
        {
            int d = (i < x.Length ? x[i] : 0) - (i < y.Length ? y[i] : 0);
            if (d != 0) return d > 0;
        }
        return false;
    }

    static string Arch => RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "x64";

    /// <summary>File name ending of the download for this computer.</summary>
    static string? WantedSuffix()
    {
        if (OperatingSystem.IsWindows()) return "-windows-x64.exe";
        if (OperatingSystem.IsMacOS()) return $"-macos-{Arch}.dmg";
        if (AppImage != null) return Arch == "arm64" ? "-aarch64.AppImage" : "-x86_64.AppImage";
        return null;
    }

    public static async Task<ReleaseInfo> LatestAsync(AppSettings st, CancellationToken ct = default)
    {
        using var http = V2Store.MakeHttp(st);
        http.Timeout = TimeSpan.FromSeconds(25);
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        using var resp = await http.GetAsync(Api, ct);
        if (resp.StatusCode == HttpStatusCode.NotFound) throw new InvalidOperationException("no published release found");
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var root = doc.RootElement;
        string tag = root.GetProperty("tag_name").GetString() ?? "";
        string notes = root.TryGetProperty("body", out var b) ? b.GetString() ?? "" : "";
        string page = root.TryGetProperty("html_url", out var h) ? h.GetString() ?? RepoUrl + "/releases" : RepoUrl + "/releases";
        string? url = null, name = null; long size = 0;
        if (WantedSuffix() is { } suffix && root.TryGetProperty("assets", out var assets))
            foreach (var a in assets.EnumerateArray())
            {
                var n = a.GetProperty("name").GetString() ?? "";
                if (!n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) continue;
                url = a.GetProperty("browser_download_url").GetString(); name = n; size = a.GetProperty("size").GetInt64();
                break;
            }
        return new ReleaseInfo(tag.TrimStart('v', 'V'), notes, page, url, name, size);
    }

    /// <summary>Downloads the release file next to the running app (same drive → the swap is a rename).</summary>
    public static async Task<string> DownloadAsync(AppSettings st, ReleaseInfo r, Action<double> progress, CancellationToken ct = default)
    {
        if (r.AssetUrl == null) throw new InvalidOperationException("this release has no download for this system");
        string dir = OperatingSystem.IsMacOS() ? Path.GetTempPath()
            : Path.GetDirectoryName(AppImage ?? Environment.ProcessPath ?? Path.GetTempPath()) ?? Path.GetTempPath();
        if (!CanWrite(dir)) dir = Path.GetTempPath();
        string file = Path.Combine(dir, r.AssetName + ".download");
        using var http = V2Store.MakeHttp(st);
        http.Timeout = Timeout.InfiniteTimeSpan;
        using var resp = await http.GetAsync(r.AssetUrl, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        long total = resp.Content.Headers.ContentLength ?? r.AssetSize;
        await using (var src = await resp.Content.ReadAsStreamAsync(ct))
        await using (var dst = File.Create(file))
        {
            var buf = new byte[81920]; long done = 0; int n; double last = -1;
            while ((n = await src.ReadAsync(buf, ct)) > 0)
            {
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
                done += n;
                double p = total > 0 ? done * 100.0 / total : -1;
                if (p < 0 || p - last >= 1) { last = p; progress(p); }
            }
        }
        if (total > 0 && new FileInfo(file).Length != total) { File.Delete(file); throw new IOException("download incomplete"); }
        return file;
    }

    static bool CanWrite(string dir)
    {
        try { var t = Path.Combine(dir, ".tunnelix-write-test"); File.WriteAllText(t, ""); File.Delete(t); return true; }
        catch { return false; }
    }

    static string Ps(string s) => "'" + s.Replace("'", "''") + "'";

    /// <summary>Installs the downloaded file. Returns true when Tunnelix must now exit (it restarts by itself).</summary>
    public static bool Install(string file)
    {
        if (OperatingSystem.IsWindows())
        {
            var cur = Environment.ProcessPath ?? throw new InvalidOperationException("unknown program path");
            // waits for this process to end, swaps the exe and starts the new version (already elevated like us)
            string script = $"$ErrorActionPreference='SilentlyContinue'; Wait-Process -Id {Environment.ProcessId} -Timeout 60; Start-Sleep -Milliseconds 600; " +
                            $"for ($i = 0; $i -lt 30; $i++) {{ try {{ Move-Item -LiteralPath {Ps(file)} -Destination {Ps(cur)} -Force -ErrorAction Stop; break }} catch {{ Start-Sleep -Milliseconds 500 }} }}; " +
                            $"Start-Process -FilePath {Ps(cur)}";
            var psi = new ProcessStartInfo("powershell.exe") { UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", script }) psi.ArgumentList.Add(a);
            Process.Start(psi);
            return true;
        }
        if (AppImage is { } img)
        {
            File.SetUnixFileMode(file, (UnixFileMode)0b111_101_101);
            File.Move(file, img, true);   // the running AppImage keeps its (now unlinked) file open
            // started once this instance is gone (single-instance lock)
            var psi = new ProcessStartInfo("/bin/sh") { UseShellExecute = false };
            foreach (var a in new[] { "-c", $"while kill -0 {Environment.ProcessId} 2>/dev/null; do sleep 0.5; done; exec \"$0\"", img }) psi.ArgumentList.Add(a);
            Process.Start(psi);
            return true;
        }
        if (OperatingSystem.IsMacOS())
        {
            var dmg = Path.ChangeExtension(file, null);   // drop ".download"
            File.Move(file, dmg, true);
            Process.Start(new ProcessStartInfo("open", $"\"{dmg}\"") { UseShellExecute = false });
            return false;
        }
        throw new PlatformNotSupportedException();
    }

    /// <summary>Opens a web page in the default browser.</summary>
    public static void OpenUrl(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows()) Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            else if (OperatingSystem.IsMacOS()) Process.Start(new ProcessStartInfo("open", url) { UseShellExecute = false });
            else Process.Start(new ProcessStartInfo("xdg-open", url) { UseShellExecute = false });
        }
        catch (Exception e) { LogHub.Instance.W($"Could not open {url}: {e.Message}"); }
    }
}
