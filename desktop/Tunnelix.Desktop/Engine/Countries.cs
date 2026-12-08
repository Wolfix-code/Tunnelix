using System.Text.Json;

namespace Tunnelix.Desktop.Engine;

/// <summary>Country names ↔ ISO codes from the bundled countries.json (was Countries.NameForCode / CodeForName in WinForms).</summary>
public static class Countries
{
    static Dictionary<string, string>? codeNames, names;
    static readonly object gate = new();

    static Dictionary<string, string> Load()
    {
        try
        {
            using var s = typeof(Countries).Assembly.GetManifestResourceStream("countries.json");
            return s != null ? JsonSerializer.Deserialize<Dictionary<string, string>>(s) ?? new() : new();
        }
        catch { return new(); }
    }

    public static string NameForCode(string? code)
    {
        if (string.IsNullOrEmpty(code)) return "";
        lock (gate)
        {
            if (codeNames == null)
            {
                var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in Load()) d.TryAdd(kv.Key.ToLowerInvariant(), kv.Value);
                codeNames = d;
            }
            return codeNames.TryGetValue(code, out var n) ? n : code.ToUpperInvariant();
        }
    }

    /// <summary>ISO code for an English country name (as shown by VPN Gate).</summary>
    public static string? CodeForName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        lock (gate)
        {
            if (names == null)
            {
                var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in Load()) d.TryAdd(kv.Value, kv.Key.ToLowerInvariant());
                // VPN Gate spellings that differ from the ISO names
                foreach (var (n, c) in new[] { ("Korea Republic of", "kr"), ("Korea", "kr"), ("South Korea", "kr"), ("Viet Nam", "vn"), ("Russian Federation", "ru"),
                             ("United States", "us"), ("USA", "us"), ("United Kingdom", "gb"), ("UK", "gb"), ("Taiwan", "tw"), ("Iran", "ir"),
                             ("Hong Kong", "hk"), ("Czech Republic", "cz"), ("Moldova", "md"), ("Venezuela", "ve"), ("Bolivia", "bo"), ("Laos", "la"),
                             ("Syria", "sy"), ("Tanzania", "tz"), ("Macedonia", "mk"), ("Turkey", "tr") })
                    d.TryAdd(n, c);
                names = d;
            }
            return names.TryGetValue(name.Trim(), out var code) ? code : null;
        }
    }
}
