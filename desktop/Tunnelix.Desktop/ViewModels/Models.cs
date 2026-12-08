using CommunityToolkit.Mvvm.ComponentModel;

namespace Tunnelix.Desktop.ViewModels;


/// <summary>Tint of a small "pill" badge on a server card.</summary>
public enum Tint { Accent, Green, Orange, Red }

public sealed record BadgeInfo(string Text, Tint Tint, string? Glyph = null);

/// <summary>One server card in the Home list (SSTP / L2TP / OpenVPN rows and V2Ray rows share it).</summary>
public sealed partial class ServerRow : ObservableObject
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    /// <summary>Details line of the hero card when this server is shown there.</summary>
    public string HeroSub { get; set; } = "";
    /// <summary>The ServerEntry / V2Server behind the card (null in the demo).</summary>
    public object? Source { get; set; }
    [ObservableProperty] public partial string Name { get; set; } = "";
    [ObservableProperty] public partial string Sub { get; set; } = "";
    [ObservableProperty] public partial string CountryCode { get; set; } = "";
    [ObservableProperty] public partial bool Selected { get; set; }
    /// <summary>The running session uses this server (any state except Disconnected).</summary>
    [ObservableProperty] public partial bool Active { get; set; }
    [ObservableProperty] public partial bool Connected { get; set; }
    [ObservableProperty] public partial bool Testing { get; set; }
    [ObservableProperty] public partial LastStatus Status { get; set; }
    /// <summary>SSTP-family rows show the ✓ / ✗ status mark; V2Ray rows don't.</summary>
    [ObservableProperty] public partial bool ShowMark { get; set; }
    [ObservableProperty] public partial IReadOnlyList<BadgeInfo> Badges { get; set; } = Array.Empty<BadgeInfo>();
    /// <summary>"3 min ago · manual" – shown right of the badges, dropped first when space runs out.</summary>
    [ObservableProperty] public partial string Ago { get; set; } = "";
}
