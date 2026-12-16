using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Tunnelix.Desktop.Theme;

namespace Tunnelix.Desktop.ViewModels;

/// <summary>
/// State shown by the main window. Stage 1 (UI port) fills it with demo data; the tunnel / settings services
/// are connected in the next stage.
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    public string VersionText { get; } = $"Version {typeof(MainViewModel).Assembly.GetName().Version?.ToString(3) ?? "2.0.0"}";

    // ------------------------------------------------------------------ navigation

    [ObservableProperty] public partial int Page { get; set; }
    [ObservableProperty] public partial int HomeTab { get; set; }
    public bool IsV2Tab => HomeTab == 3;
    public bool IsSstpTab => HomeTab != 3;
    partial void OnHomeTabChanged(int value)
    {
        OnPropertyChanged(nameof(IsV2Tab)); OnPropertyChanged(nameof(IsSstpTab));
        OnPropertyChanged(nameof(ServersTitle)); OnPropertyChanged(nameof(CurrentServers)); OnPropertyChanged(nameof(ShowImport)); OnPropertyChanged(nameof(ImportText));
        HomeTabChanged?.Invoke();
    }
    public event Action? HomeTabChanged;

    [RelayCommand] void ShowPage(string page) { if (int.TryParse(page, out var p)) Page = p; }

    /// <summary>Tabs of the Home / Discover segmented control (SSTP | L2TP | OpenVPN | V2Ray | WireGuard).</summary>
    public IReadOnlyList<Tunnelix.Desktop.Controls.SegmentItem> ProtocolTabs { get; } = new Tunnelix.Desktop.Controls.SegmentItem[]
    {
        new("SSTP", Glyph.Shield), new("L2TP", Glyph.Key), new("OpenVPN", Glyph.Lock), new("V2Ray", Glyph.Bolt), new("WireGuard", Glyph.Network),
    };

    // ------------------------------------------------------------------ theme

    [ObservableProperty] public partial ThemeMode Theme { get; set; } = ThemeMode.System;
    public string ThemeText => Theme switch { ThemeMode.Dark => "Dark theme", ThemeMode.Light => "Light theme", _ => "System theme" };
    public string ThemeGlyph => Theme switch { ThemeMode.Dark => Glyph.Moon, ThemeMode.Light => Glyph.Sun, _ => Glyph.Monitor };
    partial void OnThemeChanged(ThemeMode value) { OnPropertyChanged(nameof(ThemeText)); OnPropertyChanged(nameof(ThemeGlyph)); }

    [RelayCommand]
    void CycleTheme() => Theme = Theme switch { ThemeMode.System => ThemeMode.Dark, ThemeMode.Dark => ThemeMode.Light, _ => ThemeMode.System };

    // ------------------------------------------------------------------ connection (hero card + sidebar pill)

    [ObservableProperty] public partial VpnState State { get; set; }
    [ObservableProperty] public partial string StateText { get; set; } = "Disconnected";
    [ObservableProperty] public partial string Hint { get; set; } = "Click to connect";
    [ObservableProperty] public partial string ServerName { get; set; } = "";
    [ObservableProperty] public partial string ServerSub { get; set; } = "";
    [ObservableProperty] public partial string CountryCode { get; set; } = "";
    [ObservableProperty] public partial string Timer { get; set; } = "";
    [ObservableProperty] public partial string Error { get; set; } = "";
    [ObservableProperty] public partial long RxRate { get; set; }
    [ObservableProperty] public partial long TxRate { get; set; }
    [ObservableProperty] public partial long RxTotal { get; set; }
    [ObservableProperty] public partial long TxTotal { get; set; }
    [ObservableProperty] public partial string MiniLine1 { get; set; } = "Disconnected";
    [ObservableProperty] public partial string MiniLine2 { get; set; } = "No server";

    public bool IsConnected => State == VpnState.Connected;
    public bool IsBusy => State is VpnState.Connecting or VpnState.Reconnecting or VpnState.Disconnecting;
    public bool HasServer => ServerName.Length > 0;
    public bool NoServer => ServerName.Length == 0;
    public bool HasTimer => Timer.Length > 0;
    /// <summary>Second line under the server name: the error (red, with ⚠) while not connected, else the details.</summary>
    public string SubLine => Error.Length > 0 && State != VpnState.Connected ? "⚠ " + Error : ServerSub;
    public bool SubIsError => SubLine.StartsWith('⚠');
    public bool ShowNoServerError => !HasServer && Error.Length > 0 && State != VpnState.Connected;
    public string NoServerError => "⚠ " + Error;
    public string RxRateText => Fmt.Rate(RxRate);
    public string TxRateText => Fmt.Rate(TxRate);
    public string RxTotalText => "Σ " + Fmt.Bytes(RxTotal);
    public string TxTotalText => "Σ " + Fmt.Bytes(TxTotal);

    partial void OnServerNameChanged(string value) { OnPropertyChanged(nameof(HasServer)); OnPropertyChanged(nameof(NoServer)); OnPropertyChanged(nameof(ShowNoServerError)); }
    partial void OnServerSubChanged(string value) => OnPropertyChanged(nameof(SubLine));
    partial void OnErrorChanged(string value) { OnPropertyChanged(nameof(SubLine)); OnPropertyChanged(nameof(SubIsError)); OnPropertyChanged(nameof(ShowNoServerError)); OnPropertyChanged(nameof(NoServerError)); }
    partial void OnStateChanged(VpnState value) { OnPropertyChanged(nameof(IsConnected)); OnPropertyChanged(nameof(IsBusy)); StateText = StateTextFor(value); OnPropertyChanged(nameof(SubLine)); OnPropertyChanged(nameof(SubIsError)); OnPropertyChanged(nameof(ShowNoServerError)); }
    partial void OnTimerChanged(string value) => OnPropertyChanged(nameof(HasTimer));
    partial void OnRxRateChanged(long value) => OnPropertyChanged(nameof(RxRateText));
    partial void OnTxRateChanged(long value) => OnPropertyChanged(nameof(TxRateText));
    partial void OnRxTotalChanged(long value) => OnPropertyChanged(nameof(RxTotalText));
    partial void OnTxTotalChanged(long value) => OnPropertyChanged(nameof(TxTotalText));

    public static string StateTextFor(VpnState st) => st switch
    {
        VpnState.Connecting => "Connecting…", VpnState.Reconnecting => "Reconnecting…", VpnState.Disconnecting => "Disconnecting…",
        _ => st.ToString(),
    };

    public event Action? PowerClicked;
    [RelayCommand] void Power() => PowerClicked?.Invoke();

    // ------------------------------------------------------------------ server lists

    public Tunnelix.Desktop.Controls.RangeCollection<ServerRow> SstpServers { get; } = new();
    public Tunnelix.Desktop.Controls.RangeCollection<ServerRow> V2Servers { get; } = new();
    public ObservableCollection<ServerRow> CurrentServers => IsV2Tab ? V2Servers : SstpServers;

    [ObservableProperty] public partial string SstpTitle { get; set; } = "Servers";
    [ObservableProperty] public partial string V2Title { get; set; } = "V2Ray servers";
    public string ServersTitle => IsV2Tab ? V2Title : SstpTitle;
    partial void OnSstpTitleChanged(string value) => OnPropertyChanged(nameof(ServersTitle));
    partial void OnV2TitleChanged(string value) => OnPropertyChanged(nameof(ServersTitle));
    /// <summary>"Import .ovpn" on the OpenVPN tab, "Import .conf" on the WireGuard tab.</summary>
    public bool ShowImport => HomeTab is 2 or 4;
    public string ImportText => HomeTab == 4 ? "Import .conf" : "Import .ovpn";

    [ObservableProperty] public partial string QuickAddText { get; set; } = "";
    [ObservableProperty] public partial string V2PasteText { get; set; } = "";
    [ObservableProperty] public partial string V2Search { get; set; } = "";
    [ObservableProperty] public partial string ProtoFilterText { get; set; } = "Protocol";
    [ObservableProperty] public partial string TransFilterText { get; set; } = "Transport";
    [ObservableProperty] public partial string CountryFilterText { get; set; } = "Country";
    [ObservableProperty] public partial string SubFilterText { get; set; } = "All subscriptions";

    [ObservableProperty] public partial bool Testing { get; set; }
    [ObservableProperty] public partial string TestText { get; set; } = "";
    [ObservableProperty] public partial bool V2Testing { get; set; }
    [ObservableProperty] public partial string V2TestText { get; set; } = "";
    [ObservableProperty] public partial string QuickAddHint { get; set; } = "Paste host:port and press Enter";
    [ObservableProperty] public partial string SstpEmptyText { get; set; } = "No servers yet";
    [ObservableProperty] public partial string SstpEmptyHint { get; set; } = "Paste host:port above or fetch servers on Discover.";
    public Tunnelix.Desktop.Controls.ButtonKind ProtoFilterKind => ProtoFilterText == "Protocol" ? Tunnelix.Desktop.Controls.ButtonKind.Secondary : Tunnelix.Desktop.Controls.ButtonKind.Primary;
    public Tunnelix.Desktop.Controls.ButtonKind TransFilterKind => TransFilterText == "Transport" ? Tunnelix.Desktop.Controls.ButtonKind.Secondary : Tunnelix.Desktop.Controls.ButtonKind.Primary;
    public Tunnelix.Desktop.Controls.ButtonKind CountryFilterKind => CountryFilterText == "Country" ? Tunnelix.Desktop.Controls.ButtonKind.Secondary : Tunnelix.Desktop.Controls.ButtonKind.Primary;
    partial void OnProtoFilterTextChanged(string value) => OnPropertyChanged(nameof(ProtoFilterKind));
    partial void OnTransFilterTextChanged(string value) => OnPropertyChanged(nameof(TransFilterKind));
    partial void OnCountryFilterTextChanged(string value) => OnPropertyChanged(nameof(CountryFilterKind));
    public Tunnelix.Desktop.Controls.ButtonKind SubFilterKind => SubFilterText == "All subscriptions" ? Tunnelix.Desktop.Controls.ButtonKind.Secondary : Tunnelix.Desktop.Controls.ButtonKind.Primary;
    partial void OnSubFilterTextChanged(string value) => OnPropertyChanged(nameof(SubFilterKind));

    /// <summary>Set by <see cref="Tunnelix.Desktop.Shell.AppCore"/> when the real services drive the UI (null in the screenshot harness / demo).</summary>
    public Tunnelix.Desktop.Shell.AppCore? Core { get; set; }
    /// <summary>The row the running session uses (hero / list highlight).</summary>
    public ServerRow? ActiveRow { get; set; }
    /// <summary>A card was clicked.</summary>
    public event Action<ServerRow>? RowSelected;
    public void SelectRowFromList(ServerRow row) { if (Core == null) DemoSelect(row); else RowSelected?.Invoke(row); }
}

