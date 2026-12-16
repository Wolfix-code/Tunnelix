using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Tunnelix.Desktop.Controls;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>
/// Themed modal window with the same custom frame as the main window: a 40 px title strip (drag area + close button),
/// card background, 1 px themed border on Linux / native DWM border on Windows. Enter = OK, Esc = cancel.
/// </summary>
public class TxDialog : Window
{
    protected readonly StackPanel Body = new() { Spacing = 4, Margin = new Thickness(24, 4, 24, 0) };
    protected readonly StackPanel Buttons = new() { Orientation = Orientation.Horizontal, Spacing = 10, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(24, 14, 24, 20) };
    readonly TextBlock title = new() { FontSize = 12.667, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(16, 0, 0, 0), IsHitTestVisible = false };
    public Func<bool>? Accept;
    public bool EnterAccepts = true;

    public TxDialog(string caption, double width)
    {
        Title = caption;
        title.Text = caption;
        title.Res(TextBlock.ForegroundProperty, "B.Dim");
        Width = width;
        SizeToContent = SizeToContent.Height;
        CanResize = false; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ExtendClientAreaToDecorationsHint = true;
        WindowDecorations = OperatingSystem.IsWindows() ? WindowDecorations.BorderOnly : WindowDecorations.None;
        Classes.Add("dialog");

        var strip = new Panel { Height = 40, Background = Brushes.Transparent };
        WindowDecorationProperties.SetElementRole(strip, Avalonia.Input.WindowDecorationsElementRole.TitleBar);
        strip.PointerPressed += (_, e) => { if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) BeginMoveDrag(e); };
        strip.Children.Add(title);
        var close = new Button { Content = G.ChromeClose, Classes = { "close" }, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top };
        if (Application.Current?.TryFindResource("CaptionButton", out var th) == true) close.Theme = th as Avalonia.Styling.ControlTheme;
        WindowDecorationProperties.SetElementRole(close, Avalonia.Input.WindowDecorationsElementRole.CloseButton);
        close.Click += (_, _) => Close(false);
        strip.Children.Add(close);

        var dock = new DockPanel();
        DockPanel.SetDock(strip, Dock.Top);
        dock.Children.Add(strip);
        // v2.3.1: the buttons stay at the bottom and the fields scroll when the dialog is taller than the screen
        // (the WireGuard editor with its anti-filter options is ~900 px – too tall for 768 px laptop screens)
        DockPanel.SetDock(Buttons, Dock.Bottom);
        dock.Children.Add(Buttons);
        dock.Children.Add(new ScrollViewer
        {
            Content = Body,
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
        });
        Opened += (_, _) =>
        {
            if ((Screens.ScreenFromWindow(this) ?? Screens.Primary) is { } scr)
                MaxHeight = Math.Max(320, scr.WorkingArea.Height / scr.Scaling - 24);
        };
        var frame = new Border { Child = dock, BorderThickness = new Thickness(OperatingSystem.IsWindows() ? 0 : 1) }
            .Res(Border.BackgroundProperty, "B.Card").Res(Border.BorderBrushProperty, "B.BorderStrong");
        Content = frame;
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { Close(false); e.Handled = true; }
            else if (e.Key == Key.Enter && EnterAccepts && !(FocusManager?.GetFocusedElement() is TextBox { AcceptsReturn: true })) { TryAccept(); e.Handled = true; }
        };
    }

    protected void AddRow(Control c) => Body.Children.Add(c);

    protected FlatButton AddButton(string text, string? glyph, ButtonKind kind, Action click)
    {
        var b = UiKit.Button(text, glyph, kind, click);
        Buttons.Children.Add(b);
        return b;
    }

    protected void AddOkCancel(string ok, string? glyph = null, ButtonKind kind = ButtonKind.Primary)
    {
        AddButton(ok, glyph ?? G.Check, kind, TryAccept);
        AddButton("Cancel", null, ButtonKind.Secondary, () => Close(false));
    }

    void TryAccept() { if (Accept == null || Accept()) Close(true); }

    /// <summary>Modal over <paramref name="owner"/>; without an owner (tests) it just opens.</summary>
    public async Task<bool> Run(Window? owner)
    {
        if (owner is { IsVisible: true }) return await ShowDialog<bool?>(owner) == true;
        var tcs = new TaskCompletionSource<bool>();
        Closed += (_, _) => tcs.TrySetResult(false);
        Show();
        return await tcs.Task;
    }
}

public static class Dialogs
{
    public static async Task<bool> Confirm(Window? owner, string title, string message, string ok, bool danger = false)
    {
        var d = new ConfirmDialog(title, message, ok, danger);
        return await d.Run(owner);
    }

    sealed class ConfirmDialog : TxDialog
    {
        public ConfirmDialog(string title, string message, string ok, bool danger) : base("Tunnelix", 440)
        {
            AddRow(new SectionTitle { Text = title, Glyph = danger ? G.Warning : G.Info, Tint = danger ? "Red" : "Accent" });
            AddRow(new TextBlock { Text = message, Classes = { "hint" }, Margin = new Thickness(0, 2, 0, 0) });
            AddOkCancel(ok, danger ? G.Delete : G.Check, danger ? ButtonKind.Danger : ButtonKind.Primary);
        }
    }

    public static async Task<string?> Prompt(Window? owner, string title, string caption, string value)
    {
        var box = UiKit.Input(value, "");
        var d = new PromptDialog(title, caption, box);
        return await d.Run(owner) ? box.Text ?? "" : null;
    }

    sealed class PromptDialog : TxDialog
    {
        public PromptDialog(string title, string caption, TextBox box) : base(title, 440)
        {
            AddRow(new FieldRow(caption, box));
            AddOkCancel("OK");
            Opened += (_, _) => { box.Focus(); box.SelectAll(); };
        }
    }
}

/// <summary>Add / edit server: SSTP (host:port), L2TP/IPsec (host + PSK), OpenVPN (.ovpn profile).</summary>
public sealed class ServerDialog : TxDialog
{
    readonly TunnelProtocol proto;
    readonly AppCore core;
    readonly TextBox addr, name = UiKit.Input("", "(optional)"), user = UiKit.Input("vpn", "vpn"), pass = UiKit.Input("vpn", "vpn", true),
        psk = UiKit.Input("vpn", "vpn", true), profile = UiKit.Input("", "Paste the contents of an .ovpn file here, or click Import .ovpn file…").Multiline(10);
    readonly TextBlock profileInfo = UiKit.Hint("");
    public ServerEntry Result { get; }

    public static async Task<ServerEntry?> Show(Window? owner, AppCore core, ServerEntry? existing, TunnelProtocol protocol, string? ovpnText = null)
    {
        var d = new ServerDialog(core, existing, protocol, ovpnText);
        return await d.Run(owner) ? d.Result : null;
    }

    ServerDialog(AppCore core, ServerEntry? existing, TunnelProtocol protocol, string? ovpnText)
        : base(KindTitle(existing, existing?.Protocol ?? protocol), (existing?.Protocol ?? protocol) == TunnelProtocol.OpenVpn ? 620 : 500)
    {
        this.core = core;
        proto = existing?.Protocol ?? protocol;
        string kind = AppCore.ProtoName(proto);
        addr = UiKit.Input("", proto == TunnelProtocol.L2tp ? "public-vpn-123.opengw.net  or  219.100.37.178" : "vpn154774581.opengw.net:1968");
        Result = existing?.Clone() ?? new ServerEntry { Protocol = proto };
        if (existing != null)
        {
            addr.Text = proto == TunnelProtocol.L2tp ? existing.Host : existing.Address;
            name.Text = existing.Name; user.Text = existing.Username; pass.Text = existing.Password;
            psk.Text = string.IsNullOrEmpty(existing.L2tpPsk) ? "vpn" : existing.L2tpPsk;
            profile.Text = existing.OvpnText ?? "";
        }
        if (ovpnText != null) profile.Text = ovpnText;
        AddRow(new SectionTitle { Text = existing == null ? $"New {kind} server" : $"Edit {kind} server", Glyph = existing == null ? G.Add : G.Edit });
        switch (proto)
        {
            case TunnelProtocol.L2tp:
                AddRow(new FieldRow("Server (host name or IP)", addr));
                AddRow(new FieldRow("Name", name));
                AddRow(new FieldRow("IPsec pre-shared key (PSK)", psk));
                AddRow(new RowOf(new FieldRow("Username", user), new FieldRow("Password", pass)));
                AddRow(UiKit.Hint("VPN Gate: PSK, username and password are all \"vpn\". Uses UDP 500 / 4500 (IKEv1 main mode, NAT-T, ESP)."));
                break;
            case TunnelProtocol.OpenVpn:
                EnterAccepts = true;
                AddRow(new FieldRow("Name", name));
                AddRow(new FieldRow("OpenVPN profile (.ovpn)", profile));
                AddRow(profileInfo);
                AddRow(new RowOf(new FieldRow("Username", user), new FieldRow("Password", pass)));
                var import = UiKit.Button("Import .ovpn file…", G.Document, ButtonKind.Secondary, async () =>
                {
                    var files = await core.OpenFiles("Import OpenVPN profile", "OpenVPN profiles", new[] { "*.ovpn", "*.conf" }, false);
                    if (files.Count == 0) return;
                    try
                    {
                        if (new FileInfo(files[0]).Length > 512 * 1024) { UiKit.SetError(profile, "That file is too large to be an OpenVPN profile."); return; }
                        profile.Text = File.ReadAllText(files[0]);
                    }
                    catch (Exception e) { UiKit.SetError(profile, "Could not read the file: " + e.Message); }
                });
                import.HorizontalAlignment = HorizontalAlignment.Left;
                import.Margin = new Thickness(0, 6, 0, 2);
                AddRow(import);
                AddRow(UiKit.Hint("Certificates must be inline (<ca>, <cert>, <key>, <tls-auth>/<tls-crypt>). The username/password is used when the profile has auth-user-pass (VPN Gate: vpn / vpn)."));
                profile.TextChanged += (_, _) => Describe();
                Describe();
                break;
            default:
                AddRow(new FieldRow("Address (host:port)", addr));
                AddRow(new FieldRow("Name", name));
                AddRow(new RowOf(new FieldRow("Username", user), new FieldRow("Password", pass)));
                AddRow(UiKit.Hint("VPN Gate servers use username vpn and password vpn. The port defaults to 443 when omitted."));
                break;
        }
        AddOkCancel(existing == null ? "Add server" : "Save");
        Accept = DoAccept;
        Opened += (_, _) => (proto == TunnelProtocol.OpenVpn ? (profile.Text?.Length > 0 ? name : profile) : addr).Focus();
    }

    static string KindTitle(ServerEntry? e, TunnelProtocol p) => (e == null ? "Add " : "Edit ") + AppCore.ProtoName(p) + " server";

    void Describe()
    {
        var t = profile.Text ?? "";
        profileInfo.Classes.Set("ok", false); profileInfo.Classes.Set("err", false);
        if (string.IsNullOrWhiteSpace(t)) { profileInfo.Text = ""; return; }
        try { profileInfo.Text = "✓ " + OvpnProfile.Parse(t).Describe(); profileInfo.Classes.Set("ok", true); }
        catch (Exception e) { profileInfo.Text = "✗ " + e.Message; profileInfo.Classes.Set("err", true); }
    }

    bool DoAccept()
    {
        Result.Protocol = proto;
        Result.Username = string.IsNullOrWhiteSpace(user.Text) ? "vpn" : user.T().Trim();
        Result.Password = pass.T();
        switch (proto)
        {
            case TunnelProtocol.L2tp:
            {
                var h = addr.T().Trim();
                var p = AddressParser.Parse(h);
                if (p != null) h = p.Value.host;
                if (h.Length == 0 || h.Contains(' ')) { UiKit.SetError(addr, "Enter a host name or IP"); addr.Focus(); return false; }
                Result.Host = h; Result.Port = 500;
                Result.L2tpPsk = string.IsNullOrEmpty(psk.Text) ? "vpn" : psk.T();
                Result.Name = string.IsNullOrWhiteSpace(name.Text) ? h : name.T().Trim();
                break;
            }
            case TunnelProtocol.OpenVpn:
            {
                OvpnProfile pr;
                try { pr = OvpnProfile.Parse(profile.T()); }
                catch (Exception e) { UiKit.SetError(profile, e.Message); profile.Focus(); return false; }
                if (pr.Remotes.Count == 0) { UiKit.SetError(profile, "The profile has no remote line"); return false; }
                var r = pr.Remotes[0];
                Result.Host = r.Host; Result.Port = r.Port; Result.OvpnTcp = r.Tcp;
                Result.OvpnText = profile.T().Replace("\r\n", "\n");
                Result.Name = string.IsNullOrWhiteSpace(name.Text) ? $"{r.Host} ({(r.Tcp ? "TCP" : "UDP")} {r.Port})" : name.T().Trim();
                break;
            }
            default:
            {
                var p = AddressParser.Parse(addr.T());
                if (p == null) { UiKit.SetError(addr, "Use host:port"); addr.Focus(); return false; }
                Result.Host = p.Value.host; Result.Port = p.Value.port;
                Result.Name = string.IsNullOrWhiteSpace(name.Text) ? p.Value.host : name.T().Trim();
                break;
            }
        }
        return true;
    }
}

/// <summary>Share dialog: the link as a QR code (drawn crisp from the module matrix), copy and save-as-PNG.</summary>
public sealed class QrDialog : TxDialog
{
    public static void Show(Window? owner, AppCore core, string name, string link) => _ = new QrDialog(core, name, link).Run(owner);

    QrDialog(AppCore core, string name, string link) : base("Share – " + name, 460)
    {
        bool[,] modules;
        try
        {
            using var gen = new QRCoder.QRCodeGenerator();
            using var data = gen.CreateQrCode(link, QRCoder.QRCodeGenerator.ECCLevel.L);
            int n = data.ModuleMatrix.Count;
            modules = new bool[n, n];
            for (int y = 0; y < n; y++) for (int x = 0; x < n; x++) modules[x, y] = data.ModuleMatrix[y][x];
        }
        catch (Exception e) { modules = new bool[1, 1]; core.Toast("QR code: " + e.Message); }
        var qr = new QrView(modules) { Width = 380, Height = 380, HorizontalAlignment = HorizontalAlignment.Center };
        AddRow(new Border { Background = Brushes.White, CornerRadius = new CornerRadius(12), Padding = new Thickness(10), Child = qr, HorizontalAlignment = HorizontalAlignment.Center });
        var box = new TextBox { Text = link, IsReadOnly = true, Margin = new Thickness(0, 12, 0, 0) };
        AddRow(box);
        AddButton("Copy link", G.Copy, ButtonKind.Primary, () => core.CopyText(link, "Link copied."));
        AddButton("Save PNG…", G.Save, ButtonKind.Secondary, async () =>
        {
            var path = await core.SaveFile("Save QR code", "tunnelix-qr.png", "PNG image", "*.png");
            if (path == null) return;
            try
            {
                var rt = new RenderTargetBitmap(new PixelSize(760, 760), new Vector(96, 96));
                using (var g = rt.CreateDrawingContext()) { g.FillRectangle(Brushes.White, new Rect(0, 0, 760, 760)); QrView.Paint(g, modules, new Rect(20, 20, 720, 720)); }
                rt.Save(path);
            }
            catch (Exception e) { core.Toast("Could not save: " + e.Message); }
        });
        AddButton("Close", null, ButtonKind.Secondary, () => Close(false));
    }

    sealed class QrView(bool[,] m) : Control
    {
        public override void Render(DrawingContext g) => Paint(g, m, new Rect(Bounds.Size));

        public static void Paint(DrawingContext g, bool[,] m, Rect r)
        {
            int n = m.GetLength(0);
            double cell = Math.Floor(Math.Min(r.Width, r.Height) / n * 4) / 4;
            double ox = r.X + (r.Width - cell * n) / 2, oy = r.Y + (r.Height - cell * n) / 2;
            var geo = new StreamGeometry();
            using (var c = geo.Open())
                for (int y = 0; y < n; y++)
                    for (int x = 0; x < n; x++)
                        if (m[x, y])
                        {
                            double px = ox + x * cell, py = oy + y * cell;
                            c.BeginFigure(new Point(px, py), true);
                            c.LineTo(new Point(px + cell, py)); c.LineTo(new Point(px + cell, py + cell)); c.LineTo(new Point(px, py + cell));
                            c.EndFigure(true);
                        }
            g.DrawGeometry(Brushes.Black, null, geo);
        }
    }
}

/// <summary>Edit a V2Ray subscription: name, optional link and the opt-in for unencrypted http:// links.</summary>
public sealed class SubDialog : TxDialog
{
    public static async Task<(string name, string url)?> Show(Window? owner, AppCore core, V2Sub sub)
    {
        var d = new SubDialog(core, sub);
        return await d.Run(owner) ? (d.name.T().Trim(), d.url.T().Trim()) : null;
    }

    readonly TextBox name, url;

    SubDialog(AppCore core, V2Sub sub) : base("Edit subscription", 480)
    {
        name = UiKit.Input(sub.Name, "My subscription");
        url = UiKit.Input(sub.Url, "https://…  (optional)");
        var http = new Tunnelix.Desktop.Controls.ToggleSwitch { IsChecked = sub.Url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) };
        AddRow(new FieldRow("Name", name));
        AddRow(new FieldRow("Link (optional)", url));
        AddRow(new SettingRow("Allow http://", "Not encrypted – anyone on the way can read or change the list. At your own risk.", http) { Divider = false });
        Accept = () =>
        {
            var err = core.CheckSub(name.T(), url.T(), http.IsChecked, sub);
            UiKit.SetError(name.T().Trim().Length == 0 ? name : url, err);
            return err == null;
        };
        AddOkCancel("Save");
        Opened += (_, _) => { name.Focus(); name.SelectAll(); };
    }
}
