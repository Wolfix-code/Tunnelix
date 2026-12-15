using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Tunnelix.Desktop.Controls;
using G = Tunnelix.Desktop.Theme.Glyph;

namespace Tunnelix.Desktop.Shell;

/// <summary>
/// v2.2: edit a V2Ray server field by field (or create one by hand). Only the fields that matter for the chosen
/// protocol, transport and security are shown. Saving rebuilds the share link and clears the old test results.
/// </summary>
public sealed class V2EditDialog : TxDialog
{
    /// <summary>Edits <paramref name="s"/> in place; true when the user saved.</summary>
    public static async Task<bool> Show(Window? owner, AppCore core, V2Server s, bool isNew)
    {
        var d = new V2EditDialog(core, s, isNew);
        return await d.Run(owner);
    }

    static readonly string[] Protos = { "vless", "vmess", "trojan", "ss", "hysteria2" };
    static readonly string[] ProtoLabels = { "VLESS", "VMess", "Trojan", "Shadowsocks", "Hysteria2" };
    static readonly string[] Nets = { "tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp" };
    static readonly string[] NetLabels = { "TCP", "WebSocket", "gRPC", "HTTPUpgrade", "XHTTP", "mKCP" };
    static readonly string[] Secs = { "none", "tls", "reality" };
    static readonly string[] SecLabels = { "None", "TLS", "REALITY" };

    sealed record Field(Control Row, TextBox Box, Func<string, string, string, bool> Visible);

    readonly AppCore core;
    readonly V2Server target;
    readonly ChoiceBox proto, net, sec;
    readonly FieldRow netRow, secRow, userRow;
    readonly SettingRow insecureRow;
    readonly Tunnelix.Desktop.Controls.ToggleSwitch insecure;
    readonly List<Field> fields = new();
    readonly TextBox name, host, port, ports, user, encryption, flow, method, alterId, headerType, hostHeader, path, serviceName, mode,
        extra, seed, sni, alpn, fp, pbk, sid, spx, pqv, ech, obfs, obfsPass, pin;

    V2EditDialog(AppCore core, V2Server s, bool isNew) : base(isNew ? "Add V2Ray server" : "Edit – " + s.Name, 560)
    {
        this.core = core;
        target = s;
        AddRow(new SectionTitle { Text = isNew ? "New V2Ray server" : "Edit V2Ray server", Glyph = isNew ? G.Add : G.Edit });
        if (s.SubId.Length > 0 && core.V2.Subs.FirstOrDefault(x => x.Id == s.SubId) is { Url.Length: > 0 } sub)
            AddRow(UiKit.Hint($"This server comes from the subscription \"{sub.Name}\". Its next update brings back the original server."));

        var form = new StackPanel { Spacing = 4 };
        proto = Choice(ProtoLabels, Math.Max(0, Array.IndexOf(Protos, s.Protocol)));
        net = Choice(NetLabels, Math.Max(0, Array.IndexOf(Nets, s.Network)));
        sec = Choice(SecLabels, Math.Max(0, Array.IndexOf(Secs, s.Security)));
        netRow = new FieldRow("Transport", net);
        secRow = new FieldRow("Security", sec);

        name = UiKit.Input(s.Name, "My server");
        host = UiKit.Input(s.Host, "example.com or 1.2.3.4");
        port = UiKit.Input(s.Port.ToString(), "443");
        ports = UiKit.Input(s.Ports, "20000-30000,443  (optional)");
        user = UiKit.Input(s.User, "");
        encryption = UiKit.Input(s.Encryption, "none");
        flow = UiKit.Input(s.Flow, "xtls-rprx-vision  (optional)");
        method = UiKit.Input(s.Method, "");
        alterId = UiKit.Input(s.AlterId.ToString(), "0");
        headerType = UiKit.Input(s.HeaderType, "none / http");
        hostHeader = UiKit.Input(s.HostHeader, "(optional)");
        path = UiKit.Input(s.Path, "/");
        serviceName = UiKit.Input(s.ServiceName, "");
        mode = UiKit.Input(s.Mode, "(optional)");
        extra = UiKit.Input(s.Extra, "JSON  (optional)");
        seed = UiKit.Input(s.Seed, "(optional)");
        sni = UiKit.Input(s.Sni, "(optional)");
        alpn = UiKit.Input(s.Alpn, "h2,http/1.1  (optional)");
        fp = UiKit.Input(s.Fingerprint, "chrome  (optional)");
        pbk = UiKit.Input(s.PublicKey, "");
        sid = UiKit.Input(s.ShortId, "(optional)");
        spx = UiKit.Input(s.SpiderX, "(optional)");
        pqv = UiKit.Input(s.Mldsa65Verify, "(optional)");
        ech = UiKit.Input(s.Ech, "(optional)");
        obfs = UiKit.Input(s.Obfs, "salamander  (optional)");
        obfsPass = UiKit.Input(s.ObfsPassword, "(optional)");
        pin = UiKit.Input(s.PinSha256, "hex SHA-256, comma separated  (optional)");
        insecure = new Tunnelix.Desktop.Controls.ToggleSwitch { IsChecked = s.Insecure };
        insecureRow = new SettingRow("Allow insecure certificate", "Skips the certificate check. Only for servers you trust.", insecure) { Divider = false };

        static bool Tls(string p, string n, string sc) => p == "hysteria2" || sc == "tls";
        static bool Rea(string p, string n, string sc) => p != "hysteria2" && sc == "reality";
        static bool Std(string p) => p is "vless" or "vmess" or "trojan";

        form.Children.Add(new FieldRow("Protocol", proto));
        Add(form, new FieldRow("Name", name), name, (_, _, _) => true);
        var hp = new RowOf(new FieldRow("Address", host), new FieldRow("Port", port));
        form.Children.Add(hp);
        Add(form, new FieldRow("Port hopping", ports), ports, (p, _, _) => p == "hysteria2");
        userRow = new FieldRow("UUID", user);
        form.Children.Add(userRow);
        Add(form, new FieldRow("Encryption", encryption), encryption, (p, _, _) => p == "vless");
        Add(form, new FieldRow("Flow", flow), flow, (p, n, sc) => p == "vless" && n == "tcp" && sc != "none");
        Add(form, new FieldRow("Cipher", method), method, (p, _, _) => p is "ss" or "vmess");
        Add(form, new FieldRow("Alter ID", alterId), alterId, (p, _, _) => p == "vmess");
        form.Children.Add(netRow);
        Add(form, new FieldRow("Header type", headerType), headerType, (p, n, _) => Std(p) && n is "tcp" or "kcp");
        Add(form, new FieldRow("Host header", hostHeader), hostHeader, (p, n, _) => Std(p) && n is "tcp" or "ws" or "httpupgrade" or "xhttp");
        Add(form, new FieldRow("Path", path), path, (p, n, _) => Std(p) && n is "ws" or "httpupgrade" or "xhttp");
        Add(form, new FieldRow("Service name", serviceName), serviceName, (p, n, _) => Std(p) && n == "grpc");
        Add(form, new FieldRow("Mode", mode), mode, (p, n, _) => Std(p) && n is "grpc" or "xhttp");
        Add(form, new FieldRow("Extra (XHTTP)", extra), extra, (p, n, _) => Std(p) && n == "xhttp");
        Add(form, new FieldRow("Seed (mKCP)", seed), seed, (p, n, _) => Std(p) && n == "kcp");
        form.Children.Add(secRow);
        Add(form, new FieldRow("SNI", sni), sni, (p, n, sc) => p == "hysteria2" || Std(p) && sc != "none");
        Add(form, new FieldRow("ALPN", alpn), alpn, (p, n, sc) => Tls(p, n, sc));
        Add(form, new FieldRow("Fingerprint", fp), fp, (p, n, sc) => Std(p) && sc != "none");
        Add(form, new FieldRow("Public key (pbk)", pbk), pbk, Rea);
        Add(form, new FieldRow("Short ID (sid)", sid), sid, Rea);
        Add(form, new FieldRow("SpiderX (spx)", spx), spx, Rea);
        Add(form, new FieldRow("ML-DSA-65 verify (pqv)", pqv), pqv, Rea);
        Add(form, new FieldRow("ECH config", ech), ech, (p, n, sc) => Std(p) && sc == "tls");
        Add(form, new FieldRow("Obfs", obfs), obfs, (p, _, _) => p == "hysteria2");
        Add(form, new FieldRow("Obfs password", obfsPass), obfsPass, (p, _, _) => p == "hysteria2");
        Add(form, new FieldRow("Pinned certificate", pin), pin, (p, n, sc) => Tls(p, n, sc));
        form.Children.Add(insecureRow);

        AddRow(new ScrollViewer { Content = form, MaxHeight = 520, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled, Padding = new Thickness(0, 0, 12, 0) });
        proto.SelectionChanged += _ => UpdateVisibility();
        net.SelectionChanged += _ => UpdateVisibility();
        sec.SelectionChanged += _ => UpdateVisibility();
        UpdateVisibility();

        AddOkCancel(isNew ? "Add server" : "Save");
        Accept = DoAccept;
        Opened += (_, _) => (isNew ? host : name).Focus();
    }

    static ChoiceBox Choice(string[] items, int index) => new() { Items = items, SelectedIndex = index, HorizontalAlignment = HorizontalAlignment.Stretch };

    void Add(StackPanel form, Control row, TextBox box, Func<string, string, string, bool> visible)
    {
        form.Children.Add(row);
        fields.Add(new Field(row, box, visible));
    }

    string P => Protos[Math.Clamp(proto.SelectedIndex, 0, Protos.Length - 1)];
    string N => Nets[Math.Clamp(net.SelectedIndex, 0, Nets.Length - 1)];
    string S => Secs[Math.Clamp(sec.SelectedIndex, 0, Secs.Length - 1)];

    void UpdateVisibility()
    {
        var p = P;
        // REALITY works with VLESS and Trojan only
        if (p == "vmess" && sec.SelectedIndex == 2) sec.SelectedIndex = 1;
        sec.Items = p == "vmess" ? SecLabels.Take(2).ToArray() : SecLabels;
        netRow.IsVisible = secRow.IsVisible = p is "vless" or "vmess" or "trojan";
        userRow.Caption.Text = p is "vless" or "vmess" ? "UUID" : "PASSWORD";
        string n = N, sc = S;
        foreach (var f in fields) f.Row.IsVisible = f.Visible(p, n, sc);
        insecureRow.IsVisible = p == "hysteria2" || netRow.IsVisible && sc == "tls";
        method.PlaceholderText = p == "ss" ? "aes-128-gcm, chacha20-ietf-poly1305, 2022-blake3-…" : "auto";
    }

    bool DoAccept()
    {
        var p = P;
        var h = host.T().Trim().Trim('[', ']');
        if (h.Length == 0 || h.Contains(' ') || h.Contains('/')) { UiKit.SetError(host, "Enter a host name or IP"); host.Focus(); return false; }
        if (UiKit.ParseInt(port, 1, 65535) is not int pt) { UiKit.SetError(port, "1 – 65535"); port.Focus(); return false; }
        if (user.T().Trim().Length == 0) { UiKit.SetError(user, p is "vless" or "vmess" ? "Enter the UUID" : "Enter the password"); user.Focus(); return false; }
        if (p == "ss" && method.T().Trim().Length == 0) { UiKit.SetError(method, "Enter the cipher"); method.Focus(); return false; }
        int aid = 0;
        if (p == "vmess" && UiKit.ParseInt(alterId, 0, 65535) is not int a) { UiKit.SetError(alterId, "0 – 65535"); alterId.Focus(); return false; }
        else if (p == "vmess") aid = UiKit.ParseInt(alterId, 0, 65535) ?? 0;
        bool std = p is "vless" or "vmess" or "trojan";
        string n = std ? N : p == "hysteria2" ? "hysteria" : "tcp";
        string sc = std ? S : p == "hysteria2" ? "tls" : "none";
        if (sc == "reality" && pbk.T().Trim().Length == 0) { UiKit.SetError(pbk, "REALITY needs the public key"); pbk.Focus(); return false; }
        string V(TextBox b, string? def = null) => b.IsEffectivelyVisible ? b.T().Trim() : def ?? "";

        var s = target;
        bool hostChanged = !s.Host.Equals(h, StringComparison.OrdinalIgnoreCase);
        s.Protocol = p; s.Host = h; s.Port = pt; s.User = user.T().Trim();
        s.Name = name.T().Trim().Length > 0 ? name.T().Trim() : h;
        s.Ports = V(ports);
        s.Encryption = p == "vless" ? (V(encryption) is { Length: > 0 } e ? e : "none") : "none";
        s.Flow = V(flow);
        s.Method = V(method, p == "vmess" ? "auto" : "");
        if (p == "vmess" && s.Method.Length == 0) s.Method = "auto";
        s.AlterId = aid;
        s.Network = n; s.Security = sc;
        s.HeaderType = V(headerType); s.HostHeader = V(hostHeader); s.Path = V(path); s.ServiceName = V(serviceName);
        s.Mode = V(mode); s.Extra = V(extra); s.Seed = V(seed);
        s.Sni = V(sni); s.Alpn = V(alpn); s.Fingerprint = V(fp);
        s.PublicKey = V(pbk); s.ShortId = V(sid); s.SpiderX = V(spx); s.Mldsa65Verify = V(pqv); s.Ech = V(ech);
        s.Obfs = V(obfs); s.ObfsPassword = V(obfsPass); s.PinSha256 = V(pin);
        s.Insecure = insecureRow.IsVisible && insecure.IsChecked;
        if (hostChanged) { s.CountryCode = ""; s.Country = ""; }
        s.PingMs = -1; s.DelayMs = -1; s.DlKbps = -1; s.TestedAt = null;
        s.Link = "";
        s.Link = V2Link.ToLink(s);
        return true;
    }
}
