using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Media;
using Tunnelix.Desktop.Anim;
using A = Tunnelix.Desktop.Anim.Anim;
using Tunnelix.Desktop.Theme;
using Tunnelix.Desktop.ViewModels;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// Big round connect / disconnect button (WinForms <c>PowerButton</c>): three halo rings, a gradient core,
/// a 450 ms colour morph between states, and while busy a 1.5 s pulse of the rings plus a spinning 80° arc.
/// The shapes are declared in the control theme; their geometry / colours are computed here exactly as before.
/// </summary>
public class PowerButton : Button
{
    public static readonly StyledProperty<VpnState> StateProperty = AvaloniaProperty.Register<PowerButton, VpnState>(nameof(State));
    public static readonly StyledProperty<double> HoverTProperty = AvaloniaProperty.Register<PowerButton, double>(nameof(HoverT));
    public static readonly StyledProperty<double> PressTProperty = AvaloniaProperty.Register<PowerButton, double>(nameof(PressT));
    public static readonly StyledProperty<double> MorphProperty = AvaloniaProperty.Register<PowerButton, double>(nameof(Morph), 1);
    public static readonly StyledProperty<double> PhaseProperty = AvaloniaProperty.Register<PowerButton, double>(nameof(Phase));

    public VpnState State { get => GetValue(StateProperty); set => SetValue(StateProperty, value); }
    public double HoverT { get => GetValue(HoverTProperty); set => SetValue(HoverTProperty, value); }
    public double PressT { get => GetValue(PressTProperty); set => SetValue(PressTProperty, value); }
    /// <summary>0..1 cross-fade from the previous state's colours.</summary>
    public double Morph { get => GetValue(MorphProperty); set => SetValue(MorphProperty, value); }
    /// <summary>0..1 position in the 1.5 s busy cycle.</summary>
    public double Phase { get => GetValue(PhaseProperty); set => SetValue(PhaseProperty, value); }

    readonly Tween morph;
    readonly Pulse pulse;
    VpnState fromState = VpnState.Disconnected, shownState = VpnState.Disconnected;
    Ellipse? halo1, halo2, halo3, core, coreStroke;
    Arc? spin, glyphArc;
    Line? glyphLine;

    public PowerButton()
    {
        _ = new HoverPress(this, HoverTProperty, PressTProperty);
        morph = Tween.For(this, MorphProperty, 1);
        pulse = new Pulse(this);
        Cursor = new Cursor(StandardCursorType.Hand);
        ActualThemeVariantChanged += (_, _) => Update();
    }

    static bool Busy(VpnState s) => s is VpnState.Connecting or VpnState.Reconnecting or VpnState.Disconnecting;

    /// <summary>Drives <see cref="Phase"/> from the shared clock while the state is busy (WinForms: 16 ms timer).</summary>
    sealed class Pulse(PowerButton b) : IAnimated
    {
        public bool On;
        public bool Step(double now)
        {
            if (!On) return false;
            b.Phase = now / 1500.0 % 1.0;
            return true;
        }
    }

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);
        halo1 = e.NameScope.Find<Ellipse>("PART_Halo1");
        halo2 = e.NameScope.Find<Ellipse>("PART_Halo2");
        halo3 = e.NameScope.Find<Ellipse>("PART_Halo3");
        core = e.NameScope.Find<Ellipse>("PART_Core");
        coreStroke = e.NameScope.Find<Ellipse>("PART_CoreStroke");
        spin = e.NameScope.Find<Arc>("PART_Spin");
        glyphArc = e.NameScope.Find<Arc>("PART_GlyphArc");
        glyphLine = e.NameScope.Find<Line>("PART_GlyphLine");
        Update();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == StateProperty)
        {
            var value = State;
            if (value == shownState) return;
            fromState = shownState; shownState = value;
            morph.Set(0); Morph = 0; morph.To(1, 450, A.EaseInOutCubic);
            bool busy = Busy(value);
            if (busy && !pulse.On) { pulse.On = true; pulse.Step(A.Now); A.Start(pulse); }
            if (!busy && pulse.On) { pulse.On = false; A.Stop(pulse); Phase = 0; }
            Update();
        }
        else if (change.Property == MorphProperty || change.Property == PhaseProperty || change.Property == HoverTProperty ||
                 change.Property == PressTProperty || change.Property == BoundsProperty) Update();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (pulse.On) A.Stop(pulse);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (pulse.On) A.Start(pulse);
    }

    static Color StateColor(Palette P, VpnState s) => s switch { VpnState.Connected => P.Green, VpnState.Disconnected => P.Accent, _ => P.Orange };
    static Color Face1(Palette P, VpnState s) => s == VpnState.Disconnected ? P.Accent : StateColor(P, s);
    static Color Face2(Palette P, VpnState s) => s == VpnState.Disconnected ? P.Accent2 : Palette.Mix(StateColor(P, s), Colors.Black, .25);

    static void Place(Control c, double cx, double cy, double r)
    {
        Canvas.SetLeft(c, cx - r); Canvas.SetTop(c, cy - r);
        c.Width = r * 2; c.Height = r * 2;
    }

    void Update()
    {
        if (core == null || halo1 == null || halo2 == null || halo3 == null || coreStroke == null || spin == null || glyphArc == null || glyphLine == null) return;
        var P = Palette.Of(this);
        var state = shownState;
        double size = Math.Min(Bounds.Width, Bounds.Height);
        if (size <= 0) return;
        double cx = Bounds.Width / 2, cy = Bounds.Height / 2;
        double m = Morph, phase = Phase, hov = HoverT, prs = PressT;
        bool busy = Busy(state);
        var c = Palette.Mix(StateColor(P, fromState), StateColor(P, state), m);
        size *= 1 + .025 * hov - .03 * prs;   // gentle hover lift / press squash

        // outer halo rings (largest first)
        var rings = new[] { halo3, halo2, halo1 };
        for (int i = 3; i >= 1; i--)
        {
            double rr = size / 2 - 2 - (3 - i) * 9;
            int a = state == VpnState.Disconnected ? 10 + (3 - i) * 8 : 16 + (3 - i) * 12;
            if (busy) a = (int)(a * (0.55 + 0.45 * Math.Sin(phase * 2 * Math.PI + i)));
            var ring = rings[3 - i];
            Place(ring, cx, cy, Math.Max(0, rr));
            ring.Fill = new SolidColorBrush(Palette.WithAlpha(c, a));
        }

        // core with a 45° gradient
        double coreR = size / 2 - 30;
        var a1 = Palette.Mix(Face1(P, fromState), Face1(P, state), m);
        var a2 = Palette.Mix(Face2(P, fromState), Face2(P, state), m);
        a1 = Palette.Mix(Palette.Mix(a1, Colors.White, .08 * hov), Colors.Black, .12 * prs);
        a2 = Palette.Mix(Palette.Mix(a2, Colors.White, .08 * hov), Colors.Black, .12 * prs);
        Place(core, cx, cy, coreR);
        core.Fill = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(a1, 0), new GradientStop(a2, 1) },
        };
        // GDI strokes are centred on the outline; Avalonia shapes stroke inside their bounds → grow by half the pen
        Place(coreStroke, cx, cy, coreR + .75);

        // spinning arc while busy
        spin.IsVisible = busy;
        if (busy)
        {
            double ar = size / 2 - 14;
            Place(spin, cx, cy, ar + 1.5);
            spin.Stroke = new SolidColorBrush(c);
            spin.StartAngle = phase * 360;
            spin.SweepAngle = 80;
        }

        // power glyph (vector, crisp at any DPI)
        double gr = coreR * 0.42, pen = Math.Max(2.5, coreR * 0.085);
        Place(glyphArc, cx, cy + coreR * 0.05, gr + pen / 2);
        glyphArc.StrokeThickness = pen;
        glyphArc.StartAngle = -60;
        glyphArc.SweepAngle = 300;
        glyphLine.StrokeThickness = pen;
        glyphLine.StartPoint = new Point(cx, cy - gr - coreR * 0.1);
        glyphLine.EndPoint = new Point(cx, cy - coreR * 0.02);
    }
}
