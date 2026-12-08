using System.Diagnostics;
using Avalonia;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Threading;

namespace Tunnelix.Desktop.Anim;

/// <summary>
/// Shared animation clock – a 1:1 port of the WinForms <c>Anim</c> class. Every running <see cref="Tween"/> is
/// stepped from wall-clock time (not per-frame increments), so motion stays smooth when frames arrive late.
/// Frames come from <see cref="TopLevel.RequestAnimationFrame"/> (v-synced) while anything is animating.
/// Tests switch to <see cref="Manual"/> mode and advance the clock themselves for deterministic frames.
/// </summary>
public static class Anim
{
    static readonly Stopwatch clock = Stopwatch.StartNew();
    static readonly List<IAnimated> active = new();
    static bool scheduled;
    static double manualNow;

    /// <summary>Disable all motion (OS "animations off", the app setting, or tests).</summary>
    public static bool Off { get; set; }

    /// <summary>Test mode: time only moves through <see cref="Advance"/>; frames are stepped synchronously.</summary>
    public static bool Manual { get; set; }

    /// <summary>Window whose render loop provides the frames.</summary>
    public static TopLevel? Host { get; set; }

    public static double Now => Manual ? manualNow : clock.Elapsed.TotalMilliseconds;

    public static int ActiveCount => active.Count;

    /// <summary>Test helper: moves the manual clock forward and steps every running tween.</summary>
    public static void Advance(double ms)
    {
        manualNow += ms;
        Tick();
    }

    public static void Start(IAnimated t)
    {
        if (!active.Contains(t)) active.Add(t);
        Schedule();
    }

    public static void Stop(IAnimated t) => active.Remove(t);

    static void Schedule()
    {
        if (scheduled || Manual || active.Count == 0) return;
        scheduled = true;
        var host = Host;
        if (host != null)
            host.RequestAnimationFrame(_ => { scheduled = false; Tick(); Schedule(); });
        else
            DispatcherTimer.RunOnce(() => { scheduled = false; Tick(); Schedule(); }, TimeSpan.FromMilliseconds(16));
    }

    public static void Tick()
    {
        double now = Now;
        for (int i = active.Count - 1; i >= 0; i--)
        {
            if (i >= active.Count) continue;
            var t = active[i];
            bool more;
            try { more = t.Step(now); } catch { more = false; }
            if (!more) active.Remove(t);
        }
    }

    // ---- easing curves (p in 0..1) – identical to the WinForms app
    public static double EaseOutCubic(double p) => 1 - Math.Pow(1 - p, 3);
    public static double EaseOutQuint(double p) => 1 - Math.Pow(1 - p, 5);
    public static double EaseInOutCubic(double p) => p < .5 ? 4 * p * p * p : 1 - Math.Pow(-2 * p + 2, 3) / 2;
    public static double EaseOutBack(double p) { const double c1 = 1.4, c3 = c1 + 1; return 1 + c3 * Math.Pow(p - 1, 3) + c1 * Math.Pow(p - 1, 2); }
}

/// <summary>An animated double. <see cref="To"/> glides to a new value; <c>onFrame</c> runs on every frame.</summary>
/// <summary>Anything stepped by the shared clock; return false from Step when finished.</summary>
public interface IAnimated { bool Step(double now); }

public sealed class Tween : IAnimated
{
    readonly Action onFrame;
    double from, to, t0, dur;
    Func<double, double> ease = Anim.EaseOutCubic;
    public double Value { get; private set; }
    public double Target => to;
    public bool Running { get; private set; }

    public Tween(double initial, Action onFrame) { Value = from = to = initial; this.onFrame = onFrame; }

    public void To(double target, int ms = 180, Func<double, double>? easing = null)
    {
        if (Math.Abs(target - to) < 1e-4 && (Running || Math.Abs(Value - target) < 1e-4)) return;
        from = Value; to = target; t0 = Anim.Now; dur = ms; ease = easing ?? Anim.EaseOutCubic;
        if (Anim.Off || ms <= 0) { Set(target); onFrame(); return; }
        Running = true;
        Anim.Start(this);
    }

    /// <summary>Jump without animating.</summary>
    public void Set(double v) { Value = from = to = v; Running = false; Anim.Stop(this); }

    public bool Step(double now)
    {
        double p = dur <= 0 ? 1 : Math.Clamp((now - t0) / dur, 0, 1);
        Value = from + (to - from) * ease(p);
        if (p >= 1) { Value = to; Running = false; }
        onFrame();
        return Running;
    }

    /// <summary>A tween that writes its value into a styled property of <paramref name="target"/>.</summary>
    public static Tween For(AvaloniaObject target, AvaloniaProperty<double> prop, double initial = 0)
    {
        Tween? t = null;
        t = new Tween(initial, () => target.SetValue(prop, t!.Value));
        target.SetValue(prop, initial);
        return t;
    }
}

/// <summary>The WinForms easing curves as Avalonia <see cref="Easing"/>s (for AXAML transitions / keyframes).</summary>
public sealed class EaseOutBackEasing : Easing { public override double Ease(double p) => Anim.EaseOutBack(p); }
public sealed class EaseOutQuintEasing : Easing { public override double Ease(double p) => Anim.EaseOutQuint(p); }
public sealed class EaseOutCubicEasing : Easing { public override double Ease(double p) => Anim.EaseOutCubic(p); }
public sealed class EaseInOutCubicEasing : Easing { public override double Ease(double p) => Anim.EaseInOutCubic(p); }
