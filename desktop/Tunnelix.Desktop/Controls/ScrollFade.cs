using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.VisualTree;
using Tunnelix.Desktop.Anim;
using A = Tunnelix.Desktop.Anim.Anim;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// v2.0.1: every scroll bar in the app stays hidden until its content scrolls (wheel, keys, drag, code) or the pointer
/// rests on its lane; it then fades in, and fades out again ~1.1 s after the last scroll once the pointer has left
/// and no drag is running. The look itself (opacity + transition) lives in the ScrollBar theme (Styles/Forms.axaml):
/// a bar with the "show" class or under the pointer is opaque, otherwise transparent.
/// The countdown runs on the app's animation clock, so it costs nothing while every bar is idle.
/// </summary>
public static class ScrollFade
{
    public const string ShowClass = "show";
    public static double HideAfterMs { get; set; } = 1100;

    static readonly ConditionalWeakTable<ScrollBar, Fader> faders = new();
    static bool installed;

    public static void Install()
    {
        if (installed) return;
        installed = true;
        RangeBase.ValueProperty.Changed.AddClassHandler<ScrollBar>((bar, e) =>
        {
            if (e.OldValue is double o && e.NewValue is double n && Math.Abs(o - n) < 0.01) return;
            Poke(bar);
        });
        // while hovered / dragged the countdown pauses; it restarts when the pointer leaves or the drag ends
        InputElement.PointerExitedEvent.AddClassHandler<ScrollBar>((bar, _) => { if (bar.Classes.Contains(ShowClass)) Poke(bar); });
        Thumb.DragCompletedEvent.AddClassHandler<ScrollBar>((bar, _) => Poke(bar));
    }

    /// <summary>Shows the bar now and (re)starts its hide countdown.</summary>
    public static void Poke(ScrollBar bar)
    {
        if (!bar.IsVisible || bar.Maximum <= bar.Minimum) return;
        bar.Classes.Add(ShowClass);
        var f = faders.GetValue(bar, b => new Fader(b));
        f.Deadline = A.Now + HideAfterMs;
        A.Start(f);
    }

    sealed class Fader : IAnimated
    {
        readonly WeakReference<ScrollBar> bar;
        public double Deadline;
        public Fader(ScrollBar b) => bar = new WeakReference<ScrollBar>(b);

        public bool Step(double now)
        {
            if (!bar.TryGetTarget(out var b)) return false;
            if (b.IsPointerOver || Dragging(b)) return false;   // paused – PointerExited / DragCompleted pokes again
            if (now < Deadline) return true;
            b.Classes.Remove(ShowClass);
            return false;
        }
    }

    static bool Dragging(ScrollBar bar) =>
        bar.GetVisualDescendants().OfType<Thumb>().Any(th => th.Classes.Contains(":pressed"));
}
