using Avalonia;
using Avalonia.Input;
using Avalonia.Interactivity;
using Tunnelix.Desktop.Anim;

namespace Tunnelix.Desktop.Controls;

/// <summary>
/// Eased hover / press amounts (0..1) – the WinForms <c>DrawnControl</c> behaviour: fades in on pointer-enter in
/// 140 ms, out on leave in 260 ms; press goes down in 90 ms and back in 220 ms (160 ms when the pointer leaves).
/// The values are written into two styled properties that the control themes bind to (overlay opacities).
/// </summary>
public sealed class HoverPress
{
    public readonly Tween Hover, Press;

    public HoverPress(InputElement c, StyledProperty<double> hoverProp, StyledProperty<double> pressProp)
    {
        Hover = Tween.For(c, hoverProp);
        Press = Tween.For(c, pressProp);
        c.AddHandler(InputElement.PointerEnteredEvent, (_, _) => Hover.To(1, 140), RoutingStrategies.Direct, true);
        c.AddHandler(InputElement.PointerExitedEvent, (_, _) => { Hover.To(0, 260); Press.To(0, 160); }, RoutingStrategies.Direct, true);
        c.AddHandler(InputElement.PointerPressedEvent, (_, e) =>
        {
            if (e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) Press.To(1, 90);
        }, RoutingStrategies.Tunnel | RoutingStrategies.Bubble, true);
        c.AddHandler(InputElement.PointerReleasedEvent, (_, _) => Press.To(0, 220), RoutingStrategies.Tunnel | RoutingStrategies.Bubble, true);
        c.AddHandler(InputElement.PointerCaptureLostEvent, (_, _) => Press.To(0, 220), RoutingStrategies.Direct, true);
    }
}
