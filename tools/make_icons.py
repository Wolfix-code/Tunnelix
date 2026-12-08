#!/usr/bin/env python3
"""Renders the Tunnelix icon (arch + dot on a gradient squircle) at any size from exact geometry.
Outputs: art/icon_1024.png, Android legacy mipmaps, Windows app.ico."""
from PIL import Image
import numpy as np, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def cov(sd, aa):  # signed distance (px, negative inside) -> coverage
    return np.clip(0.5 - sd / aa, 0, 1)

def render(size, pad=0.0, bg=True):
    S = size
    y, x = np.mgrid[0:S, 0:S].astype(np.float64)
    k = S / 1024.0 * (1 - 2 * pad)
    X = (x + 0.5 - S / 2) / k + 512; Y = (y + 0.5 - S / 2) / k + 512   # design space 0..1024
    aa = 1.0 / k                                                        # 1 px in design units
    # background squircle (superellipse n=4.2) with radial glow from bottom-centre
    n = 3.6; r = 512.0
    se = (np.abs((X - 512) / r) ** n + np.abs((Y - 512) / r) ** n) ** (1 / n)
    a_bg = cov((se - 1) * r, aa)
    d = np.clip(np.sqrt(((X - 512) / 1024) ** 2 + ((Y - 1024) / 1024) ** 2) / 1.05, 0, 1)[..., None]
    c0 = np.array([0x4D, 0x66, 0xF2]); c1 = np.array([0x3A, 0x3F, 0xB0]); c2 = np.array([0x2A, 0x1F, 0x6C])
    col = np.where(d < 0.5, c0 + (c1 - c0) * (d / 0.5), c1 + (c2 - c1) * ((d - 0.5) / 0.5))
    # glyph: arch = stroke of (upper half circle + two vertical legs), round caps; plus a dot
    cx, cy, R, w, leg = 512.0, 486.0, 127.0, 92.0, 575.0
    # distance to centre-line path
    ang_up = Y <= cy
    d_arc = np.abs(np.hypot(X - cx, Y - cy) - R)
    yl = np.clip(Y, cy, leg)
    d_l = np.hypot(X - (cx - R), Y - yl); d_r = np.hypot(X - (cx + R), Y - yl)
    d_path = np.minimum(np.where(ang_up, d_arc, np.inf), np.minimum(d_l, d_r))
    a_arch = cov(d_path - w / 2, aa)
    a_dot = cov(np.hypot(X - 512, Y - 662) - 53, aa)
    a_g = np.maximum(a_arch, a_dot)
    if bg:
        rgb = col * (1 - a_g[..., None]) + 255 * a_g[..., None]
        alpha = a_bg
    else:
        rgb = np.full((S, S, 3), 255.0); alpha = a_g
    out = np.dstack([rgb, alpha[..., None] * 255]).round().astype(np.uint8)
    return Image.fromarray(out, 'RGBA')

def hi(size, pad=0.0, bg=True):  # supersample small sizes for smoother gradients/edges
    f = 4 if size < 256 else 1
    return render(size * f, pad, bg).resize((size, size), Image.LANCZOS) if f > 1 else render(size, pad, bg)

if __name__ == '__main__':
    render(1024).save(f'{ROOT}/art/icon_1024.png')
    for name, sz in [('mdpi', 48), ('hdpi', 72), ('xhdpi', 96), ('xxhdpi', 144), ('xxxhdpi', 192)]:
        hi(sz, pad=0.04).save(f'{ROOT}/android/app/src/main/res/mipmap-{name}/ic_launcher.png')
    sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
    imgs = [hi(s, pad=0.02) for s in sizes]
    imgs[-1].save(f'{ROOT}/desktop/Tunnelix.Desktop/Assets/app.ico', sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
    hi(256, bg=False).save(f'{ROOT}/art/glyph_white_256.png')
    print('icons written')
