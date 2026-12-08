#!/usr/bin/env python3
"""Rebuilds desktop/Tunnelix.Desktop/Assets/Fonts/FluentSystemIcons-Regular.ttf (Linux icon font, MIT) with only the
codepoints listed in Theme/Glyph.cs BundledCodepoints.  Usage: python3 tools/subset-icons.py <full FluentSystemIcons-Regular.ttf>
(download: https://raw.githubusercontent.com/microsoft/fluentui-system-icons/main/fonts/FluentSystemIcons-Regular.ttf)"""
import re, sys, pathlib
from fontTools import subset
root = pathlib.Path(__file__).resolve().parent.parent / "desktop" / "Tunnelix.Desktop"
src = (root / "Theme" / "Glyph.cs").read_text()
block = src[src.index("BundledCodepoints"):]
block = block[block.index("{") + 1:block.index("};")]
cps = sorted({int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]+)", block)})
opts = subset.Options(); opts.layout_features = []; opts.name_IDs = ["*"]; opts.notdef_outline = True
font = subset.load_font(sys.argv[1], opts)
s = subset.Subsetter(opts); s.populate(unicodes=cps); s.subset(font)
out = root / "Assets" / "Fonts" / "FluentSystemIcons-Regular.ttf"
subset.save_font(font, str(out), opts)
print(f"{len(cps)} glyphs -> {out} ({out.stat().st_size} bytes)")
