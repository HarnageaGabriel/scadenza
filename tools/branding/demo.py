"""Render the captured transcript tools/branding/demo.txt as docs/assets/demo.gif.

Usage: python tools/branding/demo.py

Commands (lines starting with "$ ") are animated as typed; output lines appear
one by one. Palette matches the dark theme in tools/branding/readme_art.py.
"""
# Needs Pillow 10.1 or later (pip install pillow); Consolas is used when present.
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
COLS, SIZE, PAD, LH = 144, 15, 16, 21
BG, FG, PROMPT = "#0D1117", "#E6EDF3", "#0FA3B1"
TYPE_MS, OUT_MS, HOLD_MS = 45, 35, 6000

try:
    font = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", SIZE)
except OSError:
    font = ImageFont.load_default(SIZE)


def wrap(s):
    return [s[i:i + COLS] for i in range(0, len(s), COLS)] or [""]


steps, durations, rows = [[]], [400], []
for ln in (ROOT / "tools/branding/demo.txt").read_text(encoding="utf-8").splitlines():
    if ln.startswith("$ "):
        cmd = ln[2:]
        for k in range(1, len(cmd) + 1):
            steps.append(rows + [[("$ ", PROMPT), (cmd[:k], FG)]])
            durations.append(TYPE_MS)
        rows = rows + [[("$ ", PROMPT), (cmd, FG)]]
    else:
        rows = rows + [[(chunk, FG)] for chunk in wrap(ln)]
        steps.append(rows)
        durations.append(OUT_MS)
durations[-1] = HOLD_MS

w = int(font.getlength("0" * COLS)) + 2 * PAD
h = len(rows) * LH + 2 * PAD
frames = []
for step in steps:
    im = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(im)
    for i, row in enumerate(step):
        x = PAD
        for text, color in row:
            d.text((x, PAD + i * LH), text, font=font, fill=color)
            x += font.getlength(text)
    frames.append(im.quantize(colors=16))

out = ROOT / "docs/assets/demo.gif"
out.parent.mkdir(parents=True, exist_ok=True)
frames[0].save(out, save_all=True, append_images=frames[1:],
               duration=durations, loop=0, optimize=True)
print(f"ok {out} {out.stat().st_size} bytes, {len(frames)} frames, {w}x{h}")