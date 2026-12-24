#!/usr/bin/env python3
"""Render assets/demo.gif (~20s terminal demo) from REAL command output.

Scenes: gate-first query slice, validate catching an expired record,
MCP tools/call abstaining on no match. Requires Pillow (dev-only;
the SDK itself stays stdlib-only). Run from repo root:
    python3 assets/make_demo_gif.py
"""
import json
import subprocess
import sys
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).parent.parent
W, H, BG, FG, GREEN, RED, DIM = 880, 510, (13, 17, 23), (230, 237, 243), \
    (63, 185, 80), (248, 81, 73), (139, 148, 158)
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 17)
BOLD = ImageFont.truetype(
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 17)


def run(args, stdin=None):
    p = subprocess.run(args, input=stdin, capture_output=True, text=True,
                       cwd=ROOT)
    return (p.stdout + p.stderr).strip(), p.returncode


def scenes():
    out, _ = run([sys.executable, "capri_sdk.py", "query",
                  "examples/rules.capri", "can", "I", "send", "email"])
    yield ("$ python3 capri_sdk.py query examples/rules.capri can I send email",
           [(out, GREEN), ("# gate-first slice: 1 record, not the whole file", DIM)])
    out, code = run([sys.executable, "capri_sdk.py", "validate",
                     "examples/coding-assistant.capri"])
    yield ("$ python3 capri_sdk.py validate examples/coding-assistant.capri",
           [(out, RED), (f"# exit {code}: expired record caught, re-verify before use", DIM)])
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "capri_query",
                      "arguments": {"text": "@1 g ev=verified !email Never send email\n",
                                    "q": "zzzqqq"}}}
    out, _ = run([sys.executable, "mcp_server.py"], stdin=json.dumps(req) + "\n")
    yield ("$ echo '<MCP tools/call capri_query, no match>' | python3 mcp_server.py",
           [(out, FG), ("# abstain: true — no verified rule, no guessing", DIM)])


def frame(lines):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([8, 8, W - 8, H - 8], 12, outline=(48, 54, 61), width=2)
    for i, c in enumerate([(248, 81, 73), (210, 153, 34), (63, 185, 80)]):
        d.ellipse([24 + i * 26, 22, 38 + i * 26, 36], fill=c)
    d.text((110, 20), ".capri terminal demo", font=FONT, fill=DIM)
    y = 64
    for text, color in lines:
        for part in textwrap.wrap(text, 82) or [""]:
            d.text((28, y), part, font=BOLD if text.startswith("$") else FONT,
                   fill=color)
            y += 26
        y += 6
    return img


def main():
    frames, durations = [], []
    shown = []
    for cmd, outputs in scenes():
        # type the command in chunks
        for n in range(0, len(cmd) + 1, 14):
            frames.append(frame(shown + [(cmd[:n] + "▌", FG)]))
            durations.append(90)
        shown.append((cmd, FG))
        for text, color in outputs:
            shown.append((text, color))
            frames.append(frame(shown))
            durations.append(1400)
        frames.append(frame(shown))
        durations.append(1600)
        shown.append(("", FG))
    frames.append(frame(shown + [("# MIT · 1 stdlib file + MCP server", GREEN)]))
    durations.append(2400)
    out = ROOT / "assets" / "demo.gif"
    frames[0].save(out, save_all=True, append_images=frames[1:],
                   duration=durations, loop=0, optimize=True)
    print(f"{out} {out.stat().st_size} bytes, {len(frames)} frames, "
          f"{sum(durations) / 1000:.1f}s")


if __name__ == "__main__":
    main()
