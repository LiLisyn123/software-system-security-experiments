#!/usr/bin/env python3
"""Render ret2csu transcripts as terminal-style PNGs."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "artifacts"
FIG = ROOT / "report" / "figures"
CONSOLAS = r"C:\Windows\Fonts\consola.ttf"
CONSOLAS_BOLD = r"C:\Windows\Fonts\consolab.ttf"

CASES = [
    ("ret2csu_checksec.txt", "ret2csu_checksec.png"),
    ("ret2csu_gadget.txt", "ret2csu_gadget.png"),
    ("ret2csu_success.txt", "ret2csu_success.png"),
]


def render(src: str, dst: str) -> Path:
    text = (ART / src).read_text(encoding="utf-8").strip("\n")
    width, left, top, line_height = 1200, 28, 26, 29
    body = ImageFont.truetype(CONSOLAS, 20)
    max_width = width - 2 * left
    lines: list[str] = []
    for raw in text.splitlines() or [""]:
        chunk = ""
        for ch in raw:
            if body.getlength(chunk + ch) <= max_width:
                chunk += ch
            else:
                lines.append(chunk)
                chunk = ch
        lines.append(chunk)
    height = top + line_height * len(lines) + 26
    img = Image.new("RGB", (width, height), (12, 16, 22))
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, width - 1, height - 1), outline=(52, 61, 72), width=1)
    y = top
    for line in lines:
        color = (210, 218, 227)
        if line.startswith("(lby@192)"):
            color = (63, 185, 80)
        elif line.startswith("$"):
            color = (121, 192, 255)
        elif "__PWNED__" in line:
            color = (63, 185, 80)
        elif line.startswith("[+]"):
            color = (63, 185, 80)
        elif line.startswith("[*]"):
            color = (121, 192, 255)
        elif line.startswith("uid="):
            color = (210, 168, 255)
        draw.text((left, y), line, font=body, fill=color)
        y += line_height
    FIG.mkdir(parents=True, exist_ok=True)
    path = FIG / dst
    img.save(path)
    return path


def main() -> int:
    for src, dst in CASES:
        print(render(src, dst))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
