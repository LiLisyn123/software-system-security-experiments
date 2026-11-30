#!/usr/bin/env python3
"""Render exploit logs as terminal-style PNGs for the 2A report."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "artifacts"
OUT = LOGS / "img"
CONSOLAS = r"C:\Windows\Fonts\consola.ttf"
CONSOLAS_BOLD = r"C:\Windows\Fonts\consolab.ttf"
MSYH = r"C:\Windows\Fonts\msyhbd.ttc"

CASES = [
    ("ret2text", "01_ret2text.png", "ret2text：返回到已有后门"),
    ("ret2shellcode", "02_ret2shellcode.png", "ret2shellcode：固定 RWX 映射"),
    ("ret2syscall", "03_ret2syscall.png", "ret2syscall：int 0x80 系统调用"),
    ("ret2libc1", "04_ret2libc1.png", "ret2libc1：system@plt + /bin/sh"),
    ("ret2libc2", "05_ret2libc2.png", "ret2libc2：gets 写入 /bin/sh"),
    ("ret2libc3", "06_ret2libc3.png", "ret2libc3：泄露 libc 后二次利用"),
    ("ret2csu", "07_ret2csu.png", "ret2csu：csu gadget 调用 write/system"),
]


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def render(title: str, log_name: str, out_name: str) -> Path:
    text = (LOGS / f"exp_{log_name}.log").read_text(encoding="utf-8").strip("\n")
    width = 1200
    left = 30
    top = 100
    line_height = 34
    body_size = 22
    max_text_width = width - 2 * left
    raw_lines = text.splitlines() or [""]
    lines = []
    body_font = font(CONSOLAS, body_size)
    for raw in raw_lines:
        if not raw:
            lines.append("")
            continue
        chunk = ""
        for ch in raw:
            if body_font.getlength(chunk + ch) <= max_text_width:
                chunk += ch
            else:
                lines.append(chunk)
                chunk = ch
        lines.append(chunk)
    height = top + line_height * len(lines) + 38

    img = Image.new("RGB", (width, height), (13, 17, 23))
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, width, 78), fill=(22, 27, 34))
    draw.rectangle((0, 78, width, 80), fill=(48, 54, 61))
    draw.text((left, 22), title, font=font(MSYH, 26), fill=(230, 237, 243))
    draw.text((left, 57), "Ubuntu 24.04 / i386 & amd64 / pwntools 4.12", font=font(CONSOLAS, 16), fill=(139, 148, 158))
    draw.text((width - 170, 28), "NetSniffer Lab", font=font(CONSOLAS_BOLD, 16), fill=(88, 166, 255))

    y = top
    for line in lines:
        color = (201, 209, 217)
        if "__PWNED__" in line:
            color = (63, 185, 80)
        elif line.startswith("[*]"):
            color = (121, 192, 255)
        elif line.startswith("uid="):
            color = (210, 168, 255)
        draw.text((left, y), line, font=body_font, fill=color)
        y += line_height

    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / out_name
    img.save(path)
    return path


def main() -> int:
    for log_name, out_name, title in CASES:
        path = render(title, log_name, out_name)
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
