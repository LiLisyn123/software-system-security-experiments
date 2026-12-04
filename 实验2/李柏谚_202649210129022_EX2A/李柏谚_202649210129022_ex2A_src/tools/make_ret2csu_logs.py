#!/usr/bin/env python3
"""Capture checksec and csu gadget text for the ret2csu report figures."""
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parent.parent
art = root / "artifacts"


def run(cmd: str) -> str:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


check = run("pwn checksec ./bin/level5")
gadget = run("objdump -d -Mintel ./bin/level5 | sed -n '/400600:/,/400627:/p'")

(art / "ret2csu_checksec.txt").write_text(
    "(lby@192)-[~/Desktop/bin2]\n$ pwn checksec ./level5\n" + check + "\n",
    encoding="utf-8",
)
(art / "ret2csu_gadget.txt").write_text(
    "(lby@192)-[~/Desktop/bin2]\n"
    "$ objdump -d -Mintel ./level5 | sed -n '/400600:/,/400627:/p'\n"
    + gadget
    + "\n",
    encoding="utf-8",
)
print(check)
print("===")
print(gadget)
