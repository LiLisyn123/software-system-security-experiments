#!/usr/bin/env python3
"""Run all seven 2A exploits and write per-exploit logs."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG = ROOT.parent / "artifacts"
SCRIPTS = [
    "exp_ret2text.py",
    "exp_ret2shellcode.py",
    "exp_ret2syscall.py",
    "exp_ret2libc1.py",
    "exp_ret2libc2.py",
    "exp_ret2libc3.py",
    "exp_ret2csu.py",
]


def main() -> int:
    LOG.mkdir(parents=True, exist_ok=True)
    failed = 0
    for script in SCRIPTS:
        print(f"\n===== {script} =====")
        result = subprocess.run(
            [sys.executable, str(ROOT / script)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = result.stdout + result.stderr
        print(out, end="")
        (LOG / f"{script.removesuffix('.py')}.log").write_text(out, encoding="utf-8")
        if result.returncode != 0 or "__PWNED__" not in out:
            failed += 1
            print(f"[FAIL] {script} (exit {result.returncode})")
        else:
            print(f"[OK] {script}")
    print(f"\n{len(SCRIPTS) - failed}/{len(SCRIPTS)} exploits succeeded")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
