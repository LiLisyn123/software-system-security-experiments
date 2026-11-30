#!/usr/bin/env python3
"""Shared helpers for the Experiment 2A exploit scripts."""

from __future__ import annotations

import time
import warnings
from pathlib import Path

from pwn import ELF, context, process

warnings.filterwarnings("ignore", category=BytesWarning)

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
LIBC32 = ROOT / "lib32" / "libc.so.6"
LIBC64 = ROOT / "lib64" / "libc.so.6"

context.log_level = "error"
context.arch = "i386"


def elf(name: str, bits: int = 32) -> ELF:
    context.clear(arch="i386" if bits == 32 else "amd64")
    context.log_level = "error"
    return ELF(str(BIN / name), checksec=False)


def start(name: str, bits: int = 32):
    e = elf(name, bits)
    return e, process(str(e.path))


def prove(p, timeout: float = 2.0) -> str:
    """Send a marker to the spawned shell and return/prove its output."""
    time.sleep(0.25)
    p.sendline(b"echo __PWNED__; id; exit")
    time.sleep(0.4)
    data = p.recvall(timeout=timeout)
    text = data.decode("latin-1", "replace")
    print(text, end="")
    if "__PWNED__" not in text:
        raise SystemExit("exploit did not produce the PWNED marker")
    return text
