#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p bin lib32 lib64 artifacts

CFLAGS32="-m32 -fno-pie -no-pie -fno-stack-protector -O0 -Wno-implicit-function-declaration"
CFLAGS64="-fno-pie -no-pie -fno-stack-protector -O0 -Wno-implicit-function-declaration"

gcc $CFLAGS32 -Wl,-z,noexecstack -o bin/ret2text src/ret2text.c
gcc $CFLAGS32 -Wl,-z,execstack    -o bin/ret2shellcode src/ret2shellcode.c
gcc $CFLAGS32 -Wl,-z,noexecstack  -o bin/ret2syscall src/ret2syscall.c src/syscall_gadgets.S
gcc $CFLAGS32 -Wl,-z,noexecstack  -o bin/ret2libc1 src/ret2libc1.c
gcc $CFLAGS32 -Wl,-z,noexecstack  -o bin/ret2libc2 src/ret2libc2.c
gcc $CFLAGS32 -Wl,-z,noexecstack  -o bin/ret2libc3 src/ret2libc3.c
gcc $CFLAGS64 -Wl,-z,noexecstack  -o bin/ret2csu src/ret2csu.c src/csu.S

cp "$(ldd bin/ret2text | awk '/libc\.so\.6/{print $3}')" lib32/libc.so.6
cp "$(ldd bin/ret2csu  | awk '/libc\.so\.6/{print $3}')" lib64/libc.so.6

chmod +x bin/*
for f in bin/*; do
    echo "== $f =="
    file "$f" | sed 's/^/  /'
done
