#!/bin/sh
# Build all 5 classic CTF challenges for BOTH x86-64 Mach-O and Apple Silicon ARM64 Mach-O.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/bin/x86_64" "$here/bin/arm64"

X64_CFLAGS="-target x86_64-apple-macos11 -ffreestanding -fno-stack-protector -fno-pie -fno-omit-frame-pointer -fno-asynchronous-unwind-tables -O0"
ARM_CFLAGS="-arch arm64 -fno-stack-protector -fno-omit-frame-pointer -fno-asynchronous-unwind-tables -nostdlib -e __start -lSystem -O0"

for name in maze_ctf bomb_recursion bomb_cipher arx_cipher switch_vm; do
    clang $X64_CFLAGS -c "$here/$name.c" -o "$here/bin/x86_64/$name.o"
    ld -arch x86_64 -static -e __start -o "$here/bin/x86_64/$name" "$here/bin/x86_64/$name.o"
    rm -f "$here/bin/x86_64/$name.o"

    clang $ARM_CFLAGS "$here/$name.c" -o "$here/bin/arm64/$name"
    echo "built $name (x86_64 + arm64)"
done
