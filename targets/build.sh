#!/bin/sh
# Build the freestanding x86-64 Mach-O test targets (no libc, raw syscalls).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/bin"

CFLAGS="-target x86_64-apple-macos11 -ffreestanding -fno-stack-protector -fno-pie -fno-omit-frame-pointer -fno-asynchronous-unwind-tables"

build() {
    name=$1
    opt=$2
    src=$3
    clang $CFLAGS -$opt -c "$here/$src" -o "$here/bin/$name.o"
    ld -arch x86_64 -static -e __start -o "$here/bin/$name" "$here/bin/$name.o"
    rm -f "$here/bin/$name.o"
    echo "built $here/bin/$name (-$opt)"
}

build stack_smash    O0 stack_smash.c
build stack_smash_O1 O1 stack_smash.c
build license        O0 license.c
build dispatch       O0 dispatch.c
