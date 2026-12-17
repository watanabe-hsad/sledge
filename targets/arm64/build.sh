#!/bin/sh
# Build native Apple Silicon ARM64 Mach-O test targets (raw syscalls via svc #0x80).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/bin"

CFLAGS="-arch arm64 -fno-stack-protector -fno-omit-frame-pointer -fno-asynchronous-unwind-tables -nostdlib -e __start -lSystem"

build() {
    name=$1
    opt=$2
    src=$3
    clang $CFLAGS -$opt "$here/$src" -o "$here/bin/$name"
    echo "built $here/bin/$name (-$opt, arm64)"
}

build license_arm64  O0 license_arm64.c
build stack_arm64    O0 stack_arm64.c
build dispatch_arm64 O0 dispatch_arm64.c
