#!/bin/sh
# Build the freestanding Linux x86-64 challenge binaries.
# Uses host gcc on Linux; otherwise one Docker container (musl) for all targets.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
mkdir -p targets/linux/bin

CFLAGS="-nostdlib -static -no-pie -O0 -fno-stack-protector -fcf-protection=none"

if [ "$(uname -s)" = "Linux" ] && command -v gcc >/dev/null 2>&1; then
    gcc $CFLAGS targets/linux/pointer_call.c -o targets/linux/bin/pointer_call
    gcc $CFLAGS targets/linux/rop_only.c -o targets/linux/bin/rop_only
    gcc $CFLAGS targets/linux/mul_overflow.c -o targets/linux/bin/mul_overflow
    gcc $CFLAGS targets/linux/heap_overflow.c -o targets/linux/bin/heap_overflow
    gcc $CFLAGS -include challenges/csaw2018_getit/compat.h \
        challenges/csaw2018_getit/original.c \
        challenges/csaw2018_getit/runtime.c \
        -o targets/linux/bin/getit_port
else
    docker run --rm --label sledge=1 --platform linux/amd64 \
        -v "$root:/w" -w /w alpine:3.20 sh -c "
apk add --no-cache gcc musl-dev >/dev/null 2>&1 || exit 1
set -e
gcc $CFLAGS targets/linux/pointer_call.c -o targets/linux/bin/pointer_call
gcc $CFLAGS targets/linux/rop_only.c -o targets/linux/bin/rop_only
gcc $CFLAGS targets/linux/mul_overflow.c -o targets/linux/bin/mul_overflow
gcc $CFLAGS targets/linux/heap_overflow.c -o targets/linux/bin/heap_overflow
gcc $CFLAGS -include challenges/csaw2018_getit/compat.h \
    challenges/csaw2018_getit/original.c \
    challenges/csaw2018_getit/runtime.c \
    -o targets/linux/bin/getit_port
"
fi
echo "built targets/linux/bin/{pointer_call,rop_only,mul_overflow,heap_overflow,getit_port}"
