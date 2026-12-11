#!/bin/sh
# Build the freestanding Linux x86-64 challenge binaries.
# Uses the host gcc on Linux, Docker (alpine/musl) everywhere else.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
mkdir -p targets/linux/bin

if [ "$(uname -s)" = "Linux" ] && command -v gcc >/dev/null 2>&1; then
    run() { sh -c "$*"; }
else
    run() {
        docker run --rm --platform linux/amd64 -v "$root:/w" -w /w alpine:3.20 \
            sh -c "apk add --no-cache gcc musl-dev >/dev/null 2>&1 || exit 1; $*"
    }
fi

run 'gcc -nostdlib -static -no-pie -O0 -fno-stack-protector -fcf-protection=none \
     targets/linux/pointer_call.c -o targets/linux/bin/pointer_call'
run 'gcc -nostdlib -static -no-pie -O0 -fno-stack-protector -fcf-protection=none \
     -include challenges/csaw2018_getit/compat.h \
     challenges/csaw2018_getit/original.c \
     challenges/csaw2018_getit/runtime.c \
     -o targets/linux/bin/getit_port'
echo "built targets/linux/bin/{pointer_call,getit_port}"
