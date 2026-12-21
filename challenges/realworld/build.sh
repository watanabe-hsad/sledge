#!/bin/sh
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)

if [ "$(uname -s)" = "Darwin" ]; then
    mkdir -p "$DIR/bin/x86_64" "$DIR/bin/arm64"
    for name in tlv_parser http_parser; do
        clang -arch x86_64 -O2 -fno-vectorize -fno-slp-vectorize -DSTANDALONE_MAIN \
            "$DIR/$name.c" -o "$DIR/bin/x86_64/$name"
        clang -arch arm64 -O2 -fno-vectorize -fno-slp-vectorize -DSTANDALONE_MAIN \
            "$DIR/$name.c" -o "$DIR/bin/arm64/$name"
    done
    echo "[+] built realworld -O2 Mach-O targets (x86_64 + arm64)"
else
    mkdir -p "$DIR/bin/linux"
    for name in tlv_parser http_parser; do
        gcc -O2 -fno-tree-vectorize -fPIE -pie -DSTANDALONE_MAIN \
            "$DIR/$name.c" -o "$DIR/bin/linux/$name"
    done
    echo "[+] built realworld -O2 Linux PIE targets"
fi
