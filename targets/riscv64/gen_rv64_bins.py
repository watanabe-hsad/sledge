#!/usr/bin/env python3
"""Assemble a clean static Linux RV64IM ELF64 binary (targets/riscv64/bin/license_rv64)
implementing the exact same 32-bit FNV-style hash check as targets/bin/license
(x86-64) and targets/arm64/bin/license_arm64 (ARM64) so 3-way cross-architecture
formal equivalence (x86-64 == ARM64 == RISC-V 64) can be verified anywhere."""

from __future__ import annotations

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from sledge.riscv64 import enc_b, enc_i, enc_j, enc_r, enc_s, enc_u  # noqa: E402

ZERO, RA, SP = 0, 1, 2
T0, T1, T2, T3 = 5, 6, 7, 28
A0, A1, A2, A7 = 10, 11, 12, 17


def li32(rd: int, val: int) -> bytes:
    """Load 32-bit unsigned constant into rd (sign-extended in RV64, masked via slli/srli if needed)."""
    v32 = val & 0xFFFFFFFF
    lo = v32 & 0xFFF
    if lo >= 0x800:
        lo -= 0x1000
    hi = (v32 - lo) & 0xFFFFFFFF
    out = bytearray()
    out += enc_u(0x37, rd, hi)                 # lui rd, hi
    if lo:
        out += enc_i(0x1B, rd, 0, rd, lo)      # addiw rd, rd, lo
    return bytes(out)


def build_static_rv64_elf(text: bytes, rodata: bytes, symbols: dict[str, int],
                          entry: int = 0x10000 + 0x1000) -> bytes:
    """Emit a standard static ET_EXEC EM_RISCV ELF64 executable."""
    base = 0x10000
    text_off = 0x1000
    rodata_off = 0x2000
    meta_off = 0x3000

    # .strtab + .symtab
    strtab = bytearray(b"\x00")
    symtab = bytearray(24)  # STN_UNDEF
    for name, vaddr in symbols.items():
        noff = len(strtab)
        strtab += name.encode("ascii") + b"\x00"
        symtab += struct.pack("<IBBHQQ", noff, 0x12, 0, 1, vaddr, 0)

    shstr = b"\x00.text\x00.rodata\x00.strtab\x00.symtab\x00.shstrtab\x00"
    sh_names = {}
    pos = 1
    for nm in (".text", ".rodata", ".strtab", ".symtab", ".shstrtab"):
        sh_names[nm] = pos
        pos += len(nm) + 1

    blob = bytearray(meta_off)
    blob[text_off:text_off + len(text)] = text
    blob[rodata_off:rodata_off + len(rodata)] = rodata

    strtab_off = len(blob)
    blob += strtab
    while len(blob) % 8:
        blob.append(0)
    symtab_off = len(blob)
    blob += symtab
    shstr_off = len(blob)
    blob += shstr
    while len(blob) % 8:
        blob.append(0)
    shoff = len(blob)

    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_names[".text"], 1, 0x6, base + text_off, text_off, len(text), 0, 0, 16, 0),
        (sh_names[".rodata"], 1, 0x2, base + rodata_off, rodata_off, len(rodata), 0, 0, 8, 0),
        (sh_names[".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        (sh_names[".symtab"], 2, 0, 0, symtab_off, len(symtab), 3, 1, 8, 24),
        (sh_names[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for sh in shdrs:
        blob += struct.pack("<IIQQQQIIQQ", *sh)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,              # ET_EXEC
        243,            # EM_RISCV
        1,              # EV_CURRENT
        entry,
        64,             # e_phoff
        shoff,          # e_shoff
        0,              # e_flags
        64, 56, 1, 64, len(shdrs), 5,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1, 5,           # PT_LOAD, PF_R | PF_X
        0, base, base, meta_off, meta_off, 0x1000,
    )
    blob[0:64] = ehdr
    blob[64:120] = phdr
    return bytes(blob)


def main() -> int:
    text_base = 0x11000
    rodata_base = 0x12000
    flag = b"FLAG{rv64_cracked}\n\x00"

    code = bytearray()
    def emit(b: bytes):
        code.extend(b)

    # _start:
    #   addi sp, sp, -64
    #   read(0, sp, 64)
    emit(enc_i(0x13, SP, 0, SP, -64))
    emit(enc_i(0x13, A0, 0, ZERO, 0))
    emit(enc_i(0x13, A1, 0, SP, 0))
    emit(enc_i(0x13, A2, 0, ZERO, 64))
    emit(enc_i(0x13, A7, 0, ZERO, 63))         # SYS_read
    emit((0x00000073).to_bytes(4, "little"))   # ecall

    # Load 32-bit little-endian x = *(uint32_t *)sp
    emit(enc_i(0x03, T0, 2, SP, 0))            # lw t0, 0(sp)
    # h = (x ^ 0xdeadbeef) * 0x01000193 ^ 0x5a5a5a5a  (all 32-bit via addiw/mulw)
    emit(li32(T1, 0xDEADBEEF))
    emit(enc_r(0x33, T0, 4, T0, T1, 0))        # xor t0, t0, t1
    emit(li32(T1, 0x01000193))
    emit(enc_r(0x3B, T0, 0, T0, T1, 1))        # mulw t0, t0, t1
    emit(li32(T1, 0x5A5A5A5A))
    emit(enc_r(0x33, T0, 4, T0, T1, 0))        # xor t0, t0, t1
    emit(enc_i(0x1B, T0, 0, T0, 0))            # addiw t0, t0, 0 (canonical sign-ext 32)
    emit(li32(T1, 0x12345678))
    bne_off = len(code)
    emit(b"\x00\x00\x00\x00")                  # placeholder bne t0, t1, fail
    jal_win_off = len(code)
    emit(b"\x00\x00\x00\x00")                  # placeholder jal ra, win

    fail_off = len(code)
    emit(enc_i(0x13, A0, 0, ZERO, 1))
    emit(enc_i(0x13, A7, 0, ZERO, 93))         # SYS_exit(1)
    emit((0x00000073).to_bytes(4, "little"))

    win_off = len(code)
    # win: write(1, flag, 19); exit(0)
    emit(enc_i(0x13, A0, 0, ZERO, 1))
    emit(li32(A1, rodata_base))
    emit(enc_i(0x13, A2, 0, ZERO, len(flag) - 1))
    emit(enc_i(0x13, A7, 0, ZERO, 64))         # SYS_write
    emit((0x00000073).to_bytes(4, "little"))
    emit(enc_i(0x13, A0, 0, ZERO, 0))
    emit(enc_i(0x13, A7, 0, ZERO, 93))         # SYS_exit(0)
    emit((0x00000073).to_bytes(4, "little"))

    # Patch branch & call offsets
    code[bne_off:bne_off + 4] = enc_b(1, T0, T1, fail_off - bne_off)
    code[jal_win_off:jal_win_off + 4] = enc_j(RA, win_off - jal_win_off)

    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "license_rv64")
    elf_bytes = build_static_rv64_elf(
        bytes(code), flag,
        {"_start": text_base, "win": text_base + win_off, "flag": rodata_base},
        entry=text_base,
    )
    with open(out_path, "wb") as fh:
        fh.write(elf_bytes)
    os.chmod(out_path, 0o755)
    print(f"built {out_path} ({len(elf_bytes)} bytes, win={text_base + win_off:#x})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
