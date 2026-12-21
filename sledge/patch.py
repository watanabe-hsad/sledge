"""Cross-architecture verified binary patching engine (``sledge patch``).

Supports Mach-O and ELF64 (static & PIE) across x86-64, ARM64, and RISC-V 64:
- ``nop``           : overwrite instruction(s) with architecture-native NOPs
- ``ret0``          : patch function entry to return 0 cleanly
- ``invert_branch`` : flip a conditional branch (x86 jcc, ARM64 b.cond, RV64 B-type)
- ``bytes``         : write raw bytes at a virtual address

Every patch can be automatically verified by replaying a triggering input
(confirming the original vulnerability / bad path is eliminated) and optionally
running :func:`sledge.equiv.check_program_equiv` for formal patch verification.
"""

from __future__ import annotations

import os

from . import arm64, riscv64, x86
from .cpu import CPU
from .equiv import check_program_equiv
from .hybrid import _check_goal
from .loader import load


def vaddr_to_fileoff(image, vaddr: int) -> int:
    """Translate a virtual address in ``image`` to its file byte offset."""
    for seg in image.segments:
        if seg.filesize and seg.vmaddr <= vaddr < seg.vmaddr + seg.filesize:
            return seg.fileoff + (vaddr - seg.vmaddr)
    raise ValueError(f"address {vaddr:#x} is not backed by any file segment")


def _insn_length(image, addr: int) -> int:
    arch = getattr(image, "arch", "x86_64")
    if arch == "arm64":
        return 4
    cpu = CPU(image)
    if arch == "riscv64":
        return riscv64.decode(cpu.mem, addr).length
    return x86.decode(cpu.mem, addr).length


def make_nop_bytes(arch: str, length: int) -> bytes:
    if arch == "x86_64":
        return b"\x90" * length
    if arch == "arm64":
        if length % 4 != 0:
            raise ValueError("ARM64 NOP length must be a multiple of 4")
        return b"\x1f\x20\x03\xd5" * (length // 4)     # nop
    if arch == "riscv64":
        if length % 2 != 0:
            raise ValueError("RISC-V 64 NOP length must be a multiple of 2")
        return (b"\x13\x00\x00\x00" * (length // 4)) + (b"\x01\x00" * ((length % 4) // 2))
    raise ValueError(f"unsupported arch {arch}")


def make_ret0_bytes(arch: str) -> bytes:
    if arch == "x86_64":
        return b"\x31\xc0\xc3"                          # xor eax, eax; ret
    if arch == "arm64":
        return b"\x00\x00\x80\xd2\xc0\x03\x5f\xd6"      # mov x0, #0; ret
    if arch == "riscv64":
        return b"\x13\x05\x00\x00\x67\x80\x00\x00"      # addi a0, zero, 0; jalr zero, ra, 0
    raise ValueError(f"unsupported arch {arch}")


def make_inverted_branch_bytes(image, addr: int) -> bytes:
    arch = getattr(image, "arch", "x86_64")
    foff = vaddr_to_fileoff(image, addr)
    if arch == "x86_64":
        b0 = image.data[foff]
        if 0x70 <= b0 <= 0x7F:                          # short jcc
            return bytes([b0 ^ 1, image.data[foff + 1]])
        if b0 == 0x0F and 0x80 <= image.data[foff + 1] <= 0x8F:  # near jcc
            return bytes([0x0F, image.data[foff + 1] ^ 1]) + image.data[foff + 2:foff + 6]
        raise ValueError(f"byte at {addr:#x} is not an x86-64 conditional branch")
    if arch == "arm64":
        word = int.from_bytes(image.data[foff:foff + 4], "little")
        if (word & 0xFF000010) == 0x54000000:           # b.cond
            return (word ^ 1).to_bytes(4, "little")
        if (word & 0x7E000000) in (0x34000000, 0x36000000):  # cbz/cbnz, tbz/tbnz
            return (word ^ (1 << 24)).to_bytes(4, "little")
        raise ValueError(f"word at {addr:#x} is not an ARM64 conditional branch")
    if arch == "riscv64":
        word = int.from_bytes(image.data[foff:foff + 4], "little")
        if (word & 0x7F) == 0x63:                       # B-type branch
            return (word ^ (1 << 12)).to_bytes(4, "little")
        raise ValueError(f"word at {addr:#x} is not a RISC-V conditional branch")
    raise ValueError(f"unsupported arch {arch}")


def patch_binary(image, out_path: str, ops: list[dict],
                 verify_goal: str | None = None, verify_addr: int | None = None,
                 trigger_input: bytes | None = None,
                 run_equiv: bool = False, equiv_input_size: int = 32) -> dict:
    """Apply patch operations to ``image``, write ``out_path``, and verify the fix.

    Each item in ``ops`` is a dict:
      - ``{"kind": "nop", "addr": int, "length": int | None}``
      - ``{"kind": "ret0", "addr": int}``
      - ``{"kind": "invert_branch", "addr": int}``
      - ``{"kind": "bytes", "addr": int, "data": bytes}``
    """
    arch = getattr(image, "arch", "x86_64")
    blob = bytearray(image.data)
    applied: list[dict] = []

    for op in ops:
        kind = op["kind"]
        addr = int(op["addr"])
        foff = vaddr_to_fileoff(image, addr)
        if kind == "nop":
            length = op.get("length") or _insn_length(image, addr)
            new_bytes = make_nop_bytes(arch, length)
        elif kind == "ret0":
            new_bytes = make_ret0_bytes(arch)
        elif kind == "invert_branch":
            new_bytes = make_inverted_branch_bytes(image, addr)
        elif kind == "bytes":
            new_bytes = bytes(op["data"])
        else:
            raise ValueError(f"unknown patch op {kind!r}")

        old_bytes = bytes(blob[foff:foff + len(new_bytes)])
        blob[foff:foff + len(new_bytes)] = new_bytes
        applied.append({
            "kind": kind,
            "vaddr": hex(addr),
            "fileoff": hex(foff),
            "old_hex": old_bytes.hex(),
            "new_hex": new_bytes.hex(),
        })

    with open(out_path, "wb") as fh:
        fh.write(blob)
    os.chmod(out_path, 0o755)

    patched_img = load(out_path)
    out: dict = {
        "source": image.path,
        "output": out_path,
        "arch": arch,
        "patches": applied,
    }

    if trigger_input is not None and verify_goal is not None:
        c_orig = CPU(image, trigger_input, record=True)
        r_orig = c_orig.run()
        hit_orig = _check_goal(c_orig, r_orig, verify_goal, verify_addr)

        c_new = CPU(patched_img, trigger_input, record=True)
        r_new = c_new.run()
        hit_new = _check_goal(c_new, r_new, verify_goal, verify_addr)

        clean_patched = r_new.status not in ("crash", "bug")
        out["trigger_check"] = {
            "original_triggered": bool(hit_orig),
            "patched_triggered": bool(hit_new),
            "verified_fixed": bool(hit_orig and not hit_new and clean_patched),
            "original_status": r_orig.status,
            "patched_status": r_new.status,
            "patched_exit_code": r_new.exit_code,
        }

    if run_equiv:
        eq = check_program_equiv(image, patched_img, input_size=equiv_input_size)
        eq_clean = dict(eq)
        eq_clean.pop("witness", None)
        out["equiv"] = eq_clean

    return out
