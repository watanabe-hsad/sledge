"""AArch64 (ARM64) fixed-width 32-bit instruction decoder.

Decodes the integer/branch/memory/system subset emitted by Apple Clang and GCC
for macOS arm64 and Linux aarch64 binaries, failing loudly with
:class:`DecodeError` on unsupported encodings.
"""

from __future__ import annotations

from dataclasses import dataclass

COND_NAMES = (
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
)


class DecodeError(Exception):
    def __init__(self, addr: int, raw: bytes, why: str):
        super().__init__(f"{why} at {addr:#x} word={raw.hex()}")
        self.addr = addr
        self.raw = raw
        self.why = why


def _sx(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def decode_bitmask(n: int, imms: int, immr: int, regsize: int) -> int:
    """ARMv8 DecodeBitMasks(N, imms, immr) -> logical immediate value."""
    combined = (n << 6) | (~imms & 0x3F)
    length = combined.bit_length() - 1
    if length < 1:
        raise ValueError("invalid logical immediate")
    esize = 1 << length
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        raise ValueError("reserved logical immediate (all ones)")
    welem = (1 << (s + 1)) - 1
    # ROR(welem, r) over esize bits
    if r:
        welem = ((welem >> r) | ((welem << (esize - r)) & levels)) & levels
    # replicate esize pattern across regsize bits
    res = 0
    for shift in range(0, regsize, esize):
        res |= welem << shift
    return res & ((1 << regsize) - 1)


def _rname(idx: int, width: int = 64, sp: bool = False) -> str:
    if idx == 31:
        if sp:
            return "sp" if width == 64 else "wsp"
        return "xzr" if width == 64 else "wzr"
    return f"{'x' if width == 64 else 'w'}{idx}"


@dataclass(slots=True)
class Arm64Insn:
    addr: int
    word: int
    op: str
    w: int = 64                     # 32 or 64
    rd: int = 31
    rn: int = 31
    rm: int = 31
    ra: int = 31
    rt2: int = 31
    imm: int = 0
    shift: int = 0
    shift_type: str = "lsl"
    extend: str = ""
    cond: str = ""
    target: int | None = None
    mem_size: int = 8               # 1, 2, 4, 8
    signed: bool = False
    mode: str = "offset"            # offset | pre | post | reg
    set_flags: bool = False
    length: int = 4

    def __repr__(self) -> str:
        if self.target is not None:
            if self.op == "b.cond":
                return f"{self.addr:#x}: b.{self.cond:<8} {self.target:#x}"
            if self.op in ("cbz", "cbnz"):
                return f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w)}, {self.target:#x}"
            if self.op in ("tbz", "tbnz"):
                return f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w)}, #{self.shift}, {self.target:#x}"
            return f"{self.addr:#x}: {self.op:<10} {self.target:#x}"
        if self.op in ("ret", "br", "blr"):
            return f"{self.addr:#x}: {self.op:<10} {_rname(self.rn, 64)}"
        if self.op == "svc":
            return f"{self.addr:#x}: svc        #{self.imm:#x}"
        if self.op == "nop":
            return f"{self.addr:#x}: nop"
        if self.op in ("ldp", "stp"):
            sfx = "!" if self.mode == "pre" else ""
            return (f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w)}, "
                    f"{_rname(self.rt2, self.w)}, [{_rname(self.rn, 64, sp=True)}, #{self.imm:#x}]{sfx}")
        if self.op in ("ldr", "str"):
            sz_tag = {1: "b", 2: "h", 4: "", 8: ""}[self.mem_size]
            if self.signed and self.op == "ldr":
                sz_tag = "s" + ({1: "b", 2: "h", 4: "w"}[self.mem_size])
            mn = f"{self.op}{sz_tag}"
            if self.mode == "reg":
                return (f"{self.addr:#x}: {mn:<10} {_rname(self.rd, self.w)}, "
                        f"[{_rname(self.rn, 64, sp=True)}, {_rname(self.rm, 64)}]")
            return (f"{self.addr:#x}: {mn:<10} {_rname(self.rd, self.w)}, "
                    f"[{_rname(self.rn, 64, sp=True)}, #{self.imm:#x}]")
        if self.op in ("movz", "movn", "movk"):
            sh = f", lsl #{self.shift}" if self.shift else ""
            return f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w)}, #{self.imm:#x}{sh}"
        if self.op in ("adr", "adrp"):
            return f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, 64)}, {self.imm:#x}"
        if self.op in ("add_imm", "sub_imm"):
            sp_rd = not self.set_flags
            return (f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w, sp=sp_rd)}, "
                    f"{_rname(self.rn, self.w, sp=True)}, #{self.imm:#x}")
        return f"{self.addr:#x}: {self.op:<10} {_rname(self.rd, self.w)}, {_rname(self.rn, self.w)}, #{self.imm:#x}"


def decode(mem, addr: int) -> Arm64Insn:
    """Decode one 32-bit little-endian AArch64 instruction at ``addr``."""
    raw = mem.read(addr, 4)
    word = int.from_bytes(raw, "little")
    sf = (word >> 31) & 1
    w = 64 if sf else 32
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F

    # ------------------------------------------------------------ hints / nop
    if (word & 0xFFFFF01F) == 0xD503201F:
        return Arm64Insn(addr, word, "nop")
    # PACIASP / AUTIASP / BTI hints in hint space (0xD503201F..0xD5032FFF)
    if (word & 0xFFFFF000) == 0xD5032000:
        return Arm64Insn(addr, word, "nop")

    # ------------------------------------------------------------ SVC
    if (word & 0xFFE0001F) == 0xD4000001:
        imm16 = (word >> 5) & 0xFFFF
        return Arm64Insn(addr, word, "svc", imm=imm16)

    # ------------------------------------------------------------ BR / BLR / RET
    if (word & 0xFFFFFC1F) == 0xD61F0000:
        return Arm64Insn(addr, word, "br", rn=rn)
    if (word & 0xFFFFFC1F) == 0xD63F0000:
        return Arm64Insn(addr, word, "blr", rn=rn)
    if (word & 0xFFFFFC1F) == 0xD65F0000:
        return Arm64Insn(addr, word, "ret", rn=rn)

    # ------------------------------------------------------------ B / BL
    if (word & 0xFC000000) in (0x14000000, 0x94000000):
        op = "bl" if (word >> 31) & 1 else "b"
        rel = _sx(word & 0x03FFFFFF, 26) << 2
        return Arm64Insn(addr, word, op, target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ B.cond
    if (word & 0xFF000010) == 0x54000000:
        rel = _sx((word >> 5) & 0x7FFFF, 19) << 2
        cc = COND_NAMES[word & 0xF]
        return Arm64Insn(addr, word, "b.cond", cond=cc,
                         target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ CBZ / CBNZ
    if (word & 0x7E000000) == 0x34000000:
        op = "cbnz" if (word >> 24) & 1 else "cbz"
        rel = _sx((word >> 5) & 0x7FFFF, 19) << 2
        return Arm64Insn(addr, word, op, w=w, rd=rd,
                         target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ TBZ / TBNZ
    if (word & 0x7E000000) == 0x36000000:
        op = "tbnz" if (word >> 24) & 1 else "tbz"
        bit = ((word >> 31) & 1) << 5 | ((word >> 19) & 0x1F)
        rel = _sx((word >> 5) & 0x3FFF, 14) << 2
        return Arm64Insn(addr, word, op, w=64 if bit >= 32 else 32, rd=rd,
                         shift=bit, target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ ADR / ADRP
    if (word & 0x1F000000) == 0x10000000:
        is_page = (word >> 31) & 1
        immlo = (word >> 29) & 3
        immhi = (word >> 5) & 0x7FFFF
        imm = _sx((immhi << 2) | immlo, 21)
        if is_page:
            val = ((addr & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
            return Arm64Insn(addr, word, "adrp", w=64, rd=rd, imm=val)
        val = (addr + imm) & 0xFFFFFFFFFFFFFFFF
        return Arm64Insn(addr, word, "adr", w=64, rd=rd, imm=val)

    # ------------------------------------------------------------ ADD/SUB (imm)
    if (word & 0x1F800000) == 0x11000000:
        is_sub = (word >> 30) & 1
        set_flags = bool((word >> 29) & 1)
        sh = (word >> 22) & 1
        imm12 = (word >> 10) & 0xFFF
        if sh:
            imm12 <<= 12
        op = "sub_imm" if is_sub else "add_imm"
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, imm=imm12,
                         set_flags=set_flags)

    # ------------------------------------------------------------ Logical (imm)
    if (word & 0x1F800000) == 0x12000000:
        opc = (word >> 29) & 3
        n = (word >> 22) & 1
        immr = (word >> 16) & 0x3F
        imms = (word >> 10) & 0x3F
        try:
            mask = decode_bitmask(n, imms, immr, w)
        except ValueError as exc:
            raise DecodeError(addr, raw, str(exc))
        op = ("and_imm", "orr_imm", "eor_imm", "ands_imm")[opc]
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, imm=mask,
                         set_flags=(opc == 3))

    # ------------------------------------------------------------ Data-proc (1 src): RBIT/REV/CLZ
    if (word & 0x7FFF0000) == 0x5AC00000:
        opcode = (word >> 10) & 0x3F
        op = {
            0x00: "rbit",
            0x01: "rev16",
            0x02: "rev" if w == 32 else "rev32",
            0x03: "rev" if w == 64 else None,
            0x04: "clz",
        }.get(opcode)
        if op is not None:
            return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn)

    # ------------------------------------------------------------ MOVZ/MOVN/MOVK
    if (word & 0x1F800000) == 0x12800000:
        opc = (word >> 29) & 3
        hw = (word >> 21) & 3
        imm16 = (word >> 5) & 0xFFFF
        op = {0: "movn", 2: "movz", 3: "movk"}.get(opc)
        if op is None:
            raise DecodeError(addr, raw, f"reserved move wide opc={opc}")
        return Arm64Insn(addr, word, op, w=w, rd=rd, imm=imm16, shift=hw * 16)

    # ------------------------------------------------------------ Bitfield (SBFM/BFM/UBFM)
    if (word & 0x1F800000) == 0x13000000:
        opc = (word >> 29) & 3
        immr = (word >> 16) & 0x3F
        imms = (word >> 10) & 0x3F
        op = {0: "sbfm", 1: "bfm", 2: "ubfm"}.get(opc)
        if op is None:
            raise DecodeError(addr, raw, f"unsupported bitfield opc={opc}")
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, imm=imms, shift=immr)

    # ------------------------------------------------------------ LDP / STP
    if (word & 0x3A000000) == 0x28000000:
        opc = (word >> 30) & 3
        v = (word >> 26) & 1
        if v:
            raise DecodeError(addr, raw, "SIMD/FP ldp/stp unsupported")
        l_bit = (word >> 22) & 1
        mode_bits = (word >> 23) & 3
        imm7 = _sx((word >> 15) & 0x7F, 7)
        rt2 = (word >> 10) & 0x1F
        is64 = (opc == 2)
        scale = 8 if is64 else 4
        signed = (opc == 1)
        mode = {1: "post", 2: "offset", 3: "pre"}.get(mode_bits)
        if mode is None:
            raise DecodeError(addr, raw, f"unsupported pair mode {mode_bits}")
        return Arm64Insn(
            addr, word, "ldp" if l_bit else "stp",
            w=64 if is64 else 32, rd=rd, rt2=rt2, rn=rn,
            imm=imm7 * scale, mem_size=scale, signed=signed, mode=mode,
        )

    # ------------------------------------------------------------ LDR / STR (unsigned imm)
    if (word & 0x3B000000) == 0x39000000:
        v = (word >> 26) & 1
        if v:
            raise DecodeError(addr, raw, "SIMD/FP ldr/str unsupported")
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        imm12 = (word >> 10) & 0xFFF
        mem_size = 1 << size
        offset = imm12 * mem_size
        if opc == 0:
            op, rw, signed = "str", (64 if size == 3 else 32), False
        elif opc == 1:
            op, rw, signed = "ldr", (64 if size == 3 else 32), False
        elif opc == 2:
            op, rw, signed = "ldr", 64, True
        else:
            op, rw, signed = "ldr", 32, True
        return Arm64Insn(addr, word, op, w=rw, rd=rd, rn=rn, imm=offset,
                         mem_size=mem_size, signed=signed, mode="offset")

    # ------------------------------------------------------------ LDUR/STUR & pre/post & reg-offset
    if (word & 0x3B200000) == 0x38000000:
        v = (word >> 26) & 1
        if v:
            raise DecodeError(addr, raw, "SIMD/FP ldur/stur unsupported")
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        mem_size = 1 << size
        if opc == 0:
            op, rw, signed = "str", (64 if size == 3 else 32), False
        elif opc == 1:
            op, rw, signed = "ldr", (64 if size == 3 else 32), False
        elif opc == 2:
            op, rw, signed = "ldr", 64, True
        else:
            op, rw, signed = "ldr", 32, True
        sub = (word >> 10) & 3
        imm9 = _sx((word >> 12) & 0x1FF, 9)
        if sub == 0:
            mode = "offset"
        elif sub == 1:
            mode = "post"
        elif sub == 3:
            mode = "pre"
        else:
            raise DecodeError(addr, raw, f"unsupported unscaled load/store sub={sub}")
        return Arm64Insn(addr, word, op, w=rw, rd=rd, rn=rn, imm=imm9,
                         mem_size=mem_size, signed=signed, mode=mode)

    if (word & 0x3B200C00) == 0x38200800:
        v = (word >> 26) & 1
        if v:
            raise DecodeError(addr, raw, "SIMD/FP reg-offset ldr/str unsupported")
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        option = (word >> 13) & 7
        s_bit = (word >> 12) & 1
        mem_size = 1 << size
        if opc == 0:
            op, rw, signed = "str", (64 if size == 3 else 32), False
        elif opc == 1:
            op, rw, signed = "ldr", (64 if size == 3 else 32), False
        elif opc == 2:
            op, rw, signed = "ldr", 64, True
        else:
            op, rw, signed = "ldr", 32, True
        ext = {2: "uxtw", 3: "lsl", 6: "sxtw", 7: "sxtx"}.get(option, "lsl")
        return Arm64Insn(addr, word, op, w=rw, rd=rd, rn=rn, rm=rm,
                         shift=size if s_bit else 0, extend=ext,
                         mem_size=mem_size, signed=signed, mode="reg")

    # ------------------------------------------------------------ Logical (shifted reg)
    if (word & 0x1F000000) == 0x0A000000:
        opc = (word >> 29) & 3
        n = (word >> 21) & 1
        sh_t = ("lsl", "lsr", "asr", "ror")[(word >> 22) & 3]
        sh_amt = (word >> 10) & 0x3F
        ops = {
            (0, 0): "and_reg", (0, 1): "bic_reg",
            (1, 0): "orr_reg", (1, 1): "orn_reg",
            (2, 0): "eor_reg", (2, 1): "eon_reg",
            (3, 0): "ands_reg", (3, 1): "bics_reg",
        }
        return Arm64Insn(addr, word, ops[(opc, n)], w=w, rd=rd, rn=rn, rm=rm,
                         shift=sh_amt, shift_type=sh_t, set_flags=(opc == 3))

    # ------------------------------------------------------------ ADD/SUB (shifted reg)
    if (word & 0x1F200000) == 0x0B000000:
        is_sub = (word >> 30) & 1
        set_flags = bool((word >> 29) & 1)
        sh_t = ("lsl", "lsr", "asr", "res")[(word >> 22) & 3]
        sh_amt = (word >> 10) & 0x3F
        op = "sub_reg" if is_sub else "add_reg"
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, rm=rm,
                         shift=sh_amt, shift_type=sh_t, set_flags=set_flags)

    # ------------------------------------------------------------ ADD/SUB (extended reg)
    if (word & 0x1F200000) == 0x0B200000:
        is_sub = (word >> 30) & 1
        set_flags = bool((word >> 29) & 1)
        option = (word >> 13) & 7
        imm3 = (word >> 10) & 7
        ext = ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx")[option]
        op = "sub_ext" if is_sub else "add_ext"
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, rm=rm,
                         shift=imm3, extend=ext, set_flags=set_flags)

    # ------------------------------------------------------------ Conditional Select
    if (word & 0x1FE00000) == 0x1A800000:
        op_bit = (word >> 30) & 1
        op2 = (word >> 10) & 3
        cc = COND_NAMES[(word >> 12) & 0xF]
        ops = {(0, 0): "csel", (0, 1): "csinc", (1, 0): "csinv", (1, 1): "csneg"}
        op = ops.get((op_bit, op2))
        if op is None:
            raise DecodeError(addr, raw, "unsupported csel variant")
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, rm=rm, cond=cc)

    # ------------------------------------------------------------ Data-processing (2 src): UDIV/SDIV/LSLV/LSRV/ASRV/RORV
    if (word & 0x5FE00000) == 0x1AC00000:
        opcode = (word >> 10) & 0x3F
        op = {2: "udiv", 3: "sdiv", 8: "lslv", 9: "lsrv", 10: "asrv", 11: "rorv"}.get(opcode)
        if op is None:
            raise DecodeError(addr, raw, f"unsupported 2-src op {opcode:#x}")
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, rm=rm)

    # ------------------------------------------------------------ Data-processing (3 src): MADD / MSUB
    if (word & 0x7FE00000) == 0x1B000000:
        o0 = (word >> 15) & 1
        ra = (word >> 10) & 0x1F
        op = "msub" if o0 else "madd"
        return Arm64Insn(addr, word, op, w=w, rd=rd, rn=rn, rm=rm, ra=ra)

    raise DecodeError(addr, raw, f"unsupported AArch64 word {word:#010x}")


def disasm(mem, start: int, stop: int) -> list[str]:
    out = []
    pc = start
    while pc < stop:
        try:
            insn = decode(mem, pc)
        except DecodeError as exc:
            out.append(f"{pc:#x}: <decode error: {exc.why}>")
            break
        out.append(repr(insn))
        pc += 4
    return out
