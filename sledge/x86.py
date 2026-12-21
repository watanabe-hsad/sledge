"""x86-64 instruction decoder for the integer subset emitted by clang -O0.

Deliberately not a full disassembler: it decodes what a compiled freestanding
program actually executes (mov/lea/arith/cmp/test/branches/call/ret/syscall,
compiler nops, sign/zero extension, shifts, imul, setcc) and raises
:class:`DecodeError` on anything else, including the raw bytes, so failures are
auditable instead of silently wrong.

Operand model
-------------
``Reg(idx, size)``, ``Imm(value, size)``, ``Mem(base, index, scale, disp, size,
rip)``.  ``rip`` operands are resolved against the *next* instruction address.
"""

from __future__ import annotations

COND_NAMES = {
    0: "o", 1: "no", 2: "b", 3: "ae", 4: "e", 5: "ne", 6: "be", 7: "a",
    8: "s", 9: "ns", 10: "p", 11: "np", 12: "l", 13: "ge", 14: "le", 15: "g",
}

COND_ALIASES = {"c": "b", "nae": "b", "nb": "ae", "nc": "ae", "z": "e",
                "nz": "ne", "na": "be", "nbe": "a", "pe": "p", "po": "np",
                "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}

REG64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
         "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
         "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"]
REG8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
        "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"]
REG8_HI = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]

ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]


class DecodeError(Exception):
    def __init__(self, addr: int, raw: bytes, why: str):
        super().__init__(f"{why} at {addr:#x} bytes={raw.hex()}")
        self.addr = addr
        self.raw = raw
        self.why = why


class Reg:
    __slots__ = ("idx", "size", "high8")

    def __init__(self, idx, size, high8=False):
        self.idx = idx
        self.size = size
        self.high8 = high8

    def __repr__(self):
        return reg_name(self.idx, self.size, not self.high8)


class Mem:
    __slots__ = ("base", "index", "scale", "disp", "size", "rip", "seg")

    def __init__(self, base, index, scale, disp, size, rip, seg=0):
        self.base = base
        self.index = index
        self.scale = scale
        self.disp = disp
        self.size = size
        self.rip = rip
        self.seg = seg

    def __repr__(self):
        parts = []
        if self.rip:
            parts.append("rip")
        if self.base is not None:
            parts.append(REG64[self.base])
        if self.index is not None:
            parts.append(f"{REG64[self.index]}*{self.scale}")
        inner = " + ".join(parts) if parts else "0"
        if self.disp:
            inner += f"{self.disp:+#x}"
        seg_prefix = {0x64: "fs:", 0x65: "gs:"}.get(self.seg, "")
        return f"{self.size_name()}{seg_prefix}[{inner}]"

    def size_name(self):
        return {1: "byte ", 2: "word ", 4: "dword ", 8: "qword ", 16: "xmmword "}[self.size]


class XmmReg:
    __slots__ = ("idx", "size")

    def __init__(self, idx: int, size: int = 16):
        self.idx = idx
        self.size = size

    def __repr__(self):
        return f"xmm{self.idx}"


class Imm:
    __slots__ = ("value", "size")

    def __init__(self, value, size):
        self.value = value
        self.size = size

    def __repr__(self):
        return hex(self.value & ((1 << (self.size * 8)) - 1))


class Insn:
    __slots__ = ("addr", "length", "op", "size", "dst", "src", "src2", "imm",
                 "cond", "target", "raw", "rex", "rep")

    def __init__(self, addr, raw):
        self.addr = addr
        self.raw = raw
        self.length = len(raw)
        self.op = ""
        self.size = 4
        self.dst = None
        self.src = None
        self.src2 = None
        self.imm = 0
        self.cond = None
        self.target = None
        self.rex = 0
        self.rep = 0

    def __repr__(self):
        parts = []
        for operand in (self.dst, self.src, self.src2):
            if operand is not None:
                parts.append(repr(operand))
        if self.cond is not None:
            parts.append(self.cond)
        if self.target is not None:
            parts.append(hex(self.target))
        return f"{self.addr:#x}: {self.mnemonic():<10} {' '.join(parts)}"

    def mnemonic(self) -> str:
        return self.op


def reg_name(idx: int, size: int, rex: bool = True) -> str:
    if size == 8:
        return REG64[idx]
    if size == 4:
        return REG32[idx]
    if size == 2:
        return REG16[idx]
    return REG8[idx] if rex or idx >= 8 else REG8_HI[idx]


def _sx(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


class _Reader:
    __slots__ = ("mem", "p", "start")

    def __init__(self, mem, addr):
        self.mem = mem
        self.p = addr
        self.start = addr

    def rb(self) -> int:
        value = self.mem.rb(self.p)
        self.p += 1
        return value

    def r16(self) -> int:
        value = int.from_bytes(self.mem.read(self.p, 2), "little")
        self.p += 2
        return value

    def r32(self) -> int:
        value = int.from_bytes(self.mem.read(self.p, 4), "little")
        self.p += 4
        return value

    def r64(self) -> int:
        value = int.from_bytes(self.mem.read(self.p, 8), "little")
        self.p += 8
        return value

    def raw(self) -> bytes:
        return self.mem.read(self.start, self.p - self.start)


def decode(mem, addr: int) -> Insn:
    """Decode one instruction at ``addr`` from a memory object (``mem.rb``)."""
    r = _Reader(mem, addr)
    rex = 0
    opsize = 0
    rep = 0
    seg = 0
    for _ in range(15):
        b = r.mem.rb(r.p)
        if b == 0x66:
            opsize = 2
            r.p += 1
        elif b in (0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
            seg = b
            r.p += 1
        elif b == 0x67:
            r.p += 1
            raise DecodeError(addr, r.raw(), "0x67 address-size override unsupported")
        elif b in (0xF0, 0xF2, 0xF3):
            rep = b
            r.p += 1
        elif 0x40 <= b <= 0x4F:
            rex = b
            r.p += 1
        else:
            break
    W = bool(rex & 8)
    R = (rex & 4) >> 2
    X = (rex & 2) >> 1
    B = rex & 1
    size = 8 if W else (2 if opsize == 2 else 4)

    opcode = r.rb()

    def mkreg(idx: int, sz: int) -> Reg:
        high8 = (sz == 1 and not rex and 4 <= idx <= 7)
        return Reg(idx, sz, high8)

    def r_imm(sz: int) -> int:
        if sz == 1:
            return r.rb()
        if sz == 2:
            return _sx(r.r16(), 16)
        return _sx(r.r32(), 32)

    def finish(op, dst=None, src=None, src2=None, cond=None, target=None,
               imm=0, isize=None):
        insn = Insn(addr, r.raw())
        insn.op = op
        insn.size = isize if isize is not None else size
        insn.dst = dst
        insn.src = src
        insn.src2 = src2
        insn.cond = cond
        insn.target = target
        insn.imm = imm
        insn.rex = rex
        insn.rep = rep
        return insn

    def modrm(sz, force_reg_size=None):
        modrm = r.rb()
        mod = modrm >> 6
        regf = (modrm >> 3) & 7
        rmf = modrm & 7
        reg = regf | (R << 3)
        if mod == 3:
            idx = rmf | (B << 3)
            high8 = (sz == 1 and not rex and 4 <= idx <= 7)
            return reg, Reg(idx, sz, high8)
        base = None
        index = None
        scale = 1
        disp = 0
        rip = False
        if rmf == 4:
            sib = r.rb()
            ss = sib >> 6
            idxfield = ((sib >> 3) & 7) | (X << 3)
            basefield = (sib & 7) | (B << 3)
            scale = 1 << ss
            if not (idxfield == 4 and not X):
                index = idxfield
            if (sib & 7) == 5 and mod == 0:
                disp = _sx(r.r32(), 32)
            else:
                base = basefield
        elif rmf == 5 and mod == 0:
            disp = _sx(r.r32(), 32)
            rip = True
        else:
            base = rmf | (B << 3)
        if mod == 1:
            disp = _sx(r.rb(), 8)
        elif mod == 2:
            disp = _sx(r.r32(), 32)
        return reg, Mem(base, index, scale, disp, sz, rip, seg=seg)

    def modrm_xmm():
        modrm_b = r.rb()
        mod = modrm_b >> 6
        regf = (modrm_b >> 3) & 7
        rmf = modrm_b & 7
        reg = regf | (R << 3)
        if mod == 3:
            idx = rmf | (B << 3)
            return XmmReg(reg), XmmReg(idx)
        base = None
        index = None
        scale = 1
        disp = 0
        rip = False
        if rmf == 4:
            sib = r.rb()
            ss = sib >> 6
            idxfield = ((sib >> 3) & 7) | (X << 3)
            basefield = (sib & 7) | (B << 3)
            scale = 1 << ss
            if not (idxfield == 4 and not X):
                index = idxfield
            if (sib & 7) == 5 and mod == 0:
                disp = _sx(r.r32(), 32)
            else:
                base = basefield
        elif rmf == 5 and mod == 0:
            disp = _sx(r.r32(), 32)
            rip = True
        else:
            base = rmf | (B << 3)
        if mod == 1:
            disp = _sx(r.rb(), 8)
        elif mod == 2:
            disp = _sx(r.r32(), 32)
        return XmmReg(reg), Mem(base, index, scale, disp, 16, rip, seg=seg)

    # ---------------------------------------------------------------- 00-3d
    if opcode <= 0x3D and (opcode & 7) <= 5:
        group = opcode >> 3
        kind = opcode & 7
        name = ALU[group]
        if kind in (0, 1):
            sz = 1 if kind == 0 else size
            _reg, rm = modrm(sz)
            return finish(name, dst=rm, src=mkreg(_reg, sz), isize=sz)
        if kind in (2, 3):
            sz = 1 if kind == 2 else size
            _reg, rm = modrm(sz)
            return finish(name, dst=mkreg(_reg, sz), src=rm, isize=sz)
        if kind == 4:
            return finish(name, dst=Reg(0, 1), src=Imm(r.rb(), 1), isize=1)
        imm = r_imm(size)
        return finish(name, dst=Reg(0, size), src=Imm(imm, size), isize=size)

    # ---------------------------------------------------------------- 50-5f
    if 0x50 <= opcode <= 0x57:
        return finish("push", src=Reg((opcode & 7) | (B << 3), 8), isize=8)
    if 0x58 <= opcode <= 0x5F:
        return finish("pop", dst=Reg((opcode & 7) | (B << 3), 8), isize=8)

    # ---------------------------------------------------------------- 63
    if opcode == 0x63:
        if not W:
            raise DecodeError(addr, r.raw(), "ARPL/movsxd without REX.W")
        _reg, rm = modrm(4, force_reg_size=8)
        return finish("movsxd", dst=Reg(_reg, 8), src=rm, isize=4)

    # ---------------------------------------------------------------- 68/69/6a/6b
    if opcode == 0x68:
        return finish("push", src=Imm(_sx(r.r32(), 32), 8), isize=8)
    if opcode == 0x6A:
        return finish("push", src=Imm(_sx(r.rb(), 8), 8), isize=8)
    if opcode in (0x69, 0x6B):
        _reg, rm = modrm(size)
        imm = r_imm(size) if opcode == 0x69 else _sx(r.rb(), 8)
        return finish("imul", dst=Reg(_reg, size), src=rm, src2=Imm(imm, size),
                      isize=size)

    # ---------------------------------------------------------------- 70-7f
    if 0x70 <= opcode <= 0x7F:
        cc = COND_NAMES[opcode & 0xF]
        rel = _sx(r.rb(), 8)
        insn = finish("jcc", cond=cc)
        insn.target = (addr + insn.length + rel) & 0xFFFFFFFFFFFFFFFF
        return insn

    # ---------------------------------------------------------------- 80/81/83
    if opcode in (0x80, 0x81, 0x83):
        digit, rm = modrm(1 if opcode == 0x80 else size)
        # modrm() returns (regfield, rm); we only keep the rm operand
        digit = digit & 7
        if opcode == 0x80:
            imm = r.rb()
            sz = 1
        elif opcode == 0x81:
            imm = r_imm(size)
            sz = size
        else:
            imm = _sx(r.rb(), 8)
            sz = size
        return finish(ALU[digit], dst=rm, src=Imm(imm, sz), isize=sz)

    if opcode in (0x84, 0x85):
        sz = 1 if opcode == 0x84 else size
        _reg, rm = modrm(sz)
        return finish("test", dst=rm, src=mkreg(_reg, sz), isize=sz)
    if opcode in (0x86, 0x87):
        sz = 1 if opcode == 0x86 else size
        _reg, rm = modrm(sz)
        return finish("xchg", dst=rm, src=mkreg(_reg, sz), isize=sz)

    # ---------------------------------------------------------------- 88-8d
    if opcode in (0x88, 0x89):
        sz = 1 if opcode == 0x88 else size
        _reg, rm = modrm(sz)
        return finish("mov", dst=rm, src=mkreg(_reg, sz), isize=sz)
    if opcode in (0x8A, 0x8B):
        sz = 1 if opcode == 0x8A else size
        _reg, rm = modrm(sz)
        return finish("mov", dst=mkreg(_reg, sz), src=rm, isize=sz)
    if opcode == 0x8D:
        _reg, rm = modrm(size)
        if not isinstance(rm, Mem):
            raise DecodeError(addr, r.raw(), "lea with register operand")
        return finish("lea", dst=Reg(_reg, size), src=rm, isize=size)

    # ---------------------------------------------------------------- 90-99
    if opcode == 0x90 and not B:
        return finish("nop")
    if 0x90 <= opcode <= 0x97:
        idx = (opcode & 7) | (B << 3)
        return finish("xchg", dst=Reg(0, size), src=Reg(idx, size), isize=size)
    if opcode == 0x98:
        if W:
            return finish("cdqe", isize=8)
        return finish("cwde", isize=4)
    if opcode == 0x99:
        return finish("cqo" if W else "cdq", isize=8 if W else 4)

    # ---------------------------------------------------------------- a4/a5/aa/ab (string ops)
    if opcode == 0xA4:
        return finish("rep_movsb" if rep == 0xF3 else "movsb", isize=1)
    if opcode == 0xA5:
        return finish("rep_movs" if rep == 0xF3 else "movs", isize=size)
    if opcode == 0xAA:
        return finish("rep_stosb" if rep == 0xF3 else "stosb", isize=1)
    if opcode == 0xAB:
        return finish("rep_stos" if rep == 0xF3 else "stos", isize=size)

    # ---------------------------------------------------------------- a8/a9
    if opcode in (0xA8, 0xA9):
        sz = 1 if opcode == 0xA8 else size
        imm = r_imm(sz)
        return finish("test", dst=Reg(0, sz), src=Imm(imm, sz), isize=sz)

    # ---------------------------------------------------------------- b0-bf
    if 0xB0 <= opcode <= 0xB7:
        idx = (opcode & 7) | (B << 3)
        return finish("mov", dst=mkreg(idx, 1), src=Imm(r.rb(), 1), isize=1)
    if 0xB8 <= opcode <= 0xBF:
        idx = (opcode & 7) | (B << 3)
        if W:
            imm = r.r64()
        elif size == 2:
            imm = r.r16()
        else:
            imm = r.r32()
        return finish("mov", dst=Reg(idx, size), src=Imm(imm, size), isize=size)

    # ---------------------------------------------------------------- c0/c1/d0-d3
    if opcode in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
        sz = 1 if opcode in (0xC0, 0xD0, 0xD2) else size
        digit, rm = modrm(sz)
        digit &= 7
        if digit == 0:
            name = "rol"
        elif digit == 1:
            name = "ror"
        elif digit == 4:
            name = "shl"
        elif digit == 5:
            name = "shr"
        elif digit == 7:
            name = "sar"
        else:
            raise DecodeError(addr, r.raw(), f"unsupported shift group /{digit}")
        if opcode in (0xD0, 0xD1):
            return finish(name, dst=rm, src=Imm(1, 1), isize=sz)
        if opcode in (0xD2, 0xD3):
            return finish(name, dst=rm, src=Reg(1, 1), isize=sz)
        return finish(name, dst=rm, src=Imm(r.rb(), 1), isize=sz)

    # ---------------------------------------------------------------- c2/c3/c6/c7/c9/cc
    if opcode == 0xC2:
        return finish("ret", imm=r.rb() | (r.rb() << 8), isize=8)
    if opcode == 0xC3:
        return finish("ret", isize=8)
    if opcode in (0xC6, 0xC7):
        sz = 1 if opcode == 0xC6 else size
        digit, rm = modrm(sz)
        if (digit & 7) != 0:
            raise DecodeError(addr, r.raw(), "unsupported C6/C7 group")
        imm = r_imm(sz)
        return finish("mov", dst=rm, src=Imm(imm, sz), isize=sz)
    if opcode == 0xC9:
        return finish("leave", isize=8)
    if opcode == 0xCC:
        return finish("int3")

    # ---------------------------------------------------------------- e8/e9/eb
    if opcode in (0xE8, 0xE9):
        rel = _sx(r.r32(), 32)
        insn = finish("call" if opcode == 0xE8 else "jmp", isize=8)
        insn.target = (addr + insn.length + rel) & 0xFFFFFFFFFFFFFFFF
        return insn
    if opcode == 0xEB:
        rel = _sx(r.rb(), 8)
        insn = finish("jmp", isize=8)
        insn.target = (addr + insn.length + rel) & 0xFFFFFFFFFFFFFFFF
        return insn

    # ---------------------------------------------------------------- f6/f7/fe/ff
    if opcode in (0xF6, 0xF7):
        sz = 1 if opcode == 0xF6 else size
        digit, rm = modrm(sz)
        digit &= 7
        if digit in (0, 1):
            imm = r_imm(sz)
            return finish("test", dst=rm, src=Imm(imm, sz), isize=sz)
        name = {2: "not", 3: "neg", 4: "mul", 5: "imul", 6: "div", 7: "idiv"}.get(digit)
        if name is None:
            raise DecodeError(addr, r.raw(), "unsupported F6/F7 group")
        return finish(name, dst=rm, isize=sz)
    if opcode == 0xFE:
        digit, rm = modrm(1)
        digit &= 7
        if digit not in (0, 1):
            raise DecodeError(addr, r.raw(), "unsupported FE group")
        return finish("inc" if digit == 0 else "dec", dst=rm, isize=1)
    if opcode == 0xFF:
        # near call/jmp/push are 64-bit in long mode regardless of REX.W
        digit, rm = modrm(8)
        digit &= 7
        if digit in (0, 1):
            rm.size = size          # inc/dec use the normal operand size
            return finish("inc" if digit == 0 else "dec", dst=rm, isize=size)
        if digit == 2:
            return finish("call", src=rm, isize=8)
        if digit == 4:
            return finish("jmp", src=rm, isize=8)
        if digit == 6:
            return finish("push", src=rm, isize=8)
        raise DecodeError(addr, r.raw(), f"unsupported FF group /{digit}")

    # ---------------------------------------------------------------- 0f xx
    if opcode == 0x0F:
        op2 = r.rb()
        if op2 == 0x05:
            return finish("syscall", isize=8)
        if op2 == 0x1E and rep == 0xF3:
            b3 = r.rb()
            if b3 in (0xFA, 0xFB):        # endbr64 / endbr32 (CET landing pad)
                return finish("nop")
            raise DecodeError(addr, r.raw(), f"unsupported F3 0F 1E {b3:02x}")
        if op2 == 0x18:                   # prefetch* (architectural NOP)
            _reg, rm = modrm(1)
            return finish("nop", dst=rm, isize=1)
        if op2 == 0x1F:
            _reg, rm = modrm(size)
            return finish("nop", dst=rm, isize=size)
        if op2 in (0x10, 0x11):
            if rep in (0xF2, 0xF3):       # movsd / movss (scalar FP, NOT 16B movups!)
                raise DecodeError(addr, r.raw(), f"unsupported scalar FP {rep:02x} 0F {op2:02x}")
            xreg, xrm = modrm_xmm()
            return finish("vmov", dst=xreg if op2 == 0x10 else xrm,
                          src=xrm if op2 == 0x10 else xreg, isize=16)
        if op2 in (0x28, 0x6F):           # movaps / movdqu / movdqa load
            xreg, xrm = modrm_xmm()
            return finish("vmov", dst=xreg, src=xrm, isize=16)
        if op2 in (0x29, 0x7F):           # movaps / movdqu / movdqa store
            xreg, xrm = modrm_xmm()
            return finish("vmov", dst=xrm, src=xreg, isize=16)
        if op2 == 0x38:
            op3 = r.rb()
            if op3 in (0xF0, 0xF1):       # movbe r, m / movbe m, r (GCC -O2 big-endian idiom)
                _reg, rm = modrm(size)
                if op3 == 0xF0:
                    return finish("movbe", dst=Reg(_reg, size), src=rm, isize=size)
                return finish("movbe", dst=rm, src=Reg(_reg, size), isize=size)
            raise DecodeError(addr, r.raw(), f"unsupported 0F 38 {op3:02x}")
        if op2 in (0x57, 0xEF):           # xorps / pxor
            xreg, xrm = modrm_xmm()
            return finish("vxor", dst=xreg, src=xrm, isize=16)
        if 0x40 <= op2 <= 0x4F:
            cc = COND_NAMES[op2 & 0xF]
            _reg, rm = modrm(size)
            return finish("cmovcc", dst=Reg(_reg, size), src=rm, cond=cc, isize=size)
        if 0x80 <= op2 <= 0x8F:
            cc = COND_NAMES[op2 & 0xF]
            rel = _sx(r.r32(), 32)
            insn = finish("jcc", cond=cc)
            insn.target = (addr + insn.length + rel) & 0xFFFFFFFFFFFFFFFF
            return insn
        if 0x90 <= op2 <= 0x9F:
            cc = COND_NAMES[op2 & 0xF]
            _reg, rm = modrm(1)
            return finish("setcc", dst=rm, cond=cc, isize=1)
        if op2 == 0xA3:                   # bt r/m, r
            _reg, rm = modrm(size)
            return finish("bt", dst=rm, src=Reg(_reg, size), isize=size)
        if op2 == 0xAF:
            _reg, rm = modrm(size)
            return finish("imul", dst=Reg(_reg, size), src=rm, isize=size)
        if op2 in (0xB0, 0xB1):           # cmpxchg r/m, r
            sz = 1 if op2 == 0xB0 else size
            _reg, rm = modrm(sz)
            return finish("cmpxchg", dst=rm, src=mkreg(_reg, sz), isize=sz)
        if op2 in (0xBC, 0xBD):           # bsf / bsr (common in -O2)
            if rep == 0xF3:
                raise DecodeError(addr, r.raw(), f"unsupported tzcnt/lzcnt F3 0F {op2:02x}")
            _reg, rm = modrm(size)
            return finish("bsf" if op2 == 0xBC else "bsr", dst=Reg(_reg, size), src=rm, isize=size)
        if op2 == 0xBA:                   # bt r/m, imm8
            digit, rm = modrm(size)
            if (digit & 7) != 4:
                raise DecodeError(addr, r.raw(), f"unsupported 0F BA /{digit & 7}")
            return finish("bt", dst=rm, src=Imm(r.rb(), 1), isize=size)
        if op2 in (0xB6, 0xB7, 0xBE, 0xBF):
            srcsz = 1 if op2 in (0xB6, 0xBE) else 2
            _reg, rm = modrm(srcsz, force_reg_size=size)
            name = "movzx" if op2 in (0xB6, 0xB7) else "movsx"
            return finish(name, dst=Reg(_reg, size), src=rm, isize=srcsz)
        if 0xC8 <= op2 <= 0xCF:           # bswap r32/r64
            idx = (op2 & 7) | (B << 3)
            bsz = 8 if W else 4
            return finish("bswap", dst=Reg(idx, bsz), isize=bsz)
        raise DecodeError(addr, r.raw(), f"unsupported 0F {op2:02x}")

    raise DecodeError(addr, r.raw(), f"unsupported opcode {opcode:02x}")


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
        pc += insn.length
    return out
