"""Lift decoded AArch64 (ARM64) instructions (:mod:`sledge.arm64`) into :mod:`sledge.ir`.

Shares the exact same Micro-IR primitives as :mod:`sledge.lift_x86`, enabling
architecture-independent IR inspection (``sledge ir``), algebraic basic-block
summarization, and IR-vs-CPU differential verification on ARM64 binaries.
"""

from __future__ import annotations

from . import arm64
from .ir import (BinOp, Branch, Call, Const, Expr, Extract, GetFlag, GetReg,
                 GetTmp, ITE, Jump, Load, Nop, PutReg, PutTmp, Ret, SExt,
                 SetFlag, Stmt, Store, Syscall, UnOp, ZExt)


class Arm64LiftError(Exception):
    pass


def _c(val: int, w: int) -> Const:
    return Const(val & ((1 << w) - 1), w)


def _msb(e: Expr) -> Expr:
    return Extract(e, e.w - 1, e.w - 1)


def _r(idx: int, w: int = 64, sp: bool = False) -> Expr:
    if idx == 31 and not sp:
        return _c(0, w)
    g = GetReg(idx, 64, arch="arm64")
    return g if w == 64 else Extract(g, 31, 0)


def _w(idx: int, val: Expr, w: int = 64, sp: bool = False) -> list[Stmt]:
    if idx == 31 and not sp:
        return []
    out = val if w == 64 else ZExt(val, 64)
    return [PutReg(idx, out, arch="arm64")]


def _shift(val: Expr, sh_type: str, amt: int) -> Expr:
    w = val.w
    amt &= (w - 1)
    if amt == 0:
        return val
    c = _c(amt, w)
    if sh_type == "lsl":
        return BinOp("shl", val, c, w)
    if sh_type == "lsr":
        return BinOp("lshr", val, c, w)
    if sh_type == "asr":
        return BinOp("ashr", val, c, w)
    if sh_type == "ror":
        return BinOp("or", BinOp("lshr", val, c, w), BinOp("shl", val, _c(w - amt, w), w), w)
    raise Arm64LiftError(f"unsupported shift type {sh_type}")


def _extend(val: Expr, ext: str, shift: int, w: int) -> Expr:
    if ext == "uxtb":
        v: Expr = ZExt(Extract(val, 7, 0), w)
    elif ext == "uxth":
        v = ZExt(Extract(val, 15, 0), w)
    elif ext == "uxtw":
        v = ZExt(Extract(val, 31, 0), w)
    elif ext in ("uxtx", "lsl"):
        v = val if val.w == w else Extract(val, w - 1, 0)
    elif ext == "sxtb":
        v = SExt(Extract(val, 7, 0), w)
    elif ext == "sxth":
        v = SExt(Extract(val, 15, 0), w)
    elif ext == "sxtw":
        v = SExt(Extract(val, 31, 0), w)
    else:
        v = val if val.w == w else Extract(val, w - 1, 0)
    return BinOp("shl", v, _c(shift, w), w) if shift else v


def _cond_expr(cc: str) -> Expr:
    n, z, c, v = GetFlag("n"), GetFlag("z"), GetFlag("c"), GetFlag("v")
    table = {
        "eq": z,
        "ne": UnOp("not", z, 1),
        "hs": c,
        "lo": UnOp("not", c, 1),
        "mi": n,
        "pl": UnOp("not", n, 1),
        "vs": v,
        "vc": UnOp("not", v, 1),
        "hi": BinOp("and", c, UnOp("not", z, 1), 1),
        "ls": BinOp("or", UnOp("not", c, 1), z, 1),
        "ge": UnOp("not", BinOp("xor", n, v, 1), 1),
        "lt": BinOp("xor", n, v, 1),
        "gt": BinOp("and", UnOp("not", z, 1), UnOp("not", BinOp("xor", n, v, 1), 1), 1),
        "le": BinOp("or", z, BinOp("xor", n, v, 1), 1),
        "al": _c(1, 1),
        "nv": _c(1, 1),
    }
    return table[cc]


def _addsub(a: Expr, b: Expr, is_sub: bool, set_flags: bool) -> tuple[Expr, list[Stmt]]:
    w = a.w
    if not set_flags:
        return BinOp("sub" if is_sub else "add", a, b, w), []
    aa = ZExt(a, w + 1)
    if is_sub:
        bb = ZExt(UnOp("not", b, w), w + 1)
        ext = BinOp("add", BinOp("add", aa, bb, w + 1), _c(1, w + 1), w + 1)
        res = Extract(ext, w - 1, 0)
        cf = Extract(ext, w, w)
        vf = BinOp("and", BinOp("xor", _msb(a), _msb(b), 1),
                   BinOp("xor", _msb(a), _msb(res), 1), 1)
    else:
        bb = ZExt(b, w + 1)
        ext = BinOp("add", aa, bb, w + 1)
        res = Extract(ext, w - 1, 0)
        cf = Extract(ext, w, w)
        vf = BinOp("and", UnOp("not", BinOp("xor", _msb(a), _msb(b), 1), 1),
                   BinOp("xor", _msb(a), _msb(res), 1), 1)
    fstmts = [
        SetFlag("n", _msb(res)),
        SetFlag("z", BinOp("eq", res, _c(0, w), 1)),
        SetFlag("c", cf),
        SetFlag("v", vf),
    ]
    return res, fstmts


def lift_insn(insn: arm64.Arm64Insn) -> list[Stmt]:
    """Lift one decoded :class:`arm64.Arm64Insn` into Micro-IR statements."""
    op = insn.op
    w = insn.w
    nxt = (insn.addr + 4) & 0xFFFFFFFFFFFFFFFF

    if op == "nop":
        return [Nop()]
    if op == "svc":
        return [Syscall()]
    if op == "b":
        return [Jump(_c(insn.target, 64))]
    if op == "bl":
        return [PutReg(30, _c(nxt, 64), arch="arm64"), Call(_c(insn.target, 64), nxt)]
    if op == "b.cond":
        return [Branch(_cond_expr(insn.cond), insn.target, nxt)]
    if op in ("cbz", "cbnz"):
        val = _r(insn.rd, w)
        eq0 = BinOp("eq", val, _c(0, w), 1)
        cond = eq0 if op == "cbz" else UnOp("not", eq0, 1)
        return [Branch(cond, insn.target, nxt)]
    if op in ("tbz", "tbnz"):
        bit = Extract(_r(insn.rd, 64), insn.shift, insn.shift)
        cond = BinOp("eq", bit, _c(0 if op == "tbz" else 1, 1), 1)
        return [Branch(cond, insn.target, nxt)]
    if op == "br":
        return [Jump(_r(insn.rn, 64))]
    if op == "blr":
        target = _r(insn.rn, 64)
        return [PutReg(30, _c(nxt, 64), arch="arm64"), Call(target, nxt)]
    if op == "ret":
        return [Ret()]
    if op in ("adr", "adrp"):
        return _w(insn.rd, _c(insn.imm, 64), 64)
    if op == "movz":
        return _w(insn.rd, _c(insn.imm << insn.shift, w), w)
    if op == "movn":
        return _w(insn.rd, _c(~(insn.imm << insn.shift), w), w)
    if op == "movk":
        cur = _r(insn.rd, w)
        mask = ~(0xFFFF << insn.shift) & ((1 << w) - 1)
        res = BinOp("or", BinOp("and", cur, _c(mask, w), w), _c(insn.imm << insn.shift, w), w)
        return _w(insn.rd, res, w)
    if op in ("add_imm", "sub_imm"):
        a = _r(insn.rn, w, sp=True)
        res, fstmts = _addsub(a, _c(insn.imm, w), op == "sub_imm", insn.set_flags)
        return fstmts + _w(insn.rd, res, w, sp=not insn.set_flags)
    if op in ("add_reg", "sub_reg"):
        a = _r(insn.rn, w)
        b = _shift(_r(insn.rm, w), insn.shift_type, insn.shift)
        res, fstmts = _addsub(a, b, op == "sub_reg", insn.set_flags)
        return fstmts + _w(insn.rd, res, w)
    if op in ("add_ext", "sub_ext"):
        a = _r(insn.rn, w, sp=True)
        b = _extend(_r(insn.rm, 64), insn.extend, insn.shift, w)
        res, fstmts = _addsub(a, b, op == "sub_ext", insn.set_flags)
        return fstmts + _w(insn.rd, res, w, sp=not insn.set_flags)
    if op in ("and_imm", "orr_imm", "eor_imm", "ands_imm"):
        a = _r(insn.rn, w)
        b = _c(insn.imm, w)
        bop = "and" if op in ("and_imm", "ands_imm") else ("or" if op == "orr_imm" else "xor")
        res = BinOp(bop, a, b, w)
        fstmts = ([SetFlag("n", _msb(res)), SetFlag("z", BinOp("eq", res, _c(0, w), 1)),
                   SetFlag("c", _c(0, 1)), SetFlag("v", _c(0, 1))]
                  if insn.set_flags else [])
        return fstmts + _w(insn.rd, res, w, sp=not insn.set_flags)
    if op in ("and_reg", "bic_reg", "orr_reg", "orn_reg",
              "eor_reg", "eon_reg", "ands_reg", "bics_reg"):
        a = _r(insn.rn, w)
        b = _shift(_r(insn.rm, w), insn.shift_type, insn.shift)
        if op in ("bic_reg", "orn_reg", "eon_reg", "bics_reg"):
            b = UnOp("not", b, w)
        bop = ("and" if op in ("and_reg", "bic_reg", "ands_reg", "bics_reg")
               else ("or" if op in ("orr_reg", "orn_reg") else "xor"))
        res = BinOp(bop, a, b, w)
        fstmts = ([SetFlag("n", _msb(res)), SetFlag("z", BinOp("eq", res, _c(0, w), 1)),
                   SetFlag("c", _c(0, 1)), SetFlag("v", _c(0, 1))]
                  if insn.set_flags else [])
        return fstmts + _w(insn.rd, res, w)
    if op in ("rev16", "rev32", "rev"):
        a = _r(insn.rn, w)
        if op == "rev16":
            chunks = [Concat(Extract(a, sh + 7, sh), Extract(a, sh + 15, sh + 8)) for sh in range(0, w, 16)]
            res = chunks[0]
            for ch in chunks[1:]:
                res = Concat(ch, res)
        elif op == "rev32":
            chunks = []
            for sh in range(0, w, 32):
                bs = [Extract(a, sh + 8 * i + 7, sh + 8 * i) for i in range(4)]
                wsw = bs[0]
                for b_item in bs[1:]:
                    wsw = Concat(wsw, b_item)
                chunks.append(wsw)
            res = chunks[0]
            for ch in chunks[1:]:
                res = Concat(ch, res)
        else:
            bs = [Extract(a, 8 * i + 7, 8 * i) for i in range(w // 8)]
            res = bs[0]
            for b_item in bs[1:]:
                res = Concat(res, b_item)
        return _w(insn.rd, res, w)
    if op in ("ubfm", "sbfm"):
        src = _r(insn.rn, w)
        immr, imms = insn.shift, insn.imm
        if imms >= immr:
            bits = Extract(src, imms, immr)
            res = SExt(bits, w) if op == "sbfm" else ZExt(bits, w)
        else:
            sh = w - immr
            bits = Extract(src, imms, 0)
            ext = SExt(bits, w) if op == "sbfm" else ZExt(bits, w)
            res = BinOp("shl", ext, _c(sh, w), w)
        return _w(insn.rd, res, w)
    if op in ("madd", "msub"):
        prod = BinOp("mul", _r(insn.rn, w), _r(insn.rm, w), w)
        acc = _r(insn.ra, w)
        res = BinOp("sub" if op == "msub" else "add", acc, prod, w)
        return _w(insn.rd, res, w)
    if op in ("udiv", "sdiv"):
        a = _r(insn.rn, w)
        b = _r(insn.rm, w)
        is_zero = BinOp("eq", b, _c(0, w), 1)
        q = BinOp("udiv" if op == "udiv" else "sdiv", a, b, w)
        # ARM64 hardware: division by zero yields 0 (never all-ones)
        return _w(insn.rd, ITE(is_zero, _c(0, w), q), w)
    if op in ("csel", "csinc", "csinv", "csneg"):
        c = _cond_expr(insn.cond)
        t = _r(insn.rn, w)
        m = _r(insn.rm, w)
        if op == "csinc":
            m = BinOp("add", m, _c(1, w), w)
        elif op == "csinv":
            m = UnOp("not", m, w)
        elif op == "csneg":
            m = UnOp("neg", m, w)
        return _w(insn.rd, ITE(c, t, m), w)
    if op in ("ldr", "str"):
        base = _r(insn.rn, 64, sp=True)
        if insn.mode == "reg":
            off = _extend(_r(insn.rm, 64), insn.extend, insn.shift, 64)
            addr_expr: Expr = BinOp("add", base, off, 64)
        elif insn.mode == "post":
            addr_expr = base
        else:
            addr_expr = BinOp("add", base, _c(insn.imm, 64), 64) if insn.imm else base
        stmts: list[Stmt] = [PutTmp("arm_base", base), PutTmp("arm_addr", addr_expr)]
        t_addr = GetTmp("arm_addr", 64)
        t_base = GetTmp("arm_base", 64)
        mw = insn.mem_size * 8
        if op == "ldr":
            raw: Expr = Load(t_addr, mw)
            val = (SExt(raw, w) if insn.signed else ZExt(raw, w)) if mw < w else raw
            stmts.extend(_w(insn.rd, val, w))
        else:
            val = _r(insn.rd, w)
            if mw < w:
                val = Extract(val, mw - 1, 0)
            stmts.append(Store(t_addr, val))
        if insn.mode in ("pre", "post"):
            stmts.extend(_w(insn.rn, BinOp("add", t_base, _c(insn.imm, 64), 64), 64, sp=True))
        return stmts
    if op in ("ldp", "stp"):
        base = _r(insn.rn, 64, sp=True)
        addr_expr = base if insn.mode == "post" else (
            BinOp("add", base, _c(insn.imm, 64), 64) if insn.imm else base
        )
        sz = insn.mem_size
        mw = sz * 8
        stmts = [PutTmp("arm_base", base), PutTmp("arm_addr", addr_expr)]
        t_base = GetTmp("arm_base", 64)
        t_addr = GetTmp("arm_addr", 64)
        addr2 = BinOp("add", t_addr, _c(sz, 64), 64)
        if op == "ldp":
            v1: Expr = Load(t_addr, mw)
            v2: Expr = Load(addr2, mw)
            stmts.append(PutTmp("ldp_v1", v1))
            stmts.append(PutTmp("ldp_v2", v2))
            tv1, tv2 = GetTmp("ldp_v1", mw), GetTmp("ldp_v2", mw)
            if insn.signed:
                stmts.extend(_w(insn.rd, SExt(tv1, 64), 64))
                stmts.extend(_w(insn.rt2, SExt(tv2, 64), 64))
            else:
                stmts.extend(_w(insn.rd, tv1, w))
                stmts.extend(_w(insn.rt2, tv2, w))
        else:
            stmts.append(Store(t_addr, _r(insn.rd, w)))
            stmts.append(Store(addr2, _r(insn.rt2, w)))
        if insn.mode in ("pre", "post"):
            stmts.extend(_w(insn.rn, BinOp("add", t_base, _c(insn.imm, 64), 64), 64, sp=True))
        return stmts
    raise Arm64LiftError(f"cannot lift arm64 op {op}")


def lift_block(mem, start: int, max_insns: int = 64) -> tuple[list[arm64.Arm64Insn], list[Stmt]]:
    """Decode and lift one AArch64 basic block starting at ``start``."""
    insns: list[arm64.Arm64Insn] = []
    stmts: list[Stmt] = []
    pc = start
    for _ in range(max_insns):
        insn = arm64.decode(mem, pc)
        insns.append(insn)
        stmts.extend(lift_insn(insn))
        pc += 4
        if insn.op in ("ret", "b", "bl", "b.cond", "cbz", "cbnz", "tbz", "tbnz", "br", "blr"):
            break
    return insns, stmts
