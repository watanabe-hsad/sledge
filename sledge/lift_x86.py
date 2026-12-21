"""Lift decoded x86-64 instructions (:mod:`sledge.x86`) into :mod:`sledge.ir`.

This module is the single semantic definition for x86-64 instructions lifted to
Sledge Micro-IR, enabling unified concrete/symbolic evaluation, IR inspection
(``sledge ir``), and algebraic basic-block summarization.
"""

from __future__ import annotations

from . import ir, x86
from .ir import (BinOp, Branch, Call, Concat, Const, Expr, Extract, GetFlag,
                 GetReg, GetTmp, ITE, Jump, Load, Nop, PutReg, PutTmp,
                 RepMove, RepSet, Ret, SExt, SetFlag, Stmt, Store, Syscall,
                 Trap, UnOp, ZExt)


class LiftError(Exception):
    pass


def _c(val: int, w: int) -> Const:
    return Const(val & ((1 << w) - 1), w)


def _msb(e: Expr) -> Expr:
    return Extract(e, e.w - 1, e.w - 1)


def _ea(mem: x86.Mem, insn: x86.Insn) -> Expr:
    acc: Expr = _c(mem.disp, 64)
    if mem.rip:
        acc = BinOp("add", acc, _c(insn.addr + insn.length, 64), 64)
    if mem.base is not None:
        acc = BinOp("add", acc, GetReg(mem.base, 64), 64)
    if mem.index is not None:
        scaled = GetReg(mem.index, 64)
        if mem.scale != 1:
            scaled = BinOp("mul", scaled, _c(mem.scale, 64), 64)
        acc = BinOp("add", acc, scaled, 64)
    return acc


def _read_reg(reg: x86.Reg) -> Expr:
    if reg.size == 8:
        return GetReg(reg.idx, 64)
    if reg.size == 4:
        return Extract(GetReg(reg.idx, 64), 31, 0)
    if reg.size == 2:
        return Extract(GetReg(reg.idx, 64), 15, 0)
    if reg.high8:
        return Extract(GetReg(reg.idx - 4, 64), 15, 8)
    return Extract(GetReg(reg.idx, 64), 7, 0)


def _write_reg(reg: x86.Reg, val: Expr) -> PutReg:
    if reg.size == 8:
        return PutReg(reg.idx, val)
    if reg.size == 4:
        return PutReg(reg.idx, ZExt(val, 64))
    if reg.size == 2:
        hi = Extract(GetReg(reg.idx, 64), 63, 16)
        return PutReg(reg.idx, Concat(hi, val))
    if reg.high8:
        idx = reg.idx - 4
        r = GetReg(idx, 64)
        hi = Extract(r, 63, 16)
        lo = Extract(r, 7, 0)
        return PutReg(idx, Concat(hi, Concat(val, lo)))
    hi = Extract(GetReg(reg.idx, 64), 63, 8)
    return PutReg(reg.idx, Concat(hi, val))


def _read_op(op, insn: x86.Insn) -> Expr:
    if isinstance(op, x86.Reg):
        return _read_reg(op)
    if isinstance(op, x86.XmmReg):
        return GetReg(op.idx, 128, bank="xmm")
    if isinstance(op, x86.Imm):
        return _c(op.value, op.size * 8)
    if isinstance(op, x86.Mem):
        return Load(_ea(op, insn), op.size * 8, seg=op.seg)
    raise LiftError(f"unsupported operand {op!r}")


def _write_op(op, insn: x86.Insn, val: Expr) -> Stmt:
    if isinstance(op, x86.Reg):
        return _write_reg(op, val)
    if isinstance(op, x86.XmmReg):
        return PutReg(op.idx, val, bank="xmm")
    if isinstance(op, x86.Mem):
        return Store(_ea(op, insn), val, seg=op.seg)
    raise LiftError(f"cannot write operand {op!r}")


def _parity(res: Expr) -> Expr:
    p: Expr = _c(0, 1)
    for i in range(8):
        p = BinOp("xor", p, Extract(res, i, i), 1)
    return UnOp("not", p, 1)


def _szp_stmts(res: Expr) -> list[Stmt]:
    return [
        SetFlag("zf", BinOp("eq", res, _c(0, res.w), 1)),
        SetFlag("sf", _msb(res)),
        SetFlag("pf", _parity(res)),
    ]


def _cond_expr(cc: str) -> Expr:
    cf, zf, sf, of, pf = (GetFlag("cf"), GetFlag("zf"), GetFlag("sf"),
                          GetFlag("of"), GetFlag("pf"))
    table = {
        "o": of,
        "no": UnOp("not", of, 1),
        "b": cf,
        "ae": UnOp("not", cf, 1),
        "e": zf,
        "ne": UnOp("not", zf, 1),
        "be": BinOp("or", cf, zf, 1),
        "a": BinOp("and", UnOp("not", cf, 1), UnOp("not", zf, 1), 1),
        "s": sf,
        "ns": UnOp("not", sf, 1),
        "p": pf,
        "np": UnOp("not", pf, 1),
        "l": BinOp("xor", sf, of, 1),
        "ge": UnOp("not", BinOp("xor", sf, of, 1), 1),
        "le": BinOp("or", zf, BinOp("xor", sf, of, 1), 1),
        "g": BinOp("and", UnOp("not", zf, 1), UnOp("not", BinOp("xor", sf, of, 1), 1), 1),
    }
    return table[cc]


def lift_insn(insn: x86.Insn) -> list[Stmt]:
    """Lift one decoded :class:`x86.Insn` into a list of Micro-IR statements."""
    op = insn.op
    nxt = insn.addr + insn.length

    if op == "nop":
        return [Nop()]
    if op == "syscall":
        return [Syscall()]
    if op == "int3":
        return [Trap("int3")]
    if op == "mov":
        return [_write_op(insn.dst, insn, _read_op(insn.src, insn))]
    if op == "vmov":
        return [_write_op(insn.dst, insn, _read_op(insn.src, insn))]
    if op == "vxor":
        a = _read_op(insn.dst, insn)
        b = _read_op(insn.src, insn)
        return [_write_op(insn.dst, insn, BinOp("xor", a, b, 128))]
    if op == "lea":
        addr = _ea(insn.src, insn)
        w = insn.dst.size * 8
        val = addr if w == 64 else Extract(addr, w - 1, 0)
        return [_write_op(insn.dst, insn, val)]
    if op == "xchg":
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        b = _read_op(insn.src, insn)
        return [
            PutTmp("xchg_a", a), PutTmp("xchg_b", b),
            _write_op(insn.dst, insn, GetTmp("xchg_b", w)),
            _write_op(insn.src, insn, GetTmp("xchg_a", w)),
        ]
    if op in ("bswap", "movbe"):
        a = _read_op(insn.dst if op == "bswap" else insn.src, insn)
        nbytes = insn.dst.size
        parts = [Extract(a, 8 * i + 7, 8 * i) for i in range(nbytes)]
        res: Expr = parts[0]
        for p in parts[1:]:
            res = Concat(res, p)
        return [_write_op(insn.dst, insn, res)]
    if op in ("add", "adc", "sub", "sbb", "cmp"):
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        b = _read_op(insn.src, insn)
        stmts: list[Stmt] = [PutTmp("alu_a", a), PutTmp("alu_b", b)]
        ta, tb = GetTmp("alu_a", w), GetTmp("alu_b", w)
        if op in ("adc", "sbb"):
            stmts.append(PutTmp("alu_cin", GetFlag("cf")))
            cin: Expr = ZExt(GetTmp("alu_cin", 1), w + 1)
        else:
            cin = _c(0, w + 1)
        aa = ZExt(ta, w + 1)
        bb = ZExt(tb, w + 1)
        if op in ("add", "adc"):
            ext = BinOp("add", BinOp("add", aa, bb, w + 1), cin, w + 1)
            res = Extract(ext, w - 1, 0)
            cf = Extract(ext, w, w)
            of = BinOp("and",
                       UnOp("not", BinOp("xor", _msb(ta), _msb(tb), 1), 1),
                       BinOp("xor", _msb(ta), _msb(GetTmp("alu_r", w)), 1), 1)
        else:
            ext = BinOp("sub", BinOp("sub", aa, bb, w + 1), cin, w + 1)
            res = Extract(ext, w - 1, 0)
            cf = Extract(ext, w, w)
            of = BinOp("and",
                       BinOp("xor", _msb(ta), _msb(tb), 1),
                       BinOp("xor", _msb(ta), _msb(GetTmp("alu_r", w)), 1), 1)
        stmts.append(PutTmp("alu_r", res))
        tr = GetTmp("alu_r", w)
        af = Extract(BinOp("xor", BinOp("xor", ta, tb, w), tr, w), 4, 4)
        stmts.extend(_szp_stmts(tr) + [SetFlag("cf", cf), SetFlag("of", of), SetFlag("af", af)])
        if op != "cmp":
            stmts.append(_write_op(insn.dst, insn, tr))
        return stmts
    if op in ("and", "or", "xor", "test"):
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        b = _read_op(insn.src, insn)
        bop = "and" if op in ("and", "test") else op
        res = BinOp(bop, a, b, w)
        stmts = _szp_stmts(res) + [
            SetFlag("cf", _c(0, 1)), SetFlag("of", _c(0, 1)), SetFlag("af", _c(0, 1))
        ]
        if op != "test":
            stmts.append(_write_op(insn.dst, insn, res))
        return stmts
    if op in ("inc", "dec"):
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        one = _c(1, w)
        res = BinOp("add" if op == "inc" else "sub", a, one, w)
        of_val = (1 << (w - 1)) - 1 if op == "inc" else (1 << (w - 1))
        of = BinOp("eq", a, _c(of_val, w), 1)
        af = Extract(BinOp("xor", BinOp("xor", a, one, w), res, w), 4, 4)
        return _szp_stmts(res) + [SetFlag("of", of), SetFlag("af", af),
                                  _write_op(insn.dst, insn, res)]
    if op == "neg":
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        res = UnOp("neg", a, w)
        return _szp_stmts(res) + [
            SetFlag("cf", UnOp("not", BinOp("eq", a, _c(0, w), 1), 1)),
            SetFlag("of", BinOp("eq", a, _c(1 << (w - 1), w), 1)),
            SetFlag("af", UnOp("not", BinOp("eq", BinOp("and", a, _c(0xF, w), w), _c(0, w), 1), 1)),
            _write_op(insn.dst, insn, res),
        ]
    if op == "not":
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        return [_write_op(insn.dst, insn, UnOp("not", a, w))]
    if op == "bt":
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        idx = _read_op(insn.src, insn)
        mask = _c(w - 1, w)
        idx_w = ZExt(idx, w) if idx.w < w else Extract(idx, w - 1, 0)
        bit = Extract(BinOp("lshr", a, BinOp("and", idx_w, mask, w), w), 0, 0)
        return [SetFlag("cf", bit)]
    if op in ("shl", "shr", "sar", "rol", "ror"):
        w = insn.dst.size * 8
        a = _read_op(insn.dst, insn)
        cnt_raw = _read_op(insn.src, insn) if insn.src is not None else _c(1, 8)
        cmask = 0x3F if insn.dst.size == 8 else 0x1F
        cnt = BinOp("and", ZExt(cnt_raw, w) if cnt_raw.w < w else Extract(cnt_raw, w - 1, 0),
                    _c(cmask, w), w)
        if op == "shl":
            res = BinOp("shl", a, cnt, w)
        elif op == "shr":
            res = BinOp("lshr", a, cnt, w)
        elif op == "sar":
            res = BinOp("ashr", a, cnt, w)
        elif op == "rol":
            rot = BinOp("and", cnt, _c(w - 1, w), w)
            inv = BinOp("sub", _c(w, w), rot, w)
            res = BinOp("or", BinOp("shl", a, rot, w), BinOp("lshr", a, inv, w), w)
        else:
            rot = BinOp("and", cnt, _c(w - 1, w), w)
            inv = BinOp("sub", _c(w, w), rot, w)
            res = BinOp("or", BinOp("lshr", a, rot, w), BinOp("shl", a, inv, w), w)
        stmts = [_write_op(insn.dst, insn, res)]
        if op in ("shl", "shr", "sar"):
            stmts = _szp_stmts(res) + stmts
        return stmts
    if op == "imul":
        sz = insn.dst.size if insn.dst is not None else insn.size
        w = sz * 8
        if insn.src is None:
            a = _read_reg(x86.Reg(0, sz))
            b = _read_op(insn.dst, insn)
            full = BinOp("mul", SExt(a, 2 * w), SExt(b, 2 * w), 2 * w)
            tfull = GetTmp("imul_full", 2 * w)
            lo = Extract(tfull, w - 1, 0)
            hi = Extract(tfull, 2 * w - 1, w)
            ovf = UnOp("not", BinOp("eq", SExt(lo, 2 * w), tfull, 1), 1)
            if sz == 1:
                return [PutTmp("imul_full", full), _write_reg(x86.Reg(0, 2), tfull),
                        SetFlag("cf", ovf), SetFlag("of", ovf)]
            return [PutTmp("imul_full", full),
                    _write_reg(x86.Reg(0, sz), lo), _write_reg(x86.Reg(2, sz), hi),
                    SetFlag("cf", ovf), SetFlag("of", ovf)]
        if insn.src2 is not None:
            a = _read_op(insn.src, insn)
            b = _c(insn.src2.value, w)
        else:
            a = _read_op(insn.dst, insn)
            b = _read_op(insn.src, insn)
        res = BinOp("mul", a, b, w)
        full = BinOp("mul", SExt(a, 2 * w), SExt(b, 2 * w), 2 * w)
        ovf = UnOp("not", BinOp("eq", SExt(res, 2 * w), full, 1), 1)
        return _szp_stmts(res) + [
            SetFlag("cf", ovf), SetFlag("of", ovf), SetFlag("af", _c(0, 1)),
            _write_op(insn.dst, insn, res),
        ]
    if op == "mul":
        sz = insn.dst.size
        w = sz * 8
        a = _read_reg(x86.Reg(0, sz))
        b = _read_op(insn.dst, insn)
        full = BinOp("mul", ZExt(a, 2 * w), ZExt(b, 2 * w), 2 * w)
        tfull = GetTmp("mul_full", 2 * w)
        lo = Extract(tfull, w - 1, 0)
        hi = Extract(tfull, 2 * w - 1, w)
        ovf = UnOp("not", BinOp("eq", hi, _c(0, w), 1), 1)
        if sz == 1:
            return [PutTmp("mul_full", full), _write_reg(x86.Reg(0, 2), tfull),
                    SetFlag("cf", ovf), SetFlag("of", ovf)]
        return [PutTmp("mul_full", full),
                _write_reg(x86.Reg(0, sz), lo), _write_reg(x86.Reg(2, sz), hi),
                SetFlag("cf", ovf), SetFlag("of", ovf)]
    if op in ("div", "idiv"):
        sz = insn.dst.size
        w = sz * 8
        if sz == 1:
            dividend: Expr = _read_reg(x86.Reg(0, 2))
        else:
            dividend = Concat(_read_reg(x86.Reg(2, sz)), _read_reg(x86.Reg(0, sz)))
        divisor_raw = _read_op(insn.dst, insn)
        divisor = SExt(divisor_raw, 2 * w) if op == "idiv" else ZExt(divisor_raw, 2 * w)
        q_op = "sdiv" if op == "idiv" else "udiv"
        r_op = "srem" if op == "idiv" else "urem"
        stmts = [
            PutTmp("div_num", dividend),
            PutTmp("div_den", divisor),
            PutTmp("div_q", Extract(BinOp(q_op, GetTmp("div_num", 2 * w), GetTmp("div_den", 2 * w), 2 * w), w - 1, 0)),
            PutTmp("div_r", Extract(BinOp(r_op, GetTmp("div_num", 2 * w), GetTmp("div_den", 2 * w), 2 * w), w - 1, 0)),
        ]
        if sz == 1:
            stmts.append(_write_reg(x86.Reg(0, 2), Concat(GetTmp("div_r", 8), GetTmp("div_q", 8))))
        else:
            stmts.append(_write_reg(x86.Reg(0, sz), GetTmp("div_q", w)))
            stmts.append(_write_reg(x86.Reg(2, sz), GetTmp("div_r", w)))
        return stmts
    if op == "push":
        new_rsp = BinOp("sub", GetReg(4, 64), _c(8, 64), 64)
        val = _read_op(insn.src, insn)
        if val.w < 64:
            val = ZExt(val, 64)
        return [Store(new_rsp, val), PutReg(4, new_rsp)]
    if op == "pop":
        old_rsp = GetReg(4, 64)
        # x86 POP loads [rsp], increments rsp by 8, then writes dst (so `pop rsp` gets loaded value!)
        return [
            PutTmp("pop_val", Load(old_rsp, 64)),
            PutReg(4, BinOp("add", old_rsp, _c(8, 64), 64)),
            _write_op(insn.dst, insn, GetTmp("pop_val", 64)),
        ]
    if op == "leave":
        return [
            PutTmp("leave_rbp", GetReg(5, 64)),
            PutReg(5, Load(GetTmp("leave_rbp", 64), 64)),
            PutReg(4, BinOp("add", GetTmp("leave_rbp", 64), _c(8, 64), 64)),
        ]
    if op == "call":
        target = _c(insn.target, 64) if insn.target is not None else _read_op(insn.src, insn)
        new_rsp = BinOp("sub", GetReg(4, 64), _c(8, 64), 64)
        return [Store(new_rsp, _c(nxt, 64)), PutReg(4, new_rsp), Call(target, nxt)]
    if op == "jmp":
        target = _c(insn.target, 64) if insn.target is not None else _read_op(insn.src, insn)
        return [Jump(target)]
    if op == "jcc":
        return [Branch(_cond_expr(insn.cond), insn.target, nxt)]
    if op == "ret":
        return [Ret(insn.imm)]
    if op in ("cdqe", "cwde"):
        low = Extract(GetReg(0, 64), 31 if op == "cdqe" else 15, 0)
        if op == "cdqe":
            return [PutReg(0, SExt(low, 64))]
        return [PutReg(0, ZExt(SExt(low, 32), 64))]
    if op in ("cqo", "cdq"):
        sign = Extract(GetReg(0, 64), 63 if op == "cqo" else 31, 63 if op == "cqo" else 31)
        if op == "cqo":
            return [PutReg(2, SExt(sign, 64))]
        return [PutReg(2, ZExt(SExt(sign, 32), 64))]
    if op in ("movzx", "movsx", "movsxd"):
        raw = _read_op(insn.src, insn)
        dst_w = insn.dst.size * 8
        val = ZExt(raw, dst_w) if op == "movzx" else SExt(raw, dst_w)
        return [_write_op(insn.dst, insn, val)]
    if op == "cmovcc":
        cond = _cond_expr(insn.cond)
        src = _read_op(insn.src, insn)
        dst = _read_op(insn.dst, insn)
        return [_write_op(insn.dst, insn, ITE(cond, src, dst))]
    if op == "setcc":
        return [_write_op(insn.dst, insn, ZExt(_cond_expr(insn.cond), 8))]
    if op in ("bsf", "bsr"):
        w = insn.dst.size * 8
        src = _read_op(insn.src, insn)
        dst_old = _read_op(insn.dst, insn)
        res: Expr = dst_old
        indices = range(w - 1, -1, -1) if op == "bsf" else range(w)
        for bit_i in indices:
            res = ITE(Cmp("eq", Extract(src, bit_i, bit_i), _c(1, 1)), _c(bit_i, w), res)
        return [
            PutTmp("bs_src", src),
            PutFlag("zf", Cmp("eq", GetTmp("bs_src", w), _c(0, w))),
            _write_op(insn.dst, insn, res),
        ]
    if op == "cmpxchg":
        sz = insn.dst.size
        w = sz * 8
        acc = _read_reg(x86.Reg(0, sz))
        dst = _read_op(insn.dst, insn)
        src = _read_op(insn.src, insn)
        t_acc = GetTmp("cx_acc", w)
        t_dst = GetTmp("cx_dst", w)
        t_src = GetTmp("cx_src", w)
        t_res = GetTmp("cx_res", w)
        eq = Cmp("eq", t_acc, t_dst)
        stmts = [
            PutTmp("cx_acc", acc),
            PutTmp("cx_dst", dst),
            PutTmp("cx_src", src),
            PutTmp("cx_res", BinOp("sub", t_acc, t_dst, w)),
        ]
        stmts.extend(_szp_stmts(t_res))
        stmts.append(PutFlag("cf", Cmp("ult", t_acc, t_dst)))
        stmts.append(PutFlag("of", BinOp("and", BinOp("xor", _msb(t_acc), _msb(t_dst), 1),
                                         BinOp("xor", _msb(t_acc), _msb(t_res), 1), 1)))
        stmts.append(PutFlag("af", Cmp("ne", BinOp("and", BinOp("xor", BinOp("xor", t_acc, t_dst, w), t_res, w),
                                                   _c(0x10, w), w), _c(0, w))))
        stmts.append(_write_op(insn.dst, insn, ITE(eq, t_src, t_dst)))
        stmts.append(_write_reg(x86.Reg(0, sz), ITE(eq, t_acc, t_dst)))
        return stmts
    if op in ("movsb", "rep_movsb"):
        return [RepMove(repeat=(op == "rep_movsb"))]
    if op in ("stosb", "rep_stosb"):
        return [RepSet(repeat=(op == "rep_stosb"))]
    raise LiftError(f"cannot lift instruction {op}")


def lift_block(mem, start: int, max_insns: int = 64) -> tuple[list[x86.Insn], list[Stmt]]:
    """Decode and lift a basic block starting at ``start``."""
    insns: list[x86.Insn] = []
    stmts: list[Stmt] = []
    pc = start
    for _ in range(max_insns):
        insn = x86.decode(mem, pc)
        insns.append(insn)
        lifted = lift_insn(insn)
        stmts.extend(lifted)
        pc += insn.length
        if insn.op in ("ret", "jmp", "jcc", "call", "int3"):
            break
    return insns, stmts
