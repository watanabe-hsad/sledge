"""Unified bit-vector Micro-IR for Sledge.

All machine instructions lift into a small orthogonal set of bit-vector
expressions and state-transition statements.  Concrete evaluation, symbolic
execution, and block semantic summarization share this single IR representation.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import bv
from .x86 import REG64

ARM64_REGS = [f"x{i}" for i in range(31)] + ["sp"]
RV64_REGS = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
]


def reg_label(idx: int, bank: str = "gpr", arch: str = "x86_64") -> str:
    if bank == "xmm":
        return f"xmm{idx}"
    if arch == "arm64":
        return ARM64_REGS[idx]
    if arch == "riscv64":
        return RV64_REGS[idx]
    return REG64[idx]


# ---------------------------------------------------------------- expressions
class Expr:
    w: int


@dataclass(frozen=True, slots=True)
class Const(Expr):
    val: int
    w: int

    def __str__(self):
        return f"{self.val:#x}:{self.w}"


@dataclass(frozen=True, slots=True)
class GetReg(Expr):
    idx: int
    w: int = 64
    bank: str = "gpr"       # "gpr" (64-bit) or "xmm" (128-bit)
    arch: str = "x86_64"

    def __str__(self):
        return f"{reg_label(self.idx, self.bank, self.arch)}:{self.w}"


@dataclass(frozen=True, slots=True)
class GetTmp(Expr):
    name: str
    w: int = 64

    def __str__(self):
        return f"${self.name}:{self.w}"


@dataclass(frozen=True, slots=True)
class GetFlag(Expr):
    name: str
    w: int = 1

    def __str__(self):
        return f"flag({self.name})"


@dataclass(frozen=True, slots=True)
class Load(Expr):
    addr: Expr
    w: int                  # bit width (8, 16, 32, 64, 128)
    seg: int = 0            # 0 normal, 0x64 fs, 0x65 gs

    def __str__(self):
        sp = {0x64: "fs:", 0x65: "gs:"}.get(self.seg, "")
        return f"load{self.w}({sp}{self.addr})"


@dataclass(frozen=True, slots=True)
class BinOp(Expr):
    op: str                 # add, sub, mul, udiv, urem, and, or, xor, shl, lshr, ashr, eq, ult, slt
    a: Expr
    b: Expr
    w: int

    def __str__(self):
        return f"({self.op} {self.a}, {self.b})"


@dataclass(frozen=True, slots=True)
class UnOp(Expr):
    op: str                 # not, neg
    a: Expr
    w: int

    def __str__(self):
        return f"({self.op} {self.a})"


@dataclass(frozen=True, slots=True)
class Extract(Expr):
    a: Expr
    hi: int
    lo: int

    @property
    def w(self) -> int:
        return self.hi - self.lo + 1

    def __str__(self):
        return f"{self.a}[{self.hi}:{self.lo}]"


@dataclass(frozen=True, slots=True)
class Concat(Expr):
    hi: Expr
    lo: Expr

    @property
    def w(self) -> int:
        return self.hi.w + self.lo.w

    def __str__(self):
        return f"concat({self.hi}, {self.lo})"


@dataclass(frozen=True, slots=True)
class ZExt(Expr):
    a: Expr
    w: int

    def __str__(self):
        return f"zext{self.w}({self.a})"


@dataclass(frozen=True, slots=True)
class SExt(Expr):
    a: Expr
    w: int

    def __str__(self):
        return f"sext{self.w}({self.a})"


@dataclass(frozen=True, slots=True)
class ITE(Expr):
    cond: Expr
    t: Expr
    e: Expr

    @property
    def w(self) -> int:
        return self.t.w

    def __str__(self):
        return f"ite({self.cond}, {self.t}, {self.e})"


# ---------------------------------------------------------------- statements
class Stmt:
    pass


@dataclass(frozen=True, slots=True)
class PutReg(Stmt):
    idx: int
    val: Expr
    bank: str = "gpr"
    arch: str = "x86_64"

    def __str__(self):
        return f"{reg_label(self.idx, self.bank, self.arch)} = {self.val}"


@dataclass(frozen=True, slots=True)
class PutTmp(Stmt):
    name: str
    val: Expr

    def __str__(self):
        return f"${self.name} = {self.val}"


@dataclass(frozen=True, slots=True)
class SetFlag(Stmt):
    name: str
    val: Expr

    def __str__(self):
        return f"flag({self.name}) = {self.val}"


@dataclass(frozen=True, slots=True)
class Store(Stmt):
    addr: Expr
    val: Expr
    seg: int = 0

    def __str__(self):
        sp = {0x64: "fs:", 0x65: "gs:"}.get(self.seg, "")
        return f"store{self.val.w}({sp}{self.addr}) = {self.val}"


@dataclass(frozen=True, slots=True)
class Branch(Stmt):
    cond: Expr
    taken: int
    fall: int

    def __str__(self):
        return f"if {self.cond} goto {self.taken:#x} else {self.fall:#x}"


@dataclass(frozen=True, slots=True)
class Jump(Stmt):
    target: Expr

    def __str__(self):
        return f"jmp {self.target}"


@dataclass(frozen=True, slots=True)
class Call(Stmt):
    target: Expr
    ret_addr: int

    def __str__(self):
        return f"call {self.target} (ret={self.ret_addr:#x})"


@dataclass(frozen=True, slots=True)
class Ret(Stmt):
    pop_bytes: int = 0

    def __str__(self):
        return f"ret (+{self.pop_bytes})" if self.pop_bytes else "ret"


@dataclass(frozen=True, slots=True)
class Syscall(Stmt):
    def __str__(self):
        return "syscall"


@dataclass(frozen=True, slots=True)
class Trap(Stmt):
    kind: str

    def __str__(self):
        return f"trap({self.kind})"


@dataclass(frozen=True, slots=True)
class RepMove(Stmt):
    repeat: bool = True

    def __str__(self):
        return "rep movsb" if self.repeat else "movsb"


@dataclass(frozen=True, slots=True)
class RepSet(Stmt):
    repeat: bool = True

    def __str__(self):
        return "rep stosb" if self.repeat else "stosb"


@dataclass(frozen=True, slots=True)
class Nop(Stmt):
    def __str__(self):
        return "nop"


def pretty(stmts: list[Stmt]) -> str:
    return "\n".join(f"  {s}" for s in stmts)


def _sdiv_trunc_int(a: int, b: int, w: int) -> tuple[int, int]:
    """Exact arbitrary-precision signed trunc-toward-zero division (no float64)."""
    mask = (1 << w) - 1
    sign = 1 << (w - 1)
    sa = a - (1 << w) if a & sign else a
    sb = b - (1 << w) if b & sign else b
    if sb == 0:
        return mask, a & mask
    q = abs(sa) // abs(sb)
    if (sa < 0) ^ (sb < 0):
        q = -q
    r = sa - q * sb
    return q & mask, r & mask


# ------------------------------------------------ symbolic IR block summary
def _eval_bv(expr: Expr, regs: list[bv.BV], xmm: list[bv.BV],
             flags: dict[str, bv.BV], mem: dict[bv.BV, bv.BV],
             tmps: dict[str, bv.BV] | None = None) -> bv.BV:
    if isinstance(expr, Const):
        return bv.const(expr.val, expr.w)
    if isinstance(expr, GetTmp):
        assert tmps is not None and expr.name in tmps, f"undefined IR tmp {expr.name}"
        return tmps[expr.name]
    if isinstance(expr, GetReg):
        raw = regs[expr.idx] if expr.bank == "gpr" else xmm[expr.idx]
        if expr.w == raw.w:
            return raw
        return bv.b_extract(raw, expr.w - 1, 0)
    if isinstance(expr, GetFlag):
        return flags[expr.name]
    if isinstance(expr, Load):
        addr = _eval_bv(expr.addr, regs, xmm, flags, mem, tmps)
        if addr in mem and mem[addr].w == expr.w:
            return mem[addr]
        tag = f"mem_{bv.to_str(addr)}"
        return bv.var(tag, expr.w)
    if isinstance(expr, UnOp):
        a = _eval_bv(expr.a, regs, xmm, flags, mem, tmps)
        if expr.op == "not":
            return bv.b_not(a)
        if expr.op == "neg":
            return bv.b_sub(bv.const(0, a.w), a)
        raise ValueError(expr.op)
    if isinstance(expr, BinOp):
        a = _eval_bv(expr.a, regs, xmm, flags, mem, tmps)
        b = _eval_bv(expr.b, regs, xmm, flags, mem, tmps)
        if expr.op in ("sdiv", "srem"):
            w = a.w
            na = bv.b_extract(a, w - 1, w - 1)
            nb = bv.b_extract(b, w - 1, w - 1)
            aa = bv.b_ite(na, bv.b_sub(bv.const(0, w), a), a)
            bb = bv.b_ite(nb, bv.b_sub(bv.const(0, w), b), b)
            if expr.op == "sdiv":
                uq = bv.b_udiv(aa, bb)
                return bv.b_ite(bv.b_xor(na, nb), bv.b_sub(bv.const(0, w), uq), uq)
            ur = bv.b_urem(aa, bb)
            return bv.b_ite(na, bv.b_sub(bv.const(0, w), ur), ur)
        ops = {
            "add": bv.b_add, "sub": bv.b_sub, "mul": bv.b_mul,
            "udiv": bv.b_udiv, "urem": bv.b_urem,
            "and": bv.b_and, "or": bv.b_or, "xor": bv.b_xor,
            "shl": bv.b_shl, "lshr": bv.b_lshr, "ashr": bv.b_ashr,
            "eq": bv.b_eq, "ult": bv.b_ult, "slt": bv.b_slt,
        }
        return ops[expr.op](a, b)
    if isinstance(expr, Extract):
        return bv.b_extract(_eval_bv(expr.a, regs, xmm, flags, mem, tmps), expr.hi, expr.lo)
    if isinstance(expr, Concat):
        return bv.b_concat(_eval_bv(expr.hi, regs, xmm, flags, mem, tmps),
                           _eval_bv(expr.lo, regs, xmm, flags, mem, tmps))
    if isinstance(expr, ZExt):
        return bv.b_zext(_eval_bv(expr.a, regs, xmm, flags, mem, tmps), expr.w)
    if isinstance(expr, SExt):
        return bv.b_sext(_eval_bv(expr.a, regs, xmm, flags, mem, tmps), expr.w)
    if isinstance(expr, ITE):
        return bv.b_ite(_eval_bv(expr.cond, regs, xmm, flags, mem, tmps),
                        _eval_bv(expr.t, regs, xmm, flags, mem, tmps),
                        _eval_bv(expr.e, regs, xmm, flags, mem, tmps))
    raise TypeError(expr)


def summarize_block(stmts: list[Stmt], arch: str = "x86_64") -> dict:
    """Compute an algebraic transfer summary of a lifted IR basic block.

    Works uniformly for ``x86_64``, ``arm64``, and ``riscv64``.
    """
    names = RV64_REGS if arch == "riscv64" else (ARM64_REGS if arch == "arm64" else REG64)
    sp_idx = 2 if arch == "riscv64" else (31 if arch == "arm64" else 4)
    flag_names = () if arch == "riscv64" else (("n", "z", "c", "v") if arch == "arm64" else ("cf", "pf", "af", "zf", "sf", "of"))
    init_regs = [bv.var(name, 64) for name in names]
    regs = list(init_regs)
    xmm = [bv.var(f"xmm{i}", 128) for i in range(16)]
    flags = {k: bv.var(f"f_{k}", 1) for k in flag_names}
    mem: dict[bv.BV, bv.BV] = {}
    tmps: dict[str, bv.BV] = {}
    mem_writes: list[tuple[bv.BV, bv.BV]] = []
    terminator = "fallthrough"

    for s in stmts:
        if isinstance(s, Nop):
            continue
        if isinstance(s, PutTmp):
            tmps[s.name] = _eval_bv(s.val, regs, xmm, flags, mem, tmps)
        elif isinstance(s, PutReg):
            val = _eval_bv(s.val, regs, xmm, flags, mem, tmps)
            if s.bank == "gpr":
                regs[s.idx] = val
            else:
                xmm[s.idx] = val
        elif isinstance(s, SetFlag):
            flags[s.name] = _eval_bv(s.val, regs, xmm, flags, mem, tmps)
        elif isinstance(s, Store):
            addr = _eval_bv(s.addr, regs, xmm, flags, mem, tmps)
            val = _eval_bv(s.val, regs, xmm, flags, mem, tmps)
            mem[addr] = val
            mem_writes.append((addr, val))
        elif isinstance(s, Ret):
            if arch == "x86_64":
                regs[sp_idx] = bv.b_add(regs[sp_idx], bv.const(8 + s.pop_bytes, 64))
            terminator = "ret"
            break
        elif isinstance(s, Call):
            terminator = "call"
            break
        elif isinstance(s, Jump):
            terminator = "jmp"
            break
        elif isinstance(s, Branch):
            terminator = "jcc"
            break
        elif isinstance(s, Syscall):
            terminator = "syscall"
        elif isinstance(s, Trap):
            terminator = f"trap:{s.kind}"
            break

    writes = {}
    for i, name in enumerate(names):
        if regs[i] is not init_regs[i]:
            writes[name] = regs[i]

    delta_rsp = None
    diff_sp = bv.b_sub(regs[sp_idx], init_regs[sp_idx])
    if bv.is_const(diff_sp):
        raw = bv.cval(diff_sp)
        delta_rsp = raw - (1 << 64) if raw >= (1 << 63) else raw

    return {
        "arch": arch,
        "writes": writes,
        "delta_rsp": delta_rsp,
        "mem_writes": mem_writes,
        "terminator": terminator,
    }


# ---------------------------------------------- concrete IR step evaluator
def _eval_concrete(expr: Expr, regs: list[int], xmm: list[int],
                   flags: dict[str, int], mem, tls_base: int = 0,
                   tmps: dict[str, int] | None = None) -> int:
    if isinstance(expr, Const):
        return expr.val & ((1 << expr.w) - 1)
    if isinstance(expr, GetTmp):
        assert tmps is not None and expr.name in tmps, f"undefined IR tmp {expr.name}"
        return tmps[expr.name] & ((1 << expr.w) - 1)
    if isinstance(expr, GetReg):
        raw = regs[expr.idx] if expr.bank == "gpr" else xmm[expr.idx]
        return raw & ((1 << expr.w) - 1)
    if isinstance(expr, GetFlag):
        return flags[expr.name] & 1
    if isinstance(expr, Load):
        addr = _eval_concrete(expr.addr, regs, xmm, flags, mem, tls_base, tmps)
        if expr.seg in (0x64, 0x65):
            addr = (addr + tls_base) & 0xFFFFFFFFFFFFFFFF
        return mem.read_int(addr, expr.w // 8)
    if isinstance(expr, UnOp):
        a = _eval_concrete(expr.a, regs, xmm, flags, mem, tls_base, tmps)
        mask = (1 << expr.w) - 1
        if expr.op == "not":
            return (~a) & mask
        if expr.op == "neg":
            return (-a) & mask
        raise ValueError(expr.op)
    if isinstance(expr, BinOp):
        a = _eval_concrete(expr.a, regs, xmm, flags, mem, tls_base, tmps)
        b = _eval_concrete(expr.b, regs, xmm, flags, mem, tls_base, tmps)
        mask = (1 << expr.w) - 1
        op = expr.op
        if op == "add": return (a + b) & mask
        if op == "sub": return (a - b) & mask
        if op == "mul": return (a * b) & mask
        if op == "udiv": return (a // b) & mask if b else mask
        if op == "urem": return (a % b) & mask if b else a
        if op == "sdiv": return _sdiv_trunc_int(a, b, expr.w)[0]
        if op == "srem": return _sdiv_trunc_int(a, b, expr.w)[1]
        if op == "and": return (a & b) & mask
        if op == "or": return (a | b) & mask
        if op == "xor": return (a ^ b) & mask
        if op == "shl": return (a << b) & mask if b < expr.w else 0
        if op == "lshr": return (a >> b) & mask if b < expr.w else 0
        if op == "ashr":
            s = a - (1 << expr.w) if a & (1 << (expr.w - 1)) else a
            return (s >> min(b, expr.w - 1)) & mask
        if op == "eq": return 1 if a == b else 0
        if op == "ult": return 1 if a < b else 0
        if op == "slt":
            w_in = expr.a.w
            sa = a - (1 << w_in) if a & (1 << (w_in - 1)) else a
            sb = b - (1 << w_in) if b & (1 << (w_in - 1)) else b
            return 1 if sa < sb else 0
        raise ValueError(op)
    if isinstance(expr, Extract):
        a = _eval_concrete(expr.a, regs, xmm, flags, mem, tls_base, tmps)
        return (a >> expr.lo) & ((1 << expr.w) - 1)
    if isinstance(expr, Concat):
        hi = _eval_concrete(expr.hi, regs, xmm, flags, mem, tls_base, tmps)
        lo = _eval_concrete(expr.lo, regs, xmm, flags, mem, tls_base, tmps)
        return (hi << expr.lo.w) | lo
    if isinstance(expr, ZExt):
        return _eval_concrete(expr.a, regs, xmm, flags, mem, tls_base, tmps)
    if isinstance(expr, SExt):
        a = _eval_concrete(expr.a, regs, xmm, flags, mem, tls_base, tmps)
        in_w = expr.a.w
        if a & (1 << (in_w - 1)):
            a -= 1 << in_w
        return a & ((1 << expr.w) - 1)
    if isinstance(expr, ITE):
        c = _eval_concrete(expr.cond, regs, xmm, flags, mem, tls_base, tmps)
        return _eval_concrete(expr.t if c else expr.e, regs, xmm, flags, mem, tls_base, tmps)
    raise TypeError(expr)


def exec_ir_concrete(stmts: list[Stmt], regs: list[int], xmm: list[int],
                     flags: dict[str, int], mem, tls_base: int = 0) -> dict:
    """Execute lifted Micro-IR statements concretely against a machine state."""
    next_pc = None
    event = "fallthrough"
    tmps: dict[str, int] = {}
    for s in stmts:
        if isinstance(s, Nop):
            continue
        if isinstance(s, PutTmp):
            tmps[s.name] = _eval_concrete(s.val, regs, xmm, flags, mem, tls_base, tmps)
        elif isinstance(s, PutReg):
            val = _eval_concrete(s.val, regs, xmm, flags, mem, tls_base, tmps)
            if s.bank == "gpr":
                regs[s.idx] = val & 0xFFFFFFFFFFFFFFFF
            else:
                xmm[s.idx] = val & ((1 << 128) - 1)
        elif isinstance(s, SetFlag):
            flags[s.name] = _eval_concrete(s.val, regs, xmm, flags, mem, tls_base, tmps) & 1
        elif isinstance(s, Store):
            addr = _eval_concrete(s.addr, regs, xmm, flags, mem, tls_base, tmps)
            if s.seg in (0x64, 0x65):
                addr = (addr + tls_base) & 0xFFFFFFFFFFFFFFFF
            val = _eval_concrete(s.val, regs, xmm, flags, mem, tls_base, tmps)
            mem.write_int(addr, s.val.w // 8, val)
        elif isinstance(s, Branch):
            cond = _eval_concrete(s.cond, regs, xmm, flags, mem, tls_base, tmps)
            next_pc = s.taken if cond else s.fall
            event = "branch"
        elif isinstance(s, Jump):
            next_pc = _eval_concrete(s.target, regs, xmm, flags, mem, tls_base, tmps)
            event = "jump"
        elif isinstance(s, Call):
            next_pc = _eval_concrete(s.target, regs, xmm, flags, mem, tls_base, tmps)
            event = "call"
        elif isinstance(s, Ret):
            event = "ret"
        elif isinstance(s, Syscall):
            event = "syscall"
        elif isinstance(s, Trap):
            event = f"trap:{s.kind}"
    return {"event": event, "next_pc": next_pc}
