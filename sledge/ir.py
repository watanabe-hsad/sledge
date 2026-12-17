"""Unified bit-vector Micro-IR for Sledge.

All machine instructions lift into a small orthogonal set of bit-vector
expressions and state-transition statements.  Concrete evaluation, symbolic
execution, and block semantic summarization share this single IR representation.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import bv
from .x86 import REG64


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

    def __str__(self):
        name = REG64[self.idx] if self.bank == "gpr" else f"xmm{self.idx}"
        return f"{name}:{self.w}"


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

    def __str__(self):
        name = REG64[self.idx] if self.bank == "gpr" else f"xmm{self.idx}"
        return f"{name} = {self.val}"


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


# ------------------------------------------------ symbolic IR block summary
def _eval_bv(expr: Expr, regs: list[bv.BV], xmm: list[bv.BV],
             flags: dict[str, bv.BV], mem: dict[bv.BV, bv.BV]) -> bv.BV:
    if isinstance(expr, Const):
        return bv.const(expr.val, expr.w)
    if isinstance(expr, GetReg):
        raw = regs[expr.idx] if expr.bank == "gpr" else xmm[expr.idx]
        if expr.w == raw.w:
            return raw
        return bv.b_extract(raw, expr.w - 1, 0)
    if isinstance(expr, GetFlag):
        return flags[expr.name]
    if isinstance(expr, Load):
        addr = _eval_bv(expr.addr, regs, xmm, flags, mem)
        if addr in mem and mem[addr].w == expr.w:
            return mem[addr]
        tag = f"mem_{bv.to_str(addr)}"
        return bv.var(tag, expr.w)
    if isinstance(expr, UnOp):
        a = _eval_bv(expr.a, regs, xmm, flags, mem)
        if expr.op == "not":
            return bv.b_not(a)
        if expr.op == "neg":
            return bv.b_sub(bv.const(0, a.w), a)
        raise ValueError(expr.op)
    if isinstance(expr, BinOp):
        a = _eval_bv(expr.a, regs, xmm, flags, mem)
        b = _eval_bv(expr.b, regs, xmm, flags, mem)
        ops = {
            "add": bv.b_add, "sub": bv.b_sub, "mul": bv.b_mul,
            "udiv": bv.b_udiv, "urem": bv.b_urem,
            "and": bv.b_and, "or": bv.b_or, "xor": bv.b_xor,
            "shl": bv.b_shl, "lshr": bv.b_lshr, "ashr": bv.b_ashr,
            "eq": bv.b_eq, "ult": bv.b_ult, "slt": bv.b_slt,
        }
        return ops[expr.op](a, b)
    if isinstance(expr, Extract):
        return bv.b_extract(_eval_bv(expr.a, regs, xmm, flags, mem), expr.hi, expr.lo)
    if isinstance(expr, Concat):
        return bv.b_concat(_eval_bv(expr.hi, regs, xmm, flags, mem),
                           _eval_bv(expr.lo, regs, xmm, flags, mem))
    if isinstance(expr, ZExt):
        return bv.b_zext(_eval_bv(expr.a, regs, xmm, flags, mem), expr.w)
    if isinstance(expr, SExt):
        return bv.b_sext(_eval_bv(expr.a, regs, xmm, flags, mem), expr.w)
    if isinstance(expr, ITE):
        return bv.b_ite(_eval_bv(expr.cond, regs, xmm, flags, mem),
                        _eval_bv(expr.t, regs, xmm, flags, mem),
                        _eval_bv(expr.e, regs, xmm, flags, mem))
    raise TypeError(expr)


def summarize_block(stmts: list[Stmt]) -> dict:
    """Compute an algebraic transfer summary of a lifted IR basic block.

    Evaluates the block starting from symbolic initial registers ``r0..r15``
    and returns register updates, constant stack delta, memory writes, and
    the block terminator kind.
    """
    init_regs = [bv.var(name, 64) for name in REG64]
    regs = list(init_regs)
    xmm = [bv.var(f"xmm{i}", 128) for i in range(16)]
    flags = {k: bv.var(f"f_{k}", 1) for k in ("cf", "pf", "af", "zf", "sf", "of")}
    mem: dict[bv.BV, bv.BV] = {}
    mem_writes: list[tuple[bv.BV, bv.BV]] = []
    terminator = "fallthrough"

    for s in stmts:
        if isinstance(s, Nop):
            continue
        if isinstance(s, PutReg):
            val = _eval_bv(s.val, regs, xmm, flags, mem)
            if s.bank == "gpr":
                regs[s.idx] = val
            else:
                xmm[s.idx] = val
        elif isinstance(s, SetFlag):
            flags[s.name] = _eval_bv(s.val, regs, xmm, flags, mem)
        elif isinstance(s, Store):
            addr = _eval_bv(s.addr, regs, xmm, flags, mem)
            val = _eval_bv(s.val, regs, xmm, flags, mem)
            mem[addr] = val
            mem_writes.append((addr, val))
        elif isinstance(s, Ret):
            regs[4] = bv.b_add(regs[4], bv.const(8 + s.pop_bytes, 64))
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
    for i, name in enumerate(REG64):
        if regs[i] is not init_regs[i]:
            writes[name] = regs[i]

    delta_rsp = None
    diff_rsp = bv.b_sub(regs[4], init_regs[4])
    if bv.is_const(diff_rsp):
        raw = bv.cval(diff_rsp)
        delta_rsp = raw - (1 << 64) if raw >= (1 << 63) else raw

    return {
        "writes": writes,
        "delta_rsp": delta_rsp,
        "mem_writes": mem_writes,
        "terminator": terminator,
    }
