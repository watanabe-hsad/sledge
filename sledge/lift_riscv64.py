"""Lift decoded RISC-V 64 (RV64IM) instructions (:mod:`sledge.riscv64`) into :mod:`sledge.ir`.

Shares the exact same Micro-IR primitives as :mod:`sledge.lift_x86` and
:mod:`sledge.lift_arm64`, enabling unified 3-architecture IR inspection,
decompilation, algebraic block summarization, and IR-vs-CPU verification.
"""

from __future__ import annotations

from . import riscv64
from .ir import (BinOp, Branch, Call, Const, Expr, Extract, GetReg, GetTmp,
                 ITE, Jump, Load, Nop, PutReg, PutTmp, Ret, SExt, Stmt, Store,
                 Syscall, Trap, UnOp, ZExt)


class Rv64LiftError(Exception):
    pass


def _c(val: int, w: int = 64) -> Const:
    return Const(val & ((1 << w) - 1), w)


def _r(idx: int) -> Expr:
    return _c(0, 64) if idx == 0 else GetReg(idx, 64, arch="riscv64")


def _w(idx: int, val: Expr) -> list[Stmt]:
    return [] if idx == 0 else [PutReg(idx, val, arch="riscv64")]


def lift_insn(insn: riscv64.Rv64Insn) -> list[Stmt]:
    """Lift one decoded :class:`riscv64.Rv64Insn` into Micro-IR statements."""
    op = insn.op
    nxt = (insn.addr + insn.length) & 0xFFFFFFFFFFFFFFFF

    if op == "nop":
        return [Nop()]
    if op == "ecall":
        return [Syscall()]
    if op == "ebreak":
        return [Trap("ebreak")]
    if op == "lui":
        return _w(insn.rd, _c(insn.imm, 64))
    if op == "auipc":
        return _w(insn.rd, _c((insn.addr + insn.imm) & 0xFFFFFFFFFFFFFFFF, 64))
    if op == "jal":
        if insn.rd == 0:
            return [Jump(_c(insn.target, 64))]
        return _w(insn.rd, _c(nxt, 64)) + [Call(_c(insn.target, 64), nxt)]
    if op == "jalr":
        target = BinOp("and", BinOp("add", _r(insn.rs1), _c(insn.imm, 64), 64),
                       _c(~1, 64), 64)
        if insn.rd == 0 and insn.rs1 == 1 and insn.imm == 0:
            return [Ret()]
        if insn.rd == 0:
            return [Jump(target)]
        # Save target in tmp BEFORE writing rd so `jalr ra, ra, 0` works soundly!
        return [PutTmp("jalr_tgt", target)] + _w(insn.rd, _c(nxt, 64)) + [
            Call(GetTmp("jalr_tgt", 64), nxt)
        ]

    if op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
        a, b = _r(insn.rs1), _r(insn.rs2)
        if op == "beq":
            cond: Expr = BinOp("eq", a, b, 1)
        elif op == "bne":
            cond = UnOp("not", BinOp("eq", a, b, 1), 1)
        elif op == "blt":
            cond = BinOp("slt", a, b, 1)
        elif op == "bge":
            cond = UnOp("not", BinOp("slt", a, b, 1), 1)
        elif op == "bltu":
            cond = BinOp("ult", a, b, 1)
        else:
            cond = UnOp("not", BinOp("ult", a, b, 1), 1)
        return [Branch(cond, insn.target, nxt)]

    if op in ("lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"):
        addr = BinOp("add", _r(insn.rs1), _c(insn.imm, 64), 64) if insn.imm else _r(insn.rs1)
        mw = insn.mem_size * 8
        raw: Expr = Load(addr, mw)
        val = raw if mw == 64 else (SExt(raw, 64) if insn.signed else ZExt(raw, 64))
        return _w(insn.rd, val)

    if op in ("sb", "sh", "sw", "sd"):
        addr = BinOp("add", _r(insn.rs1), _c(insn.imm, 64), 64) if insn.imm else _r(insn.rs1)
        mw = insn.mem_size * 8
        val = _r(insn.rs2)
        if mw < 64:
            val = Extract(val, mw - 1, 0)
        return [Store(addr, val)]

    if op in ("addi", "xori", "ori", "andi", "slli", "srli", "srai", "slti", "sltiu"):
        a = _r(insn.rs1)
        b = _c(insn.imm, 64)
        if op == "addi": res = BinOp("add", a, b, 64)
        elif op == "xori": res = BinOp("xor", a, b, 64)
        elif op == "ori": res = BinOp("or", a, b, 64)
        elif op == "andi": res = BinOp("and", a, b, 64)
        elif op == "slli": res = BinOp("shl", a, b, 64)
        elif op == "srli": res = BinOp("lshr", a, b, 64)
        elif op == "srai": res = BinOp("ashr", a, b, 64)
        elif op == "slti": res = ZExt(BinOp("slt", a, b, 1), 64)
        else: res = ZExt(BinOp("ult", a, b, 1), 64)
        return _w(insn.rd, res)

    if op in ("addiw", "slliw", "srliw", "sraiw"):
        a32 = Extract(_r(insn.rs1), 31, 0)
        b32 = _c(insn.imm, 32)
        bop = {"addiw": "add", "slliw": "shl", "srliw": "lshr", "sraiw": "ashr"}[op]
        return _w(insn.rd, SExt(BinOp(bop, a32, b32, 32), 64))

    if op in ("add", "sub", "sll", "slt", "sltu", "xor", "srl", "sra", "or", "and",
              "mul", "mulh", "mulhu", "div", "divu", "rem", "remu"):
        a, b = _r(insn.rs1), _r(insn.rs2)
        if op in ("sll", "srl", "sra"):
            sh = BinOp("and", b, _c(0x3F, 64), 64)
            bop = {"sll": "shl", "srl": "lshr", "sra": "ashr"}[op]
            res = BinOp(bop, a, sh, 64)
        elif op == "slt":
            res = ZExt(BinOp("slt", a, b, 1), 64)
        elif op == "sltu":
            res = ZExt(BinOp("ult", a, b, 1), 64)
        elif op == "mulh":
            res = Extract(BinOp("mul", SExt(a, 128), SExt(b, 128), 128), 127, 64)
        elif op == "mulhu":
            res = Extract(BinOp("mul", ZExt(a, 128), ZExt(b, 128), 128), 127, 64)
        elif op == "div":
            res = BinOp("sdiv", a, b, 64)
        elif op == "rem":
            res = BinOp("srem", a, b, 64)
        elif op == "divu":
            res = BinOp("udiv", a, b, 64)
        elif op == "remu":
            res = BinOp("urem", a, b, 64)
        else:
            res = BinOp(op, a, b, 64)
        return _w(insn.rd, res)

    if op in ("addw", "subw", "sllw", "srlw", "sraw", "mulw", "divw", "divuw", "remw", "remuw"):
        a32 = Extract(_r(insn.rs1), 31, 0)
        b32 = Extract(_r(insn.rs2), 31, 0)
        if op in ("sllw", "srlw", "sraw"):
            sh = BinOp("and", b32, _c(0x1F, 32), 32)
            bop = {"sllw": "shl", "srlw": "lshr", "sraw": "ashr"}[op]
            res32 = BinOp(bop, a32, sh, 32)
        elif op == "divw":
            res32 = BinOp("sdiv", a32, b32, 32)
        elif op == "remw":
            res32 = BinOp("srem", a32, b32, 32)
        elif op == "divuw":
            res32 = BinOp("udiv", a32, b32, 32)
        elif op == "remuw":
            res32 = BinOp("urem", a32, b32, 32)
        else:
            bop = op[:-1]
            res32 = BinOp(bop, a32, b32, 32)
        return _w(insn.rd, SExt(res32, 64))

    raise Rv64LiftError(f"cannot lift riscv64 op {op}")


def lift_block(mem, start: int, max_insns: int = 64) -> tuple[list[riscv64.Rv64Insn], list[Stmt]]:
    """Decode and lift one RV64IM/C basic block starting at ``start``."""
    insns: list[riscv64.Rv64Insn] = []
    stmts: list[Stmt] = []
    pc = start
    for _ in range(max_insns):
        try:
            insn = riscv64.decode(mem, pc)
        except riscv64.DecodeError:
            break
        insns.append(insn)
        stmts.extend(lift_insn(insn))
        pc += insn.length
        if insn.op in ("jal", "jalr", "beq", "bne", "blt", "bge", "bltu", "bgeu", "ecall", "ebreak"):
            break
    return insns, stmts
