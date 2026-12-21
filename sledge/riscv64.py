"""RISC-V 64-bit (RV64IM) fixed-width 32-bit instruction decoder & mini encoder.

Covers the complete RV64I base integer ISA + RV64M multiply/divide extension
emitted by GCC/Clang for Linux riscv64 binaries, failing loudly with
:class:`DecodeError` on unsupported encodings.
"""

from __future__ import annotations

from dataclasses import dataclass

REGS = (
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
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


@dataclass(slots=True)
class Rv64Insn:
    addr: int
    word: int
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0
    target: int | None = None
    mem_size: int = 8
    signed: bool = True
    word32: bool = False
    length: int = 4

    def __repr__(self) -> str:
        if self.op in ("ecall", "ebreak", "nop"):
            return f"{self.addr:#x}: {self.op}"
        if self.op in ("lui", "auipc"):
            return f"{self.addr:#x}: {self.op:<8} {REGS[self.rd]}, {self.imm:#x}"
        if self.op == "jal":
            return f"{self.addr:#x}: jal      {REGS[self.rd]}, {self.target:#x}"
        if self.op == "jalr":
            return f"{self.addr:#x}: jalr     {REGS[self.rd]}, {REGS[self.rs1]}, {self.imm:#x}"
        if self.target is not None:
            return f"{self.addr:#x}: {self.op:<8} {REGS[self.rs1]}, {REGS[self.rs2]}, {self.target:#x}"
        if self.op in ("lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"):
            return f"{self.addr:#x}: {self.op:<8} {REGS[self.rd]}, {self.imm}({REGS[self.rs1]})"
        if self.op in ("sb", "sh", "sw", "sd"):
            return f"{self.addr:#x}: {self.op:<8} {REGS[self.rs2]}, {self.imm}({REGS[self.rs1]})"
        if self.op.endswith("i") or self.op.endswith("iw") or self.op in ("sltiu",):
            return f"{self.addr:#x}: {self.op:<8} {REGS[self.rd]}, {REGS[self.rs1]}, {self.imm:#x}"
        return f"{self.addr:#x}: {self.op:<8} {REGS[self.rd]}, {REGS[self.rs1]}, {REGS[self.rs2]}"


def decode(mem, addr: int) -> Rv64Insn:
    """Decode one 32-bit little-endian RV64IM instruction at ``addr``."""
    raw = mem.read(addr, 4)
    word = int.from_bytes(raw, "little")
    opcode = word & 0x7F
    rd = (word >> 7) & 0x1F
    funct3 = (word >> 12) & 0x7
    rs1 = (word >> 15) & 0x1F
    rs2 = (word >> 20) & 0x1F
    funct7 = (word >> 25) & 0x7F

    # U-type: LUI / AUIPC
    if opcode == 0x37:
        imm = _sx(word & 0xFFFFF000, 32)
        return Rv64Insn(addr, word, "lui", rd=rd, imm=imm)
    if opcode == 0x17:
        imm = _sx(word & 0xFFFFF000, 32)
        return Rv64Insn(addr, word, "auipc", rd=rd, imm=imm)

    # J-type: JAL
    if opcode == 0x6F:
        j20 = (word >> 31) & 1
        j10_1 = (word >> 21) & 0x3FF
        j11 = (word >> 20) & 1
        j19_12 = (word >> 12) & 0xFF
        rel = _sx((j20 << 20) | (j19_12 << 12) | (j11 << 11) | (j10_1 << 1), 21)
        return Rv64Insn(addr, word, "jal", rd=rd, imm=rel,
                        target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # I-type: JALR
    if opcode == 0x67 and funct3 == 0:
        imm = _sx(word >> 20, 12)
        return Rv64Insn(addr, word, "jalr", rd=rd, rs1=rs1, imm=imm)

    # B-type: Branches
    if opcode == 0x63:
        b12 = (word >> 31) & 1
        b10_5 = (word >> 25) & 0x3F
        b4_1 = (word >> 8) & 0xF
        b11 = (word >> 7) & 1
        rel = _sx((b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1), 13)
        op = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}.get(funct3)
        if op is None:
            raise DecodeError(addr, raw, f"unsupported branch funct3={funct3}")
        return Rv64Insn(addr, word, op, rs1=rs1, rs2=rs2, imm=rel,
                        target=(addr + rel) & 0xFFFFFFFFFFFFFFFF)

    # I-type: Loads
    if opcode == 0x03:
        imm = _sx(word >> 20, 12)
        info = {
            0: ("lb", 1, True), 1: ("lh", 2, True), 2: ("lw", 4, True), 3: ("ld", 8, True),
            4: ("lbu", 1, False), 5: ("lhu", 2, False), 6: ("lwu", 4, False),
        }.get(funct3)
        if info is None:
            raise DecodeError(addr, raw, f"unsupported load funct3={funct3}")
        op, sz, signed = info
        return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, imm=imm, mem_size=sz, signed=signed)

    # S-type: Stores
    if opcode == 0x23:
        imm = _sx(((word >> 25) << 5) | rd, 12)
        info = {0: ("sb", 1), 1: ("sh", 2), 2: ("sw", 4), 3: ("sd", 8)}.get(funct3)
        if info is None:
            raise DecodeError(addr, raw, f"unsupported store funct3={funct3}")
        op, sz = info
        return Rv64Insn(addr, word, op, rs1=rs1, rs2=rs2, imm=imm, mem_size=sz)

    # I-type: OP-IMM (64-bit)
    if opcode == 0x13:
        imm = _sx(word >> 20, 12)
        if funct3 == 1:
            shamt = (word >> 20) & 0x3F
            return Rv64Insn(addr, word, "slli", rd=rd, rs1=rs1, imm=shamt)
        if funct3 == 5:
            shamt = (word >> 20) & 0x3F
            op = "srai" if (word >> 30) & 1 else "srli"
            return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, imm=shamt)
        op = {0: "addi", 2: "slti", 3: "sltiu", 4: "xori", 6: "ori", 7: "andi"}[funct3]
        if op == "addi" and rd == 0 and rs1 == 0 and imm == 0:
            return Rv64Insn(addr, word, "nop")
        return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, imm=imm)

    # I-type: OP-IMM-32 (RV64I)
    if opcode == 0x1B:
        imm = _sx(word >> 20, 12)
        if funct3 == 0:
            return Rv64Insn(addr, word, "addiw", rd=rd, rs1=rs1, imm=imm, word32=True)
        if funct3 == 1:
            return Rv64Insn(addr, word, "slliw", rd=rd, rs1=rs1, imm=rs2, word32=True)
        if funct3 == 5:
            op = "sraiw" if (word >> 30) & 1 else "srliw"
            return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, imm=rs2, word32=True)
        raise DecodeError(addr, raw, f"unsupported OP-IMM-32 funct3={funct3}")

    # R-type: OP (RV64I + RV64M)
    if opcode == 0x33:
        if funct7 == 0x01:
            op = {0: "mul", 1: "mulh", 3: "mulhu", 4: "div", 5: "divu", 6: "rem", 7: "remu"}.get(funct3)
            if op is None:
                raise DecodeError(addr, raw, f"unsupported M-ext funct3={funct3}")
            return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, rs2=rs2)
        op = {
            (0x00, 0): "add", (0x20, 0): "sub", (0x00, 1): "sll",
            (0x00, 2): "slt", (0x00, 3): "sltu", (0x00, 4): "xor",
            (0x00, 5): "srl", (0x20, 5): "sra", (0x00, 6): "or", (0x00, 7): "and",
        }.get((funct7, funct3))
        if op is None:
            raise DecodeError(addr, raw, f"unsupported OP funct7={funct7:#x} funct3={funct3}")
        return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, rs2=rs2)

    # R-type: OP-32 (RV64I + RV64M)
    if opcode == 0x3B:
        if funct7 == 0x01:
            op = {0: "mulw", 4: "divw", 5: "divuw", 6: "remw", 7: "remuw"}.get(funct3)
            if op is None:
                raise DecodeError(addr, raw, f"unsupported M32 funct3={funct3}")
            return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, rs2=rs2, word32=True)
        op = {
            (0x00, 0): "addw", (0x20, 0): "subw", (0x00, 1): "sllw",
            (0x00, 5): "srlw", (0x20, 5): "sraw",
        }.get((funct7, funct3))
        if op is None:
            raise DecodeError(addr, raw, f"unsupported OP-32 funct7={funct7:#x} funct3={funct3}")
        return Rv64Insn(addr, word, op, rd=rd, rs1=rs1, rs2=rs2, word32=True)

    # SYSTEM: ECALL / EBREAK / FENCE
    if opcode == 0x73:
        if word == 0x00000073:
            return Rv64Insn(addr, word, "ecall")
        if word == 0x00100073:
            return Rv64Insn(addr, word, "ebreak")
        raise DecodeError(addr, raw, f"unsupported SYSTEM {word:#010x}")
    if opcode == 0x0F:
        return Rv64Insn(addr, word, "nop")   # FENCE

    raise DecodeError(addr, raw, f"unsupported RV64 opcode {opcode:#04x}")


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


# ------------------------------------------------ compact RV64IM encoders
def enc_r(opcode: int, rd: int, f3: int, rs1: int, rs2: int, f7: int = 0) -> bytes:
    w = ((f7 & 0x7F) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | (opcode & 0x7F)
    return w.to_bytes(4, "little")


def enc_i(opcode: int, rd: int, f3: int, rs1: int, imm: int) -> bytes:
    w = ((imm & 0xFFF) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | (opcode & 0x7F)
    return w.to_bytes(4, "little")


def enc_s(opcode: int, f3: int, rs1: int, rs2: int, imm: int) -> bytes:
    im = imm & 0xFFF
    w = (((im >> 5) & 0x7F) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((im & 0x1F) << 7) | (opcode & 0x7F)
    return w.to_bytes(4, "little")


def enc_b(f3: int, rs1: int, rs2: int, rel: int) -> bytes:
    im = rel & 0x1FFF
    b12 = (im >> 12) & 1
    b11 = (im >> 11) & 1
    b10_5 = (im >> 5) & 0x3F
    b4_1 = (im >> 1) & 0xF
    w = (b12 << 31) | (b10_5 << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | (b4_1 << 8) | (b11 << 7) | 0x63
    return w.to_bytes(4, "little")


def enc_u(opcode: int, rd: int, imm20_shifted: int) -> bytes:
    w = (imm20_shifted & 0xFFFFF000) | ((rd & 31) << 7) | (opcode & 0x7F)
    return w.to_bytes(4, "little")


def enc_j(rd: int, rel: int) -> bytes:
    im = rel & 0x1FFFFF
    j20 = (im >> 20) & 1
    j10_1 = (im >> 1) & 0x3FF
    j11 = (im >> 11) & 1
    j19_12 = (im >> 12) & 0xFF
    w = (j20 << 31) | (j10_1 << 21) | (j11 << 20) | (j19_12 << 12) | ((rd & 31) << 7) | 0x6F
    return w.to_bytes(4, "little")
