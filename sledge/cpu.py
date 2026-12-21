"""Concrete x86-64 interpreter for the Sledge subset.

Ground truth for the symbolic engine and for differential testing against the
real CPU (the same binary is executed natively when Rosetta is available).

Semantics implemented: the integer ALU (add/adc/sub/sbb/and/or/xor/cmp/test),
inc/dec/neg/not, shifts (shl/shr/sar), imul (1/2/3 operand), mov/lea,
movzx/movsx/movsxd, setcc, push/pop/call/ret/jmp/jcc/leave, cdqe/cqo/cwde/cdq,
syscall (read/write/exit), plus compiler nop forms.

Flags are modelled bit-exactly (CF, PF, AF, ZF, SF, OF); DF is always clear.
"""

from __future__ import annotations

from . import x86
from .macho import MachO
from .models import MemorySafetyBug, STACK_CANARY, ShadowHeap, dispatch_concrete

MASK64 = 0xFFFFFFFFFFFFFFFF
MASK128 = (1 << 128) - 1
TLS_BASE = 0x7FFD00000000
CF, PF, AF, ZF, SF, OF = 1, 4, 16, 64, 128, 2048

SYS_READ = 0x2000003
SYS_WRITE = 0x2000004
SYS_EXIT = 0x2000001


class Memory:
    PAGE_BITS = 12
    PAGE_SIZE = 1 << PAGE_BITS
    PAGE_MASK = PAGE_SIZE - 1

    def __init__(self, pages: dict[int, bytearray] | None = None):
        self.pages: dict[int, bytearray] = pages if pages is not None else {}

    def clone(self) -> "Memory":
        return Memory({k: bytearray(v) for k, v in self.pages.items()})

    def page(self, addr: int, create: bool = False):
        pno = addr >> self.PAGE_BITS
        page = self.pages.get(pno)
        if page is None and create:
            page = bytearray(self.PAGE_SIZE)
            self.pages[pno] = page
        return page

    def rb(self, addr: int) -> int:
        page = self.page(addr)
        if page is None:
            return 0
        return page[addr & self.PAGE_MASK]

    def wb(self, addr: int, value: int) -> None:
        self.page(addr, create=True)[addr & self.PAGE_MASK] = value & 0xFF

    def read(self, addr: int, n: int) -> bytes:
        return bytes(self.rb(addr + i) for i in range(n))

    def write(self, addr: int, data) -> None:
        for i, b in enumerate(data):
            self.wb(addr + i, b)

    def read_int(self, addr: int, size: int) -> int:
        return int.from_bytes(self.read(addr, size), "little")

    def write_int(self, addr: int, size: int, value: int) -> None:
        self.write(addr, (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))


class Result:
    __slots__ = ("status", "pc", "steps", "stdout", "exit_code", "cause")

    def __init__(self, status, pc, steps, stdout=b"", exit_code=None, cause=""):
        self.status = status
        self.pc = pc
        self.steps = steps
        self.stdout = stdout
        self.exit_code = exit_code
        self.cause = cause

    def __repr__(self):
        return (f"<{self.status} pc={self.pc:#x} steps={self.steps} "
                f"exit={self.exit_code} out={self.stdout!r} cause={self.cause!r}>")


def _sdiv_trunc(sa: int, sb: int) -> int:
    q = abs(sa) // abs(sb)
    return -q if (sa < 0) ^ (sb < 0) else q


class CPU:
    def __new__(cls, image, *args, **kwargs):
        arch = getattr(image, "arch", "x86_64")
        if cls is CPU and arch == "arm64":
            from .arm64_exec import Arm64CPU
            return Arm64CPU(image, *args, **kwargs)
        if cls is CPU and arch == "riscv64":
            from .riscv64_exec import Riscv64CPU
            return Riscv64CPU(image, *args, **kwargs)
        return super().__new__(cls)

    def __init__(self, image: MachO, stdin: bytes = b"", max_steps: int = 200_000,
                 stack_top: int = 0x7FF000000000, record: bool = False,
                 track_cov: bool = False, base_mem: Memory | None = None,
                 icache: dict | None = None):
        self.image = image
        if base_mem is not None:
            self.mem = base_mem.clone()
        else:
            self.mem = Memory()
            for seg in image.segments:
                if seg.filesize:
                    self.mem.write(seg.vmaddr, image.data[seg.fileoff:seg.fileoff + seg.filesize])
            for slot_addr, target_val in getattr(image, "reloc_patches", {}).items():
                self.mem.write_int(slot_addr, 8, target_val)
            # Initialize TLS stack canary slot (fs:0x28)
            self.mem.write_int(TLS_BASE + 0x28, 8, STACK_CANARY)
        self.heap = ShadowHeap()
        self.extern_stubs: dict[int, str] = getattr(image, "extern_stubs", {})
        self.regs = [0] * 16
        self.xmm = [0] * 16
        self.regs[4] = stack_top
        self.flags = 0
        self.rip = image.entry
        self.stdin = stdin
        self.in_pos = 0
        self.stdout = bytearray()
        self.exit_code = None
        self.steps = 0
        self.max_steps = max_steps
        self.record = record
        self.visited: list[int] = []
        self.track_cov = track_cov
        self.edges: set[int] = set()
        self.cmp_log: list[tuple[int, int, int]] = []
        self._prev_pc = 0
        self.icache: dict[int, x86.Insn] = icache if icache is not None else {}
        self.abi = getattr(image, "abi", "macho")
        self.execve_args = None
        self.bug: MemorySafetyBug | None = None

    # ---------------------------------------------------------------- operands
    @staticmethod
    def _mask(size: int) -> int:
        return (1 << (size * 8)) - 1

    def ea(self, mem: x86.Mem, insn) -> int:
        addr = mem.disp
        if mem.seg in (0x64, 0x65):
            addr += TLS_BASE
        if mem.rip:
            addr += insn.addr + insn.length
        if mem.base is not None:
            addr += self.regs[mem.base]
        if mem.index is not None:
            addr += self.regs[mem.index] * mem.scale
        return addr & MASK64

    def read_reg(self, reg: x86.Reg) -> int:
        raw = self.regs[reg.idx]
        if reg.size == 8:
            return raw
        if reg.size == 4:
            return raw & 0xFFFFFFFF
        if reg.size == 2:
            return raw & 0xFFFF
        if reg.high8:
            return (self.regs[reg.idx - 4] >> 8) & 0xFF
        return raw & 0xFF

    def write_reg(self, reg: x86.Reg, value: int) -> None:
        value &= self._mask(reg.size)
        if reg.size == 8:
            self.regs[reg.idx] = value
        elif reg.size == 4:
            self.regs[reg.idx] = value
        elif reg.size == 2:
            self.regs[reg.idx] = (self.regs[reg.idx] & ~0xFFFF) | value
        elif reg.high8:
            idx = reg.idx - 4
            self.regs[idx] = (self.regs[idx] & ~0xFF00) | (value << 8)
        else:
            self.regs[reg.idx] = (self.regs[reg.idx] & ~0xFF) | value

    def read_op(self, op, insn) -> int:
        if isinstance(op, x86.Reg):
            return self.read_reg(op)
        if isinstance(op, x86.XmmReg):
            return self.xmm[op.idx]
        if isinstance(op, x86.Imm):
            return op.value & self._mask(op.size)
        if isinstance(op, x86.Mem):
            addr = self.ea(op, insn)
            self.heap.check_access(addr, op.size, is_write=False)
            return self.mem.read_int(addr, op.size)
        raise TypeError(op)

    def write_op(self, op, insn, value: int) -> None:
        if isinstance(op, x86.Reg):
            self.write_reg(op, value)
        elif isinstance(op, x86.XmmReg):
            self.xmm[op.idx] = value & MASK128
        elif isinstance(op, x86.Mem):
            addr = self.ea(op, insn)
            self.heap.check_access(addr, op.size, is_write=True)
            self.mem.write_int(addr, op.size, value)
        else:
            raise TypeError(op)

    # ------------------------------------------------------------------ flags
    def _szp(self, res: int, size: int) -> None:
        bits = size * 8
        res &= (1 << bits) - 1
        self.flags &= ~(ZF | SF | PF)
        if res == 0:
            self.flags |= ZF
        if res & (1 << (bits - 1)):
            self.flags |= SF
        if bin(res & 0xFF).count("1") % 2 == 0:
            self.flags |= PF

    def _alu(self, name: str, a: int, b: int, size: int) -> int:
        bits = size * 8
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        a &= mask
        b &= mask
        carry = 1 if (name in ("adc", "sbb") and self.flags & CF) else 0
        if name in ("add", "adc", "sub", "sbb", "cmp"):
            if name in ("add", "adc"):
                total = a + b + carry
                res = total & mask
                self.flags &= ~(CF | OF | AF)
                if total > mask:
                    self.flags |= CF
                if ((~(a ^ b)) & (a ^ res) & sign):
                    self.flags |= OF
            else:
                total = a - b - carry
                res = total & mask
                self.flags &= ~(CF | OF | AF)
                if a < b + carry:
                    self.flags |= CF
                if ((a ^ b) & (a ^ res) & sign):
                    self.flags |= OF
            if (a ^ b ^ res) & 0x10:
                self.flags |= AF
            self._szp(res, size)
            return res
        if name in ("and", "or", "xor", "test"):
            if name in ("and", "test"):
                res = a & b
            elif name == "or":
                res = a | b
            else:
                res = a ^ b
            self.flags &= ~(CF | OF | AF)
            self._szp(res, size)
            return res
        raise ValueError(name)

    def _incdec(self, op, insn, delta: int) -> None:
        a = self.read_op(op, insn)
        bits = op.size * 8
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        res = (a + delta) & mask
        old_cf = self.flags & CF
        self.flags &= ~(OF | AF | ZF | SF | PF)
        if delta > 0:
            if a == sign - 1:
                self.flags |= OF
        elif a == sign:
            self.flags |= OF
        if (a ^ 1 ^ res) & 0x10:
            self.flags |= AF
        self.flags |= old_cf
        self._szp(res, op.size)
        self.write_op(op, insn, res)

    def _push(self, value: int) -> None:
        self.regs[4] = (self.regs[4] - 8) & MASK64
        self.mem.write_int(self.regs[4], 8, value)

    def _pop(self) -> int:
        value = self.mem.read_int(self.regs[4], 8)
        self.regs[4] = (self.regs[4] + 8) & MASK64
        return value

    def _cond(self, cc: str) -> bool:
        f = self.flags
        cf, zf, sf, of, pf = (bool(f & CF), bool(f & ZF), bool(f & SF),
                              bool(f & OF), bool(f & PF))
        return {
            "o": of, "no": not of, "b": cf, "ae": not cf,
            "e": zf, "ne": not zf, "be": cf or zf, "a": not cf and not zf,
            "s": sf, "ns": not sf, "p": pf, "np": not pf,
            "l": sf != of, "ge": sf == of,
            "le": zf or (sf != of), "g": not zf and sf == of,
        }[cc]

    def _shift(self, op, insn, kind: str, count: int) -> None:
        size = op.size
        bits = size * 8
        mask = (1 << bits) - 1
        a = self.read_op(op, insn) & mask
        count &= 0x3F if size == 8 else 0x1F
        if count == 0:
            return
        if kind == "shl":
            res = (a << count) & mask
            cf = (a >> (bits - count)) & 1 if count <= bits else 0
            of = ((res >> (bits - 1)) & 1) ^ cf
        elif kind == "shr":
            res = a >> count
            cf = (a >> (count - 1)) & 1 if count <= bits else 0
            of = (a >> (bits - 1)) & 1
        elif kind == "rol":
            r = count & (bits - 1)
            res = ((a << r) | (a >> (bits - r))) & mask if r else a
            cf = res & 1
            of = ((res >> (bits - 1)) & 1) ^ cf
            self.flags &= ~(CF | OF)
            if cf:
                self.flags |= CF
            if of:
                self.flags |= OF
            self.write_op(op, insn, res)
            return
        elif kind == "ror":
            r = count & (bits - 1)
            res = ((a >> r) | (a << (bits - r))) & mask if r else a
            cf = (res >> (bits - 1)) & 1
            of = cf ^ ((res >> (bits - 2)) & 1)
            self.flags &= ~(CF | OF)
            if cf:
                self.flags |= CF
            if of:
                self.flags |= OF
            self.write_op(op, insn, res)
            return
        else:
            signed = a - (1 << bits) if a & (1 << (bits - 1)) else a
            res = (signed >> count) & mask
            cf = (a >> min(count - 1, bits - 1)) & 1
            of = 0
        self.flags &= ~(CF | OF | AF)
        if cf:
            self.flags |= CF
        if of:
            self.flags |= OF
        self._szp(res, size)
        self.write_op(op, insn, res)

    def _sys_read(self, fd: int, buf: int, count: int) -> None:
        if fd != 0:
            self.regs[0] = (-9) & MASK64
            return
        data = self.stdin[self.in_pos:self.in_pos + count]
        if not data:
            self.regs[0] = 0
            return
        self.mem.write(buf, data)
        self.in_pos += len(data)
        self.regs[0] = len(data)

    def _sys_write(self, fd: int, buf: int, count: int) -> None:
        if fd in (1, 2):
            self.stdout += self.mem.read(buf, count)
            self.regs[0] = count
        else:
            self.regs[0] = (-9) & MASK64

    def _syscall_linux(self) -> str | None:
        number = self.regs[0] & 0xFFFFFFFF
        if number == 60:                      # exit
            self.exit_code = self.regs[7] & 0xFFFFFFFF
            return "exit"
        if number == 0:                       # read
            self._sys_read(self.regs[7], self.regs[6], self.regs[2])
            return None
        if number == 1:                       # write
            self._sys_write(self.regs[7], self.regs[6], self.regs[2])
            return None
        if number == 59:                      # execve
            self.execve_args = (self.regs[7], self.regs[6], self.regs[2])
            return "execve"
        self.regs[0] = (-38) & MASK64
        return None

    def _syscall(self) -> str | None:
        if self.abi == "linux":
            return self._syscall_linux()
        number = self.regs[0] & 0xFFFFFFFF
        if number == SYS_EXIT:
            self.exit_code = self.regs[7] & 0xFFFFFFFF
            return "exit"
        if number == SYS_READ:
            fd, buf, count = self.regs[7], self.regs[6], self.regs[2]
            if fd != 0:
                self.regs[0] = (-9) & MASK64
                return None
            data = self.stdin[self.in_pos:self.in_pos + count]
            if not data:
                self.regs[0] = 0
                return None
            self.mem.write(buf, data)
            self.in_pos += len(data)
            self.regs[0] = len(data)
            return None
        if number == SYS_WRITE:
            fd, buf, count = self.regs[7], self.regs[6], self.regs[2]
            if fd in (1, 2):
                self.stdout += self.mem.read(buf, count)
                self.regs[0] = count
            else:
                self.regs[0] = (-9) & MASK64
            return None
        self.regs[0] = (-38) & MASK64
        return None

    # ---------------------------------------------------------------- execute
    def run(self) -> Result:
        while True:
            if self.steps >= self.max_steps:
                return Result("limit", self.rip, self.steps, bytes(self.stdout),
                              cause=f"step limit {self.max_steps}")
            pc = self.rip
            if self.track_cov:
                edge = ((self._prev_pc >> 1) ^ pc) & 0xFFFF
                self.edges.add(edge)
                self._prev_pc = pc
            if pc in self.extern_stubs:
                if self.record:
                    self.visited.append(pc)
                try:
                    stop = dispatch_concrete(self, self.extern_stubs[pc])
                except MemorySafetyBug as bug:
                    self.bug = bug
                    return Result("bug", pc, self.steps, bytes(self.stdout),
                                  cause=f"{bug.kind}: {bug.detail}")
                except (TypeError, ValueError, KeyError) as exc:
                    return Result("crash", pc, self.steps, bytes(self.stdout),
                                  cause=f"unsupported: {exc}")
                if stop is not None:
                    return Result(stop, pc, self.steps, bytes(self.stdout),
                                  exit_code=self.exit_code,
                                  cause=self.extern_stubs[pc])
                self.steps += 1
                continue
            if not self.image.is_executable(pc):
                return Result("crash", pc, self.steps, bytes(self.stdout),
                              cause="pc outside text")
            if self.record:
                self.visited.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = x86.decode(self.mem, pc)
                    self.icache[pc] = insn
            except x86.DecodeError as exc:
                return Result("crash", pc, self.steps, bytes(self.stdout), cause=str(exc))
            self.rip = pc + insn.length
            try:
                stop = self._exec(insn)
            except MemorySafetyBug as bug:
                self.bug = bug
                return Result("bug", pc, self.steps, bytes(self.stdout),
                              cause=f"{bug.kind}: {bug.detail}")
            except (TypeError, ValueError, KeyError, ZeroDivisionError) as exc:
                return Result("crash", pc, self.steps, bytes(self.stdout),
                              cause=f"unsupported: {exc}")
            if stop is not None:
                return Result(stop, pc, self.steps, bytes(self.stdout),
                              exit_code=self.exit_code, cause=insn.op)
            self.steps += 1

    def _exec(self, insn: x86.Insn) -> str | None:
        op = insn.op
        if op == "nop":
            return None
        if op == "syscall":
            return self._syscall()
        if op in ("mov", "vmov"):
            self.write_op(insn.dst, insn, self.read_op(insn.src, insn))
            return None
        if op == "vxor":
            a = self.read_op(insn.dst, insn)
            b = self.read_op(insn.src, insn)
            self.write_op(insn.dst, insn, a ^ b)
            return None
        if op == "xchg":
            a = self.read_op(insn.dst, insn)
            b = self.read_op(insn.src, insn)
            self.write_op(insn.dst, insn, b)
            self.write_op(insn.src, insn, a)
            return None
        if op == "bswap":
            sz = insn.dst.size
            raw = self.read_op(insn.dst, insn).to_bytes(sz, "little")
            self.write_op(insn.dst, insn, int.from_bytes(raw, "big"))
            return None
        if op == "movbe":
            sz = insn.dst.size
            raw = self.read_op(insn.src, insn).to_bytes(sz, "little")
            self.write_op(insn.dst, insn, int.from_bytes(raw, "big"))
            return None
        if op == "bt":
            a = self.read_op(insn.dst, insn)
            bit_idx = self.read_op(insn.src, insn) & (insn.dst.size * 8 - 1)
            if (a >> bit_idx) & 1:
                self.flags |= CF
            else:
                self.flags &= ~CF
            return None
        if op in ("movsb", "rep_movsb", "movs", "rep_movs"):
            elem = 1 if op.endswith("b") else insn.size
            count = self.regs[1] if op.startswith("rep_") else 1
            if count:
                total = count * elem
                self.heap.check_access(self.regs[6], total, is_write=False)
                self.heap.check_access(self.regs[7], total, is_write=True)
                for _ in range(total):
                    b = self.mem.rb(self.regs[6])
                    self.mem.wb(self.regs[7], b)
                    self.regs[6] = (self.regs[6] + 1) & MASK64
                    self.regs[7] = (self.regs[7] + 1) & MASK64
                if op.startswith("rep_"):
                    self.regs[1] = 0
            return None
        if op in ("stosb", "rep_stosb", "stos", "rep_stos"):
            elem = 1 if op.endswith("b") else insn.size
            count = self.regs[1] if op.startswith("rep_") else 1
            val = self.regs[0] & self._mask(elem)
            if count:
                self.heap.check_access(self.regs[7], count * elem, is_write=True)
                for _ in range(count):
                    self.mem.write_int(self.regs[7], elem, val)
                    self.regs[7] = (self.regs[7] + elem) & MASK64
                if op.startswith("rep_"):
                    self.regs[1] = 0
            return None
        if op == "lea":
            self.write_op(insn.dst, insn, self.ea(insn.src, insn))
            return None
        if op in ("add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test"):
            a = self.read_op(insn.dst, insn)
            b = self.read_op(insn.src, insn)
            if self.track_cov and op == "cmp" and len(self.cmp_log) < 256:
                self.cmp_log.append((insn.addr, a, b))
            res = self._alu(op, a, b, insn.dst.size)
            if op not in ("cmp", "test"):
                self.write_op(insn.dst, insn, res)
            return None
        if op == "inc":
            self._incdec(insn.dst, insn, 1)
            return None
        if op == "dec":
            self._incdec(insn.dst, insn, -1)
            return None
        if op == "neg":
            size = insn.dst.size
            mask = self._mask(size)
            a = self.read_op(insn.dst, insn) & mask
            res = (-a) & mask
            self.flags &= ~(CF | OF | AF)
            if a:
                self.flags |= CF
            if a == (1 << (size * 8 - 1)):
                self.flags |= OF
            if a & 0xF:
                self.flags |= AF
            self._szp(res, size)
            self.write_op(insn.dst, insn, res)
            return None
        if op == "not":
            size = insn.dst.size
            self.write_op(insn.dst, insn,
                          (~self.read_op(insn.dst, insn)) & self._mask(size))
            return None
        if op == "imul":
            size = insn.dst.size if insn.dst is not None else insn.size
            bits = size * 8
            mask = (1 << bits) - 1
            if insn.src is None:
                a = self.regs[0] & mask
                b = self.read_op(insn.dst, insn) & mask
                full = self._signed(a, size) * self._signed(b, size)
                if size == 1:
                    self.write_reg(x86.Reg(0, 2), full & 0xFFFF)
                else:
                    self.write_reg(x86.Reg(0, size), full & mask)
                    self.write_reg(x86.Reg(2, size), (full >> bits) & mask)
                res = full & mask
            elif insn.src2 is not None:
                a = self.read_op(insn.src, insn) & mask
                b = insn.src2.value & mask
                full = self._signed(a, size) * self._signed(b, size)
                res = full & mask
                self.write_op(insn.dst, insn, res)
            else:
                a = self.read_op(insn.dst, insn) & mask
                b = self.read_op(insn.src, insn) & mask
                full = self._signed(a, size) * self._signed(b, size)
                res = full & mask
                self.write_op(insn.dst, insn, res)
            self.flags &= ~(CF | OF)
            if not (-(1 << (bits - 1)) <= full < (1 << (bits - 1))):
                self.flags |= CF | OF
            self._szp(res, size)
            return None
        if op == "mul":
            size = insn.dst.size
            bits = size * 8
            mask = (1 << bits) - 1
            a = self.regs[0] & mask
            b = self.read_op(insn.dst, insn) & mask
            full = a * b
            lo = full & mask
            hi = (full >> bits) & mask
            if size == 1:
                self.write_reg(x86.Reg(0, 2), full & 0xFFFF)
            else:
                self.write_reg(x86.Reg(0, size), lo)
                self.write_reg(x86.Reg(2, size), hi)
            self.flags &= ~(CF | OF)
            if hi:
                self.flags |= CF | OF
            return None
        if op in ("div", "idiv"):
            size = insn.dst.size
            bits = size * 8
            mask = (1 << bits) - 1
            divisor = self.read_op(insn.dst, insn) & mask
            if divisor == 0:
                raise ZeroDivisionError("division by zero")
            if size == 1:
                div_u = self.regs[0] & 0xFFFF
            else:
                hi = self.regs[2] & mask
                lo = self.regs[0] & mask
                div_u = (hi << bits) | lo
            if op == "div":
                q, r = divmod(div_u, divisor)
            else:
                sbit = 1 << (2 * bits - 1)
                dividend = div_u - (1 << (2 * bits)) if div_u & sbit else div_u
                sdiv = self._signed(divisor, size)
                q = _sdiv_trunc(dividend, sdiv)   # exact truncate toward zero
                r = dividend - q * sdiv
            if size == 1:
                self.write_reg(x86.Reg(0, 2), ((r & 0xFF) << 8) | (q & 0xFF))
            else:
                self.write_reg(x86.Reg(0, size), q & mask)
                self.write_reg(x86.Reg(2, size), r & mask)
            return None
        if op in ("shl", "shr", "sar", "rol", "ror"):
            count = self.read_op(insn.src, insn) if insn.src is not None else 1
            self._shift(insn.dst, insn, op, count)
            return None
        if op == "push":
            self._push(self.read_op(insn.src, insn))
            return None
        if op == "pop":
            self.write_op(insn.dst, insn, self._pop())
            return None
        if op == "call":
            target = insn.target if insn.target is not None else self.read_op(insn.src, insn)
            self._push(self.rip)
            self.rip = target & MASK64
            return None
        if op == "jmp":
            target = insn.target if insn.target is not None else self.read_op(insn.src, insn)
            self.rip = target & MASK64
            return None
        if op == "jcc":
            if self._cond(insn.cond):
                self.rip = insn.target & MASK64
            return None
        if op == "ret":
            self.rip = self._pop()
            if insn.imm:
                self.regs[4] = (self.regs[4] + insn.imm) & MASK64
            return None
        if op == "leave":
            self.regs[4] = self.regs[5]
            self.regs[5] = self._pop()
            return None
        if op == "cdqe":
            v = self.regs[0] & 0xFFFFFFFF
            if v & 0x80000000:
                v -= 1 << 32
            self.regs[0] = v & MASK64
            return None
        if op == "cwde":
            v = self.regs[0] & 0xFFFF
            if v & 0x8000:
                v -= 1 << 16
            self.regs[0] = v & 0xFFFFFFFF
            return None
        if op == "cqo":
            self.regs[2] = MASK64 if self.regs[0] & (1 << 63) else 0
            return None
        if op == "cdq":
            self.regs[2] = 0xFFFFFFFF if self.regs[0] & 0x80000000 else 0
            return None
        if op in ("movzx", "movsx", "movsxd"):
            size = insn.dst.size
            raw = self.read_op(insn.src, insn)
            srcsize = insn.src.size
            if op == "movzx":
                value = raw & self._mask(srcsize)
            else:
                value = self._signed(raw, srcsize) & self._mask(size)
            self.write_op(insn.dst, insn, value)
            return None
        if op == "cmovcc":
            if self._cond(insn.cond):
                self.write_op(insn.dst, insn, self.read_op(insn.src, insn))
            elif insn.dst.size == 4 and isinstance(insn.dst, x86.Reg):
                self.regs[insn.dst.idx] &= 0xFFFFFFFF
            return None
        if op == "setcc":
            self.write_op(insn.dst, insn, 1 if self._cond(insn.cond) else 0)
            return None
        if op in ("bsf", "bsr"):
            size = insn.dst.size
            mask = self._mask(size)
            src = self.read_op(insn.src, insn) & mask
            if src == 0:
                self.flags |= ZF
            else:
                self.flags &= ~ZF
                idx = (src & -src).bit_length() - 1 if op == "bsf" else src.bit_length() - 1
                self.write_op(insn.dst, insn, idx)
            return None
        if op == "cmpxchg":
            size = insn.dst.size
            acc = self.read_reg(x86.Reg(0, size))
            dst = self.read_op(insn.dst, insn)
            src = self.read_op(insn.src, insn)
            self._alu("cmp", acc, dst, size)
            if acc == dst:
                self.write_op(insn.dst, insn, src)
            else:
                self.write_reg(x86.Reg(0, size), dst)
            return None
        if op == "int3":
            return "crash"
        raise ValueError(f"unsupported op {op}")

    @staticmethod
    def _signed(value: int, size: int) -> int:
        bits = size * 8
        value &= (1 << bits) - 1
        return value - (1 << bits) if value & (1 << (bits - 1)) else value
