"""Concrete and symbolic/concolic execution engines for AArch64 (ARM64).

Shares the exact same public interface as :class:`sledge.cpu.CPU` and
:class:`sledge.sym.SymbolicExecutor` so :class:`sledge.hybrid.CoverageFuzzer`,
:class:`sledge.hybrid.HybridEngine`, differential testing, minimization, and
HTML reporting work transparently across x86-64 and ARM64 binaries.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from . import arm64, bv
from .cpu import MASK64, Memory, Result
from .memory import CoWMemory, ImageBytes
from .models import MemorySafetyBug, ShadowHeap, dispatch_concrete, dispatch_symbolic
from .solver import BuiltinCDCLBackend, SolverBackend, make_backend

# ARM64 PSTATE flags: N (bit 3), Z (bit 2), C (bit 1), V (bit 0)
NF, ZF, CF, VF = 8, 4, 2, 1


def _c(v: int, w: int = 64) -> bv.BV:
    return bv.const(v & ((1 << w) - 1), w)


def _b(v: bool) -> bv.BV:
    return bv.const(1 if v else 0, 1)


def _sx_int(val: int, bits: int) -> int:
    val &= (1 << bits) - 1
    sign = 1 << (bits - 1)
    return val - (1 << bits) if val & sign else val


def _apply_shift_int(val: int, w: int, sh_type: str, amt: int) -> int:
    mask = (1 << w) - 1
    val &= mask
    amt &= (w - 1)
    if amt == 0:
        return val
    if sh_type == "lsl":
        return (val << amt) & mask
    if sh_type == "lsr":
        return val >> amt
    if sh_type == "asr":
        return (_sx_int(val, w) >> amt) & mask
    if sh_type == "ror":
        return ((val >> amt) | (val << (w - amt))) & mask
    raise ValueError(sh_type)


def _apply_extend_int(val: int, ext: str, shift: int, w: int) -> int:
    mask = (1 << w) - 1
    if ext == "uxtb":
        v = val & 0xFF
    elif ext == "uxth":
        v = val & 0xFFFF
    elif ext == "uxtw":
        v = val & 0xFFFFFFFF
    elif ext in ("uxtx", "lsl"):
        v = val & MASK64
    elif ext == "sxtb":
        v = _sx_int(val, 8)
    elif ext == "sxth":
        v = _sx_int(val, 16)
    elif ext == "sxtw":
        v = _sx_int(val, 32)
    elif ext == "sxtx":
        v = _sx_int(val, 64)
    else:
        v = val
    return ((v << shift) & mask)


# ================================================================ Arm64CPU
def _sdiv_trunc(sa: int, sb: int) -> int:
    q = abs(sa) // abs(sb)
    return -q if (sa < 0) ^ (sb < 0) else q


class Arm64CPU:
    """Bit-exact concrete AArch64 interpreter with edge-coverage & CMP feedback."""

    def __init__(self, image, stdin: bytes = b"", max_steps: int = 200_000,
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
        self.heap = ShadowHeap()
        self.extern_stubs: dict[int, str] = getattr(image, "extern_stubs", {})
        self.regs = [0] * 32            # x0..x30, regs[31] = SP
        self.regs[31] = stack_top
        self.flags = 0                  # NZCV
        self.rip = image.entry          # PC (named .rip for uniform interface)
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
        self.icache: dict[int, arm64.Arm64Insn] = icache if icache is not None else {}
        self.abi = getattr(image, "abi", "macho")
        self.execve_args = None
        self.bug: MemorySafetyBug | None = None

    def _r(self, idx: int, w: int = 64, sp: bool = False) -> int:
        if idx == 31 and not sp:
            return 0
        val = self.regs[idx]
        return val if w == 64 else (val & 0xFFFFFFFF)

    def _w(self, idx: int, val: int, w: int = 64, sp: bool = False) -> None:
        if idx == 31 and not sp:
            return
        self.regs[idx] = (val & MASK64) if w == 64 else (val & 0xFFFFFFFF)

    def _set_nzcv_addsub(self, a: int, b: int, is_sub: bool, w: int) -> int:
        mask = (1 << w) - 1
        sign = 1 << (w - 1)
        a &= mask
        b &= mask
        if is_sub:
            b_inv = (~b) & mask
            total = a + b_inv + 1
            res = total & mask
            carry = 1 if total > mask else 0
            ovf = bool(((a ^ b) & (a ^ res)) & sign)
        else:
            total = a + b
            res = total & mask
            carry = 1 if total > mask else 0
            ovf = bool(((~(a ^ b)) & (a ^ res)) & sign)
        f = 0
        if res & sign:
            f |= NF
        if res == 0:
            f |= ZF
        if carry:
            f |= CF
        if ovf:
            f |= VF
        self.flags = f
        return res

    def _cond(self, cc: str) -> bool:
        n = bool(self.flags & NF)
        z = bool(self.flags & ZF)
        c = bool(self.flags & CF)
        v = bool(self.flags & VF)
        return {
            "eq": z, "ne": not z, "hs": c, "lo": not c,
            "mi": n, "pl": not n, "vs": v, "vc": not v,
            "hi": c and not z, "ls": (not c) or z,
            "ge": n == v, "lt": n != v,
            "gt": (not z) and (n == v), "le": z or (n != v),
            "al": True, "nv": True,
        }[cc]

    def _syscall(self) -> str | None:
        if self.abi == "linux":
            num = self.regs[8] & 0xFFFFFFFF
            read_nr, write_nr, exit_nr, execve_nr = 63, 64, 93, 221
        else:
            # macOS ARM64 BSD syscall number in x16 (low 24 bits)
            num = self.regs[16] & 0xFFFFFF
            read_nr, write_nr, exit_nr, execve_nr = 3, 4, 1, 59
        if num == exit_nr:
            self.exit_code = self.regs[0] & 0xFFFFFFFF
            return "exit"
        if num == execve_nr:
            self.execve_args = (self.regs[0], self.regs[1], self.regs[2])
            return "execve"
        if num == read_nr:
            fd, buf, count = self.regs[0], self.regs[1], self.regs[2]
            if fd != 0:
                self.regs[0] = (-9) & MASK64
                return None
            data = self.stdin[self.in_pos:self.in_pos + count]
            if not data:
                self.regs[0] = 0
                return None
            self.heap.check_access(buf, len(data), is_write=True)
            self.mem.write(buf, data)
            self.in_pos += len(data)
            self.regs[0] = len(data)
            return None
        if num == write_nr:
            fd, buf, count = self.regs[0], self.regs[1], self.regs[2]
            if fd in (1, 2):
                self.heap.check_access(buf, count, is_write=False)
                self.stdout += self.mem.read(buf, count)
                self.regs[0] = count
            else:
                self.regs[0] = (-9) & MASK64
            return None
        self.regs[0] = (-38) & MASK64
        return None

    def run(self) -> Result:
        while True:
            if self.steps >= self.max_steps:
                return Result("limit", self.rip, self.steps, bytes(self.stdout),
                              cause=f"step limit {self.max_steps}")
            pc = self.rip
            if self.track_cov:
                self.edges.add(((self._prev_pc >> 2) ^ pc) & 0xFFFF)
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
                                  exit_code=self.exit_code, cause=self.extern_stubs[pc])
                self.steps += 1
                continue
            if not self.image.is_executable(pc) or (pc & 3) != 0:
                return Result("crash", pc, self.steps, bytes(self.stdout),
                              cause="pc outside executable text")
            if self.record:
                self.visited.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = arm64.decode(self.mem, pc)
                    self.icache[pc] = insn
            except arm64.DecodeError as exc:
                return Result("crash", pc, self.steps, bytes(self.stdout), cause=str(exc))
            self.rip = (pc + 4) & MASK64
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

    def _exec(self, insn: arm64.Arm64Insn) -> str | None:
        op = insn.op
        w = insn.w
        mask = (1 << w) - 1

        if op == "nop":
            return None
        if op == "svc":
            return self._syscall()
        if op == "b":
            self.rip = insn.target
            return None
        if op == "bl":
            self.regs[30] = self.rip
            self.rip = insn.target
            return None
        if op == "b.cond":
            if self._cond(insn.cond):
                self.rip = insn.target
            return None
        if op in ("cbz", "cbnz"):
            val = self._r(insn.rd, w)
            if (val == 0) == (op == "cbz"):
                self.rip = insn.target
            return None
        if op in ("tbz", "tbnz"):
            val = (self._r(insn.rd, 64) >> insn.shift) & 1
            if (val == 0) == (op == "tbz"):
                self.rip = insn.target
            return None
        if op == "br":
            self.rip = self._r(insn.rn, 64)
            return None
        if op == "blr":
            target = self._r(insn.rn, 64)
            self.regs[30] = self.rip
            self.rip = target
            return None
        if op == "ret":
            self.rip = self._r(insn.rn, 64)
            return None
        if op in ("adr", "adrp"):
            self._w(insn.rd, insn.imm, 64)
            return None
        if op == "movz":
            self._w(insn.rd, (insn.imm << insn.shift) & mask, w)
            return None
        if op == "movn":
            self._w(insn.rd, (~(insn.imm << insn.shift)) & mask, w)
            return None
        if op == "movk":
            cur = self._r(insn.rd, w)
            cleared = cur & ~(0xFFFF << insn.shift)
            self._w(insn.rd, (cleared | (insn.imm << insn.shift)) & mask, w)
            return None
        if op in ("add_imm", "sub_imm"):
            a = self._r(insn.rn, w, sp=True)
            b = insn.imm
            is_sub = (op == "sub_imm")
            if insn.set_flags:
                if self.track_cov and is_sub and len(self.cmp_log) < 256:
                    self.cmp_log.append((insn.addr, a, b))
                res = self._set_nzcv_addsub(a, b, is_sub, w)
                self._w(insn.rd, res, w, sp=False)
            else:
                res = (a - b if is_sub else a + b) & mask
                self._w(insn.rd, res, w, sp=True)
            return None
        if op in ("add_reg", "sub_reg"):
            a = self._r(insn.rn, w)
            b = _apply_shift_int(self._r(insn.rm, w), w, insn.shift_type, insn.shift)
            is_sub = (op == "sub_reg")
            if insn.set_flags:
                if self.track_cov and is_sub and len(self.cmp_log) < 256:
                    self.cmp_log.append((insn.addr, a, b))
                res = self._set_nzcv_addsub(a, b, is_sub, w)
            else:
                res = (a - b if is_sub else a + b) & mask
            self._w(insn.rd, res, w)
            return None
        if op in ("add_ext", "sub_ext"):
            a = self._r(insn.rn, w, sp=True)
            b = _apply_extend_int(self._r(insn.rm, 64), insn.extend, insn.shift, w)
            is_sub = (op == "sub_ext")
            if insn.set_flags:
                res = self._set_nzcv_addsub(a, b, is_sub, w)
                self._w(insn.rd, res, w, sp=False)
            else:
                res = (a - b if is_sub else a + b) & mask
                self._w(insn.rd, res, w, sp=True)
            return None
        if op in ("and_imm", "orr_imm", "eor_imm", "ands_imm"):
            a = self._r(insn.rn, w)
            b = insn.imm
            if op in ("and_imm", "ands_imm"):
                res = a & b
            elif op == "orr_imm":
                res = a | b
            else:
                res = a ^ b
            if insn.set_flags:
                self.flags = (NF if res & (1 << (w - 1)) else 0) | (ZF if res == 0 else 0)
                self._w(insn.rd, res, w, sp=False)
            else:
                self._w(insn.rd, res, w, sp=True)
            return None
        if op in ("and_reg", "bic_reg", "orr_reg", "orn_reg",
                  "eor_reg", "eon_reg", "ands_reg", "bics_reg"):
            a = self._r(insn.rn, w)
            b = _apply_shift_int(self._r(insn.rm, w), w, insn.shift_type, insn.shift)
            if op in ("bic_reg", "orn_reg", "eon_reg", "bics_reg"):
                b = (~b) & mask
            if op in ("and_reg", "bic_reg", "ands_reg", "bics_reg"):
                res = a & b
            elif op in ("orr_reg", "orn_reg"):
                res = a | b
            else:
                res = a ^ b
            if insn.set_flags:
                self.flags = (NF if res & (1 << (w - 1)) else 0) | (ZF if res == 0 else 0)
            self._w(insn.rd, res, w)
            return None
        if op in ("ubfm", "sbfm"):
            src = self._r(insn.rn, w)
            immr, imms = insn.shift, insn.imm
            if imms >= immr:
                width = imms - immr + 1
                bits = (src >> immr) & ((1 << width) - 1)
                res = (_sx_int(bits, width) & mask) if op == "sbfm" else bits
            else:
                # LSL by (w - immr), width = imms + 1
                sh = w - immr
                width = imms + 1
                bits = src & ((1 << width) - 1)
                if op == "sbfm":
                    bits = _sx_int(bits, width)
                res = (bits << sh) & mask
            self._w(insn.rd, res, w)
            return None
        if op in ("madd", "msub"):
            a = self._r(insn.rn, w)
            b = self._r(insn.rm, w)
            acc = self._r(insn.ra, w)
            res = (acc - a * b if op == "msub" else acc + a * b) & mask
            self._w(insn.rd, res, w)
            return None
        if op in ("rev16", "rev32", "rev", "rbit", "clz"):
            a = self._r(insn.rn, w)
            if op == "rev16":
                res = 0
                for sh in range(0, w, 16):
                    hw = (a >> sh) & 0xFFFF
                    res |= (((hw & 0xFF) << 8) | (hw >> 8)) << sh
            elif op == "rev32":
                res = 0
                for sh in range(0, w, 32):
                    wd = (a >> sh) & 0xFFFFFFFF
                    sw = int.from_bytes(wd.to_bytes(4, "little"), "big")
                    res |= sw << sh
            elif op == "rev":
                nbytes = w // 8
                res = int.from_bytes(a.to_bytes(nbytes, "little"), "big")
            elif op == "rbit":
                res = 0
                for i in range(w):
                    if (a >> i) & 1:
                        res |= 1 << (w - 1 - i)
            else:
                res = w - a.bit_length()
            self._w(insn.rd, res, w)
            return None
        if op in ("udiv", "sdiv"):
            a = self._r(insn.rn, w)
            b = self._r(insn.rm, w)
            if b == 0:
                res = 0
            elif op == "udiv":
                res = a // b
            else:
                res = _sdiv_trunc(_sx_int(a, w), _sx_int(b, w)) & mask
            self._w(insn.rd, res, w)
            return None
        if op in ("lslv", "lsrv", "asrv", "rorv"):
            a = self._r(insn.rn, w)
            sh = self._r(insn.rm, w) & (w - 1)
            res = _apply_shift_int(a, w, op[:3], sh)
            self._w(insn.rd, res, w)
            return None
        if op in ("csel", "csinc", "csinv", "csneg"):
            if self._cond(insn.cond):
                res = self._r(insn.rn, w)
            else:
                m = self._r(insn.rm, w)
                if op == "csel":
                    res = m
                elif op == "csinc":
                    res = (m + 1) & mask
                elif op == "csinv":
                    res = (~m) & mask
                else:
                    res = (-m) & mask
            self._w(insn.rd, res, w)
            return None
        if op in ("ldr", "str"):
            base = self._r(insn.rn, 64, sp=True)
            if insn.mode == "reg":
                off = _apply_extend_int(self._r(insn.rm, 64), insn.extend, insn.shift, 64)
                addr = (base + off) & MASK64
            elif insn.mode == "post":
                addr = base
            else:
                addr = (base + insn.imm) & MASK64
            if op == "ldr":
                self.heap.check_access(addr, insn.mem_size, is_write=False)
                raw = self.mem.read_int(addr, insn.mem_size)
                if insn.signed:
                    raw = _sx_int(raw, insn.mem_size * 8) & mask
                self._w(insn.rd, raw, w)
            else:
                self.heap.check_access(addr, insn.mem_size, is_write=True)
                self.mem.write_int(addr, insn.mem_size, self._r(insn.rd, w))
            if insn.mode in ("pre", "post"):
                self._w(insn.rn, (base + insn.imm) & MASK64, 64, sp=True)
            return None
        if op in ("ldp", "stp"):
            base = self._r(insn.rn, 64, sp=True)
            addr = base if insn.mode == "post" else ((base + insn.imm) & MASK64)
            sz = insn.mem_size
            if op == "ldp":
                self.heap.check_access(addr, sz * 2, is_write=False)
                v1 = self.mem.read_int(addr, sz)
                v2 = self.mem.read_int((addr + sz) & MASK64, sz)
                if insn.signed:
                    v1 = _sx_int(v1, sz * 8) & MASK64
                    v2 = _sx_int(v2, sz * 8) & MASK64
                    self._w(insn.rd, v1, 64)
                    self._w(insn.rt2, v2, 64)
                else:
                    self._w(insn.rd, v1, w)
                    self._w(insn.rt2, v2, w)
            else:
                self.heap.check_access(addr, sz * 2, is_write=True)
                self.mem.write_int(addr, sz, self._r(insn.rd, w))
                self.mem.write_int((addr + sz) & MASK64, sz, self._r(insn.rt2, w))
            if insn.mode in ("pre", "post"):
                self._w(insn.rn, (base + insn.imm) & MASK64, 64, sp=True)
            return None
        raise ValueError(f"unsupported arm64 op {op}")


# ================================================== Arm64SymbolicExecutor
class _ArmState:
    __slots__ = ("rip", "regs", "flags", "mem", "heap", "path",
                 "steps", "input_pos", "trace", "pc_hits")

    def __init__(self, rip, regs, flags, mem: CoWMemory, heap: ShadowHeap,
                 path, steps=0, input_pos=0, trace=None,
                 pc_hits: dict[int, int] | None = None):
        self.rip = rip
        self.regs = regs
        self.flags = flags
        self.mem = mem
        self.heap = heap
        self.path = path
        self.steps = steps
        self.input_pos = input_pos
        self.trace = trace
        self.pc_hits = pc_hits

    def clone(self) -> "_ArmState":
        return _ArmState(
            self.rip, list(self.regs), dict(self.flags),
            self.mem.clone(), self.heap.clone(), self.path,
            self.steps, self.input_pos,
            list(self.trace) if self.trace is not None else None,
            dict(self.pc_hits) if self.pc_hits is not None else None,
        )


class Arm64SymbolicExecutor:
    """Symbolic and concolic execution engine for AArch64 binaries."""

    def __init__(self, image, max_states: int = 200_000,
                 max_steps: int = 200_000, time_limit: float | None = None,
                 trace: bool = False, prune: bool = True, concolic: bool = False,
                 input_size: int = 64, backend: str = "cdcl",
                 symbolic_memory: bool = False, max_sym_addrs: int = 64,
                 strategy: str = "dfs", loop_bound: int = 0):
        self.image = image
        self.max_states = max_states
        self.max_steps = max_steps
        self.time_limit = time_limit
        self.trace = trace
        self.prune = prune
        self.concolic = concolic
        self.symbolic_memory = symbolic_memory
        self.max_sym_addrs = max_sym_addrs
        self.strategy = strategy
        self.loop_bound = loop_bound
        self.model = None
        self.branches: list[tuple[tuple, object]] = []
        self.branch_pcs: list[int] = []
        self.input_size = input_size
        self.backend: SolverBackend = make_backend(backend)
        if isinstance(self.backend, BuiltinCDCLBackend):
            self.solver = self.backend.solver
            self.blaster = self.backend.blaster
        else:
            self.solver = None
            self.blaster = None
        self.input_nodes: dict[str, bv.BV] = {}
        self.image_bytes = ImageBytes(image)
        for slot_addr, target_val in getattr(image, "reloc_patches", {}).items():
            self.image_bytes.put_bytes(slot_addr, (target_val & MASK64).to_bytes(8, "little"))
        self.image_mem = self.image_bytes
        self.extern_stubs: dict[int, str] = getattr(image, "extern_stubs", {})
        self.stats = {"states": 0, "forks": 0, "halts": 0, "crashes": 0,
                      "bugs": 0, "unsupported": 0, "feasibility_queries": 0, "paths": 0}
        self.icache: dict[int, arm64.Arm64Insn] = {}

    def _fresh_input_byte(self, idx: int) -> bv.BV:
        name = f"in_{idx}"
        node = self.input_nodes.get(name)
        if node is None:
            node = bv.var(name, 8)
            self.input_nodes[name] = node
        return node

    def _r(self, st: _ArmState, idx: int, w: int = 64, sp: bool = False) -> bv.BV:
        if idx == 31 and not sp:
            return _c(0, w)
        raw = st.regs[idx]
        return raw if w == 64 else bv.b_extract(raw, 31, 0)

    def _w(self, st: _ArmState, idx: int, val: bv.BV, w: int = 64, sp: bool = False) -> None:
        if idx == 31 and not sp:
            return
        st.regs[idx] = val if w == 64 else bv.b_zext(val, 64)

    def _addr(self, node: bv.BV, st: _ArmState | None = None) -> int:
        if node.op == "const":
            return node.args[0]
        if self.model is not None:
            concrete = bv.evaluate(node, self.model) & MASK64
            if st is not None:
                eq_tok = self.backend.encode(bv.b_eq(node, _c(concrete, 64)))
                self.branches.append((st.path, self.backend.negate(eq_tok)))
                self.branch_pcs.append(st.rip)
                st.path = st.path + (eq_tok,)
            return concrete
        raise ValueError(f"symbolic address {bv.to_str(node)[:60]}")

    def _read_sym_mem(self, st: _ArmState, addr_node: bv.BV, size: int) -> bv.BV:
        addrs: list[int] = []
        extra: list = []
        self.backend.materialize(addr_node)
        while len(addrs) <= self.max_sym_addrs:
            self.stats["feasibility_queries"] += 1
            if not self.backend.check(st.path + tuple(extra)):
                break
            env = self.backend.model()
            val = bv.evaluate(addr_node, env) & MASK64
            if val in addrs:
                break
            addrs.append(val)
            extra.append(self.backend.negate(self.backend.encode(bv.b_eq(addr_node, _c(val, 64)))))
        if not addrs or len(addrs) > self.max_sym_addrs:
            raise ValueError(f"symbolic address range exceeds {self.max_sym_addrs}")
        res = self._read_mem(st, addrs[-1], size)
        for a in reversed(addrs[:-1]):
            res = bv.b_ite(bv.b_eq(addr_node, _c(a, 64)), self._read_mem(st, a, size), res)
        return res

    def _read_mem(self, st: _ArmState, addr: int, size: int) -> bv.BV:
        st.heap.check_access(addr, size, is_write=False)
        out = None
        for i in range(size):
            b = st.mem.get(addr + i)
            if b is None:
                b = bv.const(self.image_bytes.get(addr + i, 0), 8)
            out = b if out is None else bv.b_concat(b, out)
        return out

    def _write_mem(self, st: _ArmState, addr: int, size: int, val: bv.BV) -> None:
        st.heap.check_access(addr, size, is_write=True)
        for i in range(size):
            st.mem[addr + i] = bv.b_extract(val, 8 * i + 7, 8 * i)

    @staticmethod
    def _msb(v: bv.BV) -> bv.BV:
        return bv.b_extract(v, v.w - 1, v.w - 1)

    def _addsub(self, st: _ArmState, a: bv.BV, b: bv.BV, is_sub: bool, set_flags: bool) -> bv.BV:
        w = a.w
        if not set_flags:
            return bv.b_sub(a, b) if is_sub else bv.b_add(a, b)
        aa = bv.b_zext(a, w + 1)
        if is_sub:
            bb = bv.b_zext(bv.b_not(b), w + 1)
            ext = bv.b_add(bv.b_add(aa, bb), bv.const(1, w + 1))
            res = bv.b_extract(ext, w - 1, 0)
            cf = bv.b_extract(ext, w, w)
            vf = bv.b_and(bv.b_xor(self._msb(a), self._msb(b)),
                          bv.b_xor(self._msb(a), self._msb(res)))
        else:
            bb = bv.b_zext(b, w + 1)
            ext = bv.b_add(aa, bb)
            res = bv.b_extract(ext, w - 1, 0)
            cf = bv.b_extract(ext, w, w)
            vf = bv.b_and(bv.b_not(bv.b_xor(self._msb(a), self._msb(b))),
                          bv.b_xor(self._msb(a), self._msb(res)))
        st.flags = {"n": self._msb(res), "z": bv.b_eq(res, _c(0, w)), "c": cf, "v": vf}
        return res

    @staticmethod
    def _shift_bv(val: bv.BV, sh_type: str, amt: int) -> bv.BV:
        w = val.w
        amt &= (w - 1)
        if amt == 0:
            return val
        c = _c(amt, w)
        if sh_type == "lsl":
            return bv.b_shl(val, c)
        if sh_type == "lsr":
            return bv.b_lshr(val, c)
        if sh_type == "asr":
            return bv.b_ashr(val, c)
        if sh_type == "ror":
            return bv.b_or(bv.b_lshr(val, c), bv.b_shl(val, _c(w - amt, w)))
        raise ValueError(sh_type)

    @staticmethod
    def _extend_bv(val: bv.BV, ext: str, shift: int, w: int) -> bv.BV:
        if ext == "uxtb":
            v = bv.b_zext(bv.b_extract(val, 7, 0), w)
        elif ext == "uxth":
            v = bv.b_zext(bv.b_extract(val, 15, 0), w)
        elif ext == "uxtw":
            v = bv.b_zext(bv.b_extract(val, 31, 0), w)
        elif ext in ("uxtx", "lsl"):
            v = val if val.w == w else bv.b_extract(val, w - 1, 0)
        elif ext == "sxtb":
            v = bv.b_sext(bv.b_extract(val, 7, 0), w)
        elif ext == "sxth":
            v = bv.b_sext(bv.b_extract(val, 15, 0), w)
        elif ext == "sxtw":
            v = bv.b_sext(bv.b_extract(val, 31, 0), w)
        else:
            v = val if val.w == w else bv.b_extract(val, w - 1, 0)
        return bv.b_shl(v, _c(shift, w)) if shift else v

    def _cond(self, cc: str, flags: dict) -> bv.BV:
        n, z, c, v = flags["n"], flags["z"], flags["c"], flags["v"]
        return {
            "eq": z, "ne": bv.b_not(z), "hs": c, "lo": bv.b_not(c),
            "mi": n, "pl": bv.b_not(n), "vs": v, "vc": bv.b_not(v),
            "hi": bv.b_and(c, bv.b_not(z)), "ls": bv.b_or(bv.b_not(c), z),
            "ge": bv.b_not(bv.b_xor(n, v)), "lt": bv.b_xor(n, v),
            "gt": bv.b_and(bv.b_not(z), bv.b_not(bv.b_xor(n, v))),
            "le": bv.b_or(z, bv.b_xor(n, v)),
            "al": _b(True), "nv": _b(True),
        }[cc]

    def _initial_state(self, path=()) -> _ArmState:
        flags = {k: _b(False) for k in ("n", "z", "c", "v")}
        regs = [_c(0, 64)] * 32
        regs[31] = _c(0x7FF000000000, 64)
        return _ArmState(self.image.entry, regs, flags, CoWMemory(), ShadowHeap(),
                         tuple(path), trace=[] if self.trace else None)

    def feasible(self, path, tok) -> bool:
        self.stats["feasibility_queries"] += 1
        return self.backend.check(path + (tok,))

    def _branch(self, st: _ArmState, cond: bv.BV, taken: int, fall: int):
        if cond.op == "const":
            st.rip = taken if cond.args[0] else fall
            return None
        if self.model is not None:
            t_flag = bool(bv.evaluate(cond, self.model))
            tok = self.backend.encode(cond)
            neg = self.backend.negate(tok)
            self.branches.append((st.path, neg if t_flag else tok))
            self.branch_pcs.append(st.rip)
            if hasattr(self, "branch_alt_pcs"):
                self.branch_alt_pcs[len(self.branches) - 1] = fall if t_flag else taken
            st.path = st.path + (tok if t_flag else neg,)
            st.rip = taken if t_flag else fall
            return None
        tok = self.backend.encode(cond)
        neg = self.backend.negate(tok)
        out = []
        for want, t in ((True, tok), (False, neg)):
            if not self.prune or self.feasible(st.path, t):
                ch = st.clone()
                ch.path = st.path + (t,)
                ch.rip = taken if want else fall
                out.append(ch)
        self.stats["forks"] += 1
        return ("fork", out)

    def _syscall(self, st: _ArmState):
        if getattr(self.image, "abi", "macho") == "linux":
            nr_node = st.regs[8]
            read_nr, write_nr, exit_nr, execve_nr = 63, 64, 93, 221
            mask = 0xFFFFFFFF
        else:
            nr_node = st.regs[16]
            read_nr, write_nr, exit_nr, execve_nr = 3, 4, 1, 59
            mask = 0xFFFFFF
        if nr_node.op != "const":
            raise ValueError("symbolic syscall number")
        num = nr_node.args[0] & mask
        if num == exit_nr:
            return "halt"
        if num == execve_nr:
            return "execve"
        if num == read_nr:
            fd = self._addr(st.regs[0], st)
            buf = self._addr(st.regs[1], st)
            count = self._addr(st.regs[2], st)
            if fd != 0:
                raise ValueError(f"read from fd {fd}")
            remaining = max(0, self.input_size - st.input_pos) if self.input_size else count
            got = min(count, remaining)
            if got <= 0:
                st.regs[0] = _c(0, 64)
                return None
            st.heap.check_access(buf, got, is_write=True)
            for i in range(got):
                st.mem[buf + i] = self._fresh_input_byte(st.input_pos + i)
            st.input_pos += got
            st.regs[0] = _c(got, 64)
            return None
        if num == write_nr:
            fd, buf, count = st.regs[0], st.regs[1], st.regs[2]
            if buf.op == "const" and count.op == "const" and count.args[0] > 0:
                st.heap.check_access(buf.args[0], count.args[0], is_write=False)
                hook = getattr(self, "_stdout_hook", None)
                if hook is not None and fd.op == "const" and fd.args[0] in (1, 2):
                    n = min(count.args[0], 4096)
                    hook(st, [self._read_mem(st, buf.args[0] + i, 1) for i in range(n)])
            st.regs[0] = count if count.op == "const" else _c(0, 64)
            return None
        raise ValueError(f"unsupported arm64 syscall {num:#x}")

    def explore(self, goal: str = "hijack", extra_addr: int | None = None):
        t0 = time.perf_counter()
        work = deque([self._initial_state()])
        seen_pcs: set[int] = set()
        while work:
            if self.strategy == "bfs":
                st = work.popleft()
            elif self.strategy == "cov":
                pick_idx = 0
                for idx, cand in enumerate(work):
                    if cand.rip not in seen_pcs:
                        pick_idx = idx
                        break
                if pick_idx == 0:
                    st = work.popleft()
                else:
                    work.rotate(-pick_idx)
                    st = work.popleft()
                    work.rotate(pick_idx)
            else:
                st = work.pop()
            seen_pcs.add(st.rip)
            self.stats["states"] += 1
            if self.stats["states"] > self.max_states:
                return {"found": False, "reason": "state limit", "stats": self._stats(t0)}
            if self.time_limit and time.perf_counter() - t0 > self.time_limit:
                return {"found": False, "reason": "time limit", "stats": self._stats(t0)}
            kind, payload = self.run_state(st, goal, extra_addr)
            if kind == "fork":
                work.extend(payload)
            elif kind == "goal":
                res = self.finish(st, payload, t0)
                if res is not None:
                    return res
            elif kind == "halt":
                self.stats["halts"] += 1
            elif kind == "crash":
                self.stats["crashes"] += 1
            elif kind == "bug":
                self.stats["bugs"] += 1
            elif kind == "unsupported":
                self.stats["unsupported"] += 1
        return {"found": False, "reason": "exhausted", "stats": self._stats(t0)}

    def explore_concolic(self, goal: str = "hijack", extra_addr: int | None = None,
                         input_size: int = 64, max_paths: int = 2000):
        t0 = time.perf_counter()
        self.concolic = True
        self.input_size = input_size
        for i in range(input_size):
            self.backend.materialize(self._fresh_input_byte(i))
        work = [()]
        seen = set()
        paths = 0
        while work:
            if paths >= max_paths:
                return {"found": False, "reason": "path limit", "stats": self._stats(t0)}
            if self.time_limit and time.perf_counter() - t0 > self.time_limit:
                return {"found": False, "reason": "time limit", "stats": self._stats(t0)}
            cons = work.pop()
            if cons in seen:
                continue
            seen.add(cons)
            if not self.backend.check(cons):
                continue
            paths += 1
            self.stats["paths"] = paths
            self.model = defaultdict(int, self.backend.model())
            self.branches = []
            self.branch_pcs = []
            st = self._initial_state()
            kind, payload = self.run_state(st, goal, extra_addr)
            self.stats["states"] += 1
            if kind == "goal":
                res = self.finish(st, payload, t0)
                if res is not None and res.get("verified"):
                    res["stats"]["paths"] = paths
                    return res
            for prefix, other in reversed(self.branches):
                nxt = prefix + (other,)
                if nxt not in seen:
                    work.append(nxt)
        return {"found": False, "reason": "exhausted", "stats": self._stats(t0)}

    def concolic_invert_seed(self, seed: bytes, max_inversions: int = 16,
                             seen_pcs: set[int] | None = None) -> list[bytes]:
        self.concolic = True
        self.input_size = max(self.input_size, len(seed))
        for i in range(self.input_size):
            self.backend.materialize(self._fresh_input_byte(i))
        self.model = defaultdict(int, {f"in_{i}": b for i, b in enumerate(seed)})
        self.branches = []
        self.branch_pcs = []
        self.branch_alt_pcs = {}
        st = self._initial_state()
        self.run_state(st, "reach", None)
        indices = list(reversed(range(len(self.branches))))
        if seen_pcs is not None:
            frontier = [i for i in indices if i in self.branch_alt_pcs and self.branch_alt_pcs[i] not in seen_pcs]
            rest = [i for i in indices if i not in frontier]
            indices = frontier + rest
        generated: list[bytes] = []
        seen_data: set[bytes] = {seed}
        for idx in indices:
            if len(generated) >= max_inversions:
                break
            prefix, other = self.branches[idx]
            if self.backend.check(prefix + (other,)):
                env = self.backend.model()
                data = bytes(env.get(f"in_{i}", 0) & 0xFF for i in range(self.input_size))
                if data not in seen_data:
                    seen_data.add(data)
                    generated.append(data)
        return generated

    def _stats(self, t0: float) -> dict:
        out = dict(self.stats)
        bstats = self.backend.stats()
        out["backend"] = bstats["backend"]
        out["solver"] = bstats["solver"]
        out["vars"] = bstats["vars"]
        out["clauses"] = bstats["clauses"]
        out["elapsed"] = round(time.perf_counter() - t0, 4)
        return out

    @staticmethod
    def _offsets(node) -> set[int]:
        if isinstance(node, int):
            return set()
        out, stack, seen = set(), [node], set()
        while stack:
            n = stack.pop()
            if n in seen:
                continue
            seen.add(n)
            if n.op == "var" and n.args[0].startswith("in_"):
                out.add(int(n.args[0][3:]))
            for a in n.args:
                if isinstance(a, bv.BV):
                    stack.append(a)
        return out

    def finish(self, st: _ArmState, payload: dict, t0: float):
        target: bv.BV = payload["target"]
        lit = payload.get("lit")
        constraints = st.path if lit is None else st.path + (lit,)
        if not self.backend.check(constraints):
            return None
        env = self.backend.model()
        nbytes = max(st.input_pos, payload.get("input_pos", 0))
        if self.concolic:
            nbytes = max(nbytes, self.input_size)
        data = bytes(env.get(f"in_{i}", 0) & 0xFF for i in range(nbytes))
        cpu = Arm64CPU(self.image, data, record=True)
        res = cpu.run()
        if payload["kind"] == "execve":
            tv, verified = 0, (res.status == "execve")
        elif payload["kind"] == "bug":
            tv, verified = payload.get("bug_addr", 0), (res.status == "bug")
        else:
            tv = target.args[0] if target.op == "const" else bv.evaluate(target, env)
            hit = tv in cpu.visited
            verified = hit or (payload["kind"] == "hijack" and res.status == "crash" and res.pc == tv)
        out = {
            "found": True,
            "goal": payload["kind"],
            "input": data,
            "input_hex": data.hex(),
            "target": tv,
            "controlled_offsets": sorted(self._offsets(target)),
            "verified": bool(verified),
            "concrete": {
                "status": res.status, "pc": res.pc, "steps": res.steps,
                "stdout": res.stdout.decode("latin-1"), "cause": res.cause,
                "visited_goal": payload["kind"] in ("execve", "bug") or tv in cpu.visited,
            },
            "steps": st.steps,
            "stats": self._stats(t0),
        }
        if payload["kind"] == "bug":
            out["bug"] = {
                "kind": payload.get("bug_kind", ""),
                "addr": payload.get("bug_addr", 0),
                "detail": payload.get("bug_detail", ""),
            }
        return out

    def _hijack(self, st: _ArmState, target: bv.BV, goal: str, extra_addr, input_pos: int):
        if goal != "hijack":
            return ("crash", {"pc": 0})
        if extra_addr is not None:
            tok = self.backend.encode(bv.b_eq(target, _c(extra_addr, 64)))
        else:
            self.backend.materialize(target)
            tok = None
        cons = st.path if tok is None else st.path + (tok,)
        if not self.backend.check(cons):
            return ("dead", None)
        if self.concolic:
            self.model = defaultdict(int, self.backend.model())
        return ("goal", {"kind": "hijack", "target": target, "lit": tok,
                         "input_pos": input_pos})

    def run_state(self, st: _ArmState, goal: str, extra_addr):
        while True:
            if st.steps >= self.max_steps:
                return ("limit", None)
            pc = st.rip
            if self.loop_bound > 0:
                if st.pc_hits is None:
                    st.pc_hits = {}
                cnt = st.pc_hits.get(pc, 0) + 1
                if cnt > self.loop_bound:
                    return ("limit", None)
                st.pc_hits[pc] = cnt
            if goal == "reach" and extra_addr is not None and pc == extra_addr:
                return ("goal", {"kind": "reach", "target": _c(pc, 64), "lit": None,
                                 "input_pos": st.input_pos})
            if pc in self.extern_stubs:
                if st.trace is not None:
                    st.trace.append(pc)
                st.steps += 1
                try:
                    stop = dispatch_symbolic(self, st, self.extern_stubs[pc], goal, extra_addr)
                except MemorySafetyBug as bug:
                    if goal == "bug":
                        return ("goal", {"kind": "bug", "target": _c(pc, 64), "lit": None,
                                         "input_pos": st.input_pos,
                                         "bug_kind": bug.kind, "bug_addr": bug.addr,
                                         "bug_detail": bug.detail})
                    return ("bug", {"pc": pc, "kind": bug.kind, "detail": bug.detail})
                except (TypeError, ValueError, KeyError) as exc:
                    return ("unsupported", {"pc": pc, "why": str(exc)})
                if stop is not None:
                    return stop
                continue
            if not self.image.is_executable(pc) or (pc & 3) != 0:
                return ("crash", {"pc": pc})
            if st.trace is not None:
                st.trace.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = arm64.decode(self.image_mem, pc)
                    self.icache[pc] = insn
            except arm64.DecodeError as exc:
                return ("crash", {"pc": pc, "why": str(exc)})
            st.steps += 1
            try:
                stop = self._exec(st, insn, goal, extra_addr)
            except MemorySafetyBug as bug:
                if goal == "bug":
                    return ("goal", {"kind": "bug", "target": _c(pc, 64), "lit": None,
                                     "input_pos": st.input_pos,
                                     "bug_kind": bug.kind, "bug_addr": bug.addr,
                                     "bug_detail": bug.detail})
                return ("bug", {"pc": pc, "kind": bug.kind, "detail": bug.detail})
            except (TypeError, ValueError, KeyError) as exc:
                return ("unsupported", {"pc": pc, "why": str(exc)})
            if stop is not None:
                return stop

    def _exec(self, st: _ArmState, insn: arm64.Arm64Insn, goal: str, extra_addr):
        op = insn.op
        w = insn.w
        nxt = (insn.addr + 4) & MASK64

        if op == "nop":
            st.rip = nxt
            return None
        if op == "svc":
            out = self._syscall(st)
            if out == "halt":
                return ("halt", None)
            if out == "execve":
                if goal == "execve":
                    return ("goal", {"kind": "execve", "target": _c(insn.addr, 64),
                                     "lit": None, "input_pos": st.input_pos})
                return ("halt", None)
            st.rip = nxt
            return None
        if op == "b":
            st.rip = insn.target
            return None
        if op == "bl":
            st.regs[30] = _c(nxt, 64)
            st.rip = insn.target
            return None
        if op == "b.cond":
            return self._branch(st, self._cond(insn.cond, st.flags), insn.target, nxt)
        if op in ("cbz", "cbnz"):
            val = self._r(st, insn.rd, w)
            cond = bv.b_eq(val, _c(0, w)) if op == "cbz" else bv.b_ne(val, _c(0, w))
            return self._branch(st, cond, insn.target, nxt)
        if op in ("tbz", "tbnz"):
            bit = bv.b_extract(self._r(st, insn.rd, 64), insn.shift, insn.shift)
            cond = bv.b_eq(bit, _b(False)) if op == "tbz" else bv.b_eq(bit, _b(True))
            return self._branch(st, cond, insn.target, nxt)
        if op in ("br", "blr", "ret"):
            target = self._r(st, insn.rn, 64)
            if op == "blr":
                st.regs[30] = _c(nxt, 64)
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op in ("adr", "adrp"):
            self._w(st, insn.rd, _c(insn.imm, 64), 64)
            st.rip = nxt
            return None
        if op == "movz":
            self._w(st, insn.rd, _c(insn.imm << insn.shift, w), w)
            st.rip = nxt
            return None
        if op == "movn":
            self._w(st, insn.rd, _c(~(insn.imm << insn.shift), w), w)
            st.rip = nxt
            return None
        if op == "movk":
            cur = self._r(st, insn.rd, w)
            mask = ~(0xFFFF << insn.shift) & ((1 << w) - 1)
            res = bv.b_or(bv.b_and(cur, _c(mask, w)), _c(insn.imm << insn.shift, w))
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("add_imm", "sub_imm"):
            a = self._r(st, insn.rn, w, sp=True)
            res = self._addsub(st, a, _c(insn.imm, w), op == "sub_imm", insn.set_flags)
            self._w(st, insn.rd, res, w, sp=not insn.set_flags)
            st.rip = nxt
            return None
        if op in ("add_reg", "sub_reg"):
            a = self._r(st, insn.rn, w)
            b = self._shift_bv(self._r(st, insn.rm, w), insn.shift_type, insn.shift)
            res = self._addsub(st, a, b, op == "sub_reg", insn.set_flags)
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("add_ext", "sub_ext"):
            a = self._r(st, insn.rn, w, sp=True)
            b = self._extend_bv(self._r(st, insn.rm, 64), insn.extend, insn.shift, w)
            res = self._addsub(st, a, b, op == "sub_ext", insn.set_flags)
            self._w(st, insn.rd, res, w, sp=not insn.set_flags)
            st.rip = nxt
            return None
        if op in ("and_imm", "orr_imm", "eor_imm", "ands_imm"):
            a = self._r(st, insn.rn, w)
            b = _c(insn.imm, w)
            if op in ("and_imm", "ands_imm"):
                res = bv.b_and(a, b)
            elif op == "orr_imm":
                res = bv.b_or(a, b)
            else:
                res = bv.b_xor(a, b)
            if insn.set_flags:
                st.flags = {"n": self._msb(res), "z": bv.b_eq(res, _c(0, w)),
                            "c": _b(False), "v": _b(False)}
            self._w(st, insn.rd, res, w, sp=not insn.set_flags)
            st.rip = nxt
            return None
        if op in ("and_reg", "bic_reg", "orr_reg", "orn_reg",
                  "eor_reg", "eon_reg", "ands_reg", "bics_reg"):
            a = self._r(st, insn.rn, w)
            b = self._shift_bv(self._r(st, insn.rm, w), insn.shift_type, insn.shift)
            if op in ("bic_reg", "orn_reg", "eon_reg", "bics_reg"):
                b = bv.b_not(b)
            if op in ("and_reg", "bic_reg", "ands_reg", "bics_reg"):
                res = bv.b_and(a, b)
            elif op in ("orr_reg", "orn_reg"):
                res = bv.b_or(a, b)
            else:
                res = bv.b_xor(a, b)
            if insn.set_flags:
                st.flags = {"n": self._msb(res), "z": bv.b_eq(res, _c(0, w)),
                            "c": _b(False), "v": _b(False)}
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("ubfm", "sbfm"):
            src = self._r(st, insn.rn, w)
            immr, imms = insn.shift, insn.imm
            if imms >= immr:
                bits = bv.b_extract(src, imms, immr)
                res = bv.b_sext(bits, w) if op == "sbfm" else bv.b_zext(bits, w)
            else:
                sh = w - immr
                bits = bv.b_extract(src, imms, 0)
                ext = bv.b_sext(bits, w) if op == "sbfm" else bv.b_zext(bits, w)
                res = bv.b_shl(ext, _c(sh, w))
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("madd", "msub"):
            prod = bv.b_mul(self._r(st, insn.rn, w), self._r(st, insn.rm, w))
            acc = self._r(st, insn.ra, w)
            res = bv.b_sub(acc, prod) if op == "msub" else bv.b_add(acc, prod)
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("rev16", "rev32", "rev", "rbit", "clz"):
            a = self._r(st, insn.rn, w)
            if op == "rev16":
                chunks = []
                for sh in range(0, w, 16):
                    lo = bv.b_extract(a, sh + 7, sh)
                    hi = bv.b_extract(a, sh + 15, sh + 8)
                    chunks.append(bv.b_concat(lo, hi))
                res = chunks[0]
                for ch in chunks[1:]:
                    res = bv.b_concat(ch, res)
            elif op == "rev32":
                chunks = []
                for sh in range(0, w, 32):
                    bs = [bv.b_extract(a, sh + 8 * i + 7, sh + 8 * i) for i in range(4)]
                    wsw = bs[0]
                    for b_item in bs[1:]:
                        wsw = bv.b_concat(wsw, b_item)
                    chunks.append(wsw)
                res = chunks[0]
                for ch in chunks[1:]:
                    res = bv.b_concat(ch, res)
            elif op == "rev":
                nbytes = w // 8
                bs = [bv.b_extract(a, 8 * i + 7, 8 * i) for i in range(nbytes)]
                res = bs[0]
                for b_item in bs[1:]:
                    res = bv.b_concat(res, b_item)
            elif op == "rbit":
                bits = [bv.b_extract(a, i, i) for i in range(w)]
                res = bits[0]
                for bt in bits[1:]:
                    res = bv.b_concat(res, bt)
            else:
                res = _c(w, w)
                for bit_i in range(w):
                    bit_set = bv.b_eq(bv.b_extract(a, bit_i, bit_i), bv.const(1, 1))
                    res = bv.b_ite(bit_set, _c(w - 1 - bit_i, w), res)
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("udiv", "sdiv"):
            a = self._r(st, insn.rn, w)
            b = self._r(st, insn.rm, w)
            if op == "udiv":
                raw_q = bv.b_udiv(a, b)
            else:
                na, nb = self._msb(a), self._msb(b)
                aa = bv.b_ite(na, bv.b_sub(_c(0, w), a), a)
                bb = bv.b_ite(nb, bv.b_sub(_c(0, w), b), b)
                uq = bv.b_udiv(aa, bb)
                raw_q = bv.b_ite(bv.b_xor(na, nb), bv.b_sub(_c(0, w), uq), uq)
            res = bv.b_ite(bv.b_eq(b, _c(0, w)), _c(0, w), raw_q)
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("lslv", "lsrv", "asrv", "rorv"):
            a = self._r(st, insn.rn, w)
            sh = bv.b_and(self._r(st, insn.rm, w), _c(w - 1, w))
            if op == "lslv":
                res = bv.b_shl(a, sh)
            elif op == "lsrv":
                res = bv.b_lshr(a, sh)
            elif op == "asrv":
                res = bv.b_ashr(a, sh)
            else:
                res = bv.b_or(bv.b_lshr(a, sh), bv.b_shl(a, bv.b_sub(_c(w, w), sh)))
            self._w(st, insn.rd, res, w)
            st.rip = nxt
            return None
        if op in ("csel", "csinc", "csinv", "csneg"):
            c = self._cond(insn.cond, st.flags)
            t = self._r(st, insn.rn, w)
            m = self._r(st, insn.rm, w)
            if op == "csinc":
                m = bv.b_add(m, _c(1, w))
            elif op == "csinv":
                m = bv.b_not(m)
            elif op == "csneg":
                m = bv.b_sub(_c(0, w), m)
            self._w(st, insn.rd, bv.b_ite(c, t, m), w)
            st.rip = nxt
            return None
        if op in ("ldr", "str"):
            base_node = self._r(st, insn.rn, 64, sp=True)
            if insn.mode == "reg":
                off = self._extend_bv(self._r(st, insn.rm, 64), insn.extend, insn.shift, 64)
                addr_node = bv.b_add(base_node, off)
            elif insn.mode == "post":
                addr_node = base_node
            else:
                addr_node = bv.b_add(base_node, _c(insn.imm, 64))
            if op == "ldr":
                if addr_node.op != "const" and self.model is None and self.symbolic_memory:
                    raw = self._read_sym_mem(st, addr_node, insn.mem_size)
                else:
                    raw = self._read_mem(st, self._addr(addr_node, st), insn.mem_size)
                if raw.w < w:
                    val = bv.b_sext(raw, w) if insn.signed else bv.b_zext(raw, w)
                else:
                    val = raw
                self._w(st, insn.rd, val, w)
            else:
                addr = self._addr(addr_node, st)
                val = self._r(st, insn.rd, w)
                if insn.mem_size * 8 < w:
                    val = bv.b_extract(val, insn.mem_size * 8 - 1, 0)
                self._write_mem(st, addr, insn.mem_size, val)
            if insn.mode in ("pre", "post"):
                self._w(st, insn.rn, bv.b_add(base_node, _c(insn.imm, 64)), 64, sp=True)
            st.rip = nxt
            return None
        if op in ("ldp", "stp"):
            base_node = self._r(st, insn.rn, 64, sp=True)
            addr_node = base_node if insn.mode == "post" else bv.b_add(base_node, _c(insn.imm, 64))
            addr = self._addr(addr_node, st)
            sz = insn.mem_size
            if op == "ldp":
                v1 = self._read_mem(st, addr, sz)
                v2 = self._read_mem(st, (addr + sz) & MASK64, sz)
                if insn.signed:
                    self._w(st, insn.rd, bv.b_sext(v1, 64), 64)
                    self._w(st, insn.rt2, bv.b_sext(v2, 64), 64)
                else:
                    self._w(st, insn.rd, v1, w)
                    self._w(st, insn.rt2, v2, w)
            else:
                self._write_mem(st, addr, sz, self._r(st, insn.rd, w))
                self._write_mem(st, (addr + sz) & MASK64, sz, self._r(st, insn.rt2, w))
            if insn.mode in ("pre", "post"):
                self._w(st, insn.rn, bv.b_add(base_node, _c(insn.imm, 64)), 64, sp=True)
            st.rip = nxt
            return None
        raise ValueError(f"unsupported arm64 op {op}")
