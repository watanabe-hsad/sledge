"""Concrete and symbolic/concolic execution engines for RISC-V 64 (RV64IM).

Shares the exact same public interface as :class:`sledge.cpu.CPU` and
:class:`sledge.sym.SymbolicExecutor` so HybridEngine, CoverageFuzzer,
Minimizer, Equivalence Verifier, Dynamic Taint, HTML Report, and MCP tools
all work transparently across x86-64, ARM64, and RISC-V 64 binaries.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from . import bv, riscv64
from .cpu import MASK64, Memory, Result
from .memory import CoWMemory, ImageBytes
from .models import MemorySafetyBug, ShadowHeap, dispatch_concrete, dispatch_symbolic
from .solver import BuiltinCDCLBackend, SolverBackend, make_backend


def _c(v: int, w: int = 64) -> bv.BV:
    return bv.const(v & ((1 << w) - 1), w)


def _sx_int(val: int, bits: int) -> int:
    val &= (1 << bits) - 1
    sign = 1 << (bits - 1)
    return val - (1 << bits) if val & sign else val


def _sext32(val: int) -> int:
    return _sx_int(val & 0xFFFFFFFF, 32) & MASK64


def _sdiv_trunc(sa: int, sb: int) -> tuple[int, int]:
    """Exact integer signed division truncated toward zero (no float64)."""
    q = abs(sa) // abs(sb)
    if (sa < 0) ^ (sb < 0):
        q = -q
    return q, sa - q * sb


# ================================================================ Riscv64CPU
class Riscv64CPU:
    """Bit-exact concrete RV64IM interpreter with edge-coverage & CMP feedback."""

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
        self.regs = [0] * 32            # x0(zero)..x31, sp = regs[2]
        self.regs[2] = stack_top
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
        self.icache: dict[int, riscv64.Rv64Insn] = icache if icache is not None else {}
        self.abi = getattr(image, "abi", "linux")
        self.execve_args = None
        self.bug: MemorySafetyBug | None = None

    def _w(self, rd: int, val: int) -> None:
        if rd != 0:
            self.regs[rd] = val & MASK64

    def _syscall(self) -> str | None:
        num = self.regs[17] & 0xFFFFFFFF     # a7
        a0, a1, a2 = self.regs[10], self.regs[11], self.regs[12]
        if num == 93:                        # exit
            self.exit_code = a0 & 0xFFFFFFFF
            return "exit"
        if num == 221:                       # execve
            self.execve_args = (a0, a1, a2)
            return "execve"
        if num == 63:                        # read
            if a0 != 0:
                self.regs[10] = (-9) & MASK64
                return None
            data = self.stdin[self.in_pos:self.in_pos + a2]
            if not data:
                self.regs[10] = 0
                return None
            self.heap.check_access(a1, len(data), is_write=True)
            self.mem.write(a1, data)
            self.in_pos += len(data)
            self.regs[10] = len(data)
            return None
        if num == 64:                        # write
            if a0 in (1, 2):
                self.heap.check_access(a1, a2, is_write=False)
                self.stdout += self.mem.read(a1, a2)
                self.regs[10] = a2
            else:
                self.regs[10] = (-9) & MASK64
            return None
        self.regs[10] = (-38) & MASK64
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
            if not self.image.is_executable(pc) or (pc & 1) != 0:
                return Result("crash", pc, self.steps, bytes(self.stdout),
                              cause="pc outside executable text")
            if self.record:
                self.visited.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = riscv64.decode(self.mem, pc)
                    self.icache[pc] = insn
            except riscv64.DecodeError as exc:
                return Result("crash", pc, self.steps, bytes(self.stdout), cause=str(exc))
            self.rip = (pc + insn.length) & MASK64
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

    def _exec(self, insn: riscv64.Rv64Insn) -> str | None:
        op = insn.op
        r = self.regs
        if op == "nop":
            return None
        if op == "ecall":
            return self._syscall()
        if op == "ebreak":
            return "crash"
        if op == "lui":
            self._w(insn.rd, insn.imm)
            return None
        if op == "auipc":
            self._w(insn.rd, insn.addr + insn.imm)
            return None
        if op == "jal":
            self._w(insn.rd, self.rip)
            self.rip = insn.target
            return None
        if op == "jalr":
            target = (r[insn.rs1] + insn.imm) & ~1 & MASK64
            self._w(insn.rd, self.rip)
            self.rip = target
            return None
        if op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
            a, b = r[insn.rs1], r[insn.rs2]
            if self.track_cov and len(self.cmp_log) < 256:
                self.cmp_log.append((insn.addr, a, b))
            if op == "beq": taken = (a == b)
            elif op == "bne": taken = (a != b)
            elif op == "blt": taken = (_sx_int(a, 64) < _sx_int(b, 64))
            elif op == "bge": taken = (_sx_int(a, 64) >= _sx_int(b, 64))
            elif op == "bltu": taken = (a < b)
            else: taken = (a >= b)
            if taken:
                self.rip = insn.target
            return None
        if op in ("lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"):
            addr = (r[insn.rs1] + insn.imm) & MASK64
            self.heap.check_access(addr, insn.mem_size, is_write=False)
            raw = self.mem.read_int(addr, insn.mem_size)
            val = _sx_int(raw, insn.mem_size * 8) & MASK64 if insn.signed else raw
            self._w(insn.rd, val)
            return None
        if op in ("sb", "sh", "sw", "sd"):
            addr = (r[insn.rs1] + insn.imm) & MASK64
            self.heap.check_access(addr, insn.mem_size, is_write=True)
            self.mem.write_int(addr, insn.mem_size, r[insn.rs2])
            return None
        if op == "addi": self._w(insn.rd, r[insn.rs1] + insn.imm); return None
        if op == "slti": self._w(insn.rd, 1 if _sx_int(r[insn.rs1], 64) < insn.imm else 0); return None
        if op == "sltiu": self._w(insn.rd, 1 if r[insn.rs1] < (insn.imm & MASK64) else 0); return None
        if op == "xori": self._w(insn.rd, r[insn.rs1] ^ (insn.imm & MASK64)); return None
        if op == "ori": self._w(insn.rd, r[insn.rs1] | (insn.imm & MASK64)); return None
        if op == "andi": self._w(insn.rd, r[insn.rs1] & (insn.imm & MASK64)); return None
        if op == "slli": self._w(insn.rd, r[insn.rs1] << (insn.imm & 0x3F)); return None
        if op == "srli": self._w(insn.rd, r[insn.rs1] >> (insn.imm & 0x3F)); return None
        if op == "srai": self._w(insn.rd, _sx_int(r[insn.rs1], 64) >> (insn.imm & 0x3F)); return None
        if op == "addiw": self._w(insn.rd, _sext32(r[insn.rs1] + insn.imm)); return None
        if op == "slliw": self._w(insn.rd, _sext32((r[insn.rs1] & 0xFFFFFFFF) << (insn.imm & 0x1F))); return None
        if op == "srliw": self._w(insn.rd, _sext32((r[insn.rs1] & 0xFFFFFFFF) >> (insn.imm & 0x1F))); return None
        if op == "sraiw": self._w(insn.rd, _sext32(_sx_int(r[insn.rs1], 32) >> (insn.imm & 0x1F))); return None
        a, b = r[insn.rs1], r[insn.rs2]
        if op == "add": self._w(insn.rd, a + b); return None
        if op == "sub": self._w(insn.rd, a - b); return None
        if op == "sll": self._w(insn.rd, a << (b & 0x3F)); return None
        if op == "slt": self._w(insn.rd, 1 if _sx_int(a, 64) < _sx_int(b, 64) else 0); return None
        if op == "sltu": self._w(insn.rd, 1 if a < b else 0); return None
        if op == "xor": self._w(insn.rd, a ^ b); return None
        if op == "srl": self._w(insn.rd, a >> (b & 0x3F)); return None
        if op == "sra": self._w(insn.rd, _sx_int(a, 64) >> (b & 0x3F)); return None
        if op == "or": self._w(insn.rd, a | b); return None
        if op == "and": self._w(insn.rd, a & b); return None
        if op == "addw": self._w(insn.rd, _sext32(a + b)); return None
        if op == "subw": self._w(insn.rd, _sext32(a - b)); return None
        if op == "sllw": self._w(insn.rd, _sext32((a & 0xFFFFFFFF) << (b & 0x1F))); return None
        if op == "srlw": self._w(insn.rd, _sext32((a & 0xFFFFFFFF) >> (b & 0x1F))); return None
        if op == "sraw": self._w(insn.rd, _sext32(_sx_int(a, 32) >> (b & 0x1F))); return None
        if op == "mul": self._w(insn.rd, a * b); return None
        if op == "mulh": self._w(insn.rd, (_sx_int(a, 64) * _sx_int(b, 64)) >> 64); return None
        if op == "mulhu": self._w(insn.rd, (a * b) >> 64); return None
        if op == "mulw": self._w(insn.rd, _sext32((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF))); return None
        if op == "divu": self._w(insn.rd, MASK64 if b == 0 else a // b); return None
        if op == "remu": self._w(insn.rd, a if b == 0 else a % b); return None
        if op == "div":
            if b == 0:
                self._w(insn.rd, MASK64)
            else:
                sa, sb = _sx_int(a, 64), _sx_int(b, 64)
                if sa == -(1 << 63) and sb == -1:
                    self._w(insn.rd, sa)
                else:
                    self._w(insn.rd, _sdiv_trunc(sa, sb)[0])
            return None
        if op == "rem":
            if b == 0:
                self._w(insn.rd, a)
            else:
                sa, sb = _sx_int(a, 64), _sx_int(b, 64)
                if sa == -(1 << 63) and sb == -1:
                    self._w(insn.rd, 0)
                else:
                    self._w(insn.rd, _sdiv_trunc(sa, sb)[1])
            return None
        if op == "divuw":
            a32, b32 = a & 0xFFFFFFFF, b & 0xFFFFFFFF
            self._w(insn.rd, MASK64 if b32 == 0 else _sext32(a32 // b32))
            return None
        if op == "remuw":
            a32, b32 = a & 0xFFFFFFFF, b & 0xFFFFFFFF
            self._w(insn.rd, _sext32(a32 if b32 == 0 else a32 % b32))
            return None
        if op == "divw":
            sa, sb = _sx_int(a, 32), _sx_int(b, 32)
            if sb == 0:
                self._w(insn.rd, MASK64)
            elif sa == -(1 << 31) and sb == -1:
                self._w(insn.rd, _sext32(sa))
            else:
                self._w(insn.rd, _sext32(_sdiv_trunc(sa, sb)[0]))
            return None
        if op == "remw":
            sa, sb = _sx_int(a, 32), _sx_int(b, 32)
            if sb == 0:
                self._w(insn.rd, _sext32(sa))
            elif sa == -(1 << 31) and sb == -1:
                self._w(insn.rd, 0)
            else:
                self._w(insn.rd, _sext32(_sdiv_trunc(sa, sb)[1]))
            return None
        raise ValueError(f"unsupported riscv64 op {op}")


# ================================================== Riscv64SymbolicExecutor
class _RvState:
    __slots__ = ("rip", "regs", "mem", "heap", "path", "steps", "input_pos", "trace", "pc_hits")

    def __init__(self, rip, regs, mem: CoWMemory, heap: ShadowHeap,
                 path, steps=0, input_pos=0, trace=None,
                 pc_hits: dict[int, int] | None = None):
        self.rip = rip
        self.regs = regs
        self.mem = mem
        self.heap = heap
        self.path = path
        self.steps = steps
        self.input_pos = input_pos
        self.trace = trace
        self.pc_hits = pc_hits

    def clone(self) -> "_RvState":
        return _RvState(
            self.rip, list(self.regs), self.mem.clone(), self.heap.clone(),
            self.path, self.steps, self.input_pos,
            list(self.trace) if self.trace is not None else None,
            dict(self.pc_hits) if self.pc_hits is not None else None,
        )


class Riscv64SymbolicExecutor:
    """Symbolic and concolic execution engine for RV64IMC binaries."""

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
        self.icache: dict[int, riscv64.Rv64Insn] = {}

    def _fresh_input_byte(self, idx: int) -> bv.BV:
        name = f"in_{idx}"
        node = self.input_nodes.get(name)
        if node is None:
            node = bv.var(name, 8)
            self.input_nodes[name] = node
        return node

    def _w(self, st: _RvState, rd: int, val: bv.BV) -> None:
        if rd != 0:
            st.regs[rd] = val

    def _addr(self, node: bv.BV, st: _RvState | None = None) -> int:
        if node.op == "const":
            return node.args[0]
        if self.model is not None:
            concrete = bv.evaluate(node, self.model) & MASK64
            if st is not None:
                eq_tok = self.backend.encode(bv.b_eq(node, _c(concrete)))
                self.branches.append((st.path, self.backend.negate(eq_tok)))
                self.branch_pcs.append(st.rip)
                st.path = st.path + (eq_tok,)
            return concrete
        raise ValueError(f"symbolic address {bv.to_str(node)[:60]}")

    def _read_sym_mem(self, st: _RvState, addr_node: bv.BV, size: int) -> bv.BV:
        addrs: list[int] = []
        extra: list = []
        self.backend.materialize(addr_node)
        while len(addrs) <= self.max_sym_addrs:
            self.stats["feasibility_queries"] += 1
            if not self.backend.check(st.path + tuple(extra)):
                break
            val = bv.evaluate(addr_node, self.backend.model()) & MASK64
            if val in addrs:
                break
            addrs.append(val)
            extra.append(self.backend.negate(self.backend.encode(bv.b_eq(addr_node, _c(val)))))
        if not addrs or len(addrs) > self.max_sym_addrs:
            raise ValueError(f"symbolic address range exceeds {self.max_sym_addrs}")
        res = self._read_mem(st, addrs[-1], size)
        for a in reversed(addrs[:-1]):
            res = bv.b_ite(bv.b_eq(addr_node, _c(a)), self._read_mem(st, a, size), res)
        return res

    def _read_mem(self, st: _RvState, addr: int, size: int) -> bv.BV:
        st.heap.check_access(addr, size, is_write=False)
        out = None
        for i in range(size):
            b = st.mem.get(addr + i)
            if b is None:
                b = bv.const(self.image_bytes.get(addr + i, 0), 8)
            out = b if out is None else bv.b_concat(b, out)
        return out

    def _write_mem(self, st: _RvState, addr: int, size: int, val: bv.BV) -> None:
        st.heap.check_access(addr, size, is_write=True)
        for i in range(size):
            st.mem[addr + i] = bv.b_extract(val, 8 * i + 7, 8 * i)

    def _initial_state(self, path=()) -> _RvState:
        regs = [_c(0)] * 32
        regs[2] = _c(0x7FF000000000)
        return _RvState(self.image.entry, regs, CoWMemory(), ShadowHeap(),
                        tuple(path), trace=[] if self.trace else None)

    def feasible(self, path, tok) -> bool:
        self.stats["feasibility_queries"] += 1
        return self.backend.check(path + (tok,))

    def _branch(self, st: _RvState, cond: bv.BV, taken: int, fall: int):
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

    def _syscall(self, st: _RvState):
        nr_node = st.regs[17]
        if nr_node.op != "const":
            raise ValueError("symbolic syscall number")
        num = nr_node.args[0] & 0xFFFFFFFF
        if num == 93:
            return "halt"
        if num == 221:
            return "execve"
        if num == 63:
            fd = self._addr(st.regs[10], st)
            buf = self._addr(st.regs[11], st)
            count = self._addr(st.regs[12], st)
            if fd != 0:
                raise ValueError(f"read from fd {fd}")
            remaining = max(0, self.input_size - st.input_pos) if self.input_size else count
            got = min(count, remaining)
            if got <= 0:
                st.regs[10] = _c(0)
                return None
            st.heap.check_access(buf, got, is_write=True)
            for i in range(got):
                st.mem[buf + i] = self._fresh_input_byte(st.input_pos + i)
            st.input_pos += got
            st.regs[10] = _c(got)
            return None
        if num == 64:
            fd, buf, count = st.regs[10], st.regs[11], st.regs[12]
            if buf.op == "const" and count.op == "const" and count.args[0] > 0:
                st.heap.check_access(buf.args[0], count.args[0], is_write=False)
                hook = getattr(self, "_stdout_hook", None)
                if hook is not None and fd.op == "const" and fd.args[0] in (1, 2):
                    n = min(count.args[0], 4096)
                    hook(st, [self._read_mem(st, buf.args[0] + i, 1) for i in range(n)])
            st.regs[10] = count if count.op == "const" else _c(0)
            return None
        raise ValueError(f"unsupported riscv64 syscall {num:#x}")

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

    def finish(self, st: _RvState, payload: dict, t0: float):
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
        cpu = Riscv64CPU(self.image, data, record=True)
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

    def _hijack(self, st: _RvState, target: bv.BV, goal: str, extra_addr, input_pos: int):
        if goal != "hijack":
            return ("crash", {"pc": 0})
        if extra_addr is not None:
            tok = self.backend.encode(bv.b_eq(target, _c(extra_addr)))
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

    def run_state(self, st: _RvState, goal: str, extra_addr):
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
                return ("goal", {"kind": "reach", "target": _c(pc), "lit": None,
                                 "input_pos": st.input_pos})
            if pc in self.extern_stubs:
                if st.trace is not None:
                    st.trace.append(pc)
                st.steps += 1
                try:
                    stop = dispatch_symbolic(self, st, self.extern_stubs[pc], goal, extra_addr)
                except MemorySafetyBug as bug:
                    if goal == "bug":
                        return ("goal", {"kind": "bug", "target": _c(pc), "lit": None,
                                         "input_pos": st.input_pos,
                                         "bug_kind": bug.kind, "bug_addr": bug.addr,
                                         "bug_detail": bug.detail})
                    return ("bug", {"pc": pc, "kind": bug.kind, "detail": bug.detail})
                except (TypeError, ValueError, KeyError) as exc:
                    return ("unsupported", {"pc": pc, "why": str(exc)})
                if stop is not None:
                    return stop
                continue
            if not self.image.is_executable(pc) or (pc & 1) != 0:
                return ("crash", {"pc": pc})
            if st.trace is not None:
                st.trace.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = riscv64.decode(self.image_mem, pc)
                    self.icache[pc] = insn
            except riscv64.DecodeError as exc:
                return ("crash", {"pc": pc, "why": str(exc)})
            st.steps += 1
            try:
                stop = self._exec(st, insn, goal, extra_addr)
            except MemorySafetyBug as bug:
                if goal == "bug":
                    return ("goal", {"kind": "bug", "target": _c(pc), "lit": None,
                                     "input_pos": st.input_pos,
                                     "bug_kind": bug.kind, "bug_addr": bug.addr,
                                     "bug_detail": bug.detail})
                return ("bug", {"pc": pc, "kind": bug.kind, "detail": bug.detail})
            except (TypeError, ValueError, KeyError) as exc:
                return ("unsupported", {"pc": pc, "why": str(exc)})
            if stop is not None:
                return stop

    def _exec(self, st: _RvState, insn: riscv64.Rv64Insn, goal: str, extra_addr):
        op = insn.op
        r = st.regs
        nxt = (insn.addr + insn.length) & MASK64

        if op == "nop":
            st.rip = nxt
            return None
        if op == "ecall":
            out = self._syscall(st)
            if out == "halt":
                return ("halt", None)
            if out == "execve":
                if goal == "execve":
                    return ("goal", {"kind": "execve", "target": _c(insn.addr),
                                     "lit": None, "input_pos": st.input_pos})
                return ("halt", None)
            st.rip = nxt
            return None
        if op == "ebreak":
            return ("crash", {"pc": insn.addr})
        if op == "lui":
            self._w(st, insn.rd, _c(insn.imm))
            st.rip = nxt
            return None
        if op == "auipc":
            self._w(st, insn.rd, _c(insn.addr + insn.imm))
            st.rip = nxt
            return None
        if op == "jal":
            self._w(st, insn.rd, _c(nxt))
            st.rip = insn.target
            return None
        if op == "jalr":
            target = bv.b_and(bv.b_add(r[insn.rs1], _c(insn.imm)), _c(~1))
            self._w(st, insn.rd, _c(nxt))
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
            a, b = r[insn.rs1], r[insn.rs2]
            if op == "beq": cond = bv.b_eq(a, b)
            elif op == "bne": cond = bv.b_ne(a, b)
            elif op == "blt": cond = bv.b_slt(a, b)
            elif op == "bge": cond = bv.b_not(bv.b_slt(a, b))
            elif op == "bltu": cond = bv.b_ult(a, b)
            else: cond = bv.b_not(bv.b_ult(a, b))
            return self._branch(st, cond, insn.target, nxt)
        if op in ("lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"):
            addr_node = bv.b_add(r[insn.rs1], _c(insn.imm))
            if addr_node.op != "const" and self.model is None and self.symbolic_memory:
                raw = self._read_sym_mem(st, addr_node, insn.mem_size)
            else:
                raw = self._read_mem(st, self._addr(addr_node, st), insn.mem_size)
            val = raw if raw.w == 64 else (bv.b_sext(raw, 64) if insn.signed else bv.b_zext(raw, 64))
            self._w(st, insn.rd, val)
            st.rip = nxt
            return None
        if op in ("sb", "sh", "sw", "sd"):
            addr = self._addr(bv.b_add(r[insn.rs1], _c(insn.imm)), st)
            val = r[insn.rs2]
            if insn.mem_size < 8:
                val = bv.b_extract(val, insn.mem_size * 8 - 1, 0)
            self._write_mem(st, addr, insn.mem_size, val)
            st.rip = nxt
            return None
        a = r[insn.rs1]
        if op == "addi": self._w(st, insn.rd, bv.b_add(a, _c(insn.imm))); st.rip = nxt; return None
        if op == "slti": self._w(st, insn.rd, bv.b_zext(bv.b_slt(a, _c(insn.imm)), 64)); st.rip = nxt; return None
        if op == "sltiu": self._w(st, insn.rd, bv.b_zext(bv.b_ult(a, _c(insn.imm)), 64)); st.rip = nxt; return None
        if op == "xori": self._w(st, insn.rd, bv.b_xor(a, _c(insn.imm))); st.rip = nxt; return None
        if op == "ori": self._w(st, insn.rd, bv.b_or(a, _c(insn.imm))); st.rip = nxt; return None
        if op == "andi": self._w(st, insn.rd, bv.b_and(a, _c(insn.imm))); st.rip = nxt; return None
        if op == "slli": self._w(st, insn.rd, bv.b_shl(a, _c(insn.imm & 0x3F))); st.rip = nxt; return None
        if op == "srli": self._w(st, insn.rd, bv.b_lshr(a, _c(insn.imm & 0x3F))); st.rip = nxt; return None
        if op == "srai": self._w(st, insn.rd, bv.b_ashr(a, _c(insn.imm & 0x3F))); st.rip = nxt; return None
        if op == "addiw":
            res = bv.b_add(bv.b_extract(a, 31, 0), _c(insn.imm, 32))
            self._w(st, insn.rd, bv.b_sext(res, 64)); st.rip = nxt; return None
        if op in ("slliw", "srliw", "sraiw"):
            a32 = bv.b_extract(a, 31, 0)
            sh = _c(insn.imm & 0x1F, 32)
            fn = {"slliw": bv.b_shl, "srliw": bv.b_lshr, "sraiw": bv.b_ashr}[op]
            self._w(st, insn.rd, bv.b_sext(fn(a32, sh), 64)); st.rip = nxt; return None
        b = r[insn.rs2]
        if op == "add": self._w(st, insn.rd, bv.b_add(a, b)); st.rip = nxt; return None
        if op == "sub": self._w(st, insn.rd, bv.b_sub(a, b)); st.rip = nxt; return None
        if op == "sll": self._w(st, insn.rd, bv.b_shl(a, bv.b_and(b, _c(0x3F)))); st.rip = nxt; return None
        if op == "slt": self._w(st, insn.rd, bv.b_zext(bv.b_slt(a, b), 64)); st.rip = nxt; return None
        if op == "sltu": self._w(st, insn.rd, bv.b_zext(bv.b_ult(a, b), 64)); st.rip = nxt; return None
        if op == "xor": self._w(st, insn.rd, bv.b_xor(a, b)); st.rip = nxt; return None
        if op == "srl": self._w(st, insn.rd, bv.b_lshr(a, bv.b_and(b, _c(0x3F)))); st.rip = nxt; return None
        if op == "sra": self._w(st, insn.rd, bv.b_ashr(a, bv.b_and(b, _c(0x3F)))); st.rip = nxt; return None
        if op == "or": self._w(st, insn.rd, bv.b_or(a, b)); st.rip = nxt; return None
        if op == "and": self._w(st, insn.rd, bv.b_and(a, b)); st.rip = nxt; return None
        if op == "mul": self._w(st, insn.rd, bv.b_mul(a, b)); st.rip = nxt; return None
        if op == "mulh":
            res = bv.b_extract(bv.b_mul(bv.b_sext(a, 128), bv.b_sext(b, 128)), 127, 64)
            self._w(st, insn.rd, res); st.rip = nxt; return None
        if op == "mulhu":
            res = bv.b_extract(bv.b_mul(bv.b_zext(a, 128), bv.b_zext(b, 128)), 127, 64)
            self._w(st, insn.rd, res); st.rip = nxt; return None
        if op in ("div", "rem"):
            na, nb = bv.b_extract(a, 63, 63), bv.b_extract(b, 63, 63)
            aa = bv.b_ite(na, bv.b_sub(_c(0), a), a)
            bb = bv.b_ite(nb, bv.b_sub(_c(0), b), b)
            is_z = bv.b_eq(b, _c(0))
            if op == "div":
                uq = bv.b_udiv(aa, bb)
                sq = bv.b_ite(bv.b_xor(na, nb), bv.b_sub(_c(0), uq), uq)
                res = bv.b_ite(is_z, _c(MASK64), sq)
            else:
                ur = bv.b_urem(aa, bb)
                sr = bv.b_ite(na, bv.b_sub(_c(0), ur), ur)
                res = bv.b_ite(is_z, a, sr)
            self._w(st, insn.rd, res); st.rip = nxt; return None
        if op == "divu": self._w(st, insn.rd, bv.b_udiv(a, b)); st.rip = nxt; return None
        if op == "remu": self._w(st, insn.rd, bv.b_urem(a, b)); st.rip = nxt; return None
        if op in ("addw", "subw", "mulw", "divw", "remw", "divuw", "remuw", "sllw", "srlw", "sraw"):
            a32, b32 = bv.b_extract(a, 31, 0), bv.b_extract(b, 31, 0)
            if op == "addw": r32 = bv.b_add(a32, b32)
            elif op == "subw": r32 = bv.b_sub(a32, b32)
            elif op == "mulw": r32 = bv.b_mul(a32, b32)
            elif op in ("divw", "remw"):
                na, nb = bv.b_extract(a32, 31, 31), bv.b_extract(b32, 31, 31)
                aa = bv.b_ite(na, bv.b_sub(_c(0, 32), a32), a32)
                bb = bv.b_ite(nb, bv.b_sub(_c(0, 32), b32), b32)
                is_z = bv.b_eq(b32, _c(0, 32))
                if op == "divw":
                    uq = bv.b_udiv(aa, bb)
                    sq = bv.b_ite(bv.b_xor(na, nb), bv.b_sub(_c(0, 32), uq), uq)
                    r32 = bv.b_ite(is_z, _c(0xFFFFFFFF, 32), sq)
                else:
                    ur = bv.b_urem(aa, bb)
                    sr = bv.b_ite(na, bv.b_sub(_c(0, 32), ur), ur)
                    r32 = bv.b_ite(is_z, a32, sr)
            elif op == "divuw": r32 = bv.b_udiv(a32, b32)
            elif op == "remuw": r32 = bv.b_urem(a32, b32)
            elif op == "sllw": r32 = bv.b_shl(a32, bv.b_and(b32, _c(0x1F, 32)))
            elif op == "srlw": r32 = bv.b_lshr(a32, bv.b_and(b32, _c(0x1F, 32)))
            else: r32 = bv.b_ashr(a32, bv.b_and(b32, _c(0x1F, 32)))
            self._w(st, insn.rd, bv.b_sext(r32, 64))
            st.rip = nxt
            return None
        raise ValueError(f"unsupported riscv64 symbolic op {op}")
