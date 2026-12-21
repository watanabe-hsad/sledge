"""Symbolic execution over real x86-64 machine code.

Values are 64-bit bit-vectors; every input byte delivered by ``read(0, ...)``
becomes an unconstrained 8-bit variable.  Branches fork and are pruned by
feasibility queries against one shared CDCL solver (path conditions are
assumptions, so learned clauses help every later path).

Supported memory addressing: concrete addresses only (a symbolic address aborts
that path with ``unsupported`` rather than being approximated).

Goals
-----
``hijack``       rip becomes a function of the input (optionally == ADDR)
``reach``        execution reaches ADDR
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from . import bv
from .cpu import Memory, CPU, MASK64, TLS_BASE
from .macho import MachO
from .memory import CoWMemory, ImageBytes
from .models import MemorySafetyBug, STACK_CANARY, ShadowHeap, dispatch_symbolic
from .solver import BuiltinCDCLBackend, SolverBackend, make_backend
from . import x86

W64 = 64


def _c(v: int, size: int = 8) -> bv.BV:
    return bv.const(v & ((1 << (size * 8)) - 1), size * 8)


def _b(v: bool) -> bv.BV:
    return bv.const(1 if v else 0, 1)


class Unsupported(Exception):
    pass


class State:
    __slots__ = ("rip", "regs", "xmm", "flags", "mem", "heap", "path",
                 "steps", "input_pos", "trace", "pc_hits")

    def __init__(self, rip, regs, flags, mem, path, steps=0, input_pos=0,
                 trace=None, xmm=None, heap: ShadowHeap | None = None,
                 pc_hits: dict[int, int] | None = None):
        self.rip = rip
        self.regs = regs
        self.xmm = xmm if xmm is not None else [bv.const(0, 128)] * 16
        self.flags = flags
        self.mem = mem if isinstance(mem, CoWMemory) else CoWMemory()
        self.heap = heap if heap is not None else ShadowHeap()
        self.path = path
        self.steps = steps
        self.input_pos = input_pos
        self.trace = trace
        self.pc_hits = pc_hits

    def clone(self):
        return State(
            self.rip, list(self.regs), dict(self.flags), self.mem.clone(),
            self.path, self.steps, self.input_pos,
            list(self.trace) if self.trace is not None else None,
            list(self.xmm), self.heap.clone(),
            dict(self.pc_hits) if self.pc_hits is not None else None,
        )


class SymbolicExecutor:
    def __new__(cls, image, *args, **kwargs):
        arch = getattr(image, "arch", "x86_64")
        if cls is SymbolicExecutor and arch == "arm64":
            from .arm64_exec import Arm64SymbolicExecutor
            return Arm64SymbolicExecutor(image, *args, **kwargs)
        if cls is SymbolicExecutor and arch == "riscv64":
            from .riscv64_exec import Riscv64SymbolicExecutor
            return Riscv64SymbolicExecutor(image, *args, **kwargs)
        return super().__new__(cls)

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
        # Initialize TLS stack canary slot (fs:0x28)
        self.image_bytes.put_bytes(TLS_BASE + 0x28, STACK_CANARY.to_bytes(8, "little"))
        self.image_mem = self.image_bytes
        self.extern_stubs: dict[int, str] = getattr(image, "extern_stubs", {})
        self.stats = {"states": 0, "forks": 0, "halts": 0, "crashes": 0,
                      "bugs": 0, "unsupported": 0, "feasibility_queries": 0, "paths": 0}
        self.icache: dict[int, x86.Insn] = {}

    def _fresh_input_byte(self, idx: int) -> bv.BV:
        name = f"in_{idx}"
        node = self.input_nodes.get(name)
        if node is None:
            node = bv.var(name, 8)
            self.input_nodes[name] = node
        return node

    # ------------------------------------------------------------------ memory
    def _read_mem(self, st: State, addr: int, size: int) -> bv.BV:
        st.heap.check_access(addr, size, is_write=False)
        out = None
        for i in range(size):
            byte = st.mem.get(addr + i)
            if byte is None:
                raw = self.image_bytes.get(addr + i, 0)
                byte = bv.const(raw, 8)
            out = byte if out is None else bv.b_concat(byte, out)
        return out

    def _write_mem(self, st: State, addr: int, size: int, value: bv.BV) -> None:
        st.heap.check_access(addr, size, is_write=True)
        for i in range(size):
            st.mem[addr + i] = bv.b_extract(value, 8 * i + 7, 8 * i)

    def _addr(self, node: bv.BV, st: State | None = None) -> int:
        if node.op == "const":
            return node.args[0]
        if self.model is not None:      # concolic: sound model-guided concretisation
            concrete = bv.evaluate(node, self.model) & MASK64
            if st is not None:
                eq_tok = self.backend.encode(bv.b_eq(node, _c(concrete)))
                self.branches.append((st.path, self.backend.negate(eq_tok)))
                self.branch_pcs.append(st.rip)
                st.path = st.path + (eq_tok,)
            return concrete
        raise Unsupported(f"symbolic address {bv.to_str(node)[:60]}")

    # ---------------------------------------------------------------- registers
    def read_reg(self, st: State, reg: x86.Reg) -> bv.BV:
        raw = st.regs[reg.idx]
        if reg.size == 8:
            return raw
        if reg.size == 4:
            return bv.b_extract(raw, 31, 0)
        if reg.size == 2:
            return bv.b_extract(raw, 15, 0)
        if reg.high8:
            return bv.b_extract(st.regs[reg.idx - 4], 15, 8)
        return bv.b_extract(raw, 7, 0)

    def write_reg(self, st: State, reg: x86.Reg, value: bv.BV) -> None:
        w = reg.size * 8
        if reg.size == 8:
            st.regs[reg.idx] = value
        elif reg.size == 4:
            st.regs[reg.idx] = bv.b_zext(value, 64)
        elif reg.size == 2:
            keep = bv.b_and(st.regs[reg.idx], bv.const(~0xFFFF & MASK64, 64))
            st.regs[reg.idx] = bv.b_or(keep, bv.b_zext(value, 64))
        elif reg.high8:
            idx = reg.idx - 4
            keep = bv.b_and(st.regs[idx], bv.const(~0xFF00 & MASK64, 64))
            st.regs[idx] = bv.b_or(keep, bv.b_shl(bv.b_zext(value, 64), bv.const(8, 64)))
        else:
            keep = bv.b_and(st.regs[reg.idx], bv.const(~0xFF & MASK64, 64))
            st.regs[reg.idx] = bv.b_or(keep, bv.b_zext(value, 64))

    def _ea_expr(self, st: State, mem: x86.Mem, insn) -> bv.BV:
        total = _c(mem.disp)
        if mem.seg in (0x64, 0x65):
            total = bv.b_add(total, _c(TLS_BASE))
        if mem.rip:
            total = bv.b_add(total, _c(insn.addr + insn.length))
        if mem.base is not None:
            total = bv.b_add(total, st.regs[mem.base])
        if mem.index is not None:
            total = bv.b_add(total, bv.b_mul(st.regs[mem.index], _c(mem.scale)))
        return total

    def ea(self, st: State, mem: x86.Mem, insn) -> int:
        return self._addr(self._ea_expr(st, mem, insn), st)

    def _read_sym_mem(self, st: State, addr_node: bv.BV, size: int) -> bv.BV:
        """Bounded ITE symbolic memory read: enumerate feasible addresses under
        ``st.path`` up to ``max_sym_addrs`` and multiplex their byte values."""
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
            extra.append(self.backend.negate(self.backend.encode(bv.b_eq(addr_node, _c(val)))))
        if not addrs or len(addrs) > self.max_sym_addrs:
            raise Unsupported(f"symbolic address range exceeds {self.max_sym_addrs}")
        res = self._read_mem(st, addrs[-1], size)
        for a in reversed(addrs[:-1]):
            res = bv.b_ite(bv.b_eq(addr_node, _c(a)), self._read_mem(st, a, size), res)
        return res

    def read_op(self, st: State, op, insn) -> bv.BV:
        if isinstance(op, x86.Reg):
            return self.read_reg(st, op)
        if isinstance(op, x86.XmmReg):
            return st.xmm[op.idx]
        if isinstance(op, x86.Imm):
            return _c(op.value, op.size)
        if isinstance(op, x86.Mem):
            expr = self._ea_expr(st, op, insn)
            if expr.op != "const" and self.model is None and self.symbolic_memory:
                return self._read_sym_mem(st, expr, op.size)
            return self._read_mem(st, self._addr(expr, st), op.size)
        raise TypeError(op)

    def write_op(self, st: State, op, insn, value: bv.BV) -> None:
        if isinstance(op, x86.Reg):
            self.write_reg(st, op, value)
        elif isinstance(op, x86.XmmReg):
            st.xmm[op.idx] = value
        elif isinstance(op, x86.Mem):
            self._write_mem(st, self.ea(st, op, insn), op.size, value)
        else:
            raise TypeError(op)

    # -------------------------------------------------------------------- flags
    @staticmethod
    def _msb(v: bv.BV) -> bv.BV:
        return bv.b_extract(v, v.w - 1, v.w - 1)

    @staticmethod
    def _parity(res: bv.BV) -> bv.BV:
        p = bv.const(0, 1)
        for i in range(8):
            p = bv.b_xor(p, bv.b_extract(res, i, i))
        return bv.b_not(p)

    def _set_szp(self, res: bv.BV) -> dict:
        return {"zf": bv.b_eq(res, bv.const(0, res.w)),
                "sf": self._msb(res),
                "pf": self._parity(res)}

    def alu(self, name: str, a: bv.BV, b: bv.BV, size: int, flags: dict):
        w = size * 8
        maskf = bv.const((1 << (w + 1)) - 1, w + 1)
        if name in ("add", "adc", "sub", "sbb", "cmp"):
            carry = flags.get("cf") if name in ("adc", "sbb") else None
            aa = bv.b_zext(a, w + 1)
            bb = bv.b_zext(b, w + 1)
            cin = bv.b_zext(carry, w + 1) if carry is not None else bv.const(0, w + 1)
            if name in ("add", "adc"):
                ext = bv.b_add(bv.b_add(aa, bb), cin)
                cf = bv.b_extract(ext, w, w)
                res = bv.b_extract(ext, w - 1, 0)
                of = bv.b_and(bv.b_not(bv.b_xor(self._msb(a), self._msb(b))),
                              bv.b_xor(self._msb(a), self._msb(res)))
            else:
                ext = bv.b_sub(bv.b_sub(aa, bb), cin)
                cf = bv.b_extract(ext, w, w)
                res = bv.b_extract(ext, w - 1, 0)
                of = bv.b_and(bv.b_xor(self._msb(a), self._msb(b)),
                              bv.b_xor(self._msb(a), self._msb(res)))
            af = bv.b_extract(bv.b_xor(bv.b_xor(a, b), res), 4, 4)
            out = self._set_szp(res)
            out.update({"cf": cf, "of": of, "af": af})
            return res, out
        if name in ("and", "or", "xor", "test"):
            if name in ("and", "test"):
                res = bv.b_and(a, b)
            elif name == "or":
                res = bv.b_or(a, b)
            else:
                res = bv.b_xor(a, b)
            out = self._set_szp(res)
            out.update({"cf": _b(False), "of": _b(False), "af": _b(False)})
            return res, out
        raise ValueError(name)

    def cond(self, cc: str, flags: dict) -> bv.BV:
        cf, zf, sf, of, pf = (flags["cf"], flags["zf"], flags["sf"],
                              flags["of"], flags["pf"])
        if cc == "o": return of
        if cc == "no": return bv.b_not(of)
        if cc == "b": return cf
        if cc == "ae": return bv.b_not(cf)
        if cc == "e": return zf
        if cc == "ne": return bv.b_not(zf)
        if cc == "be": return bv.b_or(cf, zf)
        if cc == "a": return bv.b_and(bv.b_not(cf), bv.b_not(zf))
        if cc == "s": return sf
        if cc == "ns": return bv.b_not(sf)
        if cc == "p": return pf
        if cc == "np": return bv.b_not(pf)
        if cc == "l": return bv.b_xor(sf, of)
        if cc == "ge": return bv.b_not(bv.b_xor(sf, of))
        if cc == "le": return bv.b_or(zf, bv.b_xor(sf, of))
        if cc == "g": return bv.b_and(bv.b_not(zf), bv.b_not(bv.b_xor(sf, of)))
        raise ValueError(cc)

    # -------------------------------------------------------------------- stack
    def push(self, st: State, value: bv.BV) -> None:
        sp = self._addr(st.regs[4], st) - 8
        self._write_mem(st, sp & MASK64, 8, value)
        st.regs[4] = _c(sp)

    def pop(self, st: State) -> bv.BV:
        sp = self._addr(st.regs[4], st)
        value = self._read_mem(st, sp, 8)
        st.regs[4] = _c(sp + 8)
        return value

    # ------------------------------------------------------------------- solver
    def feasible(self, path, tok) -> bool:
        self.stats["feasibility_queries"] += 1
        return self.backend.check(path + (tok,))

    def fork(self, st: State, cond: bv.BV, taken: int, fall: int):
        tok = self.backend.encode(cond)
        neg = self.backend.negate(tok)
        out = []
        for want, t in ((True, tok), (False, neg)):
            if not self.prune or self.feasible(st.path, t):
                child = st.clone()
                child.path = st.path + (t,)
                child.rip = taken if want else fall
                out.append(child)
        self.stats["forks"] += 1
        return out

    # ---------------------------------------------------------------- syscalls
    def syscall(self, st: State):
        number = st.regs[0]
        if number.op != "const":
            raise Unsupported("symbolic syscall number")
        num = number.args[0] & 0xFFFFFFFF
        if getattr(self.image, "abi", "macho") == "linux":
            read_nr, write_nr, exit_nr = 0, 1, 60
        else:
            read_nr, write_nr, exit_nr = 0x2000003, 0x2000004, 0x2000001
        if num == exit_nr:
            return "halt"
        if getattr(self.image, "abi", "macho") == "linux" and num == 59:
            return "execve"
        if num == read_nr:                        # read
            fd = self._addr(st.regs[7], st)
            buf = self._addr(st.regs[6], st)
            count = self._addr(st.regs[2], st)
            if fd != 0:
                raise Unsupported(f"read from fd {fd}")
            if count > 0x1000:
                raise Unsupported(f"oversized read ({count})")
            remaining = max(0, self.input_size - st.input_pos) if self.input_size else count
            got = min(count, remaining)
            if got <= 0:
                st.regs[0] = _c(0)          # EOF
                return None
            st.heap.check_access(buf, got, is_write=True)
            for i in range(got):
                st.mem[buf + i] = self._fresh_input_byte(st.input_pos + i)
            st.input_pos += got
            st.regs[0] = _c(got)
            return None
        if num == write_nr:                       # write
            fd = st.regs[7]
            buf = st.regs[6]
            count = st.regs[2]
            if buf.op == "const" and count.op == "const" and count.args[0] > 0:
                st.heap.check_access(buf.args[0], count.args[0], is_write=False)
                hook = getattr(self, "_stdout_hook", None)
                if hook is not None and fd.op == "const" and fd.args[0] in (1, 2):
                    n = min(count.args[0], 4096)
                    hook(st, [self._read_mem(st, buf.args[0] + i, 1) for i in range(n)])
            st.regs[0] = count if count.op == "const" else _c(0)
            return None
        raise Unsupported(f"syscall {num:#x}")

    # ---------------------------------------------------------------- explore
    def explore(self, goal: str = "hijack", extra_addr: int | None = None):
        t0 = time.perf_counter()
        init = self._initial_state()
        work = deque([init])
        seen_pcs: set[int] = set()
        while work:
            if self.strategy == "bfs":
                st = work.popleft()
            elif self.strategy == "cov":
                # Prefer states positioned at an uncovered PC (breadth-biased)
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

    def _materialize_input(self, size: int) -> None:
        for i in range(size):
            node = self._fresh_input_byte(i)
            self.backend.materialize(node)

    def _initial_state(self, path=()) -> State:
        flags = {k: _b(False) for k in ("cf", "pf", "af", "zf", "sf", "of")}
        regs = [_c(0)] * 16
        regs[4] = _c(0x7FF000000000)
        return State(self.image.entry, regs, flags, CoWMemory(), tuple(path),
                     trace=[] if self.trace else None,
                     pc_hits={} if self.loop_bound > 0 else None)

    def explore_concolic(self, goal: str = "hijack", extra_addr: int | None = None,
                         input_size: int = 64, max_paths: int = 2000):
        """Model-guided concretisation: symbolic addresses and operands are
        evaluated under the current model while recording the exact equality
        constraint on the path and queueing the negation for later exploration."""
        t0 = time.perf_counter()
        self.concolic = True
        self.input_size = input_size
        self._materialize_input(input_size)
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
            elif kind == "fork":
                raise RuntimeError("concolic mode must not fork")
            for prefix, other in reversed(self.branches):
                nxt = prefix + (other,)
                if nxt not in seen:
                    work.append(nxt)
        return {"found": False, "reason": "exhausted", "stats": self._stats(t0)}

    def concolic_invert_seed(self, seed: bytes, max_inversions: int = 16,
                             seen_pcs: set[int] | None = None) -> list[bytes]:
        """Trace ``seed`` symbolically and solve negated branch conditions.

        When ``seen_pcs`` is provided, prioritizes Driller-style uncovered
        frontier branches (whose alternate target PC has not yet been visited)
        before falling back to already-seen branches.
        """
        self.concolic = True
        self.input_size = max(self.input_size, len(seed))
        self._materialize_input(self.input_size)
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

    def _stats(self, t0):
        out = dict(self.stats)
        bstats = self.backend.stats()
        out["backend"] = bstats["backend"]
        out["solver"] = bstats["solver"]
        out["vars"] = bstats["vars"]
        out["clauses"] = bstats["clauses"]
        out["elapsed"] = round(time.perf_counter() - t0, 4)
        return out

    def finish(self, st: State, payload: dict, t0: float):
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
        cpu = CPU(self.image, data, record=True)
        res = cpu.run()
        if payload["kind"] == "execve":
            tv = 0
            verified = res.status == "execve"
        elif payload["kind"] == "bug":
            tv = payload.get("bug_addr", 0)
            verified = res.status == "bug"
        else:
            tv = target.args[0] if target.op == "const" else bv.evaluate(target, env)
            hit = tv in cpu.visited
            if payload["kind"] == "hijack":
                verified = hit or (res.status == "crash" and res.pc == tv)
            else:
                verified = hit
        out = {
            "found": True,
            "goal": payload["kind"],
            "input": data,
            "input_hex": data.hex(),
            "target": tv,
            "controlled_offsets": sorted(self._offsets(target)),
            "verified": bool(verified),
            "concrete": {"status": res.status, "pc": res.pc, "steps": res.steps,
                         "stdout": res.stdout.decode("latin-1"),
                         "cause": res.cause,
                         "visited_goal": (payload["kind"] in ("execve", "bug")
                                          or tv in cpu.visited)},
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

    # ------------------------------------------------------------- instruction
    def run_state(self, st: State, goal: str, extra_addr):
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
                except Unsupported as exc:
                    return ("unsupported", {"pc": pc, "why": str(exc)})
                except (TypeError, ValueError, KeyError) as exc:
                    return ("unsupported", {"pc": pc, "why": f"{type(exc).__name__}: {exc}"})
                if stop is not None:
                    return stop
                continue
            if not self.image.is_executable(pc):
                return ("crash", {"pc": pc})
            if st.trace is not None:
                st.trace.append(pc)
            try:
                insn = self.icache.get(pc)
                if insn is None:
                    insn = x86.decode(self.image_mem, pc)
                    self.icache[pc] = insn
            except x86.DecodeError as exc:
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
            except Unsupported as exc:
                return ("unsupported", {"pc": pc, "why": str(exc)})
            except (TypeError, ValueError, KeyError) as exc:
                return ("unsupported", {"pc": pc, "why": f"{type(exc).__name__}: {exc}"})
            if stop is not None:
                return stop

    def _exec(self, st: State, insn: x86.Insn, goal, extra_addr):
        op = insn.op
        nxt = insn.addr + insn.length
        if op == "nop":
            st.rip = nxt
            return None
        if op == "syscall":
            outcome = self.syscall(st)
            if outcome == "halt":
                return ("halt", None)
            if outcome == "execve":
                return self._execve_goal(st, goal)
            st.rip = nxt
            return None
        if op in ("mov", "vmov"):
            self.write_op(st, insn.dst, insn, self.read_op(st, insn.src, insn))
            st.rip = nxt
            return None
        if op == "vxor":
            a = self.read_op(st, insn.dst, insn)
            b = self.read_op(st, insn.src, insn)
            self.write_op(st, insn.dst, insn, bv.b_xor(a, b))
            st.rip = nxt
            return None
        if op == "xchg":
            a = self.read_op(st, insn.dst, insn)
            b = self.read_op(st, insn.src, insn)
            self.write_op(st, insn.dst, insn, b)
            self.write_op(st, insn.src, insn, a)
            st.rip = nxt
            return None
        if op == "bswap":
            a = self.read_op(st, insn.dst, insn)
            nbytes = insn.dst.size
            parts = [bv.b_extract(a, 8 * i + 7, 8 * i) for i in range(nbytes)]
            res = parts[0]
            for p in parts[1:]:
                res = bv.b_concat(res, p)
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "movbe":
            a = self.read_op(st, insn.src, insn)
            nbytes = insn.dst.size
            parts = [bv.b_extract(a, 8 * i + 7, 8 * i) for i in range(nbytes)]
            res = parts[0]
            for p in parts[1:]:
                res = bv.b_concat(res, p)
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "bt":
            a = self.read_op(st, insn.dst, insn)
            idx = self.read_op(st, insn.src, insn)
            w = insn.dst.size * 8
            idx_w = bv.b_zext(idx, w) if idx.w < w else bv.b_extract(idx, w - 1, 0)
            masked = bv.b_and(idx_w, bv.const(w - 1, w))
            bit = bv.b_extract(bv.b_lshr(a, masked), 0, 0)
            st.flags["cf"] = bit
            st.rip = nxt
            return None
        if op in ("movsb", "rep_movsb", "movs", "rep_movs"):
            elem = 1 if op.endswith("b") else insn.size
            count = self._addr(st.regs[1], st) if op.startswith("rep_") else 1
            total = count * elem
            if total > 0x4000:
                raise Unsupported(f"oversized rep movs ({total})")
            src = self._addr(st.regs[6], st)
            dst = self._addr(st.regs[7], st)
            if total:
                st.heap.check_access(src, total, is_write=False)
                st.heap.check_access(dst, total, is_write=True)
                for i in range(total):
                    st.mem[dst + i] = self._read_mem(st, src + i, 1)
                st.regs[6] = _c(src + total)
                st.regs[7] = _c(dst + total)
                if op.startswith("rep_"):
                    st.regs[1] = _c(0)
            st.rip = nxt
            return None
        if op in ("stosb", "rep_stosb", "stos", "rep_stos"):
            elem = 1 if op.endswith("b") else insn.size
            count = self._addr(st.regs[1], st) if op.startswith("rep_") else 1
            total = count * elem
            if total > 0x4000:
                raise Unsupported(f"oversized rep stos ({total})")
            dst = self._addr(st.regs[7], st)
            val = bv.b_extract(st.regs[0], elem * 8 - 1, 0)
            if count:
                st.heap.check_access(dst, total, is_write=True)
                for i in range(count):
                    self._write_mem(st, dst + i * elem, elem, val)
                st.regs[7] = _c(dst + total)
                if op.startswith("rep_"):
                    st.regs[1] = _c(0)
            st.rip = nxt
            return None
        if op == "lea":
            # lea is arithmetic, not a memory access: it may touch symbolic
            # registers even though the resulting address stays symbolic.
            value = _c(insn.src.disp)
            if insn.src.rip:
                value = bv.b_add(value, _c(insn.addr + insn.length))
            if insn.src.base is not None:
                value = bv.b_add(value, st.regs[insn.src.base])
            if insn.src.index is not None:
                value = bv.b_add(value, bv.b_mul(st.regs[insn.src.index],
                                                 _c(insn.src.scale)))
            if insn.dst.size < 8:
                value = bv.b_extract(value, insn.dst.size * 8 - 1, 0)
            self.write_op(st, insn.dst, insn, value)
            st.rip = nxt
            return None
        if op in ("add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test"):
            a = self.read_op(st, insn.dst, insn)
            b = self.read_op(st, insn.src, insn)
            res, flags = self.alu(op, a, b, insn.dst.size, st.flags)
            st.flags = flags
            if op not in ("cmp", "test"):
                self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op in ("inc", "dec"):
            size = insn.dst.size
            w = size * 8
            a = self.read_op(st, insn.dst, insn)
            one = _c(1, size)
            res, flags = self.alu("add" if op == "inc" else "sub", a, one, size, st.flags)
            flags["cf"] = st.flags["cf"]        # inc/dec preserve CF
            st.flags = flags
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "neg":
            size = insn.dst.size
            w = size * 8
            a = self.read_op(st, insn.dst, insn)
            res = bv.b_sub(bv.const(0, w), a)
            flags = self._set_szp(res)
            flags["cf"] = bv.b_ne(a, bv.const(0, w))
            flags["of"] = bv.b_eq(a, bv.const(1 << (w - 1), w))
            flags["af"] = bv.b_ne(bv.b_and(a, bv.const(0xF, w)), bv.const(0, w))
            st.flags = flags
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "not":
            size = insn.dst.size
            self.write_op(st, insn.dst, insn,
                          bv.b_not(self.read_op(st, insn.dst, insn)))
            st.rip = nxt
            return None
        if op == "imul":
            size = insn.dst.size if insn.dst is not None else insn.size
            w = size * 8
            if insn.src is None:
                a = self.read_reg(st, x86.Reg(0, size))
                b = self.read_op(st, insn.dst, insn)
                full = bv.b_mul(bv.b_sext(a, 2 * w), bv.b_sext(b, 2 * w))
                lo = bv.b_extract(full, w - 1, 0)
                hi = bv.b_extract(full, 2 * w - 1, w)
                if size == 1:
                    self.write_reg(st, x86.Reg(0, 2), full)
                else:
                    self.write_reg(st, x86.Reg(0, size), lo)
                    self.write_reg(st, x86.Reg(2, size), hi)
                overflow = bv.b_ne(bv.b_sext(lo, 2 * w), full)
                flags = self._set_szp(lo)
                flags.update({"cf": overflow, "of": overflow, "af": _b(False)})
                st.flags = flags
                st.rip = nxt
                return None
            a = self.read_op(st, insn.src, insn)
            if insn.src2 is not None:
                b = _c(insn.src2.value, size)
            else:
                a = self.read_op(st, insn.dst, insn)
                b = self.read_op(st, insn.src, insn)
            res = bv.b_mul(a, b)
            full = bv.b_mul(bv.b_sext(a, 2 * w), bv.b_sext(b, 2 * w))
            flags = self._set_szp(res)
            overflow = bv.b_ne(bv.b_sext(res, 2 * w), full)
            flags["cf"] = overflow
            flags["of"] = overflow
            flags["af"] = _b(False)
            st.flags = flags
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "mul":
            size = insn.dst.size
            w = size * 8
            a = self.read_reg(st, x86.Reg(0, size))
            b = self.read_op(st, insn.dst, insn)
            full = bv.b_mul(bv.b_zext(a, 2 * w), bv.b_zext(b, 2 * w))
            lo = bv.b_extract(full, w - 1, 0)
            hi = bv.b_extract(full, 2 * w - 1, w)
            if size == 1:
                self.write_reg(st, x86.Reg(0, 2), full)
            else:
                self.write_reg(st, x86.Reg(0, size), lo)
                self.write_reg(st, x86.Reg(2, size), hi)
            ovf = bv.b_ne(hi, bv.const(0, w))
            st.flags["cf"] = ovf
            st.flags["of"] = ovf
            st.rip = nxt
            return None
        if op in ("div", "idiv"):
            size = insn.dst.size
            w = size * 8
            if size == 1:
                dividend = self.read_reg(st, x86.Reg(0, 2))
            else:
                hi = self.read_reg(st, x86.Reg(2, size))
                lo = self.read_reg(st, x86.Reg(0, size))
                dividend = bv.b_concat(hi, lo)
            divisor_raw = self.read_op(st, insn.dst, insn)
            if op == "div":
                divisor = bv.b_zext(divisor_raw, 2 * w)
                q = bv.b_extract(bv.b_udiv(dividend, divisor), w - 1, 0)
                r = bv.b_extract(bv.b_urem(dividend, divisor), w - 1, 0)
            else:
                # Signed division (truncate toward zero) via abs + sign restoration
                div_s = bv.b_sext(divisor_raw, 2 * w)
                neg_a = self._msb(dividend)
                neg_b = self._msb(div_s)
                abs_a = bv.b_ite(neg_a, bv.b_sub(bv.const(0, 2 * w), dividend), dividend)
                abs_b = bv.b_ite(neg_b, bv.b_sub(bv.const(0, 2 * w), div_s), div_s)
                uq = bv.b_udiv(abs_a, abs_b)
                ur = bv.b_urem(abs_a, abs_b)
                neg_q = bv.b_xor(neg_a, neg_b)
                sq = bv.b_ite(neg_q, bv.b_sub(bv.const(0, 2 * w), uq), uq)
                sr = bv.b_ite(neg_a, bv.b_sub(bv.const(0, 2 * w), ur), ur)
                q = bv.b_extract(sq, w - 1, 0)
                r = bv.b_extract(sr, w - 1, 0)
            if size == 1:
                self.write_reg(st, x86.Reg(0, 2), bv.b_concat(r, q))
            else:
                self.write_reg(st, x86.Reg(0, size), q)
                self.write_reg(st, x86.Reg(2, size), r)
            st.rip = nxt
            return None
        if op in ("shl", "shr", "sar", "rol", "ror"):
            size = insn.dst.size
            w = size * 8
            a = self.read_op(st, insn.dst, insn)
            count = self.read_op(st, insn.src, insn) if insn.src is not None else _c(1, 1)
            mask_c = 0x3F if size == 8 else 0x1F
            if count.op != "const":
                if self.model is not None:
                    c_raw = self._addr(bv.b_zext(count, 64), st)
                else:
                    # Full symbolic barrel shift in bit-vector algebra
                    cw = bv.b_and(bv.b_zext(count, w) if count.w < w else bv.b_extract(count, w - 1, 0),
                                  bv.const(mask_c, w))
                    if op in ("rol", "ror"):
                        rm = bv.b_and(cw, bv.const(w - 1, w))
                        if op == "rol":
                            res = bv.b_or(bv.b_shl(a, rm), bv.b_lshr(a, bv.b_sub(bv.const(w, w), rm)))
                            cf = bv.b_extract(res, 0, 0)
                            of = bv.b_xor(self._msb(res), cf)
                        else:
                            res = bv.b_or(bv.b_lshr(a, rm), bv.b_shl(a, bv.b_sub(bv.const(w, w), rm)))
                            cf = self._msb(res)
                            of = bv.b_xor(cf, bv.b_extract(res, w - 2, w - 2))
                        is_z = bv.b_eq(cw, bv.const(0, w))
                        st.flags["cf"] = bv.b_ite(is_z, st.flags["cf"], cf)
                        st.flags["of"] = bv.b_ite(is_z, st.flags["of"], of)
                    else:
                        if op == "shl":
                            res = bv.b_shl(a, cw)
                        elif op == "shr":
                            res = bv.b_lshr(a, cw)
                        else:
                            res = bv.b_ashr(a, cw)
                        is_z = bv.b_eq(cw, bv.const(0, w))
                        new_f = self._set_szp(res)
                        new_f.update({"cf": _b(False), "of": _b(False), "af": _b(False)})
                        st.flags = {k: bv.b_ite(is_z, st.flags[k], new_f[k]) for k in new_f}
                    self.write_op(st, insn.dst, insn, res)
                    st.rip = nxt
                    return None
            else:
                c_raw = count.args[0]
            c = c_raw & mask_c
            if c == 0:
                st.rip = nxt
                return None
            if op == "rol":
                r = c & (w - 1)
                res = bv.b_or(bv.b_shl(a, _c(r, size)), bv.b_lshr(a, _c(w - r, size))) if r else a
                cf = bv.b_extract(res, 0, 0)
                st.flags["cf"] = cf
                st.flags["of"] = bv.b_xor(self._msb(res), cf)
                self.write_op(st, insn.dst, insn, res)
                st.rip = nxt
                return None
            if op == "ror":
                r = c & (w - 1)
                res = bv.b_or(bv.b_lshr(a, _c(r, size)), bv.b_shl(a, _c(w - r, size))) if r else a
                cf = self._msb(res)
                st.flags["cf"] = cf
                st.flags["of"] = bv.b_xor(cf, bv.b_extract(res, w - 2, w - 2))
                self.write_op(st, insn.dst, insn, res)
                st.rip = nxt
                return None
            if op == "shl":
                res = bv.b_shl(a, _c(c, size))
                cf = bv.b_extract(a, w - c, w - c) if c <= w else _b(False)
                of = bv.b_xor(self._msb(res), cf)
            elif op == "shr":
                res = bv.b_lshr(a, _c(c, size))
                cf = bv.b_extract(a, c - 1, c - 1) if c <= w else _b(False)
                of = self._msb(a)
            else:
                res = bv.b_ashr(a, _c(c, size))
                bi = min(c - 1, w - 1)
                cf = bv.b_extract(a, bi, bi)
                of = _b(False)
            flags = self._set_szp(res)
            flags.update({"cf": cf, "of": of, "af": _b(False)})
            st.flags = flags
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "push":
            self.push(st, self.read_op(st, insn.src, insn))
            st.rip = nxt
            return None
        if op == "pop":
            self.write_op(st, insn.dst, insn, self.pop(st))
            st.rip = nxt
            return None
        if op == "call":
            target = (_c(insn.target) if insn.target is not None
                      else self.read_op(st, insn.src, insn))
            self.push(st, _c(nxt))
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op == "jmp":
            target = (_c(insn.target) if insn.target is not None
                      else self.read_op(st, insn.src, insn))
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op == "jcc":
            cond = self.cond(insn.cond, st.flags)
            if cond.op == "const":
                st.rip = nxt if not cond.args[0] else insn.target
                return None
            if self.model is not None:          # concolic: follow the model
                taken = bool(bv.evaluate(cond, self.model))
                tok = self.backend.encode(cond)
                neg = self.backend.negate(tok)
                self.branches.append((st.path, neg if taken else tok))
                self.branch_pcs.append(insn.addr)
                if hasattr(self, "branch_alt_pcs"):
                    self.branch_alt_pcs[len(self.branches) - 1] = nxt if taken else insn.target
                st.path = st.path + (tok if taken else neg,)
                st.rip = insn.target if taken else nxt
                return None
            return ("fork", self.fork(st, cond, insn.target, nxt))
        if op == "ret":
            target = self.pop(st)
            if insn.imm:
                st.regs[4] = bv.b_add(st.regs[4], _c(insn.imm))
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op == "leave":
            st.regs[4] = st.regs[5]
            st.regs[5] = self.pop(st)
            st.rip = nxt
            return None
        if op == "cdqe":
            st.regs[0] = bv.b_sext(bv.b_extract(st.regs[0], 31, 0), 64)
            st.rip = nxt
            return None
        if op == "cwde":
            st.regs[0] = bv.b_zext(bv.b_sext(bv.b_extract(st.regs[0], 15, 0), 32), 64)
            st.rip = nxt
            return None
        if op in ("cqo", "cdq"):
            src = st.regs[0]
            sign = self._msb(src) if op == "cqo" else bv.b_extract(src, 31, 31)
            if op == "cqo":
                st.regs[2] = bv.b_sext(sign, 64)
            else:
                st.regs[2] = bv.b_zext(bv.b_sext(sign, 32), 64)
            st.rip = nxt
            return None
        if op in ("movzx", "movsx", "movsxd"):
            raw = self.read_op(st, insn.src, insn)
            if op == "movzx":
                value = bv.b_zext(raw, insn.dst.size * 8)
            else:
                value = bv.b_sext(bv.b_extract(raw, insn.src.size * 8 - 1, 0),
                                  insn.dst.size * 8)
            self.write_op(st, insn.dst, insn, value)
            st.rip = nxt
            return None
        if op == "cmovcc":
            cond = self.cond(insn.cond, st.flags)
            src = self.read_op(st, insn.src, insn)
            dst = self.read_op(st, insn.dst, insn)
            self.write_op(st, insn.dst, insn, bv.b_ite(cond, src, dst))
            st.rip = nxt
            return None
        if op == "setcc":
            cond = self.cond(insn.cond, st.flags)
            self.write_op(st, insn.dst, insn, bv.b_zext(cond, 8))
            st.rip = nxt
            return None
        if op in ("bsf", "bsr"):
            size = insn.dst.size
            w = size * 8
            src = self.read_op(st, insn.src, insn)
            dst_old = self.read_op(st, insn.dst, insn)
            st.flags["zf"] = bv.b_eq(src, bv.const(0, w))
            res = dst_old
            indices = range(w - 1, -1, -1) if op == "bsf" else range(w)
            for bit_i in indices:
                bit_set = bv.b_eq(bv.b_extract(src, bit_i, bit_i), bv.const(1, 1))
                res = bv.b_ite(bit_set, bv.const(bit_i, w), res)
            self.write_op(st, insn.dst, insn, res)
            st.rip = nxt
            return None
        if op == "cmpxchg":
            size = insn.dst.size
            acc = self.read_reg(st, x86.Reg(0, size))
            dst = self.read_op(st, insn.dst, insn)
            src = self.read_op(st, insn.src, insn)
            _, flags = self.alu("cmp", acc, dst, size, st.flags)
            st.flags = flags
            eq = flags["zf"]
            self.write_op(st, insn.dst, insn, bv.b_ite(eq, src, dst))
            self.write_reg(st, x86.Reg(0, size), bv.b_ite(eq, acc, dst))
            st.rip = nxt
            return None
        if op == "int3":
            return ("crash", {"pc": insn.addr})
        raise Unsupported(f"instruction {op}")

    def _execve_goal(self, st: State, goal: str):
        if goal == "execve":
            return ("goal", {"kind": "execve", "target": _c(st.rip), "lit": None,
                             "input_pos": st.input_pos})
        return ("halt", None)

    def _hijack(self, st: State, target: bv.BV, goal, extra_addr, input_pos):
        if goal != "hijack":
            return ("crash", {"pc": 0})
        if extra_addr is not None:
            tok = self.backend.encode(bv.b_eq(target, _c(extra_addr)))
        else:
            self.backend.materialize(target)
            tok = None
        constraints = st.path if tok is None else st.path + (tok,)
        if not self.backend.check(constraints):
            return ("dead", None)
        if self.concolic:
            self.model = defaultdict(int, self.backend.model())
        return ("goal", {"kind": "hijack", "target": target, "lit": tok,
                         "input_pos": input_pos})
