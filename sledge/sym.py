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
from collections import defaultdict

from . import bv
from .bitblast import BitBlaster
from .cpu import Memory, CPU, MASK64
from .macho import MachO
from .sat import Solver
from . import x86

W64 = 64


def _c(v: int, size: int = 8) -> bv.BV:
    return bv.const(v & ((1 << (size * 8)) - 1), size * 8)


def _b(v: bool) -> bv.BV:
    return bv.const(1 if v else 0, 1)


class Unsupported(Exception):
    pass


class State:
    __slots__ = ("rip", "regs", "flags", "mem", "path", "steps", "input_pos", "trace")

    def __init__(self, rip, regs, flags, mem, path, steps=0, input_pos=0, trace=None):
        self.rip = rip
        self.regs = regs
        self.flags = flags
        self.mem = mem
        self.path = path
        self.steps = steps
        self.input_pos = input_pos
        self.trace = trace

    def clone(self):
        return State(self.rip, list(self.regs), dict(self.flags), dict(self.mem),
                     self.path, self.steps, self.input_pos,
                     list(self.trace) if self.trace is not None else None)


class SymbolicExecutor:
    def __init__(self, image, max_states: int = 200_000,
                 max_steps: int = 200_000, time_limit: float | None = None,
                 trace: bool = False, prune: bool = True, concolic: bool = False,
                 input_size: int = 64):
        self.image = image
        self.max_states = max_states
        self.max_steps = max_steps
        self.time_limit = time_limit
        self.trace = trace
        self.prune = prune
        self.concolic = concolic
        self.model = None
        self.branches: list[tuple[tuple, int]] = []
        self.input_size = input_size
        self.solver = Solver()
        self.blaster = BitBlaster(self.solver)
        self.input_nodes: dict[str, bv.BV] = {}
        self.image_bytes: dict[int, int] = {}
        self.image_mem = Memory()
        for seg in image.segments:
            if seg.filesize:
                chunk = image.data[seg.fileoff:seg.fileoff + seg.filesize]
                self.image_mem.write(seg.vmaddr, chunk)
                for off, byte in enumerate(chunk):
                    self.image_bytes[seg.vmaddr + off] = byte
        self.stats = {"states": 0, "forks": 0, "halts": 0, "crashes": 0,
                      "unsupported": 0, "feasibility_queries": 0, "paths": 0}
        self.icache: dict[int, x86.Insn] = {}

    # ------------------------------------------------------------------ memory
    def _read_mem(self, st: State, addr: int, size: int) -> bv.BV:
        out = None
        for i in range(size):
            byte = st.mem.get(addr + i)
            if byte is None:
                raw = self.image_bytes.get(addr + i, 0)
                byte = bv.const(raw, 8)
            out = byte if out is None else bv.b_concat(byte, out)
        return out

    def _write_mem(self, st: State, addr: int, size: int, value: bv.BV) -> None:
        for i in range(size):
            st.mem[addr + i] = bv.b_extract(value, 8 * i + 7, 8 * i)

    def _addr(self, node: bv.BV) -> int:
        if node.op == "const":
            return node.args[0]
        if self.model is not None:      # concolic: concretise with the model
            return bv.evaluate(node, self.model) & MASK64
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

    def ea(self, st: State, mem: x86.Mem, insn) -> int:
        total = _c(mem.disp)
        if mem.rip:
            total = bv.b_add(total, _c(insn.addr + insn.length))
        if mem.base is not None:
            total = bv.b_add(total, st.regs[mem.base])
        if mem.index is not None:
            total = bv.b_add(total, bv.b_mul(st.regs[mem.index], _c(mem.scale)))
        return self._addr(total)

    def read_op(self, st: State, op, insn) -> bv.BV:
        if isinstance(op, x86.Reg):
            return self.read_reg(st, op)
        if isinstance(op, x86.Imm):
            return _c(op.value, op.size)
        if isinstance(op, x86.Mem):
            return self._read_mem(st, self.ea(st, op, insn), op.size)
        raise TypeError(op)

    def write_op(self, st: State, op, insn, value: bv.BV) -> None:
        if isinstance(op, x86.Reg):
            self.write_reg(st, op, value)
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
        sp = self._addr(st.regs[4]) - 8
        self._write_mem(st, sp & MASK64, 8, value)
        st.regs[4] = _c(sp)

    def pop(self, st: State) -> bv.BV:
        sp = self._addr(st.regs[4])
        value = self._read_mem(st, sp, 8)
        st.regs[4] = _c(sp + 8)
        return value

    # ------------------------------------------------------------------- solver
    def feasible(self, path, lit) -> bool:
        self.stats["feasibility_queries"] += 1
        return self.solver.solve(path + (lit,))

    def fork(self, st: State, cond: bv.BV, taken: int, fall: int):
        lit = self.blaster.lit_of(cond)
        out = []
        for want, l in ((True, lit), (False, -lit)):
            if not self.prune or self.feasible(st.path, l):
                child = st.clone()
                child.path = st.path + (l,)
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
            fd = self._addr(st.regs[7])
            buf = self._addr(st.regs[6])
            count = self._addr(st.regs[2])
            if fd != 0:
                raise Unsupported(f"read from fd {fd}")
            if count > 0x1000:
                raise Unsupported(f"oversized read ({count})")
            remaining = max(0, self.input_size - st.input_pos) if self.input_size else count
            got = min(count, remaining)
            if got <= 0:
                st.regs[0] = _c(0)          # EOF
                return None
            for i in range(got):
                name = f"in_{st.input_pos + i}"
                node = self.input_nodes.get(name)
                if node is None:
                    node = bv.var(name, 8)
                    self.input_nodes[name] = node
                st.mem[buf + i] = node
            st.input_pos += got
            st.regs[0] = _c(got)
            return None
        if num == write_nr:                       # write
            count = st.regs[2]
            st.regs[0] = count if count.op == "const" else _c(0)
            return None
        raise Unsupported(f"syscall {num:#x}")

    # ---------------------------------------------------------------- explore
    def explore(self, goal: str = "hijack", extra_addr: int | None = None):
        t0 = time.perf_counter()
        flags = {k: _b(False) for k in ("cf", "pf", "af", "zf", "sf", "of")}
        init = State(self.image.entry, [_c(0)] * 16, flags, {},
                     path=(), trace=[] if self.trace else None,
                     input_pos=0)
        init.regs[4] = _c(0x7FF000000000)
        work = [init]
        while work:
            st = work.pop()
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
            elif kind == "unsupported":
                self.stats["unsupported"] += 1
        return {"found": False, "reason": "exhausted", "stats": self._stats(t0)}

    def _materialize_input(self, size: int) -> None:
        for i in range(size):
            name = f"in_{i}"
            node = self.input_nodes.get(name)
            if node is None:
                node = bv.var(name, 8)
                self.input_nodes[name] = node
            self.blaster.bits_of(node)

    def _initial_state(self, path=()) -> State:
        flags = {k: _b(False) for k in ("cf", "pf", "af", "zf", "sf", "of")}
        regs = [_c(0)] * 16
        regs[4] = _c(0x7FF000000000)
        return State(self.image.entry, regs, flags, {}, tuple(path),
                     trace=[] if self.trace else None)

    def explore_concolic(self, goal: str = "hijack", extra_addr: int | None = None,
                         input_size: int = 64, max_paths: int = 2000):
        """Model-guided concretisation: addresses (and any other operand that
        must be concrete) are evaluated under a model; every explored path is
        replayed from a fresh state, so a model change re-resolves addresses."""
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
            if not self.solver.solve(cons):
                continue
            paths += 1
            self.stats["paths"] = paths
            self.model = defaultdict(int, self.blaster.env())
            self.branches = []
            st = self._initial_state(cons)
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

    def _stats(self, t0):
        out = dict(self.stats)
        out["solver"] = dict(self.solver.stats)
        out["vars"] = self.solver.nvars
        out["clauses"] = len(self.solver.clauses)
        out["elapsed"] = round(time.perf_counter() - t0, 4)
        return out

    def finish(self, st: State, payload: dict, t0: float):
        target: bv.BV = payload["target"]
        lit = payload.get("lit")
        constraints = st.path if lit is None else st.path + (lit,)
        if not self.solver.solve(constraints):
            return None
        if self.concolic and self.model is not None:
            env = self.model
        else:
            env = self.blaster.env()
        nbytes = max(st.input_pos, payload.get("input_pos", 0))
        if self.concolic:
            nbytes = max(nbytes, self.input_size)
        data = bytes(env.get(f"in_{i}", 0) & 0xFF for i in range(nbytes))
        cpu = CPU(self.image, data, record=True)
        res = cpu.run()
        if payload["kind"] == "execve":
            tv = 0
            verified = res.status == "execve"
        else:
            tv = target.args[0] if target.op == "const" else bv.evaluate(target, env)
            hit = tv in cpu.visited
            if payload["kind"] == "hijack":
                verified = hit or (res.status == "crash" and res.pc == tv)
            else:
                verified = hit
        return {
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
                         "visited_goal": (payload["kind"] == "execve"
                                          or tv in cpu.visited)},
            "steps": st.steps,
            "stats": self._stats(t0),
        }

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
            if not self.image.is_executable(pc):
                return ("crash", {"pc": pc})
            if goal == "reach" and pc == extra_addr:
                return ("goal", {"kind": "reach", "target": _c(pc), "lit": None,
                                 "input_pos": st.input_pos})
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
                return self._execve_goal(st)
            st.rip = nxt
            return None
        if op == "mov":
            self.write_op(st, insn.dst, insn, self.read_op(st, insn.src, insn))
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
                raise Unsupported("one-operand imul")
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
        if op in ("shl", "shr", "sar"):
            size = insn.dst.size
            w = size * 8
            a = self.read_op(st, insn.dst, insn)
            count = self.read_op(st, insn.src, insn) if insn.src is not None else _c(1, 1)
            if count.op != "const":
                raise Unsupported("symbolic shift count")
            c = count.args[0] & (0x3F if size == 8 else 0x1F)
            if c == 0:
                st.rip = nxt
                return None
            if op == "shl":
                res = bv.b_shl(a, _c(c, size))
                cf = bv.b_extract(a, w - c, w - c)
                of = bv.b_xor(self._msb(res), cf)
            elif op == "shr":
                res = bv.b_lshr(a, _c(c, size))
                cf = bv.b_extract(a, c - 1, c - 1)
                of = self._msb(a)
            else:
                res = bv.b_ashr(a, _c(c, size))
                cf = bv.b_extract(a, c - 1, c - 1)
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
                lit = self.blaster.lit_of(cond)
                self.branches.append((st.path, -lit if taken else lit))
                st.path = st.path + (lit if taken else -lit,)
                st.rip = insn.target if taken else nxt
                return None
            return ("fork", self.fork(st, cond, insn.target, nxt))
        if op == "ret":
            target = self.pop(st)
            if target.op == "const":
                st.rip = target.args[0]
                return None
            return self._hijack(st, target, goal, extra_addr, st.input_pos)
        if op == "leave":
            st.regs[4] = st.regs[5]
            st.regs[5] = self.pop(st)
            st.rip = nxt
            return None
        if op in ("cdqe", "cwde"):
            low = bv.b_extract(st.regs[0], 31, 0) if op == "cdqe" else bv.b_extract(st.regs[0], 15, 0)
            st.regs[0] = bv.b_sext(low, 64)
            st.rip = nxt
            return None
        if op in ("cqo", "cdq"):
            src = st.regs[0]
            sign = self._msb(src)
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
        if op == "int3":
            return ("crash", {"pc": insn.addr})
        raise Unsupported(f"instruction {op}")

    def _hijack(self, st: State, target: bv.BV, goal, extra_addr, input_pos):
        if goal != "hijack":
            return ("crash", {"pc": 0})
        if extra_addr is not None:
            lit = self.blaster.lit_of(bv.b_eq(target, _c(extra_addr)))
        else:
            # materialise the target's variables so the model covers them
            self.blaster.bits_of(target)
            lit = None
        constraints = st.path if lit is None else st.path + (lit,)
        if not self.solver.solve(constraints):
            return ("dead", None)
        if self.concolic:
            self.model = defaultdict(int, self.blaster.env())
        return ("goal", {"kind": "hijack", "target": target, "lit": lit,
                         "input_pos": input_pos})
