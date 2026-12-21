"""Coverage-guided fuzzer and Driller-style hybrid fuzzing + concolic engine.

Architecture
------------
1. :class:`CoverageFuzzer` runs fast concrete executions on :class:`sledge.cpu.CPU`
   with edge-coverage tracking (``(prev_pc >> 1) ^ pc``) and CMP-operand feedback
   to populate a mutation dictionary automatically.
2. :class:`HybridEngine` orchestrates fuzzing and targeted concolic solving:
   - Fuzz rapidly to saturate shallow control-flow edges.
   - When coverage stalls, pick frontier corpus seeds and invoke
     :meth:`sledge.sym.SymbolicExecutor.concolic_invert_seed` to invert blocking
     branch conditions (magic constants, hashes, multi-byte guards).
   - Feed solver-produced inputs back into the corpus to unlock deeper paths.
   - Every reported finding is verified via concrete replay on :class:`CPU`.
"""

from __future__ import annotations

import random
import struct
import time

from .cpu import CPU
from .sym import SymbolicExecutor

INTERESTING_8 = (0, 1, 16, 32, 64, 100, 127, 128, 255)
INTERESTING_16 = (0, 1, 128, 255, 256, 512, 1000, 1024, 4096, 32767, 32768, 65535)
INTERESTING_32 = (0, 1, 255, 256, 65535, 65536, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)


def _check_goal(cpu: CPU, res, goal: str, extra_addr: int | None) -> bool:
    if goal == "bug":
        return res.status == "bug"
    if goal == "execve":
        return res.status == "execve"
    if goal == "reach":
        return extra_addr is not None and extra_addr in cpu.visited
    if goal == "hijack":
        if extra_addr is None:
            cause = res.cause or ""
            return res.status == "crash" and (
                "pc outside" in cause or "unaligned pc" in cause
            )
        return extra_addr in cpu.visited or (res.status == "crash" and res.pc == extra_addr)
    return False


class CoverageFuzzer:
    """Edge-coverage + CMP-dictionary guided concrete fuzzer."""

    def __init__(self, image, input_size: int = 64, seed: int = 0,
                 max_steps: int = 50_000):
        self.image = image
        self.input_size = input_size
        self.rng = random.Random(seed)
        self.max_steps = max_steps
        self.seen_edges: set[int] = set()
        self.seen_pcs: set[int] = set()
        self.corpus: list[bytes] = []
        self.dictionary: list[bytes] = []
        self._dict_set: set[bytes] = set()
        # Cache base image memory & decoded instruction cache across fuzz runs
        _proto = CPU(image)
        self._base_mem = _proto.mem
        self._icache = _proto.icache
        self.execs = 0
        self.crashes = 0
        self.bugs = 0

    def _record_cmp_tokens(self, cmp_log: list[tuple[int, int, int]]) -> None:
        if len(self.dictionary) >= 128:
            return
        for _pc, a, b in cmp_log:
            for val in (a, b):
                if val in (0, 1):
                    continue
                if val <= 0xFF:
                    tok = bytes([val])
                elif val <= 0xFFFF:
                    tok = struct.pack("<H", val)
                elif val <= 0xFFFFFFFF:
                    tok = struct.pack("<I", val)
                else:
                    tok = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
                if tok not in self._dict_set:
                    self._dict_set.add(tok)
                    self.dictionary.append(tok)

    def mutate(self, base: bytes) -> bytes:
        buf = bytearray(base)
        n = len(buf)
        if n == 0:
            return base
        # Direct CMP-feedback token injection without immediate clobbering
        if self.dictionary and self.rng.random() < 0.25:
            tok = self.rng.choice(self.dictionary)
            if len(tok) <= n:
                at = self.rng.randrange(n - len(tok) + 1)
                buf[at:at + len(tok)] = tok
                return bytes(buf)
        rounds = 1 if self.rng.random() < 0.5 else self.rng.randint(2, 4)
        for _ in range(rounds):
            op = self.rng.randrange(6)
            pos = self.rng.randrange(n)
            if op == 0:                         # single bit flip
                buf[pos] ^= 1 << self.rng.randrange(8)
            elif op == 1:                       # random byte
                buf[pos] = self.rng.randrange(256)
            elif op == 2:                       # small arithmetic delta
                delta = self.rng.randint(-35, 35)
                buf[pos] = (buf[pos] + delta) & 0xFF
            elif op == 3:                       # interesting integer
                if n - pos >= 4 and self.rng.random() < 0.5:
                    val = self.rng.choice(INTERESTING_32)
                    buf[pos:pos + 4] = struct.pack("<I", val)
                elif n - pos >= 2 and self.rng.random() < 0.5:
                    val = self.rng.choice(INTERESTING_16)
                    buf[pos:pos + 2] = struct.pack("<H", val)
                else:
                    buf[pos] = self.rng.choice(INTERESTING_8)
            elif op == 4 and self.dictionary:   # CMP-feedback token injection
                tok = self.rng.choice(self.dictionary)
                if len(tok) <= n:
                    at = self.rng.randrange(n - len(tok) + 1)
                    buf[at:at + len(tok)] = tok
            elif op == 5 and len(self.corpus) >= 2:  # splice with another seed
                other = self.rng.choice(self.corpus)
                cut = self.rng.randrange(n)
                buf[cut:] = other[cut:n]
        return bytes(buf)

    def evaluate(self, data: bytes, goal: str, extra_addr: int | None):
        self.execs += 1
        cpu = CPU(self.image, data, max_steps=self.max_steps,
                  record=True, track_cov=True,
                  base_mem=self._base_mem, icache=self._icache)
        res = cpu.run()
        if res.status == "crash":
            self.crashes += 1
        elif res.status == "bug":
            self.bugs += 1
        self.seen_pcs.update(cpu.visited)
        new_edges = cpu.edges - self.seen_edges
        if new_edges:
            self.seen_edges |= new_edges
            self.corpus.append(data)
        self._record_cmp_tokens(cpu.cmp_log)
        hit = _check_goal(cpu, res, goal, extra_addr)
        return hit, bool(new_edges), cpu, res

    def run(self, goal: str = "reach", extra_addr: int | None = None,
            trials: int = 5000, initial_seeds: list[bytes] | None = None,
            time_limit: float | None = None) -> dict:
        t0 = time.perf_counter()
        seeds = list(initial_seeds) if initial_seeds else [
            bytes(self.input_size),
            b"A" * self.input_size,
        ]
        for s in seeds:
            padded = s[:self.input_size].ljust(self.input_size, b"\x00")
            hit, _, cpu, res = self.evaluate(padded, goal, extra_addr)
            if hit:
                return self._format_hit(padded, goal, extra_addr, cpu, res, t0)
            if padded not in self.corpus:
                self.corpus.append(padded)

        for _ in range(trials):
            if time_limit and time.perf_counter() - t0 > time_limit:
                break
            parent = self.rng.choice(self.corpus)
            cand = self.mutate(parent)
            hit, _, cpu, res = self.evaluate(cand, goal, extra_addr)
            if hit:
                return self._format_hit(cand, goal, extra_addr, cpu, res, t0)

        return {
            "found": False,
            "reason": "budget exhausted",
            "stats": self._stats(t0),
        }

    def _stats(self, t0: float) -> dict:
        dt = max(time.perf_counter() - t0, 1e-6)
        return {
            "execs": self.execs,
            "edges": len(self.seen_edges),
            "corpus": len(self.corpus),
            "dict_tokens": len(self.dictionary),
            "crashes": self.crashes,
            "bugs": self.bugs,
            "elapsed": round(dt, 4),
            "execs_per_sec": round(self.execs / dt, 1),
        }

    def _format_hit(self, data: bytes, goal: str, extra_addr: int | None,
                    cpu: CPU, res, t0: float) -> dict:
        tv = extra_addr if extra_addr is not None else res.pc
        if goal == "bug" and cpu.bug is not None:
            tv = cpu.bug.addr
        out = {
            "found": True,
            "goal": goal,
            "input": data,
            "input_hex": data.hex(),
            "target": tv,
            "controlled_offsets": [],
            "verified": True,
            "concrete": {
                "status": res.status,
                "pc": res.pc,
                "steps": res.steps,
                "stdout": res.stdout.decode("latin-1"),
                "cause": res.cause,
                "visited_goal": True,
            },
            "stats": self._stats(t0),
        }
        if cpu.bug is not None:
            out["bug"] = {
                "kind": cpu.bug.kind,
                "addr": cpu.bug.addr,
                "detail": cpu.bug.detail,
            }
        return out


class HybridEngine:
    """Driller-style hybrid engine: coverage fuzzing + targeted concolic solving."""

    def __init__(self, image, input_size: int = 64, seed: int = 0,
                 backend: str = "cdcl", max_steps: int = 100_000,
                 time_limit: float | None = None):
        self.image = image
        self.input_size = input_size
        self.seed = seed
        self.backend = backend
        self.max_steps = max_steps
        self.time_limit = time_limit

    def explore(self, goal: str = "reach", extra_addr: int | None = None,
                fuzz_budget: int = 400, max_rounds: int = 12,
                max_inversions: int = 24) -> dict:
        t0 = time.perf_counter()
        fuzzer = CoverageFuzzer(self.image, input_size=self.input_size,
                                seed=self.seed, max_steps=self.max_steps)
        drilled: set[bytes] = set()
        concolic_runs = 0
        concolic_seeds = 0

        # Seed initial corpus
        for base in (bytes(self.input_size), b"A" * self.input_size):
            hit, _, cpu, res = fuzzer.evaluate(base, goal, extra_addr)
            if hit:
                return self._wrap(fuzzer._format_hit(base, goal, extra_addr, cpu, res, t0),
                                  concolic_runs, concolic_seeds)
            if base not in fuzzer.corpus:
                fuzzer.corpus.append(base)

        for _round in range(max_rounds):
            if self.time_limit and time.perf_counter() - t0 > self.time_limit:
                break

            # 1) Fast coverage-guided fuzz burst
            stall = 0
            for _ in range(fuzz_budget):
                if self.time_limit and time.perf_counter() - t0 > self.time_limit:
                    break
                parent = fuzzer.rng.choice(fuzzer.corpus)
                cand = fuzzer.mutate(parent)
                hit, gained, cpu, res = fuzzer.evaluate(cand, goal, extra_addr)
                if hit:
                    return self._wrap(fuzzer._format_hit(cand, goal, extra_addr, cpu, res, t0),
                                      concolic_runs, concolic_seeds)
                stall = 0 if gained else stall + 1
                if stall >= max(64, fuzz_budget // 2):
                    break

            # 2) Coverage stalled -> drill frontier seeds with targeted concolic inversion
            candidates = [s for s in reversed(fuzzer.corpus) if s not in drilled]
            if not candidates:
                break
            progressed = False
            for seed_data in candidates[:3]:
                if self.time_limit and time.perf_counter() - t0 > self.time_limit:
                    break
                drilled.add(seed_data)
                concolic_runs += 1
                ex = SymbolicExecutor(
                    self.image, input_size=self.input_size,
                    max_steps=self.max_steps, backend=self.backend,
                )
                solved = ex.concolic_invert_seed(
                    seed_data, max_inversions=max_inversions, seen_pcs=fuzzer.seen_pcs
                )
                concolic_seeds += len(solved)
                for new_in in solved:
                    hit, gained, cpu, res = fuzzer.evaluate(new_in, goal, extra_addr)
                    if hit:
                        return self._wrap(
                            fuzzer._format_hit(new_in, goal, extra_addr, cpu, res, t0),
                            concolic_runs, concolic_seeds,
                        )
                    if gained:
                        progressed = True
                if progressed:
                    break

            # 3) If goal is hijack/bug/execve and still not hit, run focused concolic pass
            if not progressed and goal in ("hijack", "bug", "execve"):
                ex = SymbolicExecutor(
                    self.image, input_size=self.input_size,
                    max_steps=self.max_steps, backend=self.backend,
                    time_limit=(max(0.5, self.time_limit - (time.perf_counter() - t0))
                                if self.time_limit else 5.0),
                )
                concolic_runs += 1
                c_res = ex.explore_concolic(goal, extra_addr, input_size=self.input_size,
                                            max_paths=64)
                if c_res.get("found") and c_res.get("verified"):
                    c_res["stats"]["fuzz_execs"] = fuzzer.execs
                    c_res["stats"]["edges"] = len(fuzzer.seen_edges)
                    c_res["stats"]["concolic_runs"] = concolic_runs
                    c_res["stats"]["concolic_seeds"] = concolic_seeds
                    return c_res

        stats = fuzzer._stats(t0)
        stats["concolic_runs"] = concolic_runs
        stats["concolic_seeds"] = concolic_seeds
        return {"found": False, "reason": "exhausted", "stats": stats}

    @staticmethod
    def _wrap(res: dict, concolic_runs: int, concolic_seeds: int) -> dict:
        res["stats"]["concolic_runs"] = concolic_runs
        res["stats"]["concolic_seeds"] = concolic_seeds
        return res
