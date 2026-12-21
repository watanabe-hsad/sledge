"""Pluggable bit-vector constraint solver backends.

Provides a unified :class:`SolverBackend` interface over:
- ``BuiltinCDCLBackend``: zero-dependency Tseitin bit-blaster + internal CDCL SAT solver.
- ``Z3Backend``: optional industrial SMT backend (used when ``z3-solver`` is installed
  and requested via ``backend="z3"`` or ``backend="auto"``).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterable

from . import bv
from .bitblast import BitBlaster
from .sat import Solver as CDCLSolver


class SolverBackend(ABC):
    """Abstract interface for incremental bit-vector satisfiability checking."""

    name: str = "abstract"

    @abstractmethod
    def encode(self, cond: bv.BV):
        """Encode a 1-bit BV condition into a backend-native assertion token."""

    @abstractmethod
    def negate(self, token):
        """Return the logical negation of an encoded condition token."""

    @abstractmethod
    def materialize(self, node: bv.BV) -> None:
        """Ensure variables referenced by ``node`` are tracked in models."""

    @abstractmethod
    def check(self, assumptions: Iterable = ()) -> bool:
        """Return True iff the conjunction of ``assumptions`` is satisfiable."""

    @abstractmethod
    def model(self) -> dict[str, int]:
        """Return a concrete variable assignment from the last SAT ``check()``."""

    @abstractmethod
    def stats(self) -> dict:
        """Return solver statistics (conflicts, queries, vars, clauses, backend)."""


class BuiltinCDCLBackend(SolverBackend):
    """Zero-dependency bit-blasting backend powered by :mod:`sledge.sat`."""

    name = "cdcl"

    def __init__(self):
        self.solver = CDCLSolver()
        self.blaster = BitBlaster(self.solver)

    def encode(self, cond: bv.BV) -> int:
        return self.blaster.lit_of(cond)

    def negate(self, token: int) -> int:
        return -token

    def materialize(self, node: bv.BV) -> None:
        self.blaster.bits_of(node)

    def check(self, assumptions: Iterable[int] = ()) -> bool:
        return self.solver.solve(tuple(assumptions))

    def model(self) -> dict[str, int]:
        return self.blaster.env()

    def stats(self) -> dict:
        active_clauses = sum(1 for c in self.solver.clauses if c is not None)
        return {
            "backend": self.name,
            "solver": dict(self.solver.stats),
            "vars": self.solver.nvars,
            "clauses": active_clauses,
        }


class Z3Backend(SolverBackend):
    """Optional Z3 SMT backend for heavy nonlinear/word-level constraints."""

    name = "z3"

    def __init__(self, timeout_ms: int = 10_000):
        import z3  # type: ignore
        self._z3 = z3
        self._solver = z3.Solver()
        if timeout_ms > 0:
            self._solver.set("timeout", int(timeout_ms))
        self._cache: dict[bv.BV, object] = {}
        self._vars: dict[str, tuple[object, int]] = {}
        self._last_model = None
        self._calls = 0

    def _to_z3(self, node: bv.BV):
        cached = self._cache.get(node)
        if cached is not None:
            return cached
        z3 = self._z3
        op = node.op
        w = node.w
        if op == "const":
            res = z3.BitVecVal(node.args[0], w)
        elif op == "var":
            name = node.args[0]
            if name in self._vars:
                res = self._vars[name][0]
            else:
                res = z3.BitVec(name, w)
                self._vars[name] = (res, w)
        elif op == "not":
            res = ~self._to_z3(node.args[0])
        elif op == "and":
            res = self._to_z3(node.args[0]) & self._to_z3(node.args[1])
        elif op == "or":
            res = self._to_z3(node.args[0]) | self._to_z3(node.args[1])
        elif op == "xor":
            res = self._to_z3(node.args[0]) ^ self._to_z3(node.args[1])
        elif op == "add":
            res = self._to_z3(node.args[0]) + self._to_z3(node.args[1])
        elif op == "sub":
            res = self._to_z3(node.args[0]) - self._to_z3(node.args[1])
        elif op == "mul":
            res = self._to_z3(node.args[0]) * self._to_z3(node.args[1])
        elif op == "shl":
            res = self._to_z3(node.args[0]) << self._to_z3(node.args[1])
        elif op == "lshr":
            res = z3.LShR(self._to_z3(node.args[0]), self._to_z3(node.args[1]))
        elif op == "ashr":
            res = self._to_z3(node.args[0]) >> self._to_z3(node.args[1])
        elif op == "udiv":
            a, b = self._to_z3(node.args[0]), self._to_z3(node.args[1])
            res = z3.If(b == 0, z3.BitVecVal((1 << w) - 1, w), z3.UDiv(a, b))
        elif op == "urem":
            a, b = self._to_z3(node.args[0]), self._to_z3(node.args[1])
            res = z3.If(b == 0, a, z3.URem(a, b))
        elif op == "ult":
            res = z3.If(z3.ULT(self._to_z3(node.args[0]), self._to_z3(node.args[1])),
                        z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif op == "ule":
            res = z3.If(z3.ULE(self._to_z3(node.args[0]), self._to_z3(node.args[1])),
                        z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif op == "slt":
            res = z3.If(self._to_z3(node.args[0]) < self._to_z3(node.args[1]),
                        z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif op == "sle":
            res = z3.If(self._to_z3(node.args[0]) <= self._to_z3(node.args[1]),
                        z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif op == "eq":
            res = z3.If(self._to_z3(node.args[0]) == self._to_z3(node.args[1]),
                        z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif op == "concat":
            res = z3.Concat(self._to_z3(node.args[0]), self._to_z3(node.args[1]))
        elif op == "extract":
            hi, lo = node.args[1], node.args[2]
            res = z3.Extract(hi, lo, self._to_z3(node.args[0]))
        elif op == "zext":
            inner = node.args[0]
            res = z3.ZeroExt(w - inner.w, self._to_z3(inner))
        elif op == "sext":
            inner = node.args[0]
            res = z3.SignExt(w - inner.w, self._to_z3(inner))
        elif op == "ite":
            c = self._to_z3(node.args[0]) == z3.BitVecVal(1, 1)
            res = z3.If(c, self._to_z3(node.args[1]), self._to_z3(node.args[2]))
        else:
            raise ValueError(f"Z3Backend cannot encode op {op}")
        self._cache[node] = res
        return res

    def encode(self, cond: bv.BV):
        return self._to_z3(cond) == self._z3.BitVecVal(1, 1)

    def negate(self, token):
        return self._z3.Not(token)

    def materialize(self, node: bv.BV) -> None:
        self._to_z3(node)

    def check(self, assumptions: Iterable = ()) -> bool:
        self._calls += 1
        self._last_model = None
        res = self._solver.check(*assumptions)
        if res == self._z3.sat:
            self._last_model = self._solver.model()
            return True
        return False

    def model(self) -> dict[str, int]:
        if self._last_model is None:
            raise ValueError("no model available")
        env: dict[str, int] = {}
        for name, (sym, _w) in self._vars.items():
            val = self._last_model.eval(sym, model_completion=True)
            env[name] = val.as_long()
        return env

    def stats(self) -> dict:
        return {
            "backend": self.name,
            "solver": {"solve_calls": self._calls, "conflicts": 0},
            "vars": len(self._vars),
            "clauses": 0,
        }


def z3_available() -> bool:
    try:
        import z3  # noqa: F401
        return True
    except ImportError:
        return False


def make_backend(kind: str = "cdcl", timeout_ms: int = 10_000) -> SolverBackend:
    """Create a solver backend ('cdcl', 'z3', or 'auto')."""
    if kind == "cdcl":
        return BuiltinCDCLBackend()
    if kind == "z3":
        if not z3_available():
            raise RuntimeError("z3 backend requested but z3-solver is not installed")
        return Z3Backend(timeout_ms=timeout_ms)
    if kind == "auto":
        return Z3Backend(timeout_ms=timeout_ms) if z3_available() else BuiltinCDCLBackend()
    raise ValueError(f"unknown solver backend: {kind!r}")
