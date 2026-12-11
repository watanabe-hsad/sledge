"""Tseitin bit-blaster: bit-vector expressions -> CNF on a shared Solver."""

from __future__ import annotations

from . import bv
from .bv import BV
from .sat import Solver


class BitBlaster:
    def __init__(self, solver: Solver):
        self.s = solver
        self.true = solver.new_var()
        solver.add_clause([self.true])
        self.false = -self.true
        self.bits: dict[BV, list[int]] = {}
        self.var_bits: dict[tuple[str, int], int] = {}
        self._and: dict[tuple[int, int], int] = {}
        self._xor: dict[tuple[int, int], int] = {}
        self._mux: dict[tuple[int, int, int], int] = {}

    # ------------------------------------------------------------------ gates
    def and_(self, a: int, b: int) -> int:
        if a == b:
            return a
        if a == -b:
            return self.false
        if a == self.true:
            return b
        if b == self.true:
            return a
        if a == self.false or b == self.false:
            return self.false
        key = (a, b) if a < b else (b, a)
        r = self._and.get(key)
        if r is not None:
            return r
        v = self.s.new_var()
        self.s.add_clause([-v, a])
        self.s.add_clause([-v, b])
        self.s.add_clause([v, -a, -b])
        self._and[key] = v
        return v

    def or_(self, a: int, b: int) -> int:
        if a == b:
            return a
        if a == -b:
            return self.true
        if a == self.true or b == self.true:
            return self.true
        if a == self.false:
            return b
        if b == self.false:
            return a
        return -self.and_(-a, -b)

    def xor_(self, a: int, b: int) -> int:
        if a == b:
            return self.false
        if a == -b:
            return self.true
        if a == self.true:
            return -b
        if b == self.true:
            return -a
        if a == self.false:
            return b
        if b == self.false:
            return a
        key = (a, b) if a < b else (b, a)
        r = self._xor.get(key)
        if r is not None:
            return r
        v = self.s.new_var()
        self.s.add_clause([-a, -b, -v])
        self.s.add_clause([a, b, -v])
        self.s.add_clause([a, -b, v])
        self.s.add_clause([-a, b, v])
        self._xor[key] = v
        return v

    def mux_(self, c: int, t: int, e: int) -> int:
        if c == self.true:
            return t
        if c == self.false:
            return e
        if t == e:
            return t
        if t == self.true:
            return self.or_(c, e)
        if t == self.false:
            return self.and_(-c, e)
        if e == self.true:
            return self.or_(-c, t)
        if e == self.false:
            return self.and_(c, t)
        if t == -e:
            return self.xor_(c, e)
        key = (c, t, e)
        r = self._mux.get(key)
        if r is not None:
            return r
        v = self.s.new_var()
        self.s.add_clause([-c, -t, v])
        self.s.add_clause([-c, t, -v])
        self.s.add_clause([c, -e, v])
        self.s.add_clause([c, e, -v])
        self._mux[key] = v
        return v

    # ------------------------------------------------------------------- bits
    def bits_of(self, n: BV) -> list[int]:
        cached = self.bits.get(n)
        if cached is None:
            cached = self._blast(n)
            self.bits[n] = cached
        return cached

    def lit_of(self, n: BV) -> int:
        """Literal for a 1-bit expression (assert it True to force it)."""
        return self.bits_of(n)[0]

    def _blast(self, n: BV) -> list[int]:
        op = n.op
        w = n.w
        if op == "const":
            v = n.args[0]
            return [self.true if (v >> i) & 1 else self.false for i in range(w)]
        if op == "var":
            name = n.args[0]
            out = []
            for i in range(w):
                lit = self.s.new_var()
                self.var_bits[(name, i)] = lit
                out.append(lit)
            return out
        if op == "not":
            return [-b for b in self.bits_of(n.args[0])]
        if op == "and":
            return [self.and_(x, y) for x, y in zip(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "or":
            return [self.or_(x, y) for x, y in zip(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "xor":
            return [self.xor_(x, y) for x, y in zip(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "add":
            return self._add(self.bits_of(n.args[0]), self.bits_of(n.args[1]))
        if op == "sub":
            a = self.bits_of(n.args[0])
            b = self.bits_of(n.args[1])
            return self._add(a, [-x for x in b], self.true)
        if op == "mul":
            return self._mul(self.bits_of(n.args[0]), self.bits_of(n.args[1]))
        if op == "shl":
            return self._shl(self.bits_of(n.args[0]), self.bits_of(n.args[1]))
        if op == "lshr":
            return self._shr(self.bits_of(n.args[0]), self.bits_of(n.args[1]), signed=False)
        if op == "ashr":
            return self._shr(self.bits_of(n.args[0]), self.bits_of(n.args[1]), signed=True)
        if op == "udiv":
            return self._divmod(self.bits_of(n.args[0]), self.bits_of(n.args[1]))[0]
        if op == "urem":
            return self._divmod(self.bits_of(n.args[0]), self.bits_of(n.args[1]))[1]
        if op == "ult":
            return [self._ult(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "ule":
            return [self.or_(self._ult(self.bits_of(n.args[0]), self.bits_of(n.args[1])),
                             self._eq(self.bits_of(n.args[0]), self.bits_of(n.args[1])))]
        if op == "slt":
            return [self._slt(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "sle":
            return [self.or_(self._slt(self.bits_of(n.args[0]), self.bits_of(n.args[1])),
                             self._eq(self.bits_of(n.args[0]), self.bits_of(n.args[1])))]
        if op == "eq":
            return [self._eq(self.bits_of(n.args[0]), self.bits_of(n.args[1]))]
        if op == "concat":
            return self.bits_of(n.args[1]) + self.bits_of(n.args[0])
        if op == "extract":
            hi, lo = n.args[1], n.args[2]
            return self.bits_of(n.args[0])[lo:hi + 1]
        if op == "zext":
            return self.bits_of(n.args[0]) + [self.false] * (w - n.args[0].w)
        if op == "sext":
            inner = self.bits_of(n.args[0])
            return inner + [inner[-1]] * (w - n.args[0].w)
        if op == "ite":
            c = self.lit_of(n.args[0])
            return [self.mux_(c, t, e)
                    for t, e in zip(self.bits_of(n.args[1]), self.bits_of(n.args[2]))]
        raise ValueError(f"cannot blast op {op}")

    # --------------------------------------------------------------- circuits
    def _add(self, a: list[int], b: list[int], cin: int | None = None) -> list[int]:
        out = []
        c = self.false if cin is None else cin
        for x, y in zip(a, b):
            xy = self.xor_(x, y)
            out.append(self.xor_(xy, c))
            c = self.or_(self.and_(x, y), self.and_(c, xy))
        return out

    def _neg(self, a: list[int]) -> list[int]:
        return self._add([-x for x in a], [self.false] * len(a), self.true)

    def _mul(self, a: list[int], b: list[int]) -> list[int]:
        w = len(a)
        acc = [self.false] * w
        for i in range(w):
            if i:
                shifted = [self.false] * i + a[:w - i]
            else:
                shifted = a
            partial = [self.and_(b[i], x) for x in shifted]
            acc = self._add(acc, partial)
        return acc

    def _shift_stage(self, res: list[int], shifted: list[int], cond: int) -> list[int]:
        return [self.mux_(cond, shifted[i], res[i]) for i in range(len(res))]

    def _shl(self, a: list[int], s: list[int]) -> list[int]:
        w = len(a)
        logw = (w - 1).bit_length()
        res = list(a)
        for k in range(logw):
            sh = 1 << k
            shifted = [self.false] * sh + res[:w - sh] if sh < w else [self.false] * w
            res = self._shift_stage(res, shifted, s[k])
        if len(s) > logw:
            high = self.false
            for lit in s[logw:]:
                high = self.or_(high, lit)
            if high != self.false:
                res = [self.mux_(high, self.false, x) for x in res]
        return res

    def _shr(self, a: list[int], s: list[int], signed: bool) -> list[int]:
        w = len(a)
        logw = (w - 1).bit_length()
        fill = a[-1] if signed else self.false
        res = list(a)
        for k in range(logw):
            sh = 1 << k
            if sh < w:
                shifted = res[sh:] + [fill] * sh
            else:
                shifted = [fill] * w
            res = self._shift_stage(res, shifted, s[k])
        if len(s) > logw:
            high = self.false
            for lit in s[logw:]:
                high = self.or_(high, lit)
            if high != self.false:
                res = [self.mux_(high, fill, x) for x in res]
        return res

    def _ult(self, a: list[int], b: list[int]) -> int:
        assert len(a) == len(b), f"cmp width mismatch: {len(a)} vs {len(b)}"
        lt = self.false
        for x, y in zip(a, b):
            eq = -self.xor_(x, y)
            lt = self.or_(self.and_(-x, y), self.and_(eq, lt))
        return lt

    def _eq(self, a: list[int], b: list[int]) -> int:
        assert len(a) == len(b), f"eq width mismatch: {len(a)} vs {len(b)}"
        res = self.true
        for x, y in zip(a, b):
            res = self.and_(res, -self.xor_(x, y))
        return res

    def _slt(self, a: list[int], b: list[int]) -> int:
        sa, sb = a[-1], b[-1]
        neg_a_pos_b = self.and_(sa, -sb)
        same_sign = -self.xor_(sa, sb)
        return self.or_(neg_a_pos_b, self.and_(same_sign, self._ult(a[:-1], b[:-1])))

    def _divmod(self, a: list[int], b: list[int]) -> tuple[list[int], list[int]]:
        w = len(a)
        rem = [self.false] * w
        q = [self.false] * w
        for i in range(w - 1, -1, -1):
            rem = [a[i]] + rem[:w - 1]
            ge = -self._ult(rem, b)
            diff = self._add(rem, [-x for x in b], self.true)
            rem = [self.mux_(ge, diff[j], rem[j]) for j in range(w)]
            q[i] = ge
        zero = [self.false] * w
        is_zero = self._eq(b, zero)
        q = [self.mux_(is_zero, self.true, x) for x in q]
        rem = [self.mux_(is_zero, a[j], rem[j]) for j in range(w)]
        return q, rem

    # ------------------------------------------------------------------- misc
    def assert_true(self, n: BV) -> bool:
        if bv.is_const(n):
            return bool(bv.cval(n)) or self._mark_unsat()
        return self.s.add_clause([self.lit_of(n)])

    def _mark_unsat(self) -> bool:
        self.s.ok = False
        return False

    def env(self) -> dict[str, int]:
        """Concrete variable assignment from the current model."""
        model = self.s.model
        if model is None:
            raise ValueError("no model available")
        env: dict[str, int] = {}
        for (name, i), lit in self.var_bits.items():
            mval = model[lit if lit > 0 else -lit]
            bit = 1 if (mval > 0) == (lit > 0) else 0
            env[name] = env.get(name, 0) | (bit << i)
        return env
