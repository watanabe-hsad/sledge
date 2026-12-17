"""Stress tests for CDCL 2WL invariants, LBD reduction, and SolverBackend."""

import random
import unittest

from sledge import bv
from sledge.sat import Solver
from sledge.solver import BuiltinCDCLBackend, make_backend


def pigeonhole_cnf(pigeons: int, holes: int) -> list[list[int]]:
    """PHP(pigeons, holes): UNSAT whenever pigeons > holes."""
    def var(p: int, h: int) -> int:
        return p * holes + h + 1

    clauses: list[list[int]] = []
    # Every pigeon must occupy at least one hole
    for p in range(pigeons):
        clauses.append([var(p, h) for h in range(holes)])
    # No two pigeons may share a hole
    for h in range(holes):
        for p1 in range(pigeons):
            for p2 in range(p1 + 1, pigeons):
                clauses.append([-var(p1, h), -var(p2, h)])
    return clauses


class CDCLStressTest(unittest.TestCase):
    def test_pigeonhole_unsat_exercises_backjumping(self):
        for pigeons, holes in ((4, 3), (5, 4)):
            s = Solver()
            s.add_clauses(pigeonhole_cnf(pigeons, holes))
            self.assertFalse(s.solve())
            self.assertGreater(s.stats["conflicts"], 0)

    def test_random_3sat_models_are_valid(self):
        rng = random.Random(2026)
        for trial in range(15):
            nvars = 28
            nclauses = 110
            clauses = []
            for _ in range(nclauses):
                vs = rng.sample(range(1, nvars + 1), 3)
                clauses.append([v if rng.random() < 0.5 else -v for v in vs])
            s = Solver()
            s.add_clauses(clauses)
            if s.solve():
                for c in clauses:
                    self.assertTrue(
                        any(s.model_value(lit) for lit in c),
                        f"trial {trial}: unsatisfied clause {c}",
                    )

    def test_lbd_clause_reduction_preserves_unsat(self):
        s = Solver()
        s.REDUCE_INTERVAL = 20
        s._next_reduce = 20
        s.add_clauses(pigeonhole_cnf(5, 4))
        self.assertFalse(s.solve())
        self.assertGreaterEqual(s.stats["conflicts"], 20)

    def test_incremental_assumptions_reuse_learned_clauses(self):
        s = Solver()
        # (x1 | x2) & (-x1 | x3) & (-x2 | x3) -> x3 must be true
        s.add_clauses([[1, 2], [-1, 3], [-2, 3]])
        self.assertFalse(s.solve(assumptions=(-3,)))
        self.assertTrue(s.solve(assumptions=(3,)))
        self.assertTrue(s.model_value(3))
        self.assertTrue(s.solve(assumptions=(1, 3)))
        self.assertTrue(s.model_value(1))


class SolverBackendTest(unittest.TestCase):
    def test_builtin_cdcl_backend(self):
        be = make_backend("cdcl")
        self.assertIsInstance(be, BuiltinCDCLBackend)
        x = bv.var("x", 16)
        y = bv.var("y", 16)
        c1 = be.encode(bv.b_eq(bv.b_add(x, y), bv.const(0x1337, 16)))
        c2 = be.encode(bv.b_eq(bv.b_xor(x, y), bv.const(0x0337, 16)))
        self.assertTrue(be.check((c1, c2)))
        m = be.model()
        self.assertEqual((m["x"] + m["y"]) & 0xFFFF, 0x1337)
        self.assertEqual(m["x"] ^ m["y"], 0x0337)
        st = be.stats()
        self.assertEqual(st["backend"], "cdcl")
        self.assertGreater(st["vars"], 0)

    def test_auto_backend_available(self):
        be = make_backend("auto")
        a = bv.var("a", 8)
        tok = be.encode(bv.b_eq(bv.b_mul(a, bv.const(3, 8)), bv.const(0x21, 8)))
        self.assertTrue(be.check((tok,)))
        self.assertEqual((be.model()["a"] * 3) & 0xFF, 0x21)


if __name__ == "__main__":
    unittest.main()
