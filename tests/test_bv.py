import random
import unittest

from sledge import bv
from sledge.bitblast import BitBlaster
from sledge.sat import Solver

OPS = ["add", "sub", "xor", "and", "or", "mul", "shl"]


def random_expr(rng, w, depth=0):
    if depth >= 3 or rng.random() < 0.3:
        if rng.random() < 0.5:
            return bv.const(rng.getrandbits(w), w)
        return bv.var(f"v{rng.randrange(3)}", w)
    op = rng.choice(OPS)
    a = random_expr(rng, w, depth + 1)
    b = random_expr(rng, w, depth + 1)
    return {"add": bv.b_add, "sub": bv.b_sub, "xor": bv.b_xor, "and": bv.b_and,
            "or": bv.b_or, "mul": bv.b_mul, "shl": bv.b_shl}[op](a, b)


class ExtractSemanticsTest(unittest.TestCase):
    def test_extract_matches_shift_and_mask(self):
        rng = random.Random(5)
        for _ in range(300):
            w = rng.choice((8, 16))
            expr = random_expr(rng, w)
            hi = rng.randrange(w)
            lo = rng.randrange(hi + 1)
            sliced = bv.b_extract(expr, hi, lo)
            env = {f"v{i}": rng.getrandbits(w) for i in range(3)}
            want = (bv.evaluate(expr, env) >> lo) & ((1 << (hi - lo + 1)) - 1)
            self.assertEqual(bv.evaluate(sliced, env), want,
                             f"extract({bv.to_str(expr)[:60]}, {hi}, {lo})")

    def test_concat_zext_sext(self):
        rng = random.Random(6)
        for _ in range(100):
            w = 8
            a = random_expr(rng, w)
            b = random_expr(rng, w)
            env = {f"v{i}": rng.getrandbits(w) for i in range(3)}
            cat = bv.b_concat(a, b)
            self.assertEqual(bv.evaluate(cat, env),
                             (bv.evaluate(a, env) << w) | bv.evaluate(b, env))
            self.assertEqual(bv.evaluate(bv.b_zext(b, 16), env), bv.evaluate(b, env))
            signed = bv.evaluate(b, env)
            if signed >> (w - 1):
                signed -= 1 << w
            self.assertEqual(bv.evaluate(bv.b_sext(b, 16), env), signed & 0xFFFF)

    def test_nested_extracts(self):
        rng = random.Random(17)
        for _ in range(200):
            w = rng.choice((16, 32))
            x = bv.var("x", w)
            hi1 = rng.randrange(w)
            lo1 = rng.randrange(hi1 + 1)
            inner = bv.b_extract(x, hi1, lo1)
            hi2 = rng.randrange(inner.w)
            lo2 = rng.randrange(hi2 + 1)
            outer = bv.b_extract(inner, hi2, lo2)
            value = rng.getrandbits(w)
            env = {"x": value}
            want = (value >> (lo1 + lo2)) & ((1 << (hi2 - lo2 + 1)) - 1)
            self.assertEqual(bv.evaluate(outer, env), want)

    def test_width_mismatch_is_rejected(self):
        with self.assertRaises(AssertionError):
            bv.b_eq(bv.const(1, 8), bv.const(1, 16))

    def test_solver_smoke(self):
        solver = Solver()
        blaster = BitBlaster(solver)
        x = bv.var("x", 32)
        blaster.assert_true(bv.b_eq(bv.b_mul(x, bv.const(3, 32)), bv.const(21, 32)))
        self.assertTrue(solver.solve())
        self.assertEqual(blaster.env()["x"], 7)


if __name__ == "__main__":
    unittest.main()
