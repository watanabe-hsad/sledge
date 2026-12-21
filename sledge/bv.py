"""Immutable, hash-consed bit-vector expressions with constant folding.

Nodes are interned: two structurally identical expressions are the *same*
object, so the blaster can memoise on node identity.

Ops
---
const(var)  var(name)  not  and  or  xor  add  sub  mul  shl  lshr  ashr
udiv  urem  ult  ule  slt  sle  eq  concat  extract  zext  sext  ite
"""

from __future__ import annotations

import weakref


class BV:
    __slots__ = ("op", "args", "w", "hash", "__weakref__")

    def __init__(self, op: str, args: tuple, w: int):
        self.op = op
        self.args = args
        self.w = w
        self.hash = hash((op, w, args))

    def __hash__(self) -> int:
        return self.hash

    def __eq__(self, other) -> bool:      # identity: nodes are interned
        return self is other

    def __repr__(self) -> str:
        return f"<{self.op}:{self.w}>{self.args!r}"

    def __str__(self) -> str:
        return to_str(self)


_pool: weakref.WeakValueDictionary[tuple, BV] = weakref.WeakValueDictionary()


def _mk(op: str, args: tuple, w: int) -> BV:
    key = (op, args, w)
    node = _pool.get(key)
    if node is None:
        node = BV(op, args, w)
        _pool[key] = node
    return node


# --------------------------------------------------------------- constructors
def const(v: int, w: int) -> BV:
    v &= (1 << w) - 1
    node = _pool.get(("const", (v,), w))
    if node is None:
        node = _mk("const", (v,), w)
    return node


def var(name: str, w: int) -> BV:
    return _mk("var", (name,), w)


def is_const(n: BV) -> bool:
    return n.op == "const"


def cval(n: BV) -> int:
    return n.args[0]


def _all_const(nodes) -> bool:
    return all(n.op == "const" for n in nodes)


def _fold(op: str, args: tuple, w: int, kids: tuple) -> BV:
    node = _mk(op, args, w)
    if _all_const(kids):
        return const(_apply(node, [k.args[0] for k in kids], {}), w)
    return node


def b_not(a: BV) -> BV:
    if a.op == "const":
        return const(~a.args[0], a.w)
    if a.op == "not":
        return a.args[0]
    return _mk("not", (a,), a.w)


def _bool_const(v: bool) -> BV:
    return const(1 if v else 0, 1)


TRUE = const(1, 1)
FALSE = const(0, 1)


def b_and(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(a):
        v = cval(a)
        if v == 0:
            return const(0, a.w)
        if v == (1 << a.w) - 1:
            return b
    if is_const(b):
        v = cval(b)
        if v == 0:
            return const(0, a.w)
        if v == (1 << a.w) - 1:
            return a
    if a is b:
        return a
    if a.op == "not" and a.args[0] is b:
        return const(0, a.w)
    if b.op == "not" and b.args[0] is a:
        return const(0, a.w)
    return _fold("and", (a, b), a.w, (a, b))


def b_or(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(a):
        v = cval(a)
        if v == (1 << a.w) - 1:
            return const(v, a.w)
        if v == 0:
            return b
    if is_const(b):
        v = cval(b)
        if v == (1 << a.w) - 1:
            return const(v, a.w)
        if v == 0:
            return a
    if a is b:
        return a
    if a.op == "not" and a.args[0] is b:
        return const((1 << a.w) - 1, a.w)
    if b.op == "not" and b.args[0] is a:
        return const((1 << a.w) - 1, a.w)
    return _fold("or", (a, b), a.w, (a, b))


def b_xor(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if a is b:
        return const(0, a.w)
    if a.op == "not" and a.args[0] is b:
        return const((1 << a.w) - 1, a.w)
    if b.op == "not" and b.args[0] is a:
        return const((1 << a.w) - 1, a.w)
    if is_const(a):
        v = cval(a)
        if v == 0:
            return b
        if v == (1 << a.w) - 1:
            return b_not(b)
    if is_const(b):
        v = cval(b)
        if v == 0:
            return a
        if v == (1 << b.w) - 1:
            return b_not(a)
    return _fold("xor", (a, b), a.w, (a, b))


def b_add(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(b) and cval(b) == 0:
        return a
    if is_const(a) and cval(a) == 0:
        return b
    if is_const(a) and not is_const(b):
        a, b = b, a
    if is_const(b) and a.op == "add" and is_const(a.args[1]):
        return b_add(a.args[0], const(cval(a.args[1]) + cval(b), a.w))
    if is_const(b) and a.op == "sub" and is_const(a.args[1]):
        return b_sub(a.args[0], const(cval(a.args[1]) - cval(b), a.w))
    return _fold("add", (a, b), a.w, (a, b))


def b_sub(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(b) and cval(b) == 0:
        return a
    if a is b:
        return const(0, a.w)
    if a.op == "add" and a.args[0] is b:
        return a.args[1]
    if a.op == "sub" and a.args[0] is b and is_const(a.args[1]):
        return const(-cval(a.args[1]), a.w)
    if is_const(b) and a.op == "add" and is_const(a.args[1]):
        return b_add(a.args[0], const(cval(a.args[1]) - cval(b), a.w))
    if is_const(b) and a.op == "sub" and is_const(a.args[1]):
        return b_sub(a.args[0], const(cval(a.args[1]) + cval(b), a.w))
    return _fold("sub", (a, b), a.w, (a, b))


def b_mul(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(a):
        if cval(a) == 0:
            return const(0, a.w)
        if cval(a) == 1:
            return b
    if is_const(b):
        if cval(b) == 0:
            return const(0, a.w)
        if cval(b) == 1:
            return a
    return _fold("mul", (a, b), a.w, (a, b))


def _shift(op: str, a: BV, b: BV) -> BV:
    assert a.w == b.w, f"shift width mismatch: {a.w} vs {b.w}"
    if is_const(b):
        sh = cval(b)
        mask = (1 << a.w) - 1
        if a.op == "const":
            v = cval(a)
            if op == "shl":
                return const(0 if sh >= a.w else v << sh, a.w)
            if op == "lshr":
                return const(0 if sh >= a.w else v >> sh, a.w)
            s = v - (1 << a.w) if v >> (a.w - 1) else v
            return const((s >> min(sh, a.w - 1)) & mask, a.w)
        if sh == 0:
            return a
    if a.op == "const" and cval(a) == 0:
        return const(0, a.w)
    return _mk(op, (a, b), a.w)


def b_shl(a: BV, b: BV) -> BV:
    return _shift("shl", a, b)


def b_lshr(a: BV, b: BV) -> BV:
    return _shift("lshr", a, b)


def b_ashr(a: BV, b: BV) -> BV:
    return _shift("ashr", a, b)


def b_udiv(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(b):
        d = cval(b)
        if d == 0:
            return const((1 << a.w) - 1, a.w)
        if is_const(a):
            return const(cval(a) // d, a.w)
    return _fold("udiv", (a, b), a.w, (a, b))


def b_urem(a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(b):
        d = cval(b)
        if d == 0:
            return a
        if is_const(a):
            return const(cval(a) % d, a.w)
    return _fold("urem", (a, b), a.w, (a, b))


def _cmp(op: str, a: BV, b: BV) -> BV:
    assert a.w == b.w
    if is_const(a) and is_const(b):
        return _bool_const(bool(_apply(_mk(op, (a, b), 1), [cval(a), cval(b)], {})))
    return _mk(op, (a, b), 1)


def b_ult(a: BV, b: BV) -> BV:
    if a is b:
        return FALSE
    return _cmp("ult", a, b)


def b_ule(a: BV, b: BV) -> BV:
    if a is b:
        return TRUE
    return _cmp("ule", a, b)


def b_slt(a: BV, b: BV) -> BV:
    if a is b:
        return FALSE
    return _cmp("slt", a, b)


def b_sle(a: BV, b: BV) -> BV:
    if a is b:
        return TRUE
    return _cmp("sle", a, b)


def b_eq(a: BV, b: BV) -> BV:
    assert a.w == b.w, f"eq width mismatch: {a.w} vs {b.w}"
    if a is b:
        return TRUE
    if is_const(a) and is_const(b):
        return _bool_const(cval(a) == cval(b))
    return _mk("eq", (a, b), 1)


def b_ne(a: BV, b: BV) -> BV:
    return b_not(b_eq(a, b))


def b_ugt(a: BV, b: BV) -> BV:
    return b_ult(b, a)


def b_uge(a: BV, b: BV) -> BV:
    return b_ule(b, a)


def b_sgt(a: BV, b: BV) -> BV:
    return b_slt(b, a)


def b_sge(a: BV, b: BV) -> BV:
    return b_sle(b, a)


def b_concat(hi: BV, lo: BV) -> BV:
    """Concatenate: ``hi`` occupies the high bits."""
    if hi.op == "const" and lo.op == "const":
        return const((cval(hi) << lo.w) | cval(lo), hi.w + lo.w)
    return _mk("concat", (hi, lo), hi.w + lo.w)


def b_extract(a: BV, hi: int, lo: int) -> BV:
    assert 0 <= lo <= hi < a.w
    w = hi - lo + 1
    if is_const(a):
        return const((cval(a) >> lo) & ((1 << w) - 1), w)
    if hi == a.w - 1 and lo == 0:
        return a
    op = a.op
    if op == "extract":
        return b_extract(a.args[0], a.args[2] + hi, a.args[2] + lo)
    if op == "not":
        return b_not(b_extract(a.args[0], hi, lo))
    if op in ("and", "or", "xor"):
        fn = {"and": b_and, "or": b_or, "xor": b_xor}[op]
        return fn(b_extract(a.args[0], hi, lo), b_extract(a.args[1], hi, lo))
    if op == "concat":
        high, low = a.args
        if hi < low.w:
            return b_extract(low, hi, lo)
        if lo >= low.w:
            return b_extract(high, hi - low.w, lo - low.w)
        return b_concat(b_extract(high, hi - low.w, 0),
                        b_extract(low, low.w - 1, lo))
    if op == "zext":
        inner = a.args[0]
        if hi < inner.w:
            return b_extract(inner, hi, lo)
        if lo >= inner.w:
            return const(0, w)
        return b_zext(b_extract(inner, inner.w - 1, lo), w)
    if op == "sext":
        inner = a.args[0]
        if hi < inner.w:
            return b_extract(inner, hi, lo)
        if lo >= inner.w:
            return b_sext(b_extract(inner, inner.w - 1, inner.w - 1), w)
        return b_sext(b_extract(inner, inner.w - 1, lo), w)
    return _mk("extract", (a, hi, lo), w)


def b_zext(a: BV, w: int) -> BV:
    assert w >= a.w
    if w == a.w:
        return a
    if is_const(a):
        return const(cval(a), w)
    return _mk("zext", (a,), w)


def b_sext(a: BV, w: int) -> BV:
    assert w >= a.w
    if w == a.w:
        return a
    if is_const(a):
        v = cval(a)
        if v >> (a.w - 1):
            v -= 1 << a.w
        return const(v, w)
    return _mk("sext", (a,), w)


def b_ite(c: BV, t: BV, e: BV) -> BV:
    assert c.w == 1 and t.w == e.w
    if c.op == "const":
        return t if cval(c) else e
    if t is e:
        return t
    if is_const(t) and is_const(e) and cval(t) == cval(e):
        return t
    return _mk("ite", (c, t, e), t.w)


# ---------------------------------------------------------------- semantics
def _signed(x: int, w: int) -> int:
    return x - (1 << w) if x >> (w - 1) else x


def _apply(n: BV, vals: list[int], env: dict) -> int:
    op = n.op
    w = n.w
    mask = (1 << w) - 1
    if op == "const":
        return n.args[0]
    if op == "var":
        return env[n.args[0]] & mask
    if op == "not":
        return (~vals[0]) & mask
    if op == "and":
        return vals[0] & vals[1]
    if op == "or":
        return vals[0] | vals[1]
    if op == "xor":
        return vals[0] ^ vals[1]
    if op == "add":
        return (vals[0] + vals[1]) & mask
    if op == "sub":
        return (vals[0] - vals[1]) & mask
    if op == "mul":
        return (vals[0] * vals[1]) & mask
    if op == "shl":
        return 0 if vals[1] >= w else (vals[0] << vals[1]) & mask
    if op == "lshr":
        return 0 if vals[1] >= w else vals[0] >> vals[1]
    if op == "ashr":
        return (_signed(vals[0], w) >> min(vals[1], w - 1)) & mask
    if op == "udiv":
        return mask if vals[1] == 0 else vals[0] // vals[1]
    if op == "urem":
        return vals[0] if vals[1] == 0 else vals[0] % vals[1]
    if op == "ult":
        return 1 if vals[0] < vals[1] else 0
    if op == "ule":
        return 1 if vals[0] <= vals[1] else 0
    if op == "slt":
        return 1 if _signed(vals[0], n.args[0].w) < _signed(vals[1], n.args[1].w) else 0
    if op == "sle":
        return 1 if _signed(vals[0], n.args[0].w) <= _signed(vals[1], n.args[1].w) else 0
    if op == "eq":
        return 1 if vals[0] == vals[1] else 0
    if op == "concat":
        return ((vals[0] << n.args[1].w) | vals[1]) & mask
    if op == "extract":
        hi, lo = n.args[1], n.args[2]
        return (vals[0] >> lo) & ((1 << (hi - lo + 1)) - 1)
    if op == "zext":
        return vals[0]
    if op == "sext":
        return _signed(vals[0], n.args[0].w) & mask
    if op == "ite":
        return vals[1] if vals[0] else vals[2]
    raise ValueError(f"unknown op {op}")


def evaluate(node: BV, env: dict) -> int:
    """Concrete evaluation under ``env`` (name -> int)."""
    memo: dict[BV, int] = {}
    stack = [node]
    while stack:
        n = stack[-1]
        if n in memo:
            stack.pop()
            continue
        kids = [a for a in n.args if isinstance(a, BV)]
        missing = [k for k in kids if k not in memo]
        if missing:
            stack.extend(missing)
            continue
        memo[n] = _apply(n, [memo[k] for k in kids], env)
        stack.pop()
    return memo[node]


# ------------------------------------------------------------------ printing
def to_str(n: BV, depth: int = 0) -> str:
    if depth > 40:
        return "..."
    op = n.op
    if op == "const":
        return hex(n.args[0])
    if op == "var":
        return n.args[0]
    if op == "not":
        return f"~{to_str(n.args[0], depth + 1)}"
    if op in ("extract",):
        return f"{to_str(n.args[0], depth + 1)}[{n.args[1]}:{n.args[2]}]"
    if op in ("zext", "sext"):
        return f"{op}({to_str(n.args[0], depth + 1)}, {n.w})"
    if op == "ite":
        return (f"({to_str(n.args[1], depth + 1)} if "
                f"{to_str(n.args[0], depth + 1)} else {to_str(n.args[2], depth + 1)})")
    if op == "concat":
        return f"({to_str(n.args[0], depth + 1)} ++ {to_str(n.args[1], depth + 1)})"
    sym = {
        "and": "&", "or": "|", "xor": "^", "add": "+", "sub": "-", "mul": "*",
        "shl": "<<", "lshr": ">>", "ashr": ">>>", "udiv": "/", "urem": "%",
        "ult": "<u", "ule": "<=u", "slt": "<s", "sle": "<=s", "eq": "==",
    }
    s = sym.get(op, op)
    return f"({to_str(n.args[0], depth + 1)} {s} {to_str(n.args[1], depth + 1)})"
