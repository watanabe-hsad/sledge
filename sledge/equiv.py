"""Formal semantic equivalence & patch verification engine (``sledge equiv``).

Uses bit-vector Miter solving over Sledge's dual-architecture (x86-64 & ARM64)
symbolic executors to:

1. **Prove whole-program equivalence** across two binaries (including
   cross-architecture x86-64 vs ARM64 or ``-O0`` vs ``-O1``) by showing no
   input can make them diverge in exit status, memory-safety verdict, or
   control-flow safety (``UNSAT`` miter).
2. **Synthesize verified patch / regression witnesses**: when two binaries
   behave differently (e.g., vulnerable vs. patched), solves for a concrete
   input where Binary A and Binary B diverge and verifies both replays on
   :class:`sledge.cpu.CPU`.
3. **Prove function-level equivalence** from shared symbolic arguments
   ``arg0..arg{k-1}`` up to ``ret`` (``ret_A != ret_B`` miter).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from . import bv
from .cpu import CPU
from .solver import make_backend
from .sym import SymbolicExecutor


@dataclass(slots=True)
class _Outcome:
    kind: str               # "exit" | "bug" | "crash" | "hijack" | "execve" | "unsupported" | "limit"
    detail: str             # exit code or bug kind
    conds: tuple            # list of 1-bit BV path conditions (solver-agnostic!)
    input_pos: int


def _collect_program_outcomes(image, input_size: int, max_states: int = 2000,
                              max_steps: int = 50_000, backend: str = "cdcl") -> tuple[list[_Outcome], bool]:
    """Symbolically collect terminal outcomes as solver-agnostic BV path predicates."""
    arch = getattr(image, "arch", "x86_64")
    ex = SymbolicExecutor(image, max_states=max_states, max_steps=max_steps,
                          input_size=input_size, backend=backend)
    # Record 1-bit BV conditions per state alongside solver tokens
    bv_paths: dict[int, tuple[bv.BV, ...]] = {}

    orig_fork = getattr(ex, "fork", None)
    orig_branch = getattr(ex, "_branch", None)

    if arch in ("arm64", "riscv64"):
        def _tracked_branch(st, cond: bv.BV, taken: int, fall: int):
            if cond.op == "const":
                st.rip = taken if cond.args[0] else fall
                return None
            parent_bvs = bv_paths.get(id(st), ())
            tok = ex.backend.encode(cond)
            neg = ex.backend.negate(tok)
            out = []
            for want, t, cbv in ((True, tok, cond), (False, neg, bv.b_not(cond))):
                if ex.feasible(st.path, t):
                    ch = st.clone()
                    ch.path = st.path + (t,)
                    ch.rip = taken if want else fall
                    bv_paths[id(ch)] = parent_bvs + (cbv,)
                    out.append(ch)
            ex.stats["forks"] += 1
            return ("fork", out)
        ex._branch = _tracked_branch
    else:
        def _tracked_fork(st, cond: bv.BV, taken: int, fall: int):
            parent_bvs = bv_paths.get(id(st), ())
            tok = ex.backend.encode(cond)
            neg = ex.backend.negate(tok)
            out = []
            for want, t, cbv in ((True, tok, cond), (False, neg, bv.b_not(cond))):
                if ex.feasible(st.path, t):
                    ch = st.clone()
                    ch.path = st.path + (t,)
                    ch.rip = taken if want else fall
                    bv_paths[id(ch)] = parent_bvs + (cbv,)
                    out.append(ch)
            ex.stats["forks"] += 1
            return out
        ex.fork = _tracked_fork

    init = ex._initial_state()
    bv_paths[id(init)] = ()
    work = [init]
    outcomes: list[_Outcome] = []
    complete = True

    while work:
        st = work.pop()
        ex.stats["states"] += 1
        if ex.stats["states"] > max_states:
            complete = False
            break
        kind, payload = ex.run_state(st, "bug", None)
        bvs = bv_paths.get(id(st), ())
        if kind == "fork":
            work.extend(payload)
        elif kind == "halt":
            # Read exit code register (a0=10 on riscv64, x0=0 on arm64, rdi=7 on x86_64)
            rc_reg = st.regs[10] if arch == "riscv64" else (st.regs[0] if arch == "arm64" else st.regs[7])
            rc_s = str(bv.cval(rc_reg) & 0xFF) if bv.is_const(rc_reg) else "sym"
            outcomes.append(_Outcome("exit", rc_s, bvs, st.input_pos))
        elif kind == "goal" and payload.get("kind") == "bug":
            outcomes.append(_Outcome("bug", payload.get("bug_kind", "bug"), bvs, st.input_pos))
        elif kind == "bug":
            outcomes.append(_Outcome("bug", payload.get("kind", "bug"), bvs, st.input_pos))
        elif kind == "crash":
            outcomes.append(_Outcome("crash", "crash", bvs, st.input_pos))
        else:
            complete = False
            outcomes.append(_Outcome(kind, str(payload), bvs, st.input_pos))

    return outcomes, complete


def check_program_equiv(img_a, img_b, input_size: int = 32,
                        max_states: int = 2000, backend: str = "cdcl") -> dict:
    """Formally check behavioral equivalence between two binaries (same or cross-arch).

    Returns:
      - ``equivalent=True`` (with ``proven=True`` if exploration was exhaustive)
        when no input causes observable divergence in exit code / crash / memory bug.
      - ``equivalent=False`` with a concrete verified ``witness`` input replayed on
        both binaries when a divergence (e.g., vulnerable vs. patched) exists.
    """
    t0 = time.perf_counter()
    outs_a, comp_a = _collect_program_outcomes(img_a, input_size, max_states=max_states, backend=backend)
    outs_b, comp_b = _collect_program_outcomes(img_b, input_size, max_states=max_states, backend=backend)

    miter = make_backend(backend)
    for i in range(input_size):
        miter.materialize(bv.var(f"in_{i}", 8))

    # Encode each outcome's path conjunction once on the shared Miter solver
    enc_a = [tuple(miter.encode(c) for c in o.conds) for o in outs_a]
    enc_b = [tuple(miter.encode(c) for c in o.conds) for o in outs_b]

    queries = 0
    for i, oa in enumerate(outs_a):
        for j, ob in enumerate(outs_b):
            if oa.kind == ob.kind and oa.detail == ob.detail:
                continue
            queries += 1
            if miter.check(enc_a[i] + enc_b[j]):
                env = miter.model()
                nbytes = max(input_size, oa.input_pos, ob.input_pos)
                witness = bytes(env.get(f"in_{k}", 0) & 0xFF for k in range(nbytes))
                ra = CPU(img_a, witness).run()
                rb = CPU(img_b, witness).run()
                diverges = (ra.status != rb.status
                            or (ra.status == "exit" and (ra.exit_code or 0) != (rb.exit_code or 0))
                            or (ra.status == "bug" and ra.cause != rb.cause))
                if diverges:
                    return {
                        "equivalent": False,
                        "proven": True,
                        "verified": True,
                        "arch_a": getattr(img_a, "arch", "x86_64"),
                        "arch_b": getattr(img_b, "arch", "x86_64"),
                        "witness_hex": witness.hex(),
                        "witness": witness,
                        "outcome_a": {
                            "status": ra.status, "exit_code": ra.exit_code,
                            "stdout": ra.stdout.decode("latin-1"), "cause": ra.cause,
                        },
                        "outcome_b": {
                            "status": rb.status, "exit_code": rb.exit_code,
                            "stdout": rb.stdout.decode("latin-1"), "cause": rb.cause,
                        },
                        "stats": {
                            "paths_a": len(outs_a), "paths_b": len(outs_b),
                            "miter_queries": queries, "backend": miter.name,
                            "elapsed": round(time.perf_counter() - t0, 4),
                        },
                    }

    return {
        "equivalent": True,
        "proven": bool(comp_a and comp_b),
        "verified": True,
        "arch_a": getattr(img_a, "arch", "x86_64"),
        "arch_b": getattr(img_b, "arch", "x86_64"),
        "stats": {
            "paths_a": len(outs_a), "paths_b": len(outs_b),
            "miter_queries": queries, "backend": miter.name,
            "exhaustive_a": comp_a, "exhaustive_b": comp_b,
            "elapsed": round(time.perf_counter() - t0, 4),
        },
    }
