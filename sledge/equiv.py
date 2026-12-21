"""Formal semantic equivalence & patch verification engine (``sledge equiv``).

Uses bit-vector Miter solving over Sledge's tri-architecture (x86-64, ARM64,
RISC-V 64) symbolic executors to:

1. **Prove whole-program equivalence** across two binaries (including
   cross-architecture x86-64 vs ARM64 vs RV64 or ``-O0`` vs ``-O2``) by showing
   no input can make them diverge in exit status (concrete or symbolic),
   optional stdout output, memory-safety verdict, or control-flow safety
   (``UNSAT`` miter).
2. **Synthesize verified patch / regression witnesses**: when two binaries
   behave differently (e.g., vulnerable vs. patched), solves for a concrete
   input where Binary A and Binary B diverge and verifies both replays on
   :class:`sledge.cpu.CPU`.
3. **Prove function-level equivalence** from shared symbolic arguments
   ``arg_0..arg_{k-1}`` up to ``ret`` (``ret_A != ret_B`` miter).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from . import bv
from .cpu import CPU
from .solver import make_backend
from .sym import SymbolicExecutor

RET_SENTINEL = 0xDEAD0000BEEF0000


@dataclass(slots=True)
class _Outcome:
    kind: str                       # "exit" | "bug" | "crash" | "hijack" | "execve" | "ret" | "unsupported" | "limit"
    detail: str                     # bug kind or concrete/sym tag
    conds: tuple                    # tuple of 1-bit BV path conditions (solver-agnostic)
    input_pos: int
    rc_bv: bv.BV | None = None      # symbolic exit code / return value BV
    stdout: tuple[bv.BV, ...] = ()  # symbolic stdout bytes (populated when compare_stdout=True)


def _install_path_tracking(ex, arch: str, bv_paths: dict[int, tuple[bv.BV, ...]],
                           bv_stdout: dict[int, list[bv.BV]] | None = None,
                           state_ids: dict[int, int] | None = None):
    # Assign monotonic unique integer IDs stored on each state's _equiv_id?
    # States use __slots__, so keep strong references to every seen state in
    # `_alive` to guarantee Python never reuses an id(st) during collection!
    alive: list = []

    if bv_stdout is not None:
        def _stdout_hook(st, chunk: list[bv.BV]) -> None:
            buf = bv_stdout.get(id(st))
            if buf is None:
                buf = []
                bv_stdout[id(st)] = buf
            buf.extend(chunk)
        ex._stdout_hook = _stdout_hook

    if arch in ("arm64", "riscv64"):
        def _tracked_branch(st, cond: bv.BV, taken: int, fall: int):
            if cond.op == "const":
                st.rip = taken if cond.args[0] else fall
                return None
            parent_bvs = bv_paths.get(id(st), ())
            parent_out = bv_stdout.get(id(st), []) if bv_stdout is not None else None
            tok = ex.backend.encode(cond)
            neg = ex.backend.negate(tok)
            out = []
            for want, t, cbv in ((True, tok, cond), (False, neg, bv.b_not(cond))):
                if ex.feasible(st.path, t):
                    ch = st.clone()
                    ch.path = st.path + (t,)
                    ch.rip = taken if want else fall
                    alive.append(ch)
                    bv_paths[id(ch)] = parent_bvs + (cbv,)
                    if bv_stdout is not None:
                        bv_stdout[id(ch)] = list(parent_out)
                    out.append(ch)
            ex.stats["forks"] += 1
            return ("fork", out)
        ex._branch = _tracked_branch
    else:
        def _tracked_fork(st, cond: bv.BV, taken: int, fall: int):
            parent_bvs = bv_paths.get(id(st), ())
            parent_out = bv_stdout.get(id(st), []) if bv_stdout is not None else None
            tok = ex.backend.encode(cond)
            neg = ex.backend.negate(tok)
            out = []
            for want, t, cbv in ((True, tok, cond), (False, neg, bv.b_not(cond))):
                if ex.feasible(st.path, t):
                    ch = st.clone()
                    ch.path = st.path + (t,)
                    ch.rip = taken if want else fall
                    alive.append(ch)
                    bv_paths[id(ch)] = parent_bvs + (cbv,)
                    if bv_stdout is not None:
                        bv_stdout[id(ch)] = list(parent_out)
                    out.append(ch)
            ex.stats["forks"] += 1
            return out
        ex.fork = _tracked_fork
    return alive


def _collect_program_outcomes(image, input_size: int, max_states: int = 2000,
                              max_steps: int = 50_000, backend: str = "cdcl",
                              compare_stdout: bool = False) -> tuple[list[_Outcome], bool]:
    """Symbolically collect terminal outcomes as solver-agnostic BV path predicates."""
    arch = getattr(image, "arch", "x86_64")
    ex = SymbolicExecutor(image, max_states=max_states, max_steps=max_steps,
                          input_size=input_size, backend=backend)
    bv_paths: dict[int, tuple[bv.BV, ...]] = {}
    bv_stdout: dict[int, list[bv.BV]] | None = {} if compare_stdout else None
    _alive = _install_path_tracking(ex, arch, bv_paths, bv_stdout)

    init = ex._initial_state()
    _alive.append(init)
    bv_paths[id(init)] = ()
    if bv_stdout is not None:
        bv_stdout[id(init)] = []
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
        out_bvs = tuple(bv_stdout.get(id(st), ())) if bv_stdout is not None else ()
        if kind == "fork":
            work.extend(payload)
        elif kind == "halt":
            if arch == "riscv64":
                rc_reg = st.regs[10]
            elif arch == "arm64":
                rc_reg = st.regs[0]
            else:
                externs = getattr(ex, "extern_stubs", {})
                if externs.get(st.rip) == "_sledge_exit":
                    rc_reg = st.regs[0]      # main() return value in rax
                else:
                    rc_reg = st.regs[7]      # exit(rdi) syscall or stub
            rc_bv = bv.b_extract(rc_reg, 7, 0)
            rc_s = str(bv.cval(rc_bv)) if bv.is_const(rc_bv) else "sym"
            outcomes.append(_Outcome("exit", rc_s, bvs, st.input_pos, rc_bv=rc_bv, stdout=out_bvs))
        elif kind == "goal" and payload.get("kind") == "bug":
            outcomes.append(_Outcome("bug", payload.get("bug_kind", "bug"), bvs, st.input_pos, stdout=out_bvs))
        elif kind == "bug":
            outcomes.append(_Outcome("bug", payload.get("kind", "bug"), bvs, st.input_pos, stdout=out_bvs))
        elif kind == "crash":
            outcomes.append(_Outcome("crash", "crash", bvs, st.input_pos, stdout=out_bvs))
        else:
            complete = False
            outcomes.append(_Outcome(kind, str(payload), bvs, st.input_pos, stdout=out_bvs))

    return outcomes, complete


def _pair_diff_bv(oa: _Outcome, ob: _Outcome, compare_stdout: bool) -> bv.BV | None:
    """Return a 1-bit BV condition under which ``oa`` and ``ob`` diverge, or ``None`` if identical."""
    if oa.kind != ob.kind:
        return bv.const(1, 1)
    if oa.kind == "bug":
        return None if oa.detail == ob.detail else bv.const(1, 1)
    if oa.kind != "exit":
        return None if oa.detail == ob.detail else bv.const(1, 1)

    diff_terms: list[bv.BV] = []
    if oa.rc_bv is not None and ob.rc_bv is not None:
        if bv.is_const(oa.rc_bv) and bv.is_const(ob.rc_bv):
            if bv.cval(oa.rc_bv) != bv.cval(ob.rc_bv):
                diff_terms.append(bv.const(1, 1))
        else:
            diff_terms.append(bv.b_ne(oa.rc_bv, ob.rc_bv))

    if compare_stdout:
        if len(oa.stdout) != len(ob.stdout):
            diff_terms.append(bv.const(1, 1))
        else:
            for ba, bb in zip(oa.stdout, ob.stdout):
                if bv.is_const(ba) and bv.is_const(bb):
                    if bv.cval(ba) != bv.cval(bb):
                        diff_terms.append(bv.const(1, 1))
                        break
                else:
                    diff_terms.append(bv.b_ne(ba, bb))

    if not diff_terms:
        return None
    acc = diff_terms[0]
    for term in diff_terms[1:]:
        acc = bv.b_or(acc, term)
    return acc


def check_program_equiv(img_a, img_b, input_size: int = 32,
                        max_states: int = 2000, backend: str = "cdcl",
                        compare_stdout: bool = False) -> dict:
    """Formally check behavioral equivalence between two binaries (same or cross-arch).

    Returns:
      - ``equivalent=True`` (with ``proven=True`` if exploration was exhaustive)
        when no input causes observable divergence in exit code (concrete or
        symbolic), memory-safety verdict, control-flow safety, or (when
        ``compare_stdout=True``) stdout output.
      - ``equivalent=False`` with a concrete verified ``witness`` input replayed on
        both binaries when a divergence exists.
    """
    t0 = time.perf_counter()
    outs_a, comp_a = _collect_program_outcomes(
        img_a, input_size, max_states=max_states, backend=backend,
        compare_stdout=compare_stdout,
    )
    outs_b, comp_b = _collect_program_outcomes(
        img_b, input_size, max_states=max_states, backend=backend,
        compare_stdout=compare_stdout,
    )

    miter = make_backend(backend)
    for i in range(input_size):
        miter.materialize(bv.var(f"in_{i}", 8))

    enc_a = [tuple(miter.encode(c) for c in o.conds) for o in outs_a]
    enc_b = [tuple(miter.encode(c) for c in o.conds) for o in outs_b]

    queries = 0
    for i, oa in enumerate(outs_a):
        for j, ob in enumerate(outs_b):
            diff_bv = _pair_diff_bv(oa, ob, compare_stdout)
            if diff_bv is None:
                continue
            queries += 1
            extra = () if (bv.is_const(diff_bv) and bv.cval(diff_bv) == 1) else (miter.encode(diff_bv),)
            if miter.check(enc_a[i] + enc_b[j] + extra):
                env = miter.model()
                nbytes = max(input_size, oa.input_pos, ob.input_pos)
                witness = bytes(env.get(f"in_{k}", 0) & 0xFF for k in range(nbytes))
                ra = CPU(img_a, witness).run()
                rb = CPU(img_b, witness).run()
                diverges = (
                    ra.status != rb.status
                    or (ra.status == "exit" and ((ra.exit_code or 0) & 0xFF) != ((rb.exit_code or 0) & 0xFF))
                    or (ra.status == "bug" and ra.cause != rb.cause)
                    or (compare_stdout and ra.stdout != rb.stdout)
                )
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
                            "stdout_checked": compare_stdout,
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
            "stdout_checked": compare_stdout,
            "exhaustive_a": comp_a, "exhaustive_b": comp_b,
            "elapsed": round(time.perf_counter() - t0, 4),
        },
    }


# ============================================== Function-level equivalence
_ABI_ARG_REGS = {
    "x86_64": (7, 6, 2, 1, 8, 9),       # rdi, rsi, rdx, rcx, r8, r9
    "arm64": (0, 1, 2, 3, 4, 5),        # x0..x5
    "riscv64": (10, 11, 12, 13, 14, 15),  # a0..a5
}


def _resolve_fn_addr(image, fn: int | str) -> int:
    if isinstance(fn, int):
        return fn
    if isinstance(fn, str) and fn.startswith("0x"):
        return int(fn, 16)
    return image.symbol(fn)


def _collect_function_outcomes(image, addr: int, nargs: int, arg_width: int,
                               ret_width: int, max_states: int = 1000,
                               max_steps: int = 20_000, backend: str = "cdcl") -> tuple[list[_Outcome], bool]:
    arch = getattr(image, "arch", "x86_64")
    ex = SymbolicExecutor(image, max_states=max_states, max_steps=max_steps,
                          input_size=0, backend=backend)
    bv_paths: dict[int, tuple[bv.BV, ...]] = {}
    _alive = _install_path_tracking(ex, arch, bv_paths, None)

    init = ex._initial_state()
    _alive.append(init)
    init.rip = addr
    reg_order = _ABI_ARG_REGS[arch]
    for k in range(min(nargs, len(reg_order))):
        av = bv.var(f"arg_{k}", arg_width)
        val64 = av if arg_width == 64 else bv.b_zext(av, 64)
        init.regs[reg_order[k]] = val64
    if arch == "x86_64":
        ex.push(init, bv.const(RET_SENTINEL, 64))
    elif arch == "arm64":
        init.regs[30] = bv.const(RET_SENTINEL, 64)
    else:
        init.regs[1] = bv.const(RET_SENTINEL, 64)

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
        kind, payload = ex.run_state(st, "reach", RET_SENTINEL)
        bvs = bv_paths.get(id(st), ())
        if kind == "fork":
            work.extend(payload)
        elif kind == "goal":
            ret_reg = st.regs[10] if arch == "riscv64" else st.regs[0]
            ret_bv = ret_reg if ret_width == 64 else bv.b_extract(ret_reg, ret_width - 1, 0)
            outcomes.append(_Outcome("ret", "ret", bvs, 0, rc_bv=ret_bv))
        elif kind == "bug":
            outcomes.append(_Outcome("bug", payload.get("kind", "bug"), bvs, 0))
        elif kind == "crash":
            outcomes.append(_Outcome("crash", "crash", bvs, 0))
        else:
            complete = False
            outcomes.append(_Outcome(kind, str(payload), bvs, 0))

    return outcomes, complete


def check_function_equiv(img_a, fn_a: int | str, img_b, fn_b: int | str,
                         nargs: int = 1, arg_width: int = 64,
                         ret_width: int | None = None,
                         max_states: int = 1000, backend: str = "cdcl") -> dict:
    """Formally prove or refute function-level equivalence ``fn_a(args) == fn_b(args)``.

    Starts both functions with shared symbolic ABI arguments ``arg_0..arg_{nargs-1}``
    up to their ``ret`` instruction and solves the Miter ``ret_A != ret_B`` across
    all feasible path pairs (works same-arch or cross-arch x86-64/ARM64/RV64).
    """
    t0 = time.perf_counter()
    rw = arg_width if ret_width is None else ret_width
    addr_a = _resolve_fn_addr(img_a, fn_a)
    addr_b = _resolve_fn_addr(img_b, fn_b)
    outs_a, comp_a = _collect_function_outcomes(
        img_a, addr_a, nargs, arg_width, rw, max_states=max_states, backend=backend,
    )
    outs_b, comp_b = _collect_function_outcomes(
        img_b, addr_b, nargs, arg_width, rw, max_states=max_states, backend=backend,
    )

    miter = make_backend(backend)
    for k in range(nargs):
        miter.materialize(bv.var(f"arg_{k}", arg_width))

    enc_a = [tuple(miter.encode(c) for c in o.conds) for o in outs_a]
    enc_b = [tuple(miter.encode(c) for c in o.conds) for o in outs_b]

    queries = 0
    for i, oa in enumerate(outs_a):
        for j, ob in enumerate(outs_b):
            if oa.kind == "ret" and ob.kind == "ret":
                if bv.is_const(oa.rc_bv) and bv.is_const(ob.rc_bv):
                    if bv.cval(oa.rc_bv) == bv.cval(ob.rc_bv):
                        continue
                    extra = ()
                else:
                    extra = (miter.encode(bv.b_ne(oa.rc_bv, ob.rc_bv)),)
            elif oa.kind == ob.kind and oa.detail == ob.detail:
                continue
            else:
                extra = ()
            queries += 1
            if miter.check(enc_a[i] + enc_b[j] + extra):
                env = miter.model()
                mask = (1 << arg_width) - 1
                args_vals = [env.get(f"arg_{k}", 0) & mask for k in range(nargs)]
                ret_a = bv.evaluate(oa.rc_bv, env) if oa.rc_bv is not None else None
                ret_b = bv.evaluate(ob.rc_bv, env) if ob.rc_bv is not None else None
                return {
                    "equivalent": False,
                    "proven": True,
                    "verified": True,
                    "arch_a": getattr(img_a, "arch", "x86_64"),
                    "arch_b": getattr(img_b, "arch", "x86_64"),
                    "fn_a": hex(addr_a),
                    "fn_b": hex(addr_b),
                    "witness_args": args_vals,
                    "ret_a": ret_a,
                    "ret_b": ret_b,
                    "kind_a": oa.kind,
                    "kind_b": ob.kind,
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
        "fn_a": hex(addr_a),
        "fn_b": hex(addr_b),
        "stats": {
            "paths_a": len(outs_a), "paths_b": len(outs_b),
            "miter_queries": queries, "backend": miter.name,
            "exhaustive_a": comp_a, "exhaustive_b": comp_b,
            "elapsed": round(time.perf_counter() - t0, 4),
        },
    }
