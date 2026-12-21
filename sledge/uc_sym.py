"""Under-constrained function-level symbolic execution (``sledge run --func``).

Allows analysts to target any single function inside a large or dynamically
linked x86-64, ARM64, or RISC-V 64 binary without executing from ``_start``:

- Allocates redzone-guarded :class:`sledge.models.ShadowHeap` symbolic buffers
  for pointer arguments specified in ``buf_args``.
- Populates scalar arguments with symbolic bit-vectors ``arg_k``.
- Installs a synthetic return sentinel (``RET_SENTINEL``) so normal returns
  terminate cleanly while memory-safety bugs (``--goal bug``), reachability
  targets (``--goal reach:ADDR``), or control-flow hijacks (``--goal hijack``)
  are caught and concretely verified by replaying the exact same function call
  on :class:`sledge.cpu.CPU`.
"""

from __future__ import annotations

import time
from collections import deque

from . import bv
from .cpu import CPU
from .models import _ABI_SPEC
from .sym import SymbolicExecutor

RET_SENTINEL = 0xDEAD0000BEEF0000


def _resolve_target(image, fn: int | str) -> int:
    if isinstance(fn, int):
        return fn
    try:
        return int(fn, 0)
    except ValueError:
        return image.symbol(fn)


def explore_function(
    image,
    func: int | str,
    goal: str = "bug",
    extra_addr: int | None = None,
    nargs: int = 2,
    buf_args: tuple[int, ...] = (0,),
    buf_size: int = 32,
    arg_width: int = 64,
    max_states: int = 4000,
    max_steps: int = 50_000,
    loop_bound: int = 64,
    strategy: str = "bfs",
    backend: str = "cdcl",
    symbolic_memory: bool = False,
    time_limit: float | None = None,
) -> dict:
    """Symbolically execute ``func`` directly with symbolic buffers & scalar arguments."""
    t0 = time.perf_counter()
    arch = getattr(image, "arch", "x86_64")
    func_addr = _resolve_target(image, func)
    arg_regs, _ret_idx = _ABI_SPEC[arch]
    buf_arg_set = set(buf_args)

    ex = SymbolicExecutor(
        image,
        max_states=max_states,
        max_steps=max_steps,
        time_limit=time_limit,
        input_size=len(buf_arg_set) * buf_size,
        backend=backend,
        symbolic_memory=symbolic_memory,
        strategy=strategy,
        loop_bound=loop_bound,
    )

    init = ex._initial_state()
    init.rip = func_addr
    buf_specs: list[tuple[int, int, int, int]] = []  # (arg_idx, ptr, start_byte_idx, size)
    scalar_specs: list[tuple[int, str]] = []         # (arg_idx, var_name)
    byte_cursor = 0

    for k in range(min(nargs, len(arg_regs))):
        if k in buf_arg_set:
            ptr = init.heap.malloc(buf_size)
            for j in range(buf_size):
                init.mem[ptr + j] = ex._fresh_input_byte(byte_cursor + j)
            init.regs[arg_regs[k]] = bv.const(ptr, 64)
            buf_specs.append((k, ptr, byte_cursor, buf_size))
            byte_cursor += buf_size
        else:
            vname = f"arg_{k}"
            av = bv.var(vname, arg_width)
            ex.backend.materialize(av)
            init.regs[arg_regs[k]] = av if arg_width == 64 else bv.b_zext(av, 64)
            scalar_specs.append((k, vname))
    init.input_pos = byte_cursor

    # Install return sentinel so normal function exit halts cleanly
    if arch == "x86_64":
        ex.push(init, bv.const(RET_SENTINEL, 64))
    elif arch == "arm64":
        init.regs[30] = bv.const(RET_SENTINEL, 64)
    else:
        init.regs[1] = bv.const(RET_SENTINEL, 64)

    # Register RET_SENTINEL as a synthetic clean exit stub on the executor
    ex.extern_stubs = dict(getattr(ex, "extern_stubs", {}))
    ex.extern_stubs[RET_SENTINEL] = "_sledge_exit"

    work = deque([init])
    seen_pcs: set[int] = set()

    while work:
        if strategy == "bfs":
            st = work.popleft()
        elif strategy == "cov":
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
        ex.stats["states"] += 1
        if ex.stats["states"] > max_states:
            return {"found": False, "reason": "state limit", "func": hex(func_addr), "stats": ex._stats(t0)}
        if time_limit and time.perf_counter() - t0 > time_limit:
            return {"found": False, "reason": "time limit", "func": hex(func_addr), "stats": ex._stats(t0)}

        kind, payload = ex.run_state(st, goal, extra_addr)
        if kind == "fork":
            work.extend(payload)
        elif kind == "goal":
            res = _verify_function_goal(
                image, arch, func_addr, ex, st, payload,
                buf_specs, scalar_specs, arg_width, t0,
            )
            if res is not None:
                return res
        elif kind == "halt":
            ex.stats["halts"] += 1
        elif kind == "crash":
            ex.stats["crashes"] += 1
            ex.stats["last_crash"] = payload
        elif kind == "bug":
            ex.stats["bugs"] += 1
        elif kind == "unsupported":
            ex.stats["unsupported"] += 1
            ex.stats["last_unsupported"] = payload

    return {"found": False, "reason": "exhausted", "func": hex(func_addr), "stats": ex._stats(t0)}


def _verify_function_goal(
    image, arch: str, func_addr: int, ex, st, payload: dict,
    buf_specs: list[tuple[int, int, int, int]],
    scalar_specs: list[tuple[int, str]],
    arg_width: int, t0: float,
) -> dict | None:
    target: bv.BV = payload["target"]
    lit = payload.get("lit")
    constraints = st.path if lit is None else st.path + (lit,)
    if not ex.backend.check(constraints):
        return None
    env = ex.backend.model()
    arg_regs, _ = _ABI_SPEC[arch]
    mask = (1 << arg_width) - 1

    # Reconstruct exact concrete buffers & scalar args
    total_bytes = sum(sz for _, _, _, sz in buf_specs)
    flat_input = bytes(env.get(f"in_{i}", 0) & 0xFF for i in range(total_bytes))
    solved_buffers: dict[int, bytes] = {}
    solved_scalars: dict[int, int] = {}

    cpu = CPU(image, b"", max_steps=ex.max_steps, record=True)
    cpu.rip = func_addr
    cpu.extern_stubs = dict(getattr(cpu, "extern_stubs", {}))
    cpu.extern_stubs[RET_SENTINEL] = "_sledge_exit"

    for arg_idx, _sym_ptr, start_off, sz in buf_specs:
        chunk = flat_input[start_off:start_off + sz]
        solved_buffers[arg_idx] = chunk
        c_ptr = cpu.heap.malloc(sz)
        cpu.mem.write(c_ptr, chunk)
        cpu.regs[arg_regs[arg_idx]] = c_ptr

    for arg_idx, vname in scalar_specs:
        val = env.get(vname, 0) & mask
        solved_scalars[arg_idx] = val
        cpu.regs[arg_regs[arg_idx]] = val

    if arch == "x86_64":
        cpu._push(RET_SENTINEL)
    elif arch == "arm64":
        cpu.regs[30] = RET_SENTINEL
    else:
        cpu.regs[1] = RET_SENTINEL

    res = cpu.run()
    if payload["kind"] == "bug":
        tv = payload.get("bug_addr", 0)
        verified = (res.status == "bug")
    elif payload["kind"] == "execve":
        tv = 0
        verified = (res.status == "execve")
    else:
        tv = target.args[0] if target.op == "const" else bv.evaluate(target, env)
        hit = tv in cpu.visited
        verified = hit or (payload["kind"] == "hijack" and res.status == "crash" and res.pc == tv)

    out = {
        "found": True,
        "mode": "under_constrained_function",
        "func": hex(func_addr),
        "goal": payload["kind"],
        "input": flat_input,
        "input_hex": flat_input.hex(),
        "args": {
            "buffers": {str(k): v.hex() for k, v in solved_buffers.items()},
            "scalars": {str(k): v for k, v in solved_scalars.items()},
        },
        "target": tv,
        "controlled_offsets": sorted(ex._offsets(target)),
        "verified": bool(verified),
        "concrete": {
            "status": res.status,
            "pc": res.pc,
            "steps": res.steps,
            "stdout": res.stdout.decode("latin-1"),
            "cause": res.cause,
            "visited_goal": payload["kind"] in ("execve", "bug") or tv in cpu.visited,
        },
        "steps": st.steps,
        "stats": ex._stats(t0),
    }
    if payload["kind"] == "bug":
        out["bug"] = {
            "kind": payload.get("bug_kind", ""),
            "addr": payload.get("bug_addr", 0),
            "detail": payload.get("bug_detail", ""),
        }
    return out
