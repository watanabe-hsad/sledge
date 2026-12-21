#!/usr/bin/env python3
"""Run the vulnerability corpus across engines and write bench/RESULTS.md."""

from __future__ import annotations

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sledge.cli import parse_goal  # noqa: E402
from sledge.hybrid import HybridEngine  # noqa: E402
from sledge.loader import load  # noqa: E402
from sledge.rop import synthesize_execve  # noqa: E402
from sledge.sym import SymbolicExecutor  # noqa: E402

CASES = [
    ("stack_smash", "targets/bin/stack_smash", "hijack:win", "fork", 64,
     "x86-64 unbounded stack copy"),
    ("stack_smash_O1", "targets/bin/stack_smash_O1", "hijack:win", "fork", 64,
     "x86-64 -O1 partial overwrite"),
    ("dispatch", "targets/bin/dispatch", "hijack:win", "fork", 64,
     "x86-64 function pointer overflow"),
    ("license (fork)", "targets/bin/license", "reach:win", "fork", 8,
     "x86-64 32-bit hash check"),
    ("license (hybrid)", "targets/bin/license", "reach:win", "hybrid", 16,
     "x86-64 hash (fuzz + concolic)"),
    ("license_arm64", "targets/arm64/bin/license_arm64", "reach:win", "hybrid", 16,
     "ARM64 32-bit hash (hybrid)"),
    ("license_rv64", "targets/riscv64/bin/license_rv64", "reach:win", "hybrid", 16,
     "RISC-V 64 32-bit hash (hybrid)"),
    ("stack_arm64", "targets/arm64/bin/stack_arm64", "hijack:win", "fork", 64,
     "ARM64 saved LR (x30) overwrite"),
    ("dispatch_arm64", "targets/arm64/bin/dispatch_arm64", "hijack:win", "fork", 64,
     "ARM64 indirect blr hijack"),
    ("pointer_call (fork)", "targets/linux/bin/pointer_call", "hijack:win", "fork", 72,
     "symbolic address (refused)"),
    ("pointer_call", "targets/linux/bin/pointer_call", "hijack:win", "concolic", 72,
     "symbolic address"),
    ("getit_port", "targets/linux/bin/getit_port", "hijack:give_shell", "concolic", 64,
     "CSAW 2018 get_it"),
    ("mul_overflow", "targets/linux/bin/mul_overflow", "hijack:win", "fork", 264,
     "n vs 4*n bounds failure"),
    ("heap_overflow", "targets/linux/bin/heap_overflow", "hijack:win", "fork", 168,
     "adjacent-object overflow"),
    ("rop_only", "targets/linux/bin/rop_only", "rop", "rop", 512,
     "ROP to execve (no win)"),
    ("arx_cipher (x86-64)", "challenges/ctf_corpus/bin/x86_64/arx_cipher", "reach:win", "fork", 8,
     "4-round ARX block cipher"),
    ("arx_cipher (ARM64)", "challenges/ctf_corpus/bin/arm64/arx_cipher", "reach:win", "fork", 8,
     "ARM64 4-round ARX cipher"),
    ("switch_vm (x86-64)", "challenges/ctf_corpus/bin/x86_64/switch_vm", "reach:win", "fork", 8,
     "bytecode VM crackme"),
    ("switch_vm (ARM64)", "challenges/ctf_corpus/bin/arm64/switch_vm", "reach:win", "fork", 8,
     "ARM64 bytecode VM crackme"),
    ("bomb_recursion (x86-64)", "challenges/ctf_corpus/bin/x86_64/bomb_recursion", "reach:win", "bfs", 8,
     "CMU Bomb Phase 4 recursion"),
    ("bomb_recursion (ARM64)", "challenges/ctf_corpus/bin/arm64/bomb_recursion", "reach:win", "bfs", 8,
     "ARM64 Bomb Phase 4 recursion"),
    ("maze_ctf (x86-64)", "challenges/ctf_corpus/bin/x86_64/maze_ctf", "reach:win", "bfs", 12,
     "2D ASCII maze pathfinding"),
    ("maze_ctf (ARM64)", "challenges/ctf_corpus/bin/arm64/maze_ctf", "reach:win", "bfs", 12,
     "ARM64 2D ASCII maze"),
    ("bomb_cipher (x86-64)", "challenges/ctf_corpus/bin/x86_64/bomb_cipher", "reach:win", "sym-mem", 8,
     "CMU Bomb Phase 5 LUT (ITE)"),
    ("bomb_cipher (ARM64)", "challenges/ctf_corpus/bin/arm64/bomb_cipher", "reach:win", "sym-mem", 8,
     "ARM64 Bomb Phase 5 LUT (ITE)"),
]


def run_case(name, rel, goal, engine, size, kind):
    image = load(os.path.join(ROOT, rel))
    t0 = time.perf_counter()
    if engine == "rop":
        res = synthesize_execve(image, input_size=size)
        verified = bool(res.get("verified"))
        detail = f"offset {res.get('offset')}, {len(res.get('chain') or [])} words"
        note = "execve reached" if verified else res.get("reason", "failed")
        stats = res.get("probe", {})
    elif engine == "hybrid":
        gkind, addr = parse_goal(image, goal)
        res = HybridEngine(image, input_size=size, seed=0).explore(
            gkind, addr, fuzz_budget=64, max_rounds=6)
        verified = bool(res.get("verified"))
        stats = res.get("stats", {})
        detail = (f"{stats.get('execs', 0)} fuzz, "
                  f"{stats.get('edges', 0)} edges, "
                  f"{stats.get('concolic_runs', 0)} drills")
        note = ("verified" if verified else res.get("reason", "no path"))
    else:
        gkind, addr = parse_goal(image, goal)
        strat = "bfs" if engine == "bfs" else "dfs"
        smem = (engine == "sym-mem")
        ex = SymbolicExecutor(image, input_size=size, strategy=strat, symbolic_memory=smem)
        if engine == "concolic":
            res = ex.explore_concolic(gkind, addr, input_size=size)
        else:
            res = ex.explore(gkind, addr)
        verified = bool(res.get("verified"))
        stats = res.get("stats", {})
        if engine == "concolic":
            detail = (f"{stats.get('paths', 0)} paths, "
                      f"{stats.get('feasibility_queries', 0)} q, "
                      f"{stats.get('solver', {}).get('conflicts', 0)} conflicts")
        else:
            detail = (f"{stats.get('states', 0)} states, "
                      f"{stats.get('feasibility_queries', 0)} q, "
                      f"{stats.get('solver', {}).get('conflicts', 0)} conflicts")
        note = ("verified" if verified else res.get("reason", "no path"))
    elapsed = time.perf_counter() - t0
    return {"name": name, "goal": goal, "engine": engine, "kind": kind,
            "verified": verified, "detail": detail, "note": note,
            "elapsed": elapsed, "stats": stats}


def main() -> int:
    rows = [run_case(*case) for case in CASES]
    lines = ["# Sledge benchmark", "",
             "Generated by `python3 bench/run.py`.", "",
             "| target | type | engine | goal | result | cost | time |",
             "|---|---|---|---|---|---|---|"]
    for row in rows:
        mark = "**verified**" if row["verified"] else row["note"]
        lines.append(f"| `{row['name']}` | {row['kind']} | {row['engine']} | "
                     f"`{row['goal']}` | {mark} | {row['detail']} | "
                     f"{row['elapsed']*1000:.0f} ms |")
    failed = [r for r in rows
              if not r["verified"] and "refused" not in r["kind"]]
    refused = [r for r in rows if "refused" in r["kind"]]
    lines += ["", f"{sum(r['verified'] for r in rows)}/{len(rows)} targets verified"
              + (f" ({len(refused)} deliberate fork-engine refusal)." if refused else ".")]
    text = "\n".join(lines) + "\n"
    out = os.path.join(ROOT, "bench", "RESULTS.md")
    with open(out, "w") as fh:
        fh.write(text)
    print(text)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
