"""Command line interface: ``python -m sledge``."""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time

from .cpu import CPU
from .macho import MachO
from .sym import SymbolicExecutor
from . import x86


def load(path: str) -> MachO:
    return MachO(path)


def resolve(image: MachO, spec: str) -> int:
    try:
        return int(spec, 0)
    except ValueError:
        pass
    try:
        return image.symbol(spec)
    except KeyError:
        raise SystemExit(f"sledge: unknown symbol {spec!r} "
                         f"(have: {', '.join(sorted(image.symbols))})")


def parse_goal(image: MachO, spec: str):
    if spec == "hijack":
        return "hijack", None
    if spec.startswith("hijack:"):
        return "hijack", resolve(image, spec.split(":", 1)[1])
    if spec.startswith("reach:"):
        return "reach", resolve(image, spec.split(":", 1)[1])
    raise SystemExit("sledge: goal must be hijack, hijack:SYM or reach:SYM")


def label_of(image: MachO, addr: int) -> str:
    for name, value in image.symbols.items():
        if value == addr:
            return f" ({name.lstrip('_')})"
    return ""


def native_works() -> bool:
    try:
        return subprocess.run(["arch", "-x86_64", "/usr/bin/true"],
                              capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


def run_native(path: str, data: bytes, timeout: float = 10.0):
    return subprocess.run(["arch", "-x86_64", path], input=data,
                          capture_output=True, timeout=timeout)


def cmd_run(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    ex = SymbolicExecutor(image, max_states=args.max_states,
                          max_steps=args.max_steps, time_limit=args.time_limit,
                          trace=args.trace, prune=not args.no_prune)
    res = ex.explore(kind, addr)
    if args.json:
        out = dict(res)
        out.pop("input", None)
        print(json.dumps(out, indent=2))
        return 0 if res.get("found") and res.get("verified") else 1
    if not res.get("found"):
        print(f"[-] no path found ({res.get('reason')})")
        st = res.get("stats", {})
        print(f"    states={st.get('states')} forks={st.get('forks')} "
              f"clauses={st.get('clauses')} elapsed={st.get('elapsed')}s")
        return 1
    if kind == "hijack":
        goal = f"control-flow hijack -> rip = {res['target']:#x}{label_of(image, res['target'])}"
    else:
        goal = f"reach {res['target']:#x}{label_of(image, res['target'])}"
    print(f"[+] PATH FOUND: {goal}")
    print(f"    input      : {res['input_hex']}")
    if kind == "hijack":
        print(f"    controlled : input bytes {res['controlled_offsets']}")
    if res["concrete"]["visited_goal"]:
        how = f"executed {res['target']:#x}"
    else:
        how = f"crashed at {res['concrete']['pc']:#x} ({res['concrete']['cause']})"
    print(f"    verified   : {'yes' if res['verified'] else 'NO'} -- concrete x86-64 run {how}")
    if res["concrete"]["stdout"]:
        print(f"    stdout     : {res['concrete']['stdout']!r}")
    st = res["stats"]
    print(f"    cost       : {st['states']} states, {st['forks']} forks, "
          f"{st['feasibility_queries']} feasibility queries, "
          f"{st['solver']['conflicts']} conflicts, {st['elapsed']}s")
    if args.trace:
        cpu = CPU(image, res["input"], record=True)
        cpu.run()
        print("    trace      :")
        for pc in cpu.visited[-20:]:
            try:
                print(f"      {pc:#x}  {x86.decode(cpu.mem, pc)!r}")
            except x86.DecodeError:
                break
    return 0 if res.get("verified") else 1


def cmd_disasm(args) -> int:
    image = load(args.binary)
    text = image.text_section()
    start = resolve(image, args.start) if args.start else text.addr
    stop = resolve(image, args.stop) if args.stop else text.addr + text.size
    print("\n".join(x86.disasm(CPU(image).mem, start, stop)))
    return 0


def cmd_info(args) -> int:
    image = load(args.binary)
    print(f"file     : {image.path}")
    print(f"entry    : {image.entry:#x}")
    for seg in image.segments:
        if seg.vmsize:
            print(f"segment  : {seg.name:<12} {seg.vmaddr:#014x} +{seg.vmsize:#x} "
                  f"prot={seg.prot} file={seg.filesize:#x}")
    print("symbols  :")
    for name, value in sorted(image.symbols.items(), key=lambda kv: kv[1]):
        print(f"  {value:#014x}  {name}")
    return 0


def cmd_diff(args) -> int:
    image = load(args.binary)
    if not native_works():
        print("[-] native x86-64 execution unavailable (arch -x86_64 failed)")
        return 2
    rng = random.Random(args.seed)
    mismatches = 0
    for i in range(args.trials):
        data = bytes(rng.getrandbits(8) for _ in range(args.input_size))
        ours = CPU(image, data).run()
        native = run_native(args.binary, data)
        crashed_native = native.returncode < 0
        crashed_ours = ours.status == "crash"
        ok = native.stdout == ours.stdout and crashed_native == crashed_ours
        if ok and not crashed_native:
            ok = (ours.exit_code or 0) == (native.returncode & 0xFF)
        if not ok:
            mismatches += 1
            if mismatches <= 5:
                print(f"[!] mismatch #{i} input={data.hex()}\n"
                      f"    native rc={native.returncode} out={native.stdout[:40]!r}\n"
                      f"    sledge {ours.status} exit={ours.exit_code} "
                      f"out={ours.stdout[:40]!r} cause={ours.cause}")
    print(f"[=] differential: {args.trials - mismatches}/{args.trials} agree")
    return 0 if mismatches == 0 else 1


def cmd_fuzz(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    rng = random.Random(args.seed)
    hits = crashes = 0
    t0 = time.perf_counter()
    for _ in range(args.trials):
        data = bytes(rng.getrandbits(8) for _ in range(args.input_size))
        cpu = CPU(image, data, record=True)
        res = cpu.run()
        if res.status == "crash":
            crashes += 1
        if kind == "reach":
            if addr in cpu.visited:
                hits += 1
        elif addr is None:
            if res.status == "crash":
                hits += 1
        elif res.pc == addr or addr in cpu.visited:
            hits += 1
    dt = time.perf_counter() - t0
    print(f"[=] random search: {args.trials} trials, {hits} goal hits, "
          f"{crashes} crashes, {dt:.2f}s ({args.trials / dt:,.0f} exec/s)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sledge",
        description="Symbolic execution and exploit synthesis for real x86-64 Mach-O binaries.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="symbolically search for a goal")
    r.add_argument("binary")
    r.add_argument("--goal", default="hijack",
                   help="hijack | hijack:SYMBOL | reach:SYMBOL")
    r.add_argument("--max-states", type=int, default=200_000)
    r.add_argument("--max-steps", type=int, default=200_000)
    r.add_argument("--time-limit", type=float, default=None)
    r.add_argument("--trace", action="store_true")
    r.add_argument("--json", action="store_true")
    r.add_argument("--no-prune", action="store_true")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("disasm", help="disassemble the __TEXT segment")
    d.add_argument("binary")
    d.add_argument("--start")
    d.add_argument("--stop")
    d.set_defaults(func=cmd_disasm)

    i = sub.add_parser("info", help="segments, entry point and symbols")
    i.add_argument("binary")
    i.set_defaults(func=cmd_info)

    f = sub.add_parser("fuzz", help="random search baseline")
    f.add_argument("binary")
    f.add_argument("--goal", default="reach:win")
    f.add_argument("--trials", type=int, default=100_000)
    f.add_argument("--input-size", type=int, default=64)
    f.add_argument("--seed", type=int, default=0)
    f.set_defaults(func=cmd_fuzz)

    x = sub.add_parser("diff", help="differential test interpreter vs real CPU")
    x.add_argument("binary")
    x.add_argument("--trials", type=int, default=200)
    x.add_argument("--input-size", type=int, default=64)
    x.add_argument("--seed", type=int, default=1)
    x.set_defaults(func=cmd_diff)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
