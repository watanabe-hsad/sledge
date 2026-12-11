"""Command line interface: ``python -m sledge``."""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time

import shutil

from .cpu import CPU
from .loader import load
from .sym import SymbolicExecutor
from .rop import synthesize_execve, describe
from . import x86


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


def parse_goal(image, spec: str):
    if spec == "execve":
        return "execve", None
    if spec == "hijack":
        return "hijack", None
    if spec.startswith("hijack:"):
        return "hijack", resolve(image, spec.split(":", 1)[1])
    if spec.startswith("reach:"):
        return "reach", resolve(image, spec.split(":", 1)[1])
    raise SystemExit("sledge: goal must be hijack, hijack:SYM or reach:SYM")


def label_of(image, addr: int) -> str:
    for name, value in image.symbols.items():
        if value == addr:
            return f" ({name.lstrip('_')})"
    return ""


def native_command(image, path: str, timeout: int = 5):
    """How to execute the target on this host, or None."""
    if getattr(image, "abi", "macho") == "macho":
        return ["arch", "-x86_64", path]
    if sys.platform.startswith("linux"):
        return [path]
    if shutil.which("docker"):
        directory = os.path.dirname(os.path.abspath(path))
        base = os.path.basename(path)
        # --label + in-container timeout: a killed client can never leave an
        # orphan container looping forever.
        return ["docker", "run", "--rm", "--platform", "linux/amd64", "-i",
                "--label", "sledge=1",
                "-v", f"{directory}:/w:ro", "-w", "/w", "alpine:3.20",
                "sh", "-c", f"timeout {timeout} ./{base}"]
    return None


def run_native(image, path: str, data: bytes, timeout: float = 20.0):
    cmd = native_command(image, path, timeout=max(2, int(timeout) - 1))
    if cmd is None:
        raise RuntimeError("no native execution path for this format")
    return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)


def cmd_run(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    ex = SymbolicExecutor(image, max_states=args.max_states,
                          max_steps=args.max_steps, time_limit=args.time_limit,
                          trace=args.trace, prune=not args.no_prune,
                          input_size=args.input_size)
    if args.engine == "concolic":
        res = ex.explore_concolic(kind, addr, input_size=args.input_size,
                                  max_paths=args.max_paths)
    else:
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
    if kind == "execve":
        goal = "execve syscall reached (shell)"
    elif kind == "hijack":
        goal = f"control-flow hijack -> rip = {res['target']:#x}{label_of(image, res['target'])}"
    else:
        goal = f"reach {res['target']:#x}{label_of(image, res['target'])}"
    print(f"[+] PATH FOUND: {goal}")
    print(f"    input      : {res['input_hex']}")
    if kind == "hijack":
        print(f"    controlled : input bytes {res['controlled_offsets']}")
    if res["concrete"]["status"] == "execve":
        how = "execve syscall reached"
    elif res["concrete"]["visited_goal"]:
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
    rng = random.Random(args.seed)
    if native_command(image, args.binary) is None:
        print("[-] no native execution path (need Rosetta for Mach-O or Docker for ELF)")
        return 2
    mismatches = 0
    skipped = 0
    for i in range(args.trials):
        data = bytes(rng.getrandbits(8) for _ in range(args.input_size))
        ours = CPU(image, data).run()
        try:
            native = run_native(image, args.binary, data, timeout=5.0)
        except subprocess.TimeoutExpired:
            skipped += 1
            continue
        # direct exec reports -signal; docker reports 128+signal
        crashed_native = native.returncode < 0 or native.returncode >= 128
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
    checked = args.trials - skipped
    print(f"[=] differential: {checked - mismatches}/{checked} agree"
          f" ({skipped} native timeouts skipped)")
    return 0 if mismatches == 0 else 1


def cmd_rop(args) -> int:
    image = load(args.binary)
    res = synthesize_execve(image, input_size=args.input_size)
    if args.json:
        out = dict(res)
        payload = out.pop("payload", None)
        out["payload_hex"] = payload.hex() if payload else None
        print(json.dumps(out, indent=2, default=str))
        return 0 if res.get("verified") else 1
    if not res.get("found"):
        print(f"[-] {res['reason']}")
        return 1
    print(f"[+] ROP chain -> execve(\"/bin/sh\"): rip offset {res['offset']}")
    for line in describe(image, res["chain"]):
        print(f"    {line}")
    print(f"    verified   : {'yes' if res['verified'] else 'NO'} "
          f"-- concrete {res['concrete']['status']} (rax=59)")
    if args.native:
        native = run_native(image, args.binary,
                            res["payload"] + b"\necho PWNED\n", timeout=30)
        print(f"    native     : rc={native.returncode} stdout={native.stdout!r}")
    return 0 if res.get("verified") else 1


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
                   help="hijack | hijack:SYMBOL | reach:SYMBOL | execve")
    r.add_argument("--engine", choices=("sym", "concolic"), default="sym",
                   help="sym: fork explorer; concolic: model-guided addresses")
    r.add_argument("--max-paths", type=int, default=2000)
    r.add_argument("--input-size", type=int, default=64)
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

    rp = sub.add_parser("rop", help="synthesize an execve(\"/bin/sh\") ROP chain")
    rp.add_argument("binary")
    rp.add_argument("--input-size", type=int, default=512)
    rp.add_argument("--native", action="store_true")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_rop)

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
