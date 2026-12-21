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

from .audit import audit_binary, checksec
from .cpu import CPU
from .decompile import decompile_function
from .equiv import check_function_equiv, check_program_equiv
from .hybrid import CoverageFuzzer, HybridEngine
from .ir import pretty as ir_pretty, summarize_block
from .lift_arm64 import lift_block as lift_arm64_block
from .lift_riscv64 import lift_block as lift_riscv64_block
from .lift_x86 import lift_block as lift_x86_block
from .loader import load
from .mcp_server import serve_stdio
from .minimize import minimize_input
from .patch import patch_binary
from .report import generate_html_report
from .sarif import audit_to_sarif
from .sym import SymbolicExecutor
from .taint import trace_taint
from .uc_sym import explore_function
from .rop import synthesize_execve, describe
from . import arm64, riscv64, x86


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
    if spec == "bug":
        return "bug", None
    if spec == "hijack":
        return "hijack", None
    if spec.startswith("hijack:"):
        return "hijack", resolve(image, spec.split(":", 1)[1])
    if spec.startswith("reach:"):
        return "reach", resolve(image, spec.split(":", 1)[1])
    raise SystemExit("sledge: goal must be hijack, hijack:SYM, reach:SYM, bug, or execve")


def label_of(image, addr: int) -> str:
    for name, value in image.symbols.items():
        if value == addr:
            return f" ({name.lstrip('_')})"
    return ""


def native_command(image, path: str, timeout: int = 5):
    """How to execute the target on this host, or None."""
    if getattr(image, "abi", "macho") == "macho":
        if getattr(image, "arch", "x86_64") == "arm64":
            return [path]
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
                "timeout", str(timeout), f"./{base}"]
    return None


def run_native(image, path: str, data: bytes, timeout: float = 20.0):
    cmd = native_command(image, path, timeout=max(2, int(timeout) - 1))
    if cmd is None:
        raise RuntimeError("no native execution path for this format")
    return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)


def cmd_run(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    if getattr(args, "target_func", None):
        buf_args = tuple(int(x) for x in args.buf_args.split(",") if x.strip()) if args.buf_args else ()
        res = explore_function(
            image, args.target_func, goal=kind, extra_addr=addr,
            nargs=args.nargs, buf_args=buf_args, buf_size=args.buf_size,
            max_states=args.max_states, max_steps=args.max_steps,
            loop_bound=args.loop_bound or 64,
            strategy=getattr(args, "strategy", "bfs"),
            backend=args.backend,
            symbolic_memory=getattr(args, "sym_mem", False),
            time_limit=args.time_limit,
        )
    elif args.engine == "hybrid":
        hyb = HybridEngine(image, input_size=args.input_size, seed=args.seed,
                           backend=args.backend, max_steps=args.max_steps,
                           time_limit=args.time_limit)
        res = hyb.explore(kind, addr)
    else:
        ex = SymbolicExecutor(image, max_states=args.max_states,
                              max_steps=args.max_steps, time_limit=args.time_limit,
                              trace=args.trace, prune=not args.no_prune,
                              input_size=args.input_size, backend=args.backend,
                              symbolic_memory=getattr(args, "sym_mem", False),
                              strategy=getattr(args, "strategy", "dfs"),
                              loop_bound=getattr(args, "loop_bound", 0))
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
        print(f"    stats      : {st}")
        return 1
    if kind == "execve":
        goal = "execve syscall reached"
    elif kind == "bug":
        bug = res.get("bug", {})
        goal = f"memory safety violation ({bug.get('kind', 'bug')}) at {res['target']:#x}"
    elif kind == "hijack":
        goal = f"control-flow hijack -> rip = {res['target']:#x}{label_of(image, res['target'])}"
    else:
        goal = f"reach {res['target']:#x}{label_of(image, res['target'])}"
    print(f"[+] PATH FOUND: {goal}")
    print(f"    input      : {res['input_hex']}")
    if kind == "hijack" and res.get("controlled_offsets"):
        print(f"    controlled : input bytes {res['controlled_offsets']}")
    if kind == "bug" and res.get("bug", {}).get("detail"):
        print(f"    detail     : {res['bug']['detail']}")
    if res["concrete"]["status"] == "execve":
        how = "execve syscall reached"
    elif res["concrete"]["status"] == "bug":
        how = f"memory safety bug ({res['concrete']['cause']})"
    elif res["concrete"]["visited_goal"]:
        how = f"executed {res['target']:#x}"
    else:
        how = f"crashed at {res['concrete']['pc']:#x} ({res['concrete']['cause']})"
    arch_label = getattr(image, "arch", "x86_64").replace("_", "-")
    print(f"    verified   : {'yes' if res['verified'] else 'NO'} -- concrete {arch_label} run {how}")
    if res["concrete"]["stdout"]:
        print(f"    stdout     : {res['concrete']['stdout']!r}")
    st = res["stats"]
    if args.engine == "hybrid":
        print(f"    cost       : {st.get('execs', st.get('fuzz_execs', 0))} fuzz execs, "
              f"{st.get('edges', 0)} edges, {st.get('concolic_runs', 0)} concolic drills, "
              f"{st.get('elapsed')}s")
    else:
        print(f"    cost       : {st['states']} states, {st['forks']} forks, "
              f"{st['feasibility_queries']} feasibility queries, "
              f"{st['solver'].get('conflicts', 0)} conflicts, "
              f"backend={st.get('backend', 'cdcl')}, {st['elapsed']}s")
    if args.trace:
        cpu = CPU(image, res["input"], record=True)
        cpu.run()
        arch = getattr(image, "arch", "x86_64")
        print("    trace      :")
        for pc in cpu.visited[-20:]:
            try:
                ins = (riscv64.decode(cpu.mem, pc) if arch == "riscv64"
                       else (arm64.decode(cpu.mem, pc) if arch == "arm64"
                             else x86.decode(cpu.mem, pc)))
                print(f"      {pc:#x}  {ins!r}")
            except (x86.DecodeError, arm64.DecodeError, riscv64.DecodeError):
                break
    return 0 if res.get("verified") else 1


def cmd_disasm(args) -> int:
    image = load(args.binary)
    text = image.text_section()
    start = resolve(image, args.start) if args.start else text.addr
    stop = resolve(image, args.stop) if args.stop else text.addr + text.size
    mem = CPU(image).mem
    arch = getattr(image, "arch", "x86_64")
    if arch == "arm64":
        print("\n".join(arm64.disasm(mem, start, stop)))
    elif arch == "riscv64":
        print("\n".join(riscv64.disasm(mem, start, stop)))
    else:
        print("\n".join(x86.disasm(mem, start, stop)))
    return 0


def cmd_minimize(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    if args.input_hex:
        raw = bytes.fromhex(args.input_hex)
        ctrl = []
    else:
        if args.engine == "hybrid":
            res = HybridEngine(image, input_size=args.input_size).explore(kind, addr)
        else:
            ex = SymbolicExecutor(image, input_size=args.input_size, backend=args.backend)
            res = (ex.explore_concolic(kind, addr, input_size=args.input_size)
                   if args.engine == "concolic" else ex.explore(kind, addr))
        if not res.get("found"):
            print(f"[-] no path found ({res.get('reason')})")
            return 1
        raw = res["input"]
        ctrl = res.get("controlled_offsets", [])
    out = minimize_input(image, raw, kind, addr, controlled_offsets=ctrl)
    if args.json:
        j = dict(out)
        j.pop("minimal_input", None)
        print(json.dumps(j, indent=2))
        return 0 if out["verified"] else 1
    print(f"[+] minimized  : {out['original_len']} B -> {out['minimal_len']} B "
          f"(trimmed {out.get('trimmed_bytes', 0)} B, zeroed {out.get('zeroed_bytes', 0)} B, "
          f"{out['replay_runs']} replays)")
    print(f"    minimal_hex: {out['minimal_hex']}")
    print(f"    verified   : {'yes' if out['verified'] else 'NO'}")
    for item in out["active_bytes"]:
        print(f"      byte[{item['offset']:>2}] = 0x{item['hex']} ({item['ascii']!r})  role={item['role']}")
    return 0 if out["verified"] else 1


def cmd_report(args) -> int:
    image = load(args.binary)
    kind, addr = parse_goal(image, args.goal)
    if args.engine == "hybrid":
        res = HybridEngine(image, input_size=args.input_size, backend=args.backend).explore(kind, addr)
    else:
        ex = SymbolicExecutor(image, input_size=args.input_size, backend=args.backend)
        res = (ex.explore_concolic(kind, addr, input_size=args.input_size)
               if args.engine == "concolic" else ex.explore(kind, addr))
    html_doc = generate_html_report(image, res, kind, addr, engine=args.engine,
                                    minimize=not args.no_minimize)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(html_doc)
    print(f"[+] HTML report written to {args.out} ({len(html_doc):,} bytes, "
          f"found={res.get('found')}, verified={res.get('verified')})")
    return 0 if res.get("found") and res.get("verified") else 1


def cmd_decompile(args) -> int:
    image = load(args.binary)
    start = resolve(image, args.target_func) if args.target_func else image.entry
    out = decompile_function(image, start=start, name=args.target_func,
                             max_blocks=args.max_blocks)
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print(out["code"])
    return 0


def cmd_equiv(args) -> int:
    img_a = load(args.binary_a)
    img_b = load(args.binary_b)
    if args.target_func:
        if ":" in args.target_func:
            fn_a, fn_b = args.target_func.split(":", 1)
        else:
            fn_a = fn_b = args.target_func
        res = check_function_equiv(
            img_a, fn_a, img_b, fn_b, nargs=args.nargs,
            arg_width=args.width, max_states=args.max_states, backend=args.backend,
        )
    else:
        res = check_program_equiv(
            img_a, img_b, input_size=args.input_size,
            max_states=args.max_states, backend=args.backend,
            compare_stdout=args.compare_stdout,
        )
    if args.json:
        out = dict(res)
        out.pop("witness", None)
        print(json.dumps(out, indent=2))
        return 0 if res["equivalent"] else 1
    st = res["stats"]
    if res["equivalent"]:
        tag = "PROVEN EQUIVALENT" if res["proven"] else "EQUIVALENT (bounded)"
        print(f"[+] {tag}: {args.binary_a} ({res['arch_a']}) == {args.binary_b} ({res['arch_b']})")
        print(f"    cost       : {st['paths_a']} x {st['paths_b']} paths, "
              f"{st['miter_queries']} miter queries, backend={st['backend']}, {st['elapsed']}s")
        return 0
    print(f"[!] DIVERGENCE FOUND: {args.binary_a} ({res['arch_a']}) != {args.binary_b} ({res['arch_b']})")
    if "witness_args" in res:
        print(f"    witness    : args={res['witness_args']} ret_a={res['ret_a']} ret_b={res['ret_b']}")
    else:
        print(f"    witness    : {res['witness_hex']}")
        oa, ob = res["outcome_a"], res["outcome_b"]
        print(f"    binary A   : status={oa['status']} exit={oa['exit_code']} cause={oa['cause']!r} out={oa['stdout']!r}")
        print(f"    binary B   : status={ob['status']} exit={ob['exit_code']} cause={ob['cause']!r} out={ob['stdout']!r}")
    print(f"    cost       : {st['paths_a']} x {st['paths_b']} paths, "
          f"{st['miter_queries']} miter queries, backend={st['backend']}, {st['elapsed']}s")
    return 1


def cmd_audit(args) -> int:
    image = load(args.binary)
    res = audit_binary(image, input_size=args.input_size,
                       time_limit=args.time_limit, backend=args.backend)
    if getattr(args, "sarif", None):
        sarif_doc = audit_to_sarif(res)
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(sarif_doc, fh, indent=2)
    fail_rc = 1 if (getattr(args, "fail_on_finding", False) and res.get("findings")) else 0
    if args.json:
        print(json.dumps(res, indent=2))
        return fail_rc
    cs = res["checksec"]
    print(f"[=] Sledge Security Audit: {res['binary']}")
    print(f"    arch/abi   : {cs['arch']} ({cs['abi']})  dynamic={'yes' if cs['dynamic'] else 'no'}")
    print(f"    hardening  : PIE={'on' if cs['pie'] else 'OFF'}  "
          f"NX={'on' if cs['nx'] else 'OFF'}  "
          f"RELRO={'on' if cs.get('relro') else 'off'}  "
          f"Canary={'on' if cs['canary'] else 'OFF'}  "
          f"CET={'on' if cs['cet_ibt'] else 'off'}")
    print(f"    surface    : {cs['indirect_calls']} indirect calls, "
          f"{len(cs['dangerous_sinks'])} dangerous imports")
    for sink in cs["dangerous_sinks"]:
        print(f"      - {sink['symbol']}: {sink['reason']}")
    print(f"    verdict    : {res['verdict']} ({len(res['findings'])} verified findings, {res['elapsed']}s)")
    if getattr(args, "sarif", None):
        print(f"    sarif      : written to {args.sarif}")
    for idx, f in enumerate(res["findings"], 1):
        if f["class"] == "memory_safety":
            print(f"      [{idx}] MEMORY SAFETY ({f['kind']}): {f['detail']}")
            print(f"          minimal_input ({f['minimal_len']}B): {f['minimal_hex']}")
        else:
            print(f"      [{idx}] CONTROL-FLOW HIJACK: controlled input bytes {f['controlled_offsets']}")
            print(f"          verified_input: {f['input_hex']}")
    return fail_rc


def cmd_patch(args) -> int:
    image = load(args.binary)
    ops: list[dict] = []
    for spec in (args.nop or []):
        if ":" in spec:
            a_s, l_s = spec.split(":", 1)
            ops.append({"kind": "nop", "addr": resolve(image, a_s), "length": int(l_s, 0)})
        else:
            ops.append({"kind": "nop", "addr": resolve(image, spec)})
    for spec in (args.ret0 or []):
        ops.append({"kind": "ret0", "addr": resolve(image, spec)})
    for spec in (args.invert_branch or []):
        ops.append({"kind": "invert_branch", "addr": resolve(image, spec)})
    for spec in (args.bytes or []):
        a_s, h_s = spec.split(":", 1)
        ops.append({"kind": "bytes", "addr": resolve(image, a_s), "data": bytes.fromhex(h_s)})
    if not ops:
        raise SystemExit("sledge patch: specify at least one --nop, --ret0, --invert-branch, or --bytes")

    v_kind, v_addr = parse_goal(image, args.verify_goal) if args.verify_goal else (None, None)
    trig = bytes.fromhex(args.trigger_hex) if args.trigger_hex else None
    res = patch_binary(
        image, args.out, ops,
        verify_goal=v_kind, verify_addr=v_addr, trigger_input=trig,
        run_equiv=args.check_equiv, equiv_input_size=args.input_size,
    )
    patch_rc = 0
    if "trigger_check" in res and not res["trigger_check"]["verified_fixed"]:
        patch_rc = 1
    if args.json:
        print(json.dumps(res, indent=2))
        return patch_rc
    print(f"[+] patched ({res['arch']}): {res['source']} -> {res['output']}")
    for p_item in res["patches"]:
        print(f"    {p_item['kind']:<14} @ {p_item['vaddr']} (file {p_item['fileoff']}): "
              f"{p_item['old_hex']} -> {p_item['new_hex']}")
    if "trigger_check" in res:
        tc = res["trigger_check"]
        print(f"    trigger_check  : orig={tc['original_status']} -> patched={tc['patched_status']} "
              f"(verified_fixed={'YES' if tc['verified_fixed'] else 'NO'})")
    if "equiv" in res:
        eq = res["equiv"]
        print(f"    formal_equiv   : equivalent={eq['equivalent']} (proven={eq['proven']})")
    return patch_rc


def cmd_mcp(args) -> int:
    return serve_stdio(root_dir=getattr(args, "root", None))


def cmd_ir(args) -> int:
    image = load(args.binary)
    arch = getattr(image, "arch", "x86_64")
    start = resolve(image, args.start) if args.start else image.entry
    cpu = CPU(image)
    if arch == "arm64":
        insns, stmts = lift_arm64_block(cpu.mem, start, max_insns=args.max_insns)
    elif arch == "riscv64":
        insns, stmts = lift_riscv64_block(cpu.mem, start, max_insns=args.max_insns)
    else:
        insns, stmts = lift_x86_block(cpu.mem, start, max_insns=args.max_insns)
    print(f"; block {start:#x} ({arch}: {len(insns)} insns -> {len(stmts)} IR stmts)")
    for insn in insns:
        print(f";   {insn!r}")
    print(ir_pretty(stmts))
    if args.summary:
        s = summarize_block(stmts, arch=arch)
        sp_lbl = "delta_sp" if arch in ("arm64", "riscv64") else "delta_rsp"
        print(f"; summary: terminator={s['terminator']} {sp_lbl}={s['delta_rsp']}")
        for rname, expr in s["writes"].items():
            print(f";   {rname} <- {expr}")
    return 0


def cmd_taint(args) -> int:
    image = load(args.binary)
    data = bytes.fromhex(args.input_hex) if args.input_hex else b"A" * args.input_size
    res = trace_taint(image, data, max_steps=args.max_steps)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"[+] taint trace ({res['arch']}): {res['steps']} steps, status={res['status']}, {res['elapsed']}s")
    print(f"    tainted branches     : {len(res['tainted_branches'])}")
    for b in res["tainted_branches"][:8]:
        print(f"      {b['pc']:#x} {b['op']:<6} taken={b['taken']} <- bytes {b['offsets']}")
    if res["tainted_addresses"]:
        print(f"    tainted addresses    : {len(res['tainted_addresses'])}")
        for a in res["tainted_addresses"][:8]:
            print(f"      {a['pc']:#x} addr={a['resolved']:#x} <- bytes {a['offsets']}")
    if res["tainted_control_flow"]:
        print(f"    tainted control flow : {len(res['tainted_control_flow'])}")
        for c in res["tainted_control_flow"][:8]:
            print(f"      {c['pc']:#x} {c['op']:<5} target={c['resolved']:#x} <- bytes {c['offsets']}")
    if res["byte_influence"]:
        print(f"    byte influence       : {len(res['byte_influence'])} active input offsets")
        for off, roles in list(res["byte_influence"].items())[:16]:
            print(f"      byte[{off:>2}] -> {', '.join(roles)}")
    return 0


def cmd_info(args) -> int:
    image = load(args.binary)
    print(f"file     : {image.path}")
    print(f"arch     : {getattr(image, 'arch', 'x86_64')} ({getattr(image, 'abi', 'macho')})")
    print(f"entry    : {image.entry:#x}")
    if getattr(image, "is_pie", False):
        print(f"pie_base : {image.pie_base:#x}")
    for seg in image.segments:
        if seg.vmsize:
            print(f"segment  : {seg.name:<12} {seg.vmaddr:#014x} +{seg.vmsize:#x} "
                  f"prot={seg.prot} file={seg.filesize:#x}")
    if getattr(image, "stub_for", None):
        print("imports  :")
        for name, stub in sorted(image.stub_for.items(), key=lambda kv: kv[1]):
            print(f"  {stub:#014x}  {name} (modeled)")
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
    if args.guided:
        fuzzer = CoverageFuzzer(image, input_size=args.input_size, seed=args.seed)
        res = fuzzer.run(kind, addr, trials=args.trials)
        st = res["stats"]
        if res["found"]:
            print(f"[+] coverage-guided fuzz HIT ({kind}): input={res['input_hex']}")
            print(f"    stats: {st['execs']} execs, {st['edges']} edges, "
                  f"{st['corpus']} corpus, {st['dict_tokens']} cmp tokens, "
                  f"{st['elapsed']}s ({st['execs_per_sec']:,.0f} exec/s)")
            return 0
        print(f"[-] coverage-guided fuzz: {st['execs']} execs, 0 goal hits, "
              f"{st['edges']} edges, {st['corpus']} corpus, {st['crashes']} crashes, "
              f"{st['elapsed']}s ({st['execs_per_sec']:,.0f} exec/s)")
        return 1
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
        elif kind == "bug":
            if res.status == "bug":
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
        description="Tri-architecture (x86-64, ARM64, RISC-V 64) symbolic/hybrid binary analysis, decompiler, formal verifier, and auditor.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="symbolically or hybrid-search for a goal")
    r.add_argument("binary")
    r.add_argument("--goal", default="hijack",
                   help="hijack | hijack:SYMBOL | reach:SYMBOL | bug | execve")
    r.add_argument("--engine", choices=("sym", "concolic", "hybrid"), default="sym",
                   help="sym: fork explorer; concolic: model-guided; hybrid: coverage fuzz + concolic")
    r.add_argument("--backend", choices=("cdcl", "z3", "auto"), default="cdcl",
                   help="constraint solver backend")
    r.add_argument("--max-paths", type=int, default=2000)
    r.add_argument("--input-size", type=int, default=64)
    r.add_argument("--max-states", type=int, default=200_000)
    r.add_argument("--max-steps", type=int, default=200_000)
    r.add_argument("--time-limit", type=float, default=None)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--trace", action="store_true")
    r.add_argument("--json", action="store_true")
    r.add_argument("--no-prune", action="store_true")
    r.add_argument("--sym-mem", action="store_true",
                   help="enable bounded ITE symbolic memory reads in fork mode")
    r.add_argument("--strategy", choices=("dfs", "bfs", "cov"), default="dfs",
                   help="path exploration strategy for fork engine (dfs | bfs | cov)")
    r.add_argument("--loop-bound", type=int, default=0,
                   help="max per-PC visits per state before pruning backedges (0=unlimited)")
    r.add_argument("--func", dest="target_func",
                   help="under-constrained function-level execution starting at SYM or HEX address")
    r.add_argument("--nargs", type=int, default=2,
                   help="number of symbolic arguments when using --func")
    r.add_argument("--buf-args", default="0",
                   help="comma-separated argument indices to back with symbolic ShadowHeap buffers (e.g. '0' or '0,1')")
    r.add_argument("--buf-size", type=int, default=32,
                   help="byte size of each symbolic buffer allocated for --buf-args")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("disasm", help="disassemble the text section")
    d.add_argument("binary")
    d.add_argument("--start")
    d.add_argument("--stop")
    d.set_defaults(func=cmd_disasm)

    ir_p = sub.add_parser("ir", help="lift a basic block to Micro-IR and summarize semantics")
    ir_p.add_argument("binary")
    ir_p.add_argument("--start", help="symbol name or hex address (default: entry)")
    ir_p.add_argument("--max-insns", type=int, default=32)
    ir_p.add_argument("--summary", action="store_true", help="print algebraic block summary")
    ir_p.set_defaults(func=cmd_ir)

    i = sub.add_parser("info", help="segments, entry point, imports and symbols")
    i.add_argument("binary")
    i.set_defaults(func=cmd_info)

    rp = sub.add_parser("rop", help="synthesize an execve(\"/bin/sh\") ROP chain")
    rp.add_argument("binary")
    rp.add_argument("--input-size", type=int, default=512)
    rp.add_argument("--native", action="store_true")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_rop)

    f = sub.add_parser("fuzz", help="coverage-guided or random fuzzing")
    f.add_argument("binary")
    f.add_argument("--goal", default="reach:win")
    f.add_argument("--guided", action="store_true",
                   help="enable edge-coverage + CMP-dictionary guided fuzzing")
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

    m = sub.add_parser("minimize", help="Delta Debugging minimization and per-byte role attribution")
    m.add_argument("binary")
    m.add_argument("--goal", default="reach:win")
    m.add_argument("--input-hex", help="existing hex input (otherwise runs solver first)")
    m.add_argument("--engine", choices=("sym", "concolic", "hybrid"), default="sym")
    m.add_argument("--backend", choices=("cdcl", "z3", "auto"), default="cdcl")
    m.add_argument("--input-size", type=int, default=64)
    m.add_argument("--json", action="store_true")
    m.set_defaults(func=cmd_minimize)

    rep = sub.add_parser("report", help="generate a standalone interactive HTML analysis report")
    rep.add_argument("binary")
    rep.add_argument("--goal", default="reach:win")
    rep.add_argument("--engine", choices=("sym", "concolic", "hybrid"), default="sym")
    rep.add_argument("--backend", choices=("cdcl", "z3", "auto"), default="cdcl")
    rep.add_argument("--input-size", type=int, default=64)
    rep.add_argument("--out", default="sledge_report.html")
    rep.add_argument("--no-minimize", action="store_true")
    rep.set_defaults(func=cmd_report)

    t_p = sub.add_parser("taint", help="zero-solver byte-level dynamic taint analysis")
    t_p.add_argument("binary")
    t_p.add_argument("--input-hex", help="hex input bytes to trace")
    t_p.add_argument("--input-size", type=int, default=64)
    t_p.add_argument("--max-steps", type=int, default=100_000)
    t_p.add_argument("--json", action="store_true")
    t_p.set_defaults(func=cmd_taint)

    dec_p = sub.add_parser("decompile", help="decompile a function (x86-64 or ARM64) to C-like pseudocode")
    dec_p.add_argument("binary")
    dec_p.add_argument("--func", dest="target_func", help="symbol name or hex address (default: entry)")
    dec_p.add_argument("--max-blocks", type=int, default=32)
    dec_p.add_argument("--json", action="store_true")
    dec_p.set_defaults(func=cmd_decompile)

    eq_p = sub.add_parser("equiv", help="formally prove equivalence or find a patch/divergence witness")
    eq_p.add_argument("binary_a")
    eq_p.add_argument("binary_b")
    eq_p.add_argument("--input-size", type=int, default=32)
    eq_p.add_argument("--max-states", type=int, default=2000)
    eq_p.add_argument("--backend", choices=("cdcl", "z3", "auto"), default="cdcl")
    eq_p.add_argument("--compare-stdout", action="store_true",
                      help="also require identical stdout output bytes in the formal Miter")
    eq_p.add_argument("--func", dest="target_func",
                      help="check function-level equivalence (SYM or SYM_A:SYM_B) instead of whole-program")
    eq_p.add_argument("--nargs", type=int, default=1, help="number of symbolic arguments for --func")
    eq_p.add_argument("--width", type=int, default=64, help="argument/return bit-width for --func")
    eq_p.add_argument("--json", action="store_true")
    eq_p.set_defaults(func=cmd_equiv)

    au_p = sub.add_parser("audit", help="one-command checksec + automated verified vulnerability audit")
    au_p.add_argument("binary")
    au_p.add_argument("--input-size", type=int, default=64)
    au_p.add_argument("--time-limit", type=float, default=4.0)
    au_p.add_argument("--backend", choices=("cdcl", "z3", "auto"), default="cdcl")
    au_p.add_argument("--sarif", help="write OASIS SARIF 2.1.0 report to this path (for GitHub Code Scanning)")
    au_p.add_argument("--fail-on-finding", action="store_true",
                      help="exit with code 1 if any verified vulnerability finding is detected (CI gate)")
    au_p.add_argument("--json", action="store_true")
    au_p.set_defaults(func=cmd_audit)

    pt_p = sub.add_parser("patch", help="patch x86-64/ARM64/RISC-V binary and formally verify the fix")
    pt_p.add_argument("binary")
    pt_p.add_argument("--out", required=True, help="output path for patched binary")
    pt_p.add_argument("--nop", action="append", help="ADDR[:LEN] to overwrite with native NOPs")
    pt_p.add_argument("--ret0", action="append", help="SYM/ADDR to patch with return 0")
    pt_p.add_argument("--invert-branch", action="append", help="ADDR of conditional branch to invert")
    pt_p.add_argument("--bytes", action="append", help="ADDR:HEX raw bytes to write")
    pt_p.add_argument("--verify-goal", help="goal that trigger_hex hit before patch (e.g. hijack:win, bug)")
    pt_p.add_argument("--trigger-hex", help="hex input proving vulnerability before patch and fix after patch")
    pt_p.add_argument("--check-equiv", action="store_true", help="run formal equivalence check against original")
    pt_p.add_argument("--input-size", type=int, default=32)
    pt_p.add_argument("--json", action="store_true")
    pt_p.set_defaults(func=cmd_patch)

    mcp_p = sub.add_parser("mcp", help="run JSON-RPC 2.0 MCP server over stdio")
    mcp_p.add_argument("--root", help="optional workspace root directory to sandbox all file reads/writes")
    mcp_p.set_defaults(func=cmd_mcp)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
