"""Zero-dependency Model Context Protocol (MCP) server for Sledge (JSON-RPC 2.0 over stdio).

Exposes Sledge's deterministic tri-architecture (x86-64, ARM64 & RISC-V 64)
binary analysis, Micro-IR summarization, symbolic/under-constrained/hybrid
execution, formal equivalence checking, SARIF auditing, binary patching,
input minimization, and HTML report generation as standard MCP tools.

Run via: ``python3 -m sledge mcp [--root /allowed/workspace]``
"""

from __future__ import annotations

import json
import os
import sys

from . import __version__, arm64, ir, lift_arm64, lift_riscv64, lift_x86, riscv64, x86
from .audit import audit_binary
from .cpu import CPU
from .decompile import decompile_function
from .equiv import check_function_equiv, check_program_equiv
from .hybrid import HybridEngine
from .loader import load
from .minimize import minimize_input
from .patch import patch_binary
from .report import generate_html_report
from .sarif import audit_to_sarif
from .sym import SymbolicExecutor
from .taint import trace_taint
from .uc_sym import explore_function

PROTOCOL_VERSION = "2024-11-05"
MAX_TEXT_BYTES = 128_000

TOOLS = [
    {
        "name": "sledge_info",
        "description": "Inspect an x86-64, ARM64, or RISC-V 64 Mach-O/ELF binary: architecture, entry point, PIE base, segments, dynamic GOT imports, and symbols.",
        "inputSchema": {
            "type": "object",
            "properties": {"binary": {"type": "string", "description": "Path to binary"}},
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_disasm",
        "description": "Disassemble x86-64, ARM64, or RISC-V 64 (RV64IMC) instructions starting at a symbol or hex address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "start": {"type": "string", "description": "Optional symbol or hex address"},
                "max_bytes": {"type": "integer", "default": 128},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_ir",
        "description": "Lift an x86-64, ARM64, or RISC-V 64 basic block to Sledge Micro-IR and compute its algebraic register/stack-delta summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "start": {"type": "string", "description": "Optional symbol or hex address (default: entry)"},
                "max_insns": {"type": "integer", "default": 32},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_taint",
        "description": "Run zero-solver byte-level dynamic taint tracking (with LUT propagation) on an x86-64, ARM64, or RISC-V 64 binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "input_hex": {"type": "string", "description": "Hex-encoded input bytes to trace"},
                "max_steps": {"type": "integer", "default": 100000},
            },
            "required": ["binary", "input_hex"],
        },
    },
    {
        "name": "sledge_run",
        "description": "Run verified symbolic, under-constrained function-level (--func), concolic, or hybrid analysis on an x86-64, ARM64, or RISC-V 64 binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "goal": {"type": "string", "default": "reach:win",
                         "description": "reach:SYM | hijack | hijack:SYM | bug | execve"},
                "engine": {"type": "string", "enum": ["sym", "concolic", "hybrid"], "default": "sym"},
                "backend": {"type": "string", "enum": ["cdcl", "z3", "auto"], "default": "cdcl"},
                "strategy": {"type": "string", "enum": ["dfs", "bfs", "cov"], "default": "dfs"},
                "sym_mem": {"type": "boolean", "default": False},
                "loop_bound": {"type": "integer", "default": 0},
                "time_limit": {"type": "number"},
                "input_size": {"type": "integer", "default": 64},
                "func": {"type": "string", "description": "Optional symbol/hex for under-constrained function execution"},
                "nargs": {"type": "integer", "default": 2},
                "buf_args": {"type": "array", "items": {"type": "integer"}, "default": [0]},
                "buf_size": {"type": "integer", "default": 32},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_minimize",
        "description": "Minimize a hex input with Delta Debugging and attribute each essential byte's role (control / branch_guard / data).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "input_hex": {"type": "string", "description": "Hex-encoded candidate input"},
                "goal": {"type": "string", "default": "reach:win"},
            },
            "required": ["binary", "input_hex"],
        },
    },
    {
        "name": "sledge_report",
        "description": "Analyze a binary and write a self-contained interactive HTML report (CFG, byte heatmap, decompiled C, IR, Shadow Heap).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "output": {"type": "string", "description": "Output HTML file path"},
                "goal": {"type": "string", "default": "reach:win"},
                "engine": {"type": "string", "enum": ["sym", "concolic", "hybrid"], "default": "sym"},
                "input_size": {"type": "integer", "default": 64},
            },
            "required": ["binary", "output"],
        },
    },
    {
        "name": "sledge_decompile",
        "description": "Decompile an x86-64, ARM64, or RISC-V 64 function to C-like pseudocode via Sledge Micro-IR with resolved symbols and string literals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "func": {"type": "string", "description": "Optional symbol name or hex address (default: entry)"},
                "max_blocks": {"type": "integer", "default": 32},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_equiv",
        "description": "Formally prove two binaries or functions equivalent (same-arch or cross-arch x86-64/ARM64/RV64) or synthesize a verified divergence witness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_a": {"type": "string"},
                "binary_b": {"type": "string"},
                "input_size": {"type": "integer", "default": 32},
                "backend": {"type": "string", "enum": ["cdcl", "z3", "auto"], "default": "cdcl"},
                "compare_stdout": {"type": "boolean", "default": False},
                "func": {"type": "string", "description": "Optional SYM or SYM_A:SYM_B for function-level equivalence"},
                "nargs": {"type": "integer", "default": 1},
                "width": {"type": "integer", "default": 64},
            },
            "required": ["binary_a", "binary_b"],
        },
    },
    {
        "name": "sledge_audit",
        "description": "One-command binary security audit: checksec (PIE/NX/RELRO/Canary/CET), automated verified vulnerability sweep, and optional SARIF 2.1.0 export.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "input_size": {"type": "integer", "default": 64},
                "time_limit": {"type": "number", "default": 4.0},
                "sarif_output": {"type": "string", "description": "Optional output path for SARIF 2.1.0 report"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_patch",
        "description": "Apply verified binary patches (nop, ret0, invert_branch, bytes) across x86-64/ARM64/RISC-V 64 and verify remediation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "output": {"type": "string"},
                "ops": {"type": "array", "description": "List of patch dicts: {kind, addr, [length|data]}"},
                "verify_goal": {"type": "string"},
                "trigger_hex": {"type": "string"},
                "check_equiv": {"type": "boolean", "default": False},
            },
            "required": ["binary", "output", "ops"],
        },
    },
]


def _check_path(path: str, root_dir: str | None) -> str:
    if root_dir is None:
        return path
    root = os.path.realpath(root_dir)
    real = os.path.realpath(os.path.abspath(path))
    if real != root and not real.startswith(root + os.sep):
        raise PermissionError(f"path {path!r} escapes sandbox root {root!r}")
    return real


def _resolve(image, spec: str) -> int:
    try:
        return int(spec, 0)
    except ValueError:
        return image.symbol(spec)


def _parse_goal(image, spec: str) -> tuple[str, int | None]:
    if spec == "execve":
        return "execve", None
    if spec == "bug":
        return "bug", None
    if spec == "hijack":
        return "hijack", None
    if spec.startswith("hijack:"):
        return "hijack", _resolve(image, spec.split(":", 1)[1])
    if spec.startswith("reach:"):
        return "reach", _resolve(image, spec.split(":", 1)[1])
    raise ValueError(f"invalid goal {spec!r}")


def _call_tool(name: str, args: dict, root_dir: str | None = None) -> dict:
    if name == "sledge_info":
        img = load(_check_path(args["binary"], root_dir))
        return {
            "path": img.path,
            "arch": getattr(img, "arch", "x86_64"),
            "abi": getattr(img, "abi", "macho"),
            "entry": hex(img.entry),
            "is_pie": bool(getattr(img, "is_pie", False)),
            "is_dynamic": bool(getattr(img, "is_dynamic", False)),
            "pie_base": hex(getattr(img, "pie_base", 0)),
            "segments": [
                {"name": s.name, "vmaddr": hex(s.vmaddr), "vmsize": hex(s.vmsize), "prot": s.prot}
                for s in img.segments if s.vmsize
            ],
            "imports": {hex(k): v for k, v in getattr(img, "imports", {}).items()},
            "symbols": {k: hex(v) for k, v in sorted(img.symbols.items())[:80]},
        }

    if name == "sledge_disasm":
        img = load(_check_path(args["binary"], root_dir))
        arch = getattr(img, "arch", "x86_64")
        start = _resolve(img, args["start"]) if args.get("start") else img.text_section().addr
        max_bytes = int(args.get("max_bytes", 128))
        cpu = CPU(img)
        lines = []
        pc, stop = start, start + max_bytes
        while pc < stop:
            try:
                insn = (riscv64.decode(cpu.mem, pc) if arch == "riscv64"
                        else (arm64.decode(cpu.mem, pc) if arch == "arm64"
                              else x86.decode(cpu.mem, pc)))
            except Exception as exc:
                lines.append(f"{pc:#x}: <decode error: {exc}>")
                break
            lines.append(repr(insn))
            pc += insn.length
        return {"arch": arch, "start": hex(start), "instructions": lines}

    if name == "sledge_ir":
        img = load(_check_path(args["binary"], root_dir))
        arch = getattr(img, "arch", "x86_64")
        start = _resolve(img, args["start"]) if args.get("start") else img.entry
        max_insns = int(args.get("max_insns", 32))
        cpu = CPU(img)
        if arch == "arm64":
            insns, stmts = lift_arm64.lift_block(cpu.mem, start, max_insns=max_insns)
        elif arch == "riscv64":
            insns, stmts = lift_riscv64.lift_block(cpu.mem, start, max_insns=max_insns)
        else:
            insns, stmts = lift_x86.lift_block(cpu.mem, start, max_insns=max_insns)
        summary = ir.summarize_block(stmts, arch=arch)
        return {
            "arch": arch,
            "start": hex(start),
            "insn_count": len(insns),
            "ir_pretty": ir.pretty(stmts),
            "terminator": summary["terminator"],
            "delta_rsp": summary["delta_rsp"],
            "writes": {k: str(v) for k, v in summary["writes"].items()},
        }

    if name == "sledge_taint":
        img = load(_check_path(args["binary"], root_dir))
        data = bytes.fromhex(args["input_hex"])
        return trace_taint(img, data, max_steps=int(args.get("max_steps", 100_000)))

    if name == "sledge_run":
        img = load(_check_path(args["binary"], root_dir))
        kind, addr = _parse_goal(img, args.get("goal", "reach:win"))
        engine = args.get("engine", "sym")
        backend = args.get("backend", "cdcl")
        inp_sz = int(args.get("input_size", 64))
        tlim = float(args["time_limit"]) if args.get("time_limit") is not None else None
        if args.get("func"):
            buf_args = tuple(int(x) for x in args.get("buf_args", [0]))
            res = explore_function(
                img, args["func"], goal=kind, extra_addr=addr,
                nargs=int(args.get("nargs", 2)), buf_args=buf_args,
                buf_size=int(args.get("buf_size", 32)),
                loop_bound=int(args.get("loop_bound", 64)) or 64,
                strategy=args.get("strategy", "bfs"),
                backend=backend, symbolic_memory=bool(args.get("sym_mem", False)),
                time_limit=tlim,
            )
        elif engine == "hybrid":
            res = HybridEngine(img, input_size=inp_sz, backend=backend, time_limit=tlim).explore(kind, addr)
        else:
            ex = SymbolicExecutor(
                img, input_size=inp_sz, backend=backend, time_limit=tlim,
                symbolic_memory=bool(args.get("sym_mem", False)),
                strategy=args.get("strategy", "dfs"),
                loop_bound=int(args.get("loop_bound", 0)),
            )
            res = (ex.explore_concolic(kind, addr, input_size=inp_sz)
                   if engine == "concolic" else ex.explore(kind, addr))
        out = dict(res)
        out.pop("input", None)
        return out

    if name == "sledge_minimize":
        img = load(_check_path(args["binary"], root_dir))
        kind, addr = _parse_goal(img, args.get("goal", "reach:win"))
        data = bytes.fromhex(args["input_hex"])
        res = minimize_input(img, data, kind, addr)
        out = dict(res)
        out.pop("minimal_input", None)
        return out

    if name == "sledge_report":
        img = load(_check_path(args["binary"], root_dir))
        out_path = _check_path(args["output"], root_dir)
        kind, addr = _parse_goal(img, args.get("goal", "reach:win"))
        engine = args.get("engine", "sym")
        inp_sz = int(args.get("input_size", 64))
        if engine == "hybrid":
            res = HybridEngine(img, input_size=inp_sz).explore(kind, addr)
        else:
            ex = SymbolicExecutor(img, input_size=inp_sz)
            res = (ex.explore_concolic(kind, addr, input_size=inp_sz)
                   if engine == "concolic" else ex.explore(kind, addr))
        html_doc = generate_html_report(img, res, kind, addr, engine=engine)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(html_doc)
        return {
            "output": out_path,
            "bytes_written": len(html_doc),
            "found": bool(res.get("found")),
            "verified": bool(res.get("verified")),
        }

    if name == "sledge_decompile":
        img = load(_check_path(args["binary"], root_dir))
        start = _resolve(img, args["func"]) if args.get("func") else img.entry
        return decompile_function(img, start=start, name=args.get("func"),
                                  max_blocks=int(args.get("max_blocks", 32)))

    if name == "sledge_equiv":
        img_a = load(_check_path(args["binary_a"], root_dir))
        img_b = load(_check_path(args["binary_b"], root_dir))
        if args.get("func"):
            fn_spec = args["func"]
            fn_a, fn_b = fn_spec.split(":", 1) if ":" in fn_spec else (fn_spec, fn_spec)
            res = check_function_equiv(
                img_a, fn_a, img_b, fn_b,
                nargs=int(args.get("nargs", 1)), arg_width=int(args.get("width", 64)),
                backend=args.get("backend", "cdcl"),
            )
        else:
            res = check_program_equiv(
                img_a, img_b, input_size=int(args.get("input_size", 32)),
                backend=args.get("backend", "cdcl"),
                compare_stdout=bool(args.get("compare_stdout", False)),
            )
        out = dict(res)
        out.pop("witness", None)
        return out

    if name == "sledge_audit":
        img = load(_check_path(args["binary"], root_dir))
        res = audit_binary(img, input_size=int(args.get("input_size", 64)),
                           time_limit=float(args.get("time_limit", 4.0)))
        if args.get("sarif_output"):
            sp = _check_path(args["sarif_output"], root_dir)
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump(audit_to_sarif(res), fh, indent=2)
            res = dict(res)
            res["sarif_output"] = sp
        return res

    if name == "sledge_patch":
        img = load(_check_path(args["binary"], root_dir))
        out_path = _check_path(args["output"], root_dir)
        norm_ops = []
        for op in args["ops"]:
            item = dict(op)
            if isinstance(item.get("addr"), str):
                item["addr"] = _resolve(img, item["addr"])
            if "data" in item and isinstance(item["data"], str):
                item["data"] = bytes.fromhex(item["data"])
            norm_ops.append(item)
        v_kind, v_addr = _parse_goal(img, args["verify_goal"]) if args.get("verify_goal") else (None, None)
        trig = bytes.fromhex(args["trigger_hex"]) if args.get("trigger_hex") else None
        return patch_binary(
            img, out_path, norm_ops,
            verify_goal=v_kind, verify_addr=v_addr, trigger_input=trig,
            run_equiv=bool(args.get("check_equiv", False)),
        )

    raise KeyError(f"unknown tool {name!r}")


def handle_request(req: dict, root_dir: str | None = None) -> dict | None:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sledge", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            payload = _call_tool(tname, targs, root_dir=root_dir)
            text = json.dumps(payload, indent=2, default=str)
            if len(text) > MAX_TEXT_BYTES:
                text = text[:MAX_TEXT_BYTES] + "\n... [truncated]"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"error: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(root_dir: str | None = None) -> int:
    """Run the JSON-RPC 2.0 MCP server loop over stdin/stdout."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req, root_dir=root_dir)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
