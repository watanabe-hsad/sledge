"""Zero-dependency Model Context Protocol (MCP) server for Sledge (JSON-RPC 2.0 over stdio).

Exposes Sledge's deterministic binary analysis, Micro-IR summarization,
symbolic/hybrid execution, input minimization, and HTML report generation as
standard MCP tools so AI agents can verify hypotheses against concrete execution
instead of guessing.

Run via: ``python3 -m sledge mcp``
"""

from __future__ import annotations

import json
import sys

from . import __version__, arm64, ir, lift_arm64, lift_riscv64, lift_x86, riscv64, x86
from .audit import audit_binary
from .cpu import CPU
from .decompile import decompile_function
from .equiv import check_program_equiv
from .hybrid import HybridEngine
from .loader import load
from .minimize import minimize_input
from .patch import patch_binary
from .report import generate_html_report
from .sym import SymbolicExecutor
from .taint import trace_taint

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "sledge_info",
        "description": "Inspect an x86-64 or ARM64 Mach-O/ELF binary: architecture, entry point, PIE base, segments, dynamic GOT imports, and symbols.",
        "inputSchema": {
            "type": "object",
            "properties": {"binary": {"type": "string", "description": "Path to binary"}},
            "required": ["binary"],
        },
    },
    {
        "name": "sledge_disasm",
        "description": "Disassemble x86-64 or ARM64 instructions starting at a symbol or hex address.",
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
        "description": "Lift an x86-64 or ARM64 basic block to Sledge Micro-IR and compute its algebraic register/stack-delta summary.",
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
        "description": "Run zero-solver byte-level dynamic taint tracking on an x86-64 or ARM64 binary to see which input offsets influence branches, addresses, and control flow.",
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
        "description": "Run verified symbolic, concolic, or Driller-style hybrid analysis on an x86-64 or ARM64 binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "goal": {"type": "string", "default": "reach:win",
                         "description": "reach:SYM | hijack | hijack:SYM | bug | execve"},
                "engine": {"type": "string", "enum": ["sym", "concolic", "hybrid"], "default": "sym"},
                "backend": {"type": "string", "enum": ["cdcl", "z3", "auto"], "default": "cdcl"},
                "input_size": {"type": "integer", "default": 64},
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
        "description": "Analyze a binary and write a self-contained interactive HTML report (CFG, byte heatmap, IR, Shadow Heap).",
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
        "description": "Decompile an x86-64 or ARM64 function to C-like pseudocode via Sledge Micro-IR with resolved symbols and string literals.",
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
        "description": "Formally prove two binaries equivalent (same-arch or cross-arch x86-64 vs ARM64) or synthesize a verified counterexample/patch witness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_a": {"type": "string"},
                "binary_b": {"type": "string"},
                "input_size": {"type": "integer", "default": 32},
                "backend": {"type": "string", "enum": ["cdcl", "z3", "auto"], "default": "cdcl"},
            },
            "required": ["binary_a", "binary_b"],
        },
    },
    {
        "name": "sledge_audit",
        "description": "One-command binary security audit: checksec hardening inspection + automated verified memory-safety & control-flow hijack sweep.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string"},
                "input_size": {"type": "integer", "default": 64},
                "time_limit": {"type": "number", "default": 4.0},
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


def _resolve(image, spec: str) -> int:
    try:
        return int(spec, 0)
    except ValueError:
        return image.symbol(spec)


def _parse_goal(image, spec: str):
    if spec in ("bug", "execve", "hijack"):
        return spec, None
    if spec.startswith("hijack:"):
        return "hijack", _resolve(image, spec.split(":", 1)[1])
    if spec.startswith("reach:"):
        return "reach", _resolve(image, spec.split(":", 1)[1])
    raise ValueError(f"invalid goal: {spec!r}")


def _call_tool(name: str, args: dict) -> dict:
    if name == "sledge_info":
        img = load(args["binary"])
        return {
            "path": img.path,
            "arch": getattr(img, "arch", "x86_64"),
            "abi": getattr(img, "abi", "macho"),
            "entry": hex(img.entry),
            "is_pie": getattr(img, "is_pie", False),
            "pie_base": hex(getattr(img, "pie_base", 0)),
            "imports": {k: hex(v) for k, v in getattr(img, "stub_for", {}).items()},
            "symbols": {k: hex(v) for k, v in sorted(img.symbols.items(), key=lambda kv: kv[1])},
        }

    if name == "sledge_disasm":
        img = load(args["binary"])
        sec = img.text_section()
        start = _resolve(img, args["start"]) if args.get("start") else sec.addr
        stop = min(sec.addr + sec.size, start + int(args.get("max_bytes", 128)))
        mem = CPU(img).mem
        lines = (riscv64.disasm(mem, start, stop) if getattr(img, "arch", "x86_64") == "riscv64"
                 else (arm64.disasm(mem, start, stop)
                       if getattr(img, "arch", "x86_64") == "arm64"
                       else x86.disasm(mem, start, stop)))
        return {"arch": getattr(img, "arch", "x86_64"), "start": hex(start), "lines": lines}

    if name == "sledge_ir":
        img = load(args["binary"])
        arch = getattr(img, "arch", "x86_64")
        start = _resolve(img, args["start"]) if args.get("start") else img.entry
        max_insns = int(args.get("max_insns", 32))
        mem = CPU(img).mem
        if arch == "arm64":
            insns, stmts = lift_arm64.lift_block(mem, start, max_insns=max_insns)
        elif arch == "riscv64":
            insns, stmts = lift_riscv64.lift_block(mem, start, max_insns=max_insns)
        else:
            insns, stmts = lift_x86.lift_block(mem, start, max_insns=max_insns)
        summary = ir.summarize_block(stmts, arch=arch)
        return {
            "arch": arch,
            "start": hex(start),
            "insns": [repr(i) for i in insns],
            "ir": [str(s) for s in stmts],
            "terminator": summary["terminator"],
            "delta_rsp": summary["delta_rsp"],
            "writes": {k: str(v) for k, v in summary["writes"].items()},
        }

    if name == "sledge_taint":
        img = load(args["binary"])
        data = bytes.fromhex(args["input_hex"])
        return trace_taint(img, data, max_steps=int(args.get("max_steps", 100_000)))

    if name == "sledge_run":
        img = load(args["binary"])
        kind, addr = _parse_goal(img, args.get("goal", "reach:win"))
        engine = args.get("engine", "sym")
        backend = args.get("backend", "cdcl")
        inp_sz = int(args.get("input_size", 64))
        if engine == "hybrid":
            res = HybridEngine(img, input_size=inp_sz, backend=backend).explore(kind, addr)
        else:
            ex = SymbolicExecutor(img, input_size=inp_sz, backend=backend)
            res = (ex.explore_concolic(kind, addr, input_size=inp_sz)
                   if engine == "concolic" else ex.explore(kind, addr))
        out = dict(res)
        out.pop("input", None)
        return out

    if name == "sledge_minimize":
        img = load(args["binary"])
        kind, addr = _parse_goal(img, args.get("goal", "reach:win"))
        data = bytes.fromhex(args["input_hex"])
        res = minimize_input(img, data, kind, addr)
        out = dict(res)
        out.pop("minimal_input", None)
        return out

    if name == "sledge_report":
        img = load(args["binary"])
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
        with open(args["output"], "w", encoding="utf-8") as fh:
            fh.write(html_doc)
        return {
            "output": args["output"],
            "bytes_written": len(html_doc),
            "found": bool(res.get("found")),
            "verified": bool(res.get("verified")),
        }

    if name == "sledge_decompile":
        img = load(args["binary"])
        start = _resolve(img, args["func"]) if args.get("func") else img.entry
        return decompile_function(img, start=start, name=args.get("func"),
                                  max_blocks=int(args.get("max_blocks", 32)))

    if name == "sledge_equiv":
        img_a = load(args["binary_a"])
        img_b = load(args["binary_b"])
        res = check_program_equiv(img_a, img_b, input_size=int(args.get("input_size", 32)),
                                  backend=args.get("backend", "cdcl"))
        out = dict(res)
        out.pop("witness", None)
        return out

    if name == "sledge_audit":
        img = load(args["binary"])
        return audit_binary(img, input_size=int(args.get("input_size", 64)),
                            time_limit=float(args.get("time_limit", 4.0)))

    if name == "sledge_patch":
        img = load(args["binary"])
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
            img, args["output"], norm_ops,
            verify_goal=v_kind, verify_addr=v_addr, trigger_input=trig,
            run_equiv=bool(args.get("check_equiv", False)),
        )

    raise KeyError(f"unknown tool {name!r}")


def handle_request(req: dict) -> dict | None:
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
            payload = _call_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, default=str)}],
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


def serve_stdio() -> int:
    """Run the JSON-RPC 2.0 MCP server loop over stdin/stdout."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
