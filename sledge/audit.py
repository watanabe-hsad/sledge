"""One-command binary security auditor & checksec analyzer (``sledge audit``).

Combines static hardening inspection (PIE, NX/W^X, Stack Canary, CET/endbr64,
dangerous import/sink scan) with automated verified symbolic/hybrid bug &
control-flow-hijack discovery, input minimization, and dynamic taint provenance.
"""

from __future__ import annotations

import struct
import time

from . import arm64, riscv64, x86
from .cpu import CPU
from .hybrid import HybridEngine
from .minimize import minimize_input
from .sym import SymbolicExecutor
from .taint import trace_taint

DANGEROUS_IMPORTS = {
    "gets": "unbounded stdin read (stack/heap overflow risk)",
    "strcpy": "unbounded string copy",
    "strcat": "unbounded string concatenation",
    "sprintf": "unbounded formatted string write",
    "scanf": "potentially unbounded formatted input",
    "memcpy": "raw memory copy (check bounds)",
    "memmove": "raw memory move (check bounds)",
    "free": "manual heap deallocation (UAF / double-free surface)",
    "system": "command execution sink",
}


def checksec(image) -> dict:
    """Inspect binary hardening features and static attack surface."""
    arch = getattr(image, "arch", "x86_64")
    abi = getattr(image, "abi", "macho")

    # PIE / NX / RELRO detection
    stack_exec = False
    relro = False
    if abi == "linux":
        pie = bool(getattr(image, "is_pie", False))
        # ELF PF_W=2, PF_X=1 -> RWX if (prot & 3) == 3
        has_rwx = any((seg.prot & 3) == 3 for seg in image.segments)
        stack_exec = bool(getattr(image, "stack_executable", False))
        relro = bool(getattr(image, "has_relro", False))
    else:
        # Mach-O flags at offset 24: MH_PIE = 0x200000
        flags = struct.unpack_from("<I", image.data, 24)[0] if len(image.data) >= 28 else 0
        pie = bool(flags & 0x200000)
        # Mach-O VM_PROT_WRITE=2, VM_PROT_EXECUTE=4
        has_rwx = any((seg.prot & 6) == 6 for seg in image.segments)

    nx = (not has_rwx) and (not stack_exec)

    # Scan imports & symbols for canary and dangerous sinks
    all_names = set(image.symbols.keys()) | set(getattr(image, "stub_for", {}).keys())
    clean_names = {n.lstrip("_") for n in all_names}
    canary = ("__stack_chk_fail" in all_names or "stack_chk_fail" in clean_names)

    sinks: list[dict] = []
    for nm, desc in sorted(DANGEROUS_IMPORTS.items()):
        if nm in all_names or nm in clean_names:
            sinks.append({"symbol": nm, "reason": desc})

    # Fault-tolerant text scan for CET (endbr64), fs:0x28 canary loads, and indirect calls.
    # Skips inline data/jump-table bytes rather than aborting the scan on a single decode error.
    cet = False
    indirect_calls = 0
    try:
        cpu = CPU(image)
        sec = image.text_section()
        pc, stop = sec.addr, sec.addr + sec.size
        while pc < stop:
            if arch == "arm64":
                try:
                    insn = arm64.decode(cpu.mem, pc)
                    if insn.op in ("blr", "br"):
                        indirect_calls += 1
                except Exception:
                    pass
                pc += 4
            elif arch == "riscv64":
                try:
                    insn = riscv64.decode(cpu.mem, pc)
                    if insn.op == "jalr" and not (insn.rd == 0 and insn.rs1 == 1 and insn.imm == 0):
                        indirect_calls += 1
                    pc += insn.length
                except Exception:
                    pc += 2
            else:
                if pc + 4 <= stop and cpu.mem.read(pc, 4) == b"\xf3\x0f\x1e\xfa":
                    cet = True
                    pc += 4
                    continue
                try:
                    insn = x86.decode(cpu.mem, pc)
                    if isinstance(insn.src, x86.Mem) and insn.src.seg == 0x64 and insn.src.disp == 0x28:
                        canary = True
                    if insn.op in ("call", "jmp") and insn.target is None:
                        indirect_calls += 1
                    pc += insn.length
                except Exception:
                    pc += 1
    except Exception:
        pass

    return {
        "arch": arch,
        "abi": abi,
        "pie": pie,
        "nx": nx,
        "relro": relro,
        "stack_executable": stack_exec,
        "canary": canary,
        "cet_ibt": cet,
        "dynamic": bool(getattr(image, "is_dynamic", False)),
        "indirect_calls": indirect_calls,
        "dangerous_sinks": sinks,
    }


def audit_binary(image, input_size: int = 64, time_limit: float = 4.0,
                 backend: str = "cdcl") -> dict:
    """Run checksec + automated verified bug/hijack discovery + minimization + taint."""
    t0 = time.perf_counter()
    sec_info = checksec(image)
    findings: list[dict] = []

    def _remaining() -> float:
        return max(0.3, time_limit - (time.perf_counter() - t0))

    # 1) Memory safety sweep (Shadow Heap OOB / UAF / double-free / stack canary)
    if sec_info["dynamic"] or sec_info["canary"] or any(
        s["symbol"] in ("free", "memcpy", "gets", "strcpy") for s in sec_info["dangerous_sinks"]
    ):
        hyb = HybridEngine(image, input_size=input_size, backend=backend,
                           time_limit=min(2.0, _remaining()))
        res_bug = hyb.explore("bug", None, fuzz_budget=80, max_rounds=6)
        if res_bug.get("found") and res_bug.get("verified"):
            mini = minimize_input(image, res_bug["input"], "bug", None)
            taint = trace_taint(image, mini["minimal_input"])
            findings.append({
                "class": "memory_safety",
                "kind": res_bug.get("bug", {}).get("kind", "bug"),
                "detail": res_bug.get("bug", {}).get("detail", ""),
                "verified": True,
                "minimal_hex": mini["minimal_hex"],
                "minimal_len": mini["minimal_len"],
                "active_bytes": mini["active_bytes"],
                "taint_influence": taint["byte_influence"],
            })

    # 2) Control-flow hijack sweep (sym fork, falling back to concolic if symbolic addr)
    if time.perf_counter() - t0 < time_limit:
        ex = SymbolicExecutor(image, input_size=input_size, backend=backend,
                              max_states=2000, time_limit=min(1.5, _remaining()))
        res_hj = ex.explore("hijack", None)
        if not res_hj.get("found") and res_hj.get("stats", {}).get("unsupported", 0) > 0:
            ex2 = SymbolicExecutor(image, input_size=input_size, backend=backend,
                                   time_limit=min(1.5, _remaining()))
            res_hj = ex2.explore_concolic("hijack", None, input_size=input_size, max_paths=128)
        if res_hj.get("found") and res_hj.get("verified"):
            ctrl = res_hj.get("controlled_offsets", [])
            taint = trace_taint(image, res_hj["input"])
            findings.append({
                "class": "control_flow_hijack",
                "kind": "arbitrary_pc_control",
                "controlled_offsets": ctrl,
                "verified": True,
                "input_hex": res_hj["input_hex"],
                "taint_influence": taint["byte_influence"],
            })

    verdict = "VULNERABLE_VERIFIED" if findings else "NO_VERIFIED_FINDING"
    return {
        "binary": image.path,
        "verdict": verdict,
        "checksec": sec_info,
        "findings": findings,
        "elapsed": round(time.perf_counter() - t0, 4),
    }
