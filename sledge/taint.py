"""Zero-solver dynamic byte-level taint analysis for x86-64 and ARM64 binaries.

Performs a single concrete-guided symbolic pass (0 SAT queries) over an input
byte string to track exact provenance of every input byte through registers,
stack, heap, conditional branches, symbolic addresses, and indirect control
flow transfers.
"""

from __future__ import annotations

import time
from collections import defaultdict

from . import arm64, bv, riscv64, x86
from .sym import SymbolicExecutor


def _offsets_of(node: bv.BV) -> list[int]:
    out: set[int] = set()
    stack = [node]
    seen: set[bv.BV] = set()
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        if n.op == "var" and n.args[0].startswith("in_"):
            out.add(int(n.args[0][3:]))
        for a in n.args:
            if isinstance(a, bv.BV):
                stack.append(a)
    return sorted(out)


def trace_taint(image, data: bytes, max_steps: int = 100_000) -> dict:
    """Trace byte-level taint propagation for ``data`` on ``image`` (x86-64 or ARM64).

    Returns exact input byte offsets reaching:
    - conditional branches (``tainted_branches``)
    - indirect calls / jumps / returns (``tainted_control_flow``)
    - memory addresses (``tainted_addresses``)
    """
    t0 = time.perf_counter()
    arch = getattr(image, "arch", "x86_64")
    ex = SymbolicExecutor(image, input_size=len(data), max_steps=max_steps, concolic=True)
    ex.model = defaultdict(int, {f"in_{i}": b for i, b in enumerate(data)})
    st = ex._initial_state()

    tainted_branches: list[dict] = []
    tainted_cf: list[dict] = []
    tainted_addrs: list[dict] = []

    # Wrap _addr and _read_mem to observe tainted addresses AND propagate
    # lookup-table (index -> loaded byte) taint without invoking SAT.
    last_tainted_addr: list[tuple[int, list[int]] | None] = [None]

    def _obs_addr(node: bv.BV, state=None) -> int:
        if node.op != "const":
            resolved = bv.evaluate(node, ex.model) & 0xFFFFFFFFFFFFFFFF
            offs = _offsets_of(node)
            if offs:
                tainted_addrs.append({
                    "pc": state.rip if state is not None else st.rip,
                    "resolved": resolved,
                    "offsets": offs,
                })
                last_tainted_addr[0] = (resolved, offs)
            return resolved
        return node.args[0]
    ex._addr = _obs_addr

    orig_read_mem = ex._read_mem

    def _taint_read_mem(state, addr: int, size: int) -> bv.BV:
        val = orig_read_mem(state, addr, size)
        rec = last_tainted_addr[0]
        if rec is not None and rec[0] == addr:
            last_tainted_addr[0] = None
            addr_offs = rec[1]
            cur_offs = set(_offsets_of(val))
            missing = [o for o in addr_offs if o not in cur_offs]
            if missing:
                # Attach flat, value-preserving taint tag: under ex.model,
                # cond == True so bv.evaluate(tagged, ex.model) == val exactly.
                tag_expr = bv.var(f"in_{missing[0]}", 8)
                for o in missing[1:]:
                    tag_expr = bv.b_add(tag_expr, bv.var(f"in_{o}", 8))
                ev = bv.evaluate(tag_expr, ex.model) & 0xFF
                cond = bv.b_eq(tag_expr, bv.const(ev, 8))
                val = bv.b_ite(cond, val, bv.b_not(val))
        return val
    ex._read_mem = _taint_read_mem

    status = "ok"
    steps = 0
    while steps < max_steps:
        pc = st.rip
        if pc in getattr(ex, "extern_stubs", {}):
            try:
                from .models import MemorySafetyBug, dispatch_symbolic
                stop = dispatch_symbolic(ex, st, ex.extern_stubs[pc], "reach", None)
            except Exception as exc:
                status = f"stop:{exc}"
                break
            steps += 1
            if stop is not None:
                status = stop[0]
                break
            continue

        if not image.is_executable(pc):
            status = "crash"
            break
        try:
            insn = ex.icache.get(pc)
            if insn is None:
                insn = (riscv64.decode(ex.image_mem, pc) if arch == "riscv64"
                        else (arm64.decode(ex.image_mem, pc) if arch == "arm64"
                              else x86.decode(ex.image_mem, pc)))
                ex.icache[pc] = insn
        except Exception as exc:
            status = f"decode_error:{exc}"
            break

        # Observe tainted branches & indirect control flow BEFORE stepping
        if arch == "riscv64":
            if insn.op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
                a, b = st.regs[insn.rs1], st.regs[insn.rs2]
                if insn.op == "beq": cond = bv.b_eq(a, b)
                elif insn.op == "bne": cond = bv.b_ne(a, b)
                elif insn.op == "blt": cond = bv.b_slt(a, b)
                elif insn.op == "bge": cond = bv.b_not(bv.b_slt(a, b))
                elif insn.op == "bltu": cond = bv.b_ult(a, b)
                else: cond = bv.b_not(bv.b_ult(a, b))
                taken = bool(bv.evaluate(cond, ex.model))
                if cond.op != "const":
                    offs = _offsets_of(cond)
                    if offs:
                        tainted_branches.append({"pc": pc, "op": insn.op, "taken": taken, "offsets": offs})
                st.rip = insn.target if taken else ((pc + insn.length) & 0xFFFFFFFFFFFFFFFF)
                steps += 1
                continue
            if insn.op == "jalr":
                tgt = bv.b_and(bv.b_add(st.regs[insn.rs1], bv.const(insn.imm & 0xFFFFFFFFFFFFFFFF, 64)),
                               bv.const(~1 & 0xFFFFFFFFFFFFFFFF, 64))
                if tgt.op != "const":
                    offs = _offsets_of(tgt)
                    resolved = bv.evaluate(tgt, ex.model) & 0xFFFFFFFFFFFFFFFF
                    if offs:
                        tainted_cf.append({"pc": pc, "op": "jalr", "resolved": resolved, "offsets": offs})
                    if insn.rd != 0:
                        st.regs[insn.rd] = bv.const((pc + insn.length) & 0xFFFFFFFFFFFFFFFF, 64)
                    st.rip = resolved
                    steps += 1
                    continue
        elif arch == "arm64":
            if insn.op == "b.cond":
                cond = ex._cond(insn.cond, st.flags)
                if cond.op != "const":
                    offs = _offsets_of(cond)
                    if offs:
                        tainted_branches.append({
                            "pc": pc, "op": f"b.{insn.cond}",
                            "taken": bool(bv.evaluate(cond, ex.model)),
                            "offsets": offs,
                        })
            elif insn.op in ("cbz", "cbnz"):
                val = ex._r(st, insn.rd, insn.w)
                if val.op != "const":
                    offs = _offsets_of(val)
                    if offs:
                        tainted_branches.append({
                            "pc": pc, "op": insn.op,
                            "taken": (bv.evaluate(val, ex.model) == 0) == (insn.op == "cbz"),
                            "offsets": offs,
                        })
            elif insn.op in ("tbz", "tbnz"):
                bit = bv.b_extract(ex._r(st, insn.rd, 64), insn.shift, insn.shift)
                if bit.op != "const":
                    offs = _offsets_of(bit)
                    if offs:
                        tainted_branches.append({
                            "pc": pc, "op": insn.op,
                            "taken": (bv.evaluate(bit, ex.model) == 0) == (insn.op == "tbz"),
                            "offsets": offs,
                        })
            elif insn.op in ("br", "blr", "ret"):
                tgt = ex._r(st, insn.rn, 64)
                if tgt.op != "const":
                    offs = _offsets_of(tgt)
                    if offs:
                        tainted_cf.append({
                            "pc": pc, "op": insn.op,
                            "resolved": bv.evaluate(tgt, ex.model) & 0xFFFFFFFFFFFFFFFF,
                            "offsets": offs,
                        })
                        # Follow concrete target to keep taint tracing going
                        st.rip = bv.evaluate(tgt, ex.model) & 0xFFFFFFFFFFFFFFFF
                        if insn.op == "blr":
                            st.regs[30] = bv.const((pc + 4) & 0xFFFFFFFFFFFFFFFF, 64)
                        steps += 1
                        continue
        else:
            if insn.op == "jcc":
                cond = ex.cond(insn.cond, st.flags)
                if cond.op != "const":
                    offs = _offsets_of(cond)
                    if offs:
                        tainted_branches.append({
                            "pc": pc, "op": f"j{insn.cond}",
                            "taken": bool(bv.evaluate(cond, ex.model)),
                            "offsets": offs,
                        })
                    # Fast zero-SAT branch step
                    taken = bool(bv.evaluate(cond, ex.model))
                    st.rip = insn.target if taken else (pc + insn.length)
                    steps += 1
                    continue
            elif insn.op in ("ret", "call", "jmp"):
                if insn.op == "ret":
                    sp = ex._addr(st.regs[4], st)
                    tgt = ex._read_mem(st, sp, 8)
                elif insn.target is None:
                    tgt = ex.read_op(st, insn.src, insn)
                else:
                    tgt = bv.const(insn.target, 64)
                if tgt.op != "const":
                    offs = _offsets_of(tgt)
                    resolved = bv.evaluate(tgt, ex.model) & 0xFFFFFFFFFFFFFFFF
                    if offs:
                        tainted_cf.append({
                            "pc": pc, "op": insn.op,
                            "resolved": resolved, "offsets": offs,
                        })
                    if insn.op == "ret":
                        st.regs[4] = bv.const((ex._addr(st.regs[4], st) + 8 + insn.imm) & 0xFFFFFFFFFFFFFFFF, 64)
                    elif insn.op == "call":
                        ex.push(st, bv.const((pc + insn.length) & 0xFFFFFFFFFFFFFFFF, 64))
                    st.rip = resolved
                    steps += 1
                    continue

        # For ARM64 branches, step without invoking SAT backend
        if arch == "arm64" and insn.op in ("b.cond", "cbz", "cbnz", "tbz", "tbnz"):
            nxt = (pc + 4) & 0xFFFFFFFFFFFFFFFF
            if insn.op == "b.cond":
                taken = bool(bv.evaluate(ex._cond(insn.cond, st.flags), ex.model))
            elif insn.op in ("cbz", "cbnz"):
                v = bv.evaluate(ex._r(st, insn.rd, insn.w), ex.model)
                taken = (v == 0) == (insn.op == "cbz")
            else:
                v = (bv.evaluate(ex._r(st, insn.rd, 64), ex.model) >> insn.shift) & 1
                taken = (v == 0) == (insn.op == "tbz")
            st.rip = insn.target if taken else nxt
            steps += 1
            continue

        try:
            stop = ex._exec(st, insn, "reach", None)
        except Exception as exc:
            status = f"stop:{exc}"
            break
        steps += 1
        if stop is not None:
            status = stop[0]
            break

    # Aggregate byte influence map
    influence: dict[int, set[str]] = defaultdict(set)
    for b in tainted_branches:
        for o in b["offsets"]:
            influence[o].add("branch")
    for a in tainted_addrs:
        for o in a["offsets"]:
            influence[o].add("address")
    for c in tainted_cf:
        for o in c["offsets"]:
            influence[o].add("control_flow")

    return {
        "arch": arch,
        "status": status,
        "steps": steps,
        "elapsed": round(time.perf_counter() - t0, 4),
        "tainted_branches": tainted_branches,
        "tainted_addresses": tainted_addrs,
        "tainted_control_flow": tainted_cf,
        "byte_influence": {o: sorted(roles) for o, roles in sorted(influence.items())},
    }
