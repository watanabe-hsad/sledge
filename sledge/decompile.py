"""Dual-architecture (x86-64 & ARM64) symbolic algebraic decompiler.

Recovers an intra-procedural basic-block CFG from machine code, lifts each
block into Sledge Micro-IR, simplifies register/memory transfers via hash-consed
bit-vector algebra, resolves string literals and symbol/PLT targets, and emits
readable C-like pseudocode.
"""

from __future__ import annotations

from . import arm64, bv, ir, lift_arm64, lift_riscv64, lift_x86, riscv64, x86
from .cpu import CPU


def _read_cstr_if_printable(image, mem, addr: int, max_len: int = 64) -> str | None:
    """Return a quoted C string literal if ``addr`` points to printable ASCII in the image."""
    if not any(seg.contains(addr) for seg in image.segments):
        return None
    out = bytearray()
    for i in range(max_len):
        b = mem.rb(addr + i)
        if b == 0:
            break
        if b in (9, 10, 13) or 32 <= b < 127:
            out.append(b)
        else:
            return None
    if len(out) < 3:
        return None
    s = out.decode("ascii").replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace('"', '\\"')
    return f'"{s}"'


def _fmt_val(node: bv.BV, image, mem, rev_sym: dict[int, str], arch: str) -> str:
    """Format a simplified BV expression into clean C-like syntax."""
    if bv.is_const(node):
        val = bv.cval(node)
        lit = _read_cstr_if_printable(image, mem, val)
        if val in rev_sym:
            if lit is not None:
                return f"{rev_sym[val]} /* {lit} */"
            return rev_sym[val]
        if lit is not None:
            return lit
        if val < 10:
            return str(val)
        return f"{val:#x}"
    op = node.op
    if op == "var":
        name = node.args[0]
        if name.startswith("mem_"):
            inner = name[4:]
            return _prettify_mem(inner, arch)
        return name
    if op in ("zext", "sext"):
        return _fmt_val(node.args[0], image, mem, rev_sym, arch)
    if op == "extract":
        hi, lo = node.args[1], node.args[2]
        inner = _fmt_val(node.args[0], image, mem, rev_sym, arch)
        if lo == 0:
            w = hi + 1
            if w in (8, 16, 32):
                return f"(u{w}){inner}"
        return f"bits({inner}, {hi}, {lo})"
    if op == "not":
        return f"~{_fmt_val(node.args[0], image, mem, rev_sym, arch)}"
    if op == "ite":
        c = _fmt_val(node.args[0], image, mem, rev_sym, arch)
        t = _fmt_val(node.args[1], image, mem, rev_sym, arch)
        e = _fmt_val(node.args[2], image, mem, rev_sym, arch)
        return f"({c} ? {t} : {e})"
    sym_map = {
        "add": "+", "sub": "-", "mul": "*", "udiv": "/u", "urem": "%u",
        "sdiv": "/s", "srem": "%s",
        "and": "&", "or": "|", "xor": "^", "shl": "<<", "lshr": ">>u", "ashr": ">>s",
        "eq": "==", "ult": "<u", "ule": "<=u", "slt": "<s", "sle": "<=s",
    }
    if op in sym_map and len(node.args) == 2:
        a = _fmt_val(node.args[0], image, mem, rev_sym, arch)
        b = _fmt_val(node.args[1], image, mem, rev_sym, arch)
        return f"({a} {sym_map[op]} {b})"
    return bv.to_str(node)


def _prettify_mem(expr_s: str, arch: str) -> str:
    """Turn stack-frame addresses like `(rbp + 0xffffffffffffffbc)` or `(sp - 0x18)` into `local_44`."""
    s = expr_s.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    for base in ("rbp + ", "rsp + ", "sp + ", "x29 + "):
        if s.startswith(base):
            rest = s[len(base):].strip()
            try:
                val = int(rest, 0)
                if val >= (1 << 63):
                    val = (1 << 64) - val
                    return f"local_{val:x}"
                return f"stack_{val:x}"
            except ValueError:
                pass
    for base in ("rbp - ", "rsp - ", "sp - ", "x29 - "):
        if s.startswith(base):
            rest = s[len(base):].strip()
            try:
                val = int(rest, 0)
                return f"local_{val:x}"
            except ValueError:
                pass
    return f"*({expr_s})"


def _resolve_call_target(target_expr: ir.Expr, writes: dict[str, bv.BV],
                         image, mem, rev_sym: dict[int, str], arch: str) -> str:
    if isinstance(target_expr, ir.Const):
        addr = target_expr.val
        if addr in rev_sym:
            return rev_sym[addr]
        return f"sub_{addr:x}"
    if isinstance(target_expr, ir.Load) and isinstance(target_expr.addr, ir.Const):
        slot = target_expr.addr.val
        if slot in getattr(image, "imports", {}):
            return image.imports[slot]
        ptr = mem.read_int(slot, 8)
        if ptr in getattr(image, "extern_stubs", {}):
            return image.extern_stubs[ptr]
    if isinstance(target_expr, ir.GetReg):
        rname = ir.reg_label(target_expr.idx, target_expr.bank, arch)
        if rname in writes:
            return _fmt_val(writes[rname], image, mem, rev_sym, arch)
        return rname
    return f"(*{target_expr})"


def _discover_blocks(image, mem, start: int, max_blocks: int = 32) -> dict[int, tuple[list, list[ir.Stmt]]]:
    """Static intra-procedural basic-block discovery from ``start``."""
    arch = getattr(image, "arch", "x86_64")
    sec = image.text_section()
    lo, hi = sec.addr, sec.addr + sec.size
    blocks: dict[int, tuple[list, list[ir.Stmt]]] = {}
    work = [start]
    while work and len(blocks) < max_blocks:
        addr = work.pop(0)
        if addr in blocks or not (lo <= addr < hi):
            continue
        try:
            if arch == "arm64":
                insns, stmts = lift_arm64.lift_block(mem, addr, max_insns=48)
            elif arch == "riscv64":
                insns, stmts = lift_riscv64.lift_block(mem, addr, max_insns=48)
            else:
                insns, stmts = lift_x86.lift_block(mem, addr, max_insns=48)
        except Exception:
            continue
        if not insns:
            continue
        blocks[addr] = (insns, stmts)
        last_insn = insns[-1]
        fall = last_insn.addr + last_insn.length
        if arch == "arm64":
            if last_insn.op == "b":
                if last_insn.target is not None:
                    work.append(last_insn.target)
            elif last_insn.op in ("b.cond", "cbz", "cbnz", "tbz", "tbnz"):
                if last_insn.target is not None:
                    work.append(last_insn.target)
                work.append(fall)
            elif last_insn.op in ("bl", "blr"):
                work.append(fall)
        elif arch == "riscv64":
            if last_insn.op == "jal":
                if last_insn.rd == 0:
                    if last_insn.target is not None:
                        work.append(last_insn.target)
                else:
                    work.append(fall)
            elif last_insn.op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
                if last_insn.target is not None:
                    work.append(last_insn.target)
                work.append(fall)
            elif last_insn.op in ("jalr", "ecall") and (last_insn.op == "ecall" or last_insn.rd != 0):
                work.append(fall)
        else:
            if last_insn.op == "jmp":
                if last_insn.target is not None:
                    work.append(last_insn.target)
            elif last_insn.op == "jcc":
                if last_insn.target is not None:
                    work.append(last_insn.target)
                work.append(fall)
            elif last_insn.op == "call":
                work.append(fall)
    return blocks


def decompile_function(image, start: int | None = None, name: str | None = None,
                       max_blocks: int = 32) -> dict:
    """Decompile the function at ``start`` (default ``image.entry``) to C-like pseudocode."""
    arch = getattr(image, "arch", "x86_64")
    cpu = CPU(image)
    mem = cpu.mem
    entry = start if start is not None else image.entry

    rev_sym: dict[int, str] = {}
    for sname, sval in image.symbols.items():
        rev_sym.setdefault(sval, sname.lstrip("_") or sname)
    for stub_addr, sname in getattr(image, "extern_stubs", {}).items():
        rev_sym[stub_addr] = sname

    fn_name = name or rev_sym.get(entry, f"sub_{entry:x}")
    blocks = _discover_blocks(image, mem, entry, max_blocks=max_blocks)

    arg_regs = (("a0", "a1", "a2", "a3") if arch == "riscv64"
                else (("x0", "x1", "x2", "x3") if arch == "arm64"
                      else ("rdi", "rsi", "rdx", "rcx")))
    ret_reg = "a0" if arch == "riscv64" else ("x0" if arch == "arm64" else "rax")
    frame_regs = ({"sp", "ra", "s0"} if arch == "riscv64"
                  else ({"sp", "x29", "x30"} if arch == "arm64" else {"rsp", "rbp"}))

    lines: list[str] = [
        f"// Decompiled by Sledge Micro-IR ({arch}) @ {entry:#x}",
        f"u64 {fn_name}(void) {{",
    ]
    calls_seen: list[str] = []
    strings_seen: list[str] = []

    for addr in sorted(blocks.keys()):
        insns, stmts = blocks[addr]
        summary = ir.summarize_block(stmts, arch=arch)
        writes = summary["writes"]
        if addr != entry:
            lines.append(f"  loc_{addr:x}:")

        # Emit meaningful non-prologue memory writes
        for m_addr, m_val in summary["mem_writes"]:
            lhs = _prettify_mem(bv.to_str(m_addr), arch)
            rhs = _fmt_val(m_val, image, mem, rev_sym, arch)
            # Skip pure callee-saved frame spills (rbp / x29 / x30 / return addr)
            if rhs in frame_regs or (bv.is_const(m_val) and m_val.w == 64 and bv.cval(m_val) == insns[-1].addr + insns[-1].length):
                continue
            if rhs.startswith('"') and rhs not in strings_seen:
                strings_seen.append(rhs)
            lines.append(f"    {lhs} = {rhs};")

        # Emit meaningful non-frame register assignments before the terminator
        last_stmt = stmts[-1] if stmts else None
        skip_regs = set(frame_regs)
        if isinstance(last_stmt, ir.Call):
            skip_regs.update(arg_regs)
        elif isinstance(last_stmt, ir.Syscall):
            nr_reg_tmp = ("a7" if arch == "riscv64"
                          else (("x16" if getattr(image, "abi", "macho") == "macho" else "x8")
                                if arch == "arm64" else "rax"))
            skip_regs.add(nr_reg_tmp)
            skip_regs.update(arg_regs[:3])
        elif isinstance(last_stmt, ir.Ret):
            skip_regs.add(ret_reg)
        for rname, expr in writes.items():
            if rname in skip_regs:
                continue
            val_s = _fmt_val(expr, image, mem, rev_sym, arch)
            if val_s.startswith('"') and val_s not in strings_seen:
                strings_seen.append(val_s)
            lines.append(f"    {rname} = {val_s};")

        # Emit terminator-aware high-level statement
        if isinstance(last_stmt, ir.Call):
            callee = _resolve_call_target(last_stmt.target, writes, image, mem, rev_sym, arch)
            calls_seen.append(callee)
            args_fmt = []
            for ar in arg_regs:
                if ar in writes:
                    v = _fmt_val(writes[ar], image, mem, rev_sym, arch)
                    if '"' in v and v not in strings_seen:
                        strings_seen.append(v)
                    args_fmt.append(v)
            lines.append(f"    {callee}({', '.join(args_fmt)});")
        elif isinstance(last_stmt, ir.Syscall):
            nr_reg = ("a7" if arch == "riscv64"
                      else (("x16" if getattr(image, "abi", "macho") == "macho" else "x8")
                            if arch == "arm64" else "rax"))
            nr = _fmt_val(writes[nr_reg], image, mem, rev_sym, arch) if nr_reg in writes else nr_reg
            args_fmt = [_fmt_val(writes[ar], image, mem, rev_sym, arch) for ar in arg_regs[:3] if ar in writes]
            lines.append(f"    syscall({nr}" + (f", {', '.join(args_fmt)}" if args_fmt else "") + ");")
        elif isinstance(last_stmt, ir.Branch):
            # Evaluate branch condition using the block's final flag/register state
            names = (ir.RV64_REGS if arch == "riscv64"
                     else (ir.ARM64_REGS if arch == "arm64" else x86.REG64))
            fnames = (() if arch == "riscv64"
                      else (("n", "z", "c", "v") if arch == "arm64"
                            else ("cf", "pf", "af", "zf", "sf", "of")))
            b_regs = [bv.var(n, 64) for n in names]
            b_xmm = [bv.var(f"xmm{i}", 128) for i in range(16)]
            b_flags = {k: bv.var(f"f_{k}", 1) for k in fnames}
            b_mem: dict[bv.BV, bv.BV] = {}
            b_tmps: dict[str, bv.BV] = {}
            for st_item in stmts[:-1]:
                if isinstance(st_item, ir.PutTmp):
                    b_tmps[st_item.name] = ir._eval_bv(st_item.val, b_regs, b_xmm, b_flags, b_mem, b_tmps)
                elif isinstance(st_item, ir.PutReg):
                    v = ir._eval_bv(st_item.val, b_regs, b_xmm, b_flags, b_mem, b_tmps)
                    if st_item.bank == "gpr":
                        b_regs[st_item.idx] = v
                    else:
                        b_xmm[st_item.idx] = v
                elif isinstance(st_item, ir.SetFlag):
                    b_flags[st_item.name] = ir._eval_bv(st_item.val, b_regs, b_xmm, b_flags, b_mem, b_tmps)
                elif isinstance(st_item, ir.Store):
                    b_mem[ir._eval_bv(st_item.addr, b_regs, b_xmm, b_flags, b_mem, b_tmps)] = (
                        ir._eval_bv(st_item.val, b_regs, b_xmm, b_flags, b_mem, b_tmps)
                    )
            cond_bv = ir._eval_bv(last_stmt.cond, b_regs, b_xmm, b_flags, b_mem, b_tmps)
            cond_s = _fmt_val(cond_bv, image, mem, rev_sym, arch)
            if len(cond_s) > 120:
                last_insn = insns[-1]
                cond_s = getattr(last_insn, "cond", None) or last_insn.op
            lines.append(f"    if ({cond_s}) goto loc_{last_stmt.taken:x};")
        elif isinstance(last_stmt, ir.Jump):
            if isinstance(last_stmt.target, ir.Const):
                if last_stmt.target.val == addr:
                    lines.append("    while (1) {}")
                else:
                    lines.append(f"    goto loc_{last_stmt.target.val:x};")
            else:
                tgt = _resolve_call_target(last_stmt.target, writes, image, mem, rev_sym, arch)
                lines.append(f"    goto {tgt};")
        elif isinstance(last_stmt, ir.Ret):
            if ret_reg in writes:
                lines.append(f"    return {_fmt_val(writes[ret_reg], image, mem, rev_sym, arch)};")
            else:
                lines.append("    return;")

    lines.append("}")
    code = "\n".join(lines)
    return {
        "function": fn_name,
        "arch": arch,
        "entry": entry,
        "blocks": len(blocks),
        "calls": calls_seen,
        "strings": strings_seen,
        "code": code,
    }
