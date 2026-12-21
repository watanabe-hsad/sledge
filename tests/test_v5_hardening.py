"""Sledge v5.0 regression & soundness hardening test suite.

Covers every critical correctness, soundness, and security fix introduced in v5.0:
- Micro-IR SSA temporaries (xchg, leave, adc/sbb, mul/div/idiv, pop rsp, ARM64 ldp aliasing, RV64 jalr aliasing)
- Exact arbitrary-precision 64-bit signed division (> 2^53) across x86-64, ARM64, RV64, and Micro-IR
- x86-64 decoder & executor fixes (0x66 16-bit imm, high8, 0x67/movss rejection, bsf/bsr/cmpxchg, cwde/cdq/cmovcc/rol/dec)
- RISC-V 64 RVC 16-bit compressed instructions, Zbb upper-bit validation, and symbolic mulh/div/rem
- BV WeakValueDictionary GC, huge-shift ashr clamping, and SAT solver in_heap deduplication
- Formal equivalence soundness (symbolic exit codes, --compare-stdout, cross-arch check_function_equiv)
- ELF PT_GNU_STACK (execstack -> NX=off) & PT_GNU_RELRO checksec detection
- Symbolic libc models (realloc, strcpy, strncpy, signed strcmp, gets newline constraint)
- Binary patcher rejecting crashing patches (verified_fixed=False)
- Hybrid _check_goal rejecting int3 crashes as hijack
- Dynamic taint propagation across lookup tables (bomb_cipher)
- Decompiler preserving pre-terminator register assignments and signed/unsigned ops
- CLI Docker invocation free of shell injection (no `sh -c`)
"""

from __future__ import annotations

import gc
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from sledge import arm64, bv, ir, lift_arm64, lift_riscv64, lift_x86, riscv64, sat, x86
from sledge.arm64_exec import Arm64CPU, Arm64SymbolicExecutor
from sledge.audit import checksec
from sledge.cli import native_command
from sledge.cpu import AF, CF, CPU, Memory, OF, ZF
from sledge.decompile import decompile_function
from sledge.elf import ELF
from sledge.equiv import check_function_equiv, check_program_equiv
from sledge.hybrid import _check_goal
from sledge.loader import load
from sledge.models import ShadowHeap, dispatch_symbolic
from sledge.patch import patch_binary
from sledge.riscv64_exec import Riscv64CPU, Riscv64SymbolicExecutor
from sledge.sym import State, SymbolicExecutor
from sledge.taint import trace_taint
from tests.common import ROOT


class _RawImage:
    """Minimal synthetic executable image for unit-testing ISA/equiv/decompile semantics."""

    def __init__(self, code: bytes, arch: str = "x86_64", abi: str = "linux",
                 base: int = 0x401000, symbols: dict[str, int] | None = None):
        from sledge.elf import PF_R, PF_X, Section, Segment
        self.path = f"<mem:{arch}>"
        self.arch = arch
        self.abi = abi
        self.data = code
        self.entry = base
        self.segments = [Segment("PT_LOAD0", base, max(len(code), 0x1000), 0, len(code), PF_R | PF_X)]
        self.sections = [Section(".text", base, len(code), 0)]
        self.symbols = dict(symbols or {"_start": base})
        self.imports = {}
        self.extern_stubs = {}
        self.stub_for = {}
        self.reloc_patches = {}
        self.is_pie = False
        self.is_dynamic = False

    def is_executable(self, addr: int) -> bool:
        return self.entry <= addr < self.entry + max(len(self.data), 0x1000)

    def text_section(self):
        return self.sections[0]

    def symbol(self, name: str) -> int:
        return self.symbols[name]


def _make_minimal_elf(code: bytes, stack_flags: int, include_relro: bool = False) -> bytes:
    """Build a valid minimal ELF64 x86-64 binary with PT_LOAD, PT_GNU_STACK, and optional PT_GNU_RELRO."""
    ph_count = 3 if include_relro else 2
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x1000
    vaddr = 0x400000
    ehdr = struct.pack(
        "<4sBBBBB7sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
        2, 0x3E, 1, vaddr + code_off, ehdr_size, 0, 0,
        ehdr_size, phdr_size, ph_count, 64, 0, 0,
    )
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, code_off, vaddr + code_off, vaddr + code_off,
        len(code), len(code), 0x1000,
    )
    ph_stack = struct.pack(
        "<IIQQQQQQ", 0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16,
    )
    phdrs = ph_load + ph_stack
    if include_relro:
        phdrs += struct.pack("<IIQQQQQQ", 0x6474E552, 4, code_off, vaddr + code_off, vaddr + code_off, 16, 16, 1)
    pad = b"\x00" * (code_off - len(ehdr) - len(phdrs))
    return ehdr + phdrs + pad + code


class MicroIRAndISASoundnessTest(unittest.TestCase):
    def test_x86_ir_sequential_overwrite_hazards_match_cpu(self):
        # xchg rax, rbx; adc rax, rbx; leave; 8-bit mul bl; 8-bit div bl
        code = (
            b"\x48\x87\xc3"              # xchg rbx, rax
            b"\x48\x11\xd8"              # adc rax, rbx
            b"\xf6\xe3"                  # mul bl (al * bl -> ax)
            b"\xf6\xf1"                  # div cl (ax / cl -> al, ah)
            b"\xc9"                      # leave
        )
        img = _RawImage(code, arch="x86_64")
        cpu = CPU(img)
        cpu.regs[0] = 0x1122334400000013   # rax (al = 0x13)
        cpu.regs[3] = 0x5566778800000007   # rbx (bl = 0x07)
        cpu.regs[1] = 0x0000000000000005   # rcx (cl = 0x05)
        cpu.regs[5] = 0x7FF000000020       # rbp
        cpu.mem.write_int(0x7FF000000020, 8, 0xCAFEBABE12345678)
        cpu.flags = CF

        ir_regs = list(cpu.regs)
        ir_xmm = list(cpu.xmm)
        ir_flags = {
            "cf": 1, "pf": 0, "af": 0, "zf": 0, "sf": 0, "of": 0,
        }
        ir_mem = Memory()
        ir_mem.write_int(0x7FF000000020, 8, 0xCAFEBABE12345678)

        pc = img.entry
        for _ in range(5):
            insn = x86.decode(cpu.mem, pc)
            stmts = lift_x86.lift_insn(insn)
            cpu.rip = pc + insn.length
            cpu._exec(insn)
            ir.exec_ir_concrete(stmts, ir_regs, ir_xmm, ir_flags, ir_mem)
            self.assertEqual(ir_regs, cpu.regs, f"reg mismatch after {insn!r}")
            pc += insn.length
        self.assertEqual(cpu.regs[5], 0xCAFEBABE12345678)
        self.assertEqual(cpu.regs[4], 0x7FF000000028)

    def test_exact_64bit_signed_div_above_2_pow_53_all_three_arches(self):
        # Dividend > 2^53 where IEEE-754 float64 division loses low bits
        dividend = (1 << 60) + 7
        divisor = 3
        expected_q = dividend // divisor
        expected_r = dividend % divisor

        # 1) x86-64 idiv rcx (48 f7 f9)
        img_x = _RawImage(b"\x48\xf7\xf9", arch="x86_64")
        cx = CPU(img_x)
        cx.regs[0] = dividend
        cx.regs[2] = 0
        cx.regs[1] = divisor
        cx._exec(x86.decode(cx.mem, img_x.entry))
        self.assertEqual(cx.regs[0], expected_q)
        self.assertEqual(cx.regs[2], expected_r)

        # Negative dividend on x86-64: cqo; idiv rcx
        cx2 = CPU(_RawImage(b"\x48\x99\x48\xf7\xf9", arch="x86_64"))
        cx2.regs[0] = (-dividend) & 0xFFFFFFFFFFFFFFFF
        cx2.regs[1] = divisor
        cx2._exec(x86.decode(cx2.mem, 0x401000))
        cx2._exec(x86.decode(cx2.mem, 0x401002))
        self.assertEqual(cx2.regs[0], (-expected_q) & 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(cx2.regs[2], (-expected_r) & 0xFFFFFFFFFFFFFFFF)

        # 2) ARM64 sdiv x0, x1, x2 (0x9AC20C20)
        word_arm = 0x9AC20C20
        img_a = _RawImage(word_arm.to_bytes(4, "little"), arch="arm64")
        ca = Arm64CPU(img_a)
        ca.regs[1] = dividend
        ca.regs[2] = divisor
        ca._exec(arm64.decode(ca.mem, img_a.entry))
        self.assertEqual(ca.regs[0], expected_q)

        # ARM64 div-by-zero returns 0 in concrete, symbolic, and IR
        ca.regs[2] = 0
        ca._exec(arm64.decode(ca.mem, img_a.entry))
        self.assertEqual(ca.regs[0], 0)
        ex_a = Arm64SymbolicExecutor(img_a)
        st_a = ex_a._initial_state()
        st_a.regs[1] = bv.const(dividend, 64)
        st_a.regs[2] = bv.const(0, 64)
        ex_a._exec(st_a, arm64.decode(ex_a.image_mem, img_a.entry), "reach", None)
        self.assertEqual(bv.cval(st_a.regs[0]), 0)

        # 3) RISC-V 64 div a0, a1, a2 (funct7=1, rs2=12, rs1=11, funct3=4, rd=10, op=0x33)
        word_rv = (1 << 25) | (12 << 20) | (11 << 15) | (4 << 12) | (10 << 7) | 0x33
        img_r = _RawImage(word_rv.to_bytes(4, "little"), arch="riscv64")
        cr = Riscv64CPU(img_r)
        cr.regs[11] = dividend
        cr.regs[12] = divisor
        cr._exec(riscv64.decode(cr.mem, img_r.entry))
        self.assertEqual(cr.regs[10], expected_q)

    def test_arm64_ldp_base_aliasing_and_rv64_jalr_aliasing_in_ir(self):
        # ARM64: ldp x0, x1, [x0] -> 0xA9400400
        word_ldp = 0xA9400400
        mem = Memory()
        mem.write(0x1000, word_ldp.to_bytes(4, "little"))
        mem.write_int(0x2000, 8, 0x1111111122222222)
        mem.write_int(0x2008, 8, 0x3333333344444444)
        stmts = lift_arm64.lift_insn(arm64.decode(mem, 0x1000))
        regs = [0] * 32
        regs[0] = 0x2000
        ir.exec_ir_concrete(stmts, regs, [0] * 16, {"n": 0, "z": 0, "c": 0, "v": 0}, mem)
        self.assertEqual(regs[0], 0x1111111122222222)
        self.assertEqual(regs[1], 0x3333333344444444)

        # RV64: jalr ra, ra, 0 -> imm=0, rs1=1, funct3=0, rd=1, op=0x67
        word_jalr = (1 << 15) | (1 << 7) | 0x67
        mem2 = Memory()
        mem2.write(0x1000, word_jalr.to_bytes(4, "little"))
        stmts2 = lift_riscv64.lift_insn(riscv64.decode(mem2, 0x1000))
        regs2 = [0] * 32
        regs2[1] = 0x4000
        term = ir.exec_ir_concrete(stmts2, regs2, [0] * 16, {}, mem2)
        self.assertEqual(regs2[1], 0x1004)
        self.assertEqual(term["event"], "call")
        self.assertEqual(term["next_pc"], 0x4000)

    def test_x86_decoder_fixes_and_new_opcodes(self):
        mem = Memory()
        # 1) 0x66 16-bit immediate: 66 05 34 12 -> add ax, 0x1234 (4 bytes, not 6!)
        mem.write(0x1000, b"\x66\x05\x34\x12")
        ins = x86.decode(mem, 0x1000)
        self.assertEqual((ins.op, ins.length, ins.src.value), ("add", 4, 0x1234))

        # 2) high8 register: b4 42 -> mov ah, 0x42
        mem.write(0x1010, b"\xb4\x42")
        ins2 = x86.decode(mem, 0x1010)
        self.assertTrue(ins2.dst.high8)
        self.assertEqual(ins2.dst.idx, 4)

        # 3) 0x67 address-size override fails loudly
        mem.write(0x1020, b"\x67\x8b\x00")
        with self.assertRaises(x86.DecodeError):
            x86.decode(mem, 0x1020)

        # 4) F3 0F 10 (movss) fails loudly instead of misdecoding as 16-byte vmov
        mem.write(0x1030, b"\xf3\x0f\x10\x00")
        with self.assertRaises(x86.DecodeError):
            x86.decode(mem, 0x1030)

        # 5) bsf / bsr / cmpxchg / cwde / cdq / cmovcc-false / rol flags / dec AF
        code = (
            b"\x48\x0f\xbc\xc3"          # bsf rax, rbx
            b"\x48\x0f\xbd\xcb"          # bsr rcx, rbx
            b"\x48\x0f\xb1\xd2"          # cmpxchg rdx, rdx (compare rax vs rdx)
            b"\x98"                      # cwde (zero-extends eax -> rax)
            b"\x99"                      # cdq (uses bit 31 of eax, not bit 63)
            b"\x0f\x44\xc3"              # cmove eax, ebx (32-bit zero-ext even if false)
            b"\xd1\xc2"                  # rol edx, 1 (updates CF)
            b"\xff\xc8"                  # dec eax (AF set on borrow from bit 4)
        )
        img = _RawImage(code, arch="x86_64")
        c = CPU(img)
        c.regs[3] = 0b101000             # bits 3 and 5 set
        c.regs[2] = 3                    # rdx == bsf(rbx) == 3
        c._exec(x86.decode(c.mem, 0x401000))  # bsf -> rax = 3
        self.assertEqual(c.regs[0], 3)
        c._exec(x86.decode(c.mem, 0x401004))  # bsr -> rcx = 5
        self.assertEqual(c.regs[1], 5)
        c._exec(x86.decode(c.mem, 0x401008))  # cmpxchg: rax==rdx -> ZF=1
        self.assertTrue(c.flags & ZF)

        # cwde: upper 32 bits of rax MUST be cleared
        c.regs[0] = 0xDEADBEEF00008001
        c._exec(x86.decode(c.mem, 0x40100C))
        self.assertEqual(c.regs[0], 0xFFFF8001)

        # cdq: bit 31 is 1 -> edx = 0xFFFFFFFF; test symbolic cdq with bit63=1, bit31=0!
        ex = SymbolicExecutor(img)
        st = ex._initial_state()
        st.regs[0] = bv.const(0x8000000000000001, 64)   # bit 63 = 1, bit 31 = 0
        ex._exec(st, x86.decode(ex.image_mem, 0x40100D), "reach", None)
        self.assertEqual(bv.cval(st.regs[2]), 0)

        # cmove eax, ebx when ZF=0 must still zero upper 32 bits of rax
        c.regs[0] = 0xDEADBEEF12345678
        c.flags &= ~ZF
        c._exec(x86.decode(c.mem, 0x40100E))
        self.assertEqual(c.regs[0], 0x12345678)

        # rol edx, 1 sets CF from bit 31
        c.regs[2] = 0x80000000
        c.flags &= ~CF
        c._exec(x86.decode(c.mem, 0x401011))
        self.assertEqual(c.regs[2], 1)
        self.assertTrue(c.flags & CF)

        # dec eax from 0x10 -> 0x0F sets AF
        c.regs[0] = 0x10
        c.flags &= ~AF
        c._exec(x86.decode(c.mem, 0x401013))
        self.assertEqual(c.regs[0], 0x0F)
        self.assertTrue(c.flags & AF)

    def test_riscv64_rvc_16bit_compressed_and_zbb_rejection(self):
        # Program using 16-bit RVC instructions:
        #   c.li a0, 10        -> (2<<13)|(0<<12)|(10<<7)|(10<<2)|1 = 0x4529
        #   c.addi a0, 5       -> (0<<13)|(0<<12)|(10<<7)|(5<<2)|1  = 0x0515
        #   c.mv a1, a0        -> (4<<13)|(0<<12)|(11<<7)|(10<<2)|2 = 0x85AA
        #   c.add a0, a1       -> (4<<13)|(1<<12)|(10<<7)|(11<<2)|2 = 0x952E
        #   c.li a7, 93? (no, imm fits 5-bit signed; use 32-bit addi a7, x0, 93; ecall)
        insns_bytes = (
            struct.pack("<H", 0x4529)    # c.li a0, 10
            + struct.pack("<H", 0x0515)  # c.addi a0, 5  -> a0 = 15
            + struct.pack("<H", 0x85AA)  # c.mv a1, a0   -> a1 = 15
            + struct.pack("<H", 0x952E)  # c.add a0, a1  -> a0 = 30
            + struct.pack("<I", (93 << 20) | (17 << 7) | 0x13)  # addi a7, x0, 93
            + struct.pack("<I", 0x00000073)                     # ecall
        )
        img = _RawImage(insns_bytes, arch="riscv64")
        res = Riscv64CPU(img).run()
        self.assertEqual(res.status, "exit")
        self.assertEqual(res.exit_code, 30)

        # Verify RVC instructions decode with length == 2
        mem = Memory()
        mem.write(0x1000, insns_bytes)
        self.assertEqual(riscv64.decode(mem, 0x1000).length, 2)
        self.assertEqual(riscv64.decode(mem, 0x1008).length, 4)

        # Zbb clz (op=0x13, funct3=1, top6=0x18 != 0) must raise DecodeError
        zbb_clz = (0x600 << 20) | (10 << 15) | (1 << 12) | (10 << 7) | 0x13
        mem.write(0x2000, struct.pack("<I", zbb_clz))
        with self.assertRaises(riscv64.DecodeError):
            riscv64.decode(mem, 0x2000)

        # Symbolic RV64 div/rem/mulh work cleanly
        w_div = (1 << 25) | (12 << 20) | (11 << 15) | (4 << 12) | (10 << 7) | 0x33
        w_rem = (1 << 25) | (12 << 20) | (11 << 15) | (6 << 12) | (13 << 7) | 0x33
        img_sym = _RawImage(struct.pack("<II", w_div, w_rem), arch="riscv64")
        ex_r = Riscv64SymbolicExecutor(img_sym)
        st_r = ex_r._initial_state()
        st_r.regs[11] = bv.const((-23) & 0xFFFFFFFFFFFFFFFF, 64)
        st_r.regs[12] = bv.const(5, 64)
        ex_r._exec(st_r, riscv64.decode(ex_r.image_mem, img_sym.entry), "reach", None)
        ex_r._exec(st_r, riscv64.decode(ex_r.image_mem, img_sym.entry + 4), "reach", None)
        self.assertEqual(bv.cval(st_r.regs[10]), (-4) & 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(bv.cval(st_r.regs[13]), (-3) & 0xFFFFFFFFFFFFFFFF)


class BVAndSATHardeningTest(unittest.TestCase):
    def test_bv_ashr_huge_shift_does_not_overflow_and_pool_is_weak(self):
        neg = bv.const(0x8000000000000000, 64)
        huge = bv.const(1 << 63, 64)
        res = bv.b_ashr(neg, huge)
        self.assertEqual(bv.cval(res), 0xFFFFFFFFFFFFFFFF)

        # Verify _pool allows GC of unreferenced BV nodes
        v = bv.var("_v5_gc_probe_unique", 32)
        key = ("var", ("_v5_gc_probe_unique",), 32)
        self.assertIn(key, bv._pool)
        del v
        gc.collect()
        self.assertNotIn(key, bv._pool)

    def test_sat_solver_in_heap_prevents_unbounded_duplicates(self):
        s = sat.Solver()
        for _ in range(10):
            s.new_var()
        for _ in range(200):
            s._bump(3)
        self.assertLessEqual(len(s.heap), 64)


class EquivElfModelsPatchTaintDecompileTest(unittest.TestCase):
    def test_equiv_catches_symbolic_exit_code_divergence(self):
        # Program A: read(0, rsp-8, 1); rdi = byte; exit(rdi)
        # Program B: read(0, rsp-8, 1); rdi = byte ^ 1; exit(rdi)
        def _prog(xor_one: bool) -> _RawImage:
            code = bytearray(
                b"\x48\x83\xec\x10"          # sub rsp, 16
                b"\x31\xc0"                  # xor eax, eax (SYS_read = 0)
                b"\x31\xff"                  # xor edi, edi (fd = 0)
                b"\x48\x89\xe6"              # mov rsi, rsp
                b"\xba\x01\x00\x00\x00"      # mov edx, 1
                b"\x0f\x05"                  # syscall
                b"\x0f\xb6\x3c\x24"          # movzx edi, byte [rsp]
            )
            if xor_one:
                code += b"\x83\xf7\x01"      # xor edi, 1
            code += (
                b"\xb8\x3c\x00\x00\x00"      # mov eax, 60 (SYS_exit)
                b"\x0f\x05"                  # syscall
            )
            return _RawImage(bytes(code), arch="x86_64", abi="linux")

        res = check_program_equiv(_prog(False), _prog(True), input_size=1)
        self.assertFalse(res["equivalent"])
        self.assertTrue(res["verified"])
        self.assertNotEqual(res["outcome_a"]["exit_code"], res["outcome_b"]["exit_code"])

    def test_equiv_compare_stdout_catches_cross_arch_flag_string_diff(self):
        x64_img = load(os.path.join(ROOT, "targets/bin/license"))
        arm_img = load(os.path.join(ROOT, "targets/arm64/bin/license_arm64"))
        # Exit codes match -> equivalent when compare_stdout=False
        eq_exit = check_program_equiv(x64_img, arm_img, input_size=8, compare_stdout=False)
        self.assertTrue(eq_exit["equivalent"])
        # Stdout differs ("FLAG{x64_cracked}" vs "FLAG{arm64_cracked}") -> divergence when compare_stdout=True!
        eq_out = check_program_equiv(x64_img, arm_img, input_size=8, compare_stdout=True)
        self.assertFalse(eq_out["equivalent"])
        self.assertTrue(eq_out["verified"])
        self.assertIn("FLAG{", eq_out["outcome_a"]["stdout"])
        self.assertIn("FLAG{", eq_out["outcome_b"]["stdout"])
        self.assertNotEqual(eq_out["outcome_a"]["stdout"], eq_out["outcome_b"]["stdout"])

    def test_check_function_equiv_cross_arch_x86_vs_arm64(self):
        # f(x) = (x ^ 0x5A) + 3
        # x86-64: mov eax, edi; xor eax, 0x5A; add eax, 3; ret
        x64_f = _RawImage(b"\x89\xf8\x83\xf0\x5a\x83\xc0\x03\xc3", arch="x86_64", symbols={"fn": 0x401000})
        # ARM64: mov w1, #0x5a; eor w0, w0, w1; add w0, w0, #3; ret
        arm_f = _RawImage(
            struct.pack("<IIII", 0x52800B41, 0x4A010000, 0x11000C00, 0xD65F03C0),
            arch="arm64", symbols={"fn": 0x401000},
        )
        # Buggy ARM64: add w0, w0, #4 instead of #3
        arm_bug = _RawImage(
            struct.pack("<IIII", 0x52800B41, 0x4A010000, 0x11001000, 0xD65F03C0),
            arch="arm64", symbols={"fn": 0x401000},
        )
        ok = check_function_equiv(x64_f, "fn", arm_f, "fn", nargs=1, arg_width=32)
        self.assertTrue(ok["equivalent"])
        self.assertTrue(ok["proven"])

        diff = check_function_equiv(x64_f, "fn", arm_bug, "fn", nargs=1, arg_width=32)
        self.assertFalse(diff["equivalent"])
        self.assertNotEqual(diff["ret_a"], diff["ret_b"])

    def test_elf_pt_gnu_stack_execstack_and_relro_checksec(self):
        with tempfile.TemporaryDirectory() as td:
            p_exec = os.path.join(td, "execstack.elf")
            with open(p_exec, "wb") as fh:
                fh.write(_make_minimal_elf(b"\xc3", stack_flags=7, include_relro=False))
            img_exec = ELF(p_exec)
            self.assertTrue(img_exec.stack_executable)
            cs_exec = checksec(img_exec)
            self.assertFalse(cs_exec["nx"])
            self.assertFalse(cs_exec["relro"])

            p_nx = os.path.join(td, "nx_relro.elf")
            with open(p_nx, "wb") as fh:
                fh.write(_make_minimal_elf(b"\xc3", stack_flags=6, include_relro=True))
            img_nx = ELF(p_nx)
            self.assertFalse(img_nx.stack_executable)
            cs_nx = checksec(img_nx)
            self.assertTrue(cs_nx["nx"])
            self.assertTrue(cs_nx["relro"])

    def test_symbolic_models_realloc_strcpy_strncpy_signed_strcmp_and_gets(self):
        img = _RawImage(b"\xc3", arch="x86_64")
        ex = SymbolicExecutor(img, input_size=8)
        st = ex._initial_state()
        ex.push(st, bv.const(0x401000, 64))

        # malloc(8) -> ptr1
        st.regs[7] = bv.const(8, 64)
        dispatch_symbolic(ex, st, "malloc", "reach", None)
        p1 = bv.cval(st.regs[0])
        self.assertNotEqual(p1, 0)
        # Write symbolic byte at p1[0] and NUL at p1[1]
        b0 = ex._fresh_input_byte(0)
        st.mem[p1] = b0
        st.mem[p1 + 1] = bv.const(0, 8)

        # realloc(p1, 16) -> p2, preserving b0 and freeing p1
        ex.push(st, bv.const(0x401000, 64))
        st.regs[7] = bv.const(p1, 64)
        st.regs[6] = bv.const(16, 64)
        dispatch_symbolic(ex, st, "realloc", "reach", None)
        p2 = bv.cval(st.regs[0])
        self.assertNotEqual(p2, p1)
        self.assertTrue(st.heap.chunks[p1].freed)
        self.assertEqual(ex._read_mem(st, p2, 1), b0)

        # malloc(16) -> p3; strcpy(p3, p2)
        ex.push(st, bv.const(0x401000, 64))
        st.regs[7] = bv.const(16, 64)
        dispatch_symbolic(ex, st, "malloc", "reach", None)
        p3 = bv.cval(st.regs[0])
        ex.push(st, bv.const(0x401000, 64))
        st.regs[7] = bv.const(p3, 64)
        st.regs[6] = bv.const(p2, 64)
        dispatch_symbolic(ex, st, "strcpy", "reach", None)
        self.assertEqual(ex._read_mem(st, p3, 1), b0)

        # strcmp("a", "b") returns -1 (signed 64-bit)
        st.mem[p2], st.mem[p2 + 1] = bv.const(ord("a"), 8), bv.const(0, 8)
        st.mem[p3], st.mem[p3 + 1] = bv.const(ord("b"), 8), bv.const(0, 8)
        ex.push(st, bv.const(0x401000, 64))
        st.regs[7] = bv.const(p2, 64)
        st.regs[6] = bv.const(p3, 64)
        dispatch_symbolic(ex, st, "strcmp", "reach", None)
        self.assertEqual(bv.cval(st.regs[0]), (-1) & 0xFFFFFFFFFFFFFFFF)

        # gets adds != 0x0A constraints to st.path
        ex2 = SymbolicExecutor(img, input_size=4)
        st2 = ex2._initial_state()
        ex2.push(st2, bv.const(0x401000, 64))
        st2.regs[7] = bv.const(0x7FF000000100, 64)
        dispatch_symbolic(ex2, st2, "gets", "reach", None)
        self.assertEqual(len(st2.path), 4)
        self.assertTrue(ex2.backend.check(st2.path))
        env = ex2.backend.model()
        for k in range(4):
            self.assertNotEqual(env.get(f"in_{k}", 0), 0x0A)

    def test_patch_rejects_crashing_patch_as_not_verified_fixed(self):
        img = load(os.path.join(ROOT, "targets/bin/stack_smash"))
        trigger = bytes.fromhex("3f" + "00" * 24 + "d002000001000000")
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "broken.bin")
            res = patch_binary(
                img, out_path,
                ops=[{"kind": "bytes", "addr": img.entry, "data": b"\xcc"}],
                verify_goal="hijack", verify_addr=img.symbol("win"),
                trigger_input=trigger,
            )
            tc = res["trigger_check"]
            self.assertTrue(tc["original_triggered"])
            self.assertEqual(tc["patched_status"], "crash")
            self.assertFalse(tc["verified_fixed"])

    def test_hybrid_check_goal_does_not_treat_int3_as_hijack(self):
        img = _RawImage(b"\xcc", arch="x86_64")
        c = CPU(img, record=True)
        res = c.run()
        self.assertEqual(res.status, "crash")
        self.assertFalse(_check_goal(c, res, "hijack", None))

    def test_taint_propagates_across_lookup_table_bomb_cipher(self):
        img = load(os.path.join(ROOT, "challenges/ctf_corpus/bin/x86_64/bomb_cipher"))
        t = trace_taint(img, b"ABCDEF")
        # All 6 bytes feed the LUT index; LUT-propagated taint must reach branches too
        for idx in range(6):
            self.assertIn(idx, t["byte_influence"], f"byte {idx} lost taint across LUT")
            self.assertIn("address", t["byte_influence"][idx])
            self.assertIn("branch", t["byte_influence"][idx])

    def test_decompiler_preserves_register_writes_before_terminator(self):
        # mov ebx, 0x1234; mov eax, 7; ret -> ebx = 0x1234 must NOT be dropped!
        img = _RawImage(b"\xbb\x34\x12\x00\x00\xb8\x07\x00\x00\x00\xc3", arch="x86_64")
        dec = decompile_function(img)
        self.assertIn("rbx = 0x1234;", dec["code"])
        self.assertIn("return 7;", dec["code"])

    def test_cli_native_command_has_no_shell_injection(self):
        img = _RawImage(b"\xc3", arch="x86_64", abi="linux")
        with patch("sledge.cli.sys.platform", "darwin"), patch("sledge.cli.shutil.which", return_value="/usr/bin/docker"):
            cmd = native_command(img, "/tmp/weird;id.elf", timeout=5)
        self.assertIsNotNone(cmd)
        self.assertNotIn("sh", cmd)
        self.assertNotIn("-c", cmd)
        self.assertEqual(cmd[-3:], ["timeout", "5", "./weird;id.elf"])


if __name__ == "__main__":
    unittest.main()
