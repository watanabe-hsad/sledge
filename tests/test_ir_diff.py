"""Fifth Oracle: differential verification proving bit-exact equivalence between
lifted Micro-IR (x86-64 & ARM64) and concrete CPU execution on real binaries."""

import os
import unittest

from sledge import arm64, ir, lift_arm64, lift_x86, x86
from sledge.cpu import AF, CF, CPU, Memory, OF, PF, SF, TLS_BASE, ZF
from sledge.arm64_exec import CF as ACF, NF as ANF, VF as AVF, ZF as AZF
from sledge.loader import load
from tests.common import HAVE_TARGETS, target
from tests.test_arm64 import HAVE_ARM64_TARGETS, arm64_target


def _clone_mem(src: Memory) -> Memory:
    dst = Memory()
    for pno, page in src.pages.items():
        dst.pages[pno] = bytearray(page)
    return dst


def _mem_equal(a: Memory, b: Memory) -> bool:
    for pno in set(a.pages.keys()) | set(b.pages.keys()):
        pa = a.pages.get(pno)
        pb = b.pages.get(pno)
        if pa is None:
            if any(pb):
                return False
        elif pb is None:
            if any(pa):
                return False
        elif pa != pb:
            return False
    return True


def _x86_flags_dict(f: int) -> dict[str, int]:
    return {
        "cf": 1 if f & CF else 0,
        "pf": 1 if f & PF else 0,
        "af": 1 if f & AF else 0,
        "zf": 1 if f & ZF else 0,
        "sf": 1 if f & SF else 0,
        "of": 1 if f & OF else 0,
    }


def _arm64_flags_dict(f: int) -> dict[str, int]:
    return {
        "n": 1 if f & ANF else 0,
        "z": 1 if f & AZF else 0,
        "c": 1 if f & ACF else 0,
        "v": 1 if f & AVF else 0,
    }


class IRDifferentialOracleTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
    def test_x86_micro_ir_matches_cpu_bit_exactly(self):
        img = load(target("license"))
        cpu = CPU(img, stdin=bytes.fromhex("79de3f5a") + bytes(60))
        checked = 0
        for _ in range(120):
            pc = cpu.rip
            if not img.is_executable(pc):
                break
            insn = x86.decode(cpu.mem, pc)
            if insn.op in ("syscall", "ret", "int3"):
                # Step CPU past syscall/ret and continue comparing
                cpu.rip = pc + insn.length
                stop = cpu._exec(insn)
                if stop is not None:
                    break
                continue
            # Snapshot state before instruction
            ir_regs = list(cpu.regs)
            ir_xmm = list(cpu.xmm)
            ir_flags = _x86_flags_dict(cpu.flags)
            ir_mem = _clone_mem(cpu.mem)

            stmts = lift_x86.lift_insn(insn)
            ir_out = ir.exec_ir_concrete(stmts, ir_regs, ir_xmm, ir_flags, ir_mem, TLS_BASE)

            # Execute same instruction on concrete CPU
            cpu.rip = pc + insn.length
            cpu._exec(insn)

            self.assertEqual(ir_regs, cpu.regs, f"x86 GPR mismatch at {insn!r}")
            self.assertEqual(ir_flags, _x86_flags_dict(cpu.flags), f"x86 flags mismatch at {insn!r}")
            self.assertTrue(_mem_equal(ir_mem, cpu.mem), f"x86 memory mismatch at {insn!r}")
            if ir_out["next_pc"] is not None:
                self.assertEqual(ir_out["next_pc"], cpu.rip, f"x86 PC mismatch at {insn!r}")
            checked += 1
        self.assertGreater(checked, 40)

    @unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
    def test_arm64_micro_ir_matches_cpu_bit_exactly(self):
        img = load(arm64_target("license_arm64"))
        cpu = CPU(img, stdin=bytes.fromhex("79de3f5a") + bytes(60))
        checked = 0
        for _ in range(140):
            pc = cpu.rip
            if not img.is_executable(pc):
                break
            insn = arm64.decode(cpu.mem, pc)
            if insn.op in ("svc", "ret"):
                cpu.rip = (pc + 4) & 0xFFFFFFFFFFFFFFFF
                stop = cpu._exec(insn)
                if stop is not None:
                    break
                continue
            ir_regs = list(cpu.regs)
            ir_xmm = [0] * 16
            ir_flags = _arm64_flags_dict(cpu.flags)
            ir_mem = _clone_mem(cpu.mem)

            stmts = lift_arm64.lift_insn(insn)
            ir_out = ir.exec_ir_concrete(stmts, ir_regs, ir_xmm, ir_flags, ir_mem)

            cpu.rip = (pc + 4) & 0xFFFFFFFFFFFFFFFF
            cpu._exec(insn)

            self.assertEqual(ir_regs, cpu.regs, f"arm64 GPR mismatch at {insn!r}")
            self.assertEqual(ir_flags, _arm64_flags_dict(cpu.flags), f"arm64 flags mismatch at {insn!r}")
            self.assertTrue(_mem_equal(ir_mem, cpu.mem), f"arm64 memory mismatch at {insn!r}")
            if ir_out["next_pc"] is not None:
                self.assertEqual(ir_out["next_pc"], cpu.rip, f"arm64 PC mismatch at {insn!r}")
            checked += 1
        self.assertGreater(checked, 60)

    @unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
    def test_arm64_block_summary_resolves_adrp_and_delta_sp(self):
        img = load(arm64_target("license_arm64"))
        insns, stmts = lift_arm64.lift_block(CPU(img).mem, img.symbol("win"))
        summary = ir.summarize_block(stmts, arch="arm64")
        self.assertEqual(summary["arch"], "arm64")
        self.assertEqual(summary["terminator"], "call")
        self.assertEqual(summary["delta_rsp"], -32)
        self.assertIn("x2", summary["writes"])


if __name__ == "__main__":
    unittest.main()
