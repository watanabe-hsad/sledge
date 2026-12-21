"""Tests for Sledge v4.0: RISC-V 64 (RV64IM) full stack, IR-vs-CPU differential
oracle on RV64, 3-way cross-architecture formal equivalence (x86-64 == ARM64 == RV64),
verified binary patching (x86-64 & RV64), workbench HTML report, and 11-tool MCP."""

import json
import os
import tempfile
import unittest

from sledge import ir, lift_riscv64, riscv64
from sledge.cpu import CPU, Memory
from sledge.decompile import decompile_function
from sledge.equiv import check_program_equiv
from sledge.hybrid import HybridEngine
from sledge.loader import load
from sledge.mcp_server import handle_request
from sledge.patch import patch_binary
from sledge.report import generate_html_report
from sledge.sym import SymbolicExecutor
from sledge.taint import trace_taint
from tests.common import HAVE_TARGETS, target
from tests.test_arm64 import HAVE_ARM64_TARGETS, arm64_target

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RV64_BIN = os.path.join(ROOT, "targets", "riscv64", "bin", "license_rv64")
HAVE_RV64 = os.path.exists(RV64_BIN)


def _clone_mem(src: Memory) -> Memory:
    dst = Memory()
    for pno, page in src.pages.items():
        dst.pages[pno] = bytearray(page)
    return dst


@unittest.skipUnless(HAVE_RV64, "RISC-V 64 target unavailable")
class Riscv64FullStackTest(unittest.TestCase):
    def test_rv64_symbolic_hybrid_taint_decompile_and_report(self):
        img = load(RV64_BIN)
        self.assertEqual(img.arch, "riscv64")

        # 1) Symbolic & Hybrid
        r_sym = SymbolicExecutor(img, input_size=8).explore("reach", img.symbol("win"))
        self.assertTrue(r_sym["found"] and r_sym["verified"])
        self.assertEqual(r_sym["input"][:4], bytes.fromhex("79de3f5a"))
        self.assertIn("FLAG{rv64_cracked}", r_sym["concrete"]["stdout"])

        r_hyb = HybridEngine(img, input_size=16, seed=1).explore(
            "reach", img.symbol("win"), fuzz_budget=64, max_rounds=6)
        self.assertTrue(r_hyb["found"] and r_hyb["verified"])

        # 2) Zero-solver dynamic taint
        t = trace_taint(img, r_sym["input"])
        self.assertEqual(t["arch"], "riscv64")
        self.assertEqual(t["tainted_branches"][0]["offsets"], [0, 1, 2, 3])

        # 3) Decompiler & HTML Workbench Report
        dec = decompile_function(img, img.symbol("win"), name="win")
        self.assertIn("FLAG{rv64_cracked}", dec["code"])
        html_doc = generate_html_report(img, r_sym, "reach", img.symbol("win"), engine="sym")
        self.assertIn("Decompiled Pseudocode (riscv64)", html_doc)
        self.assertIn("Micro-IR Lift &amp; Algebraic Summary (riscv64)", html_doc)

    def test_rv64_micro_ir_matches_cpu_bit_exactly(self):
        img = load(RV64_BIN)
        cpu = CPU(img, stdin=bytes.fromhex("79de3f5a") + bytes(60))
        checked = 0
        for _ in range(80):
            pc = cpu.rip
            if not img.is_executable(pc):
                break
            insn = riscv64.decode(cpu.mem, pc)
            if insn.op == "ecall":
                cpu.rip = (pc + 4) & 0xFFFFFFFFFFFFFFFF
                stop = cpu._exec(insn)
                if stop is not None:
                    break
                continue
            ir_regs = list(cpu.regs)
            ir_mem = _clone_mem(cpu.mem)
            stmts = lift_riscv64.lift_insn(insn)
            ir_out = ir.exec_ir_concrete(stmts, ir_regs, [0] * 16, {}, ir_mem)

            cpu.rip = (pc + 4) & 0xFFFFFFFFFFFFFFFF
            cpu._exec(insn)
            self.assertEqual(ir_regs, cpu.regs, f"RV64 GPR mismatch at {insn!r}")
            if ir_out["next_pc"] is not None:
                self.assertEqual(ir_out["next_pc"], cpu.rip, f"RV64 PC mismatch at {insn!r}")
            checked += 1
        self.assertGreater(checked, 15)

    @unittest.skipUnless(HAVE_TARGETS and HAVE_ARM64_TARGETS, "x86-64/arm64 targets unavailable")
    def test_three_way_cross_arch_formal_equivalence(self):
        img_x64 = load(target("license"))
        img_arm = load(arm64_target("license_arm64"))
        img_rv = load(RV64_BIN)
        eq_xr = check_program_equiv(img_x64, img_rv, input_size=8)
        eq_ar = check_program_equiv(img_arm, img_rv, input_size=8)
        self.assertTrue(eq_xr["equivalent"] and eq_xr["proven"])
        self.assertTrue(eq_ar["equivalent"] and eq_ar["proven"])


class VerifiedBinaryPatchingTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 targets unavailable")
    def test_patch_x86_stack_smash_eliminates_hijack(self):
        img = load(target("stack_smash"))
        win = img.symbol("win")
        res = SymbolicExecutor(img).explore("hijack", win)
        self.assertTrue(res["verified"])

        with tempfile.NamedTemporaryFile(suffix=".patched", delete=False) as tf:
            out_path = tf.name
        self.addCleanup(lambda: os.path.exists(out_path) and os.unlink(out_path))

        # Patch copy() to return 0 cleanly -> eliminates stack overflow completely
        p_res = patch_binary(
            img, out_path, [{"kind": "ret0", "addr": img.symbol("copy")}],
            verify_goal="hijack", verify_addr=win, trigger_input=res["input"],
        )
        self.assertTrue(p_res["trigger_check"]["original_triggered"])
        self.assertFalse(p_res["trigger_check"]["patched_triggered"])
        self.assertTrue(p_res["trigger_check"]["verified_fixed"])
        self.assertEqual(p_res["trigger_check"]["patched_status"], "exit")
        self.assertEqual(p_res["trigger_check"]["patched_exit_code"], 0)

    @unittest.skipUnless(HAVE_RV64, "RISC-V 64 target unavailable")
    def test_patch_rv64_invert_branch_and_mcp_tool(self):
        img = load(RV64_BIN)
        # Locate the `bne` branch address in license_rv64
        cpu = CPU(img)
        sec = img.text_section()
        bne_addr = None
        for pc in range(sec.addr, sec.addr + sec.size, 4):
            if riscv64.decode(cpu.mem, pc).op == "bne":
                bne_addr = pc
                break
        self.assertIsNotNone(bne_addr)

        with tempfile.NamedTemporaryFile(suffix=".rv64.patched", delete=False) as tf:
            out_path = tf.name
        self.addCleanup(lambda: os.path.exists(out_path) and os.unlink(out_path))

        r_list = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(len(r_list["result"]["tools"]), 11)

        r_p = handle_request({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "sledge_patch",
                "arguments": {
                    "binary": RV64_BIN, "output": out_path,
                    "ops": [{"kind": "invert_branch", "addr": bne_addr}],
                    "check_equiv": True,
                },
            },
        })
        self.assertFalse(r_p["result"]["isError"])
        p_out = json.loads(r_p["result"]["content"][0]["text"])
        self.assertFalse(p_out["equiv"]["equivalent"])
        self.assertTrue(p_out["equiv"]["verified"])


if __name__ == "__main__":
    unittest.main()
