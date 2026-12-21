"""Tests for Sledge v3.0: dual-arch Micro-IR decompiler, cross-arch formal
equivalence & patch verification, one-command checksec/auditor, and 10-tool MCP."""

import json
import os
import tempfile
import unittest

from sledge.audit import audit_binary, checksec
from sledge.decompile import decompile_function
from sledge.elf import ELF
from sledge.equiv import check_program_equiv
from sledge.loader import load
from sledge.mcp_server import handle_request
from tests.common import HAVE_TARGETS, target
from tests.test_arm64 import HAVE_ARM64_TARGETS, arm64_target
from tests.test_dynamic_heap import build_dynamic_pie_elf, call_got


def _build_oob_variant(copy_len: int) -> bytes:
    """Build a PIE ELF: malloc(16); read(0, rsp, 1); if rsp[0]==0x20: read(0, p, copy_len); exit(0)."""
    c = bytearray()
    pc = 0x1000
    def emit(b: bytes):
        nonlocal pc
        c.extend(b)
        pc += len(b)

    emit(b"\x48\x83\xec\x20")
    emit(b"\xbf\x10\x00\x00\x00")           # mov edi, 16
    emit(call_got(pc, 0))                   # malloc
    emit(b"\x48\x89\xc3")                   # mov rbx, rax
    emit(b"\x31\xff")                       # xor edi, edi
    emit(b"\x48\x89\xe6")                   # mov rsi, rsp
    emit(b"\xba\x01\x00\x00\x00")           # mov edx, 1
    emit(call_got(pc, 1))                   # read
    emit(b"\x80\x3c\x24\x20")               # cmp byte [rsp], 0x20
    emit(b"\x75\x10")                       # jne +16
    emit(b"\x31\xff")
    emit(b"\x48\x89\xde")
    emit(b"\xba" + copy_len.to_bytes(4, "little"))
    emit(call_got(pc, 1))                   # read(0, rbx, copy_len)
    emit(b"\x31\xff")
    emit(call_got(pc, 2))                   # exit(0)
    return build_dynamic_pie_elf(bytes(c), ["malloc", "read", "exit"])


class DecompilerTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
    def test_decompile_x86_license_recovers_hash_and_string(self):
        img = load(target("license"))
        out_win = decompile_function(img, img.symbol("win"), name="win")
        self.assertIn("FLAG{x64_cracked}", out_win["code"])
        self.assertIn("sys3(", out_win["code"])

        out_start = decompile_function(img, img.entry, name="_start")
        self.assertIn("0xdeadbeef", out_start["code"])
        self.assertIn("0x1000193", out_start["code"])
        self.assertIn("0x5a5a5a5a", out_start["code"])
        self.assertIn("win()", out_start["code"])

    @unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
    def test_decompile_arm64_win_resolves_flag_string(self):
        img = load(arm64_target("license_arm64"))
        out = decompile_function(img, img.symbol("win"), name="win")
        self.assertEqual(out["arch"], "arm64")
        self.assertIn("FLAG{arm64_cracked}", out["code"])
        self.assertIn("sys3(", out["code"])


class FormalEquivalenceAndPatchTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS and HAVE_ARM64_TARGETS, "dual-arch targets unavailable")
    def test_cross_arch_formal_equivalence_x86_vs_arm64(self):
        img_x86 = load(target("license"))
        img_arm = load(arm64_target("license_arm64"))
        res = check_program_equiv(img_x86, img_arm, input_size=8)
        self.assertTrue(res["equivalent"])
        self.assertTrue(res["proven"])
        self.assertEqual(res["arch_a"], "x86_64")
        self.assertEqual(res["arch_b"], "arm64")

    def test_patch_verification_synthesizes_exact_witness(self):
        with tempfile.NamedTemporaryFile(suffix=".vuln.elf", delete=False) as f1, \
             tempfile.NamedTemporaryFile(suffix=".patched.elf", delete=False) as f2:
            f1.write(_build_oob_variant(24))
            f2.write(_build_oob_variant(16))
            p_vuln, p_patch = f1.name, f2.name
        self.addCleanup(lambda: os.path.exists(p_vuln) and os.unlink(p_vuln))
        self.addCleanup(lambda: os.path.exists(p_patch) and os.unlink(p_patch))

        res = check_program_equiv(ELF(p_vuln), ELF(p_patch), input_size=28)
        self.assertFalse(res["equivalent"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["witness"][0], 0x20)
        self.assertEqual(res["outcome_a"]["status"], "bug")
        self.assertIn("heap_oob_write", res["outcome_a"]["cause"])
        self.assertEqual(res["outcome_b"]["status"], "exit")
        self.assertEqual(res["outcome_b"]["exit_code"], 0)


class AuditorAndMCPv3Test(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
    def test_audit_detects_stack_smash_and_checksec(self):
        img = load(target("stack_smash"))
        res = audit_binary(img, input_size=64, time_limit=3.0)
        self.assertEqual(res["verdict"], "VULNERABLE_VERIFIED")
        self.assertEqual(res["checksec"]["arch"], "x86_64")
        self.assertFalse(res["checksec"]["canary"])
        self.assertTrue(any(f["class"] == "control_flow_hijack" for f in res["findings"]))

    def test_audit_detects_pie_heap_bug_and_minimizes(self):
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(_build_oob_variant(24))
            path = tf.name
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        img = ELF(path)
        cs = checksec(img)
        self.assertTrue(cs["pie"])
        self.assertTrue(cs["dynamic"])
        res = audit_binary(img, input_size=32, time_limit=3.0)
        self.assertEqual(res["verdict"], "VULNERABLE_VERIFIED")
        mem_findings = [f for f in res["findings"] if f["class"] == "memory_safety"]
        self.assertEqual(len(mem_findings), 1)
        self.assertEqual(mem_findings[0]["kind"], "heap_oob_write")

    @unittest.skipUnless(HAVE_TARGETS and HAVE_ARM64_TARGETS, "dual-arch targets unavailable")
    def test_mcp_exposes_all_10_tools(self):
        r_list = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in r_list["result"]["tools"]}
        self.assertGreaterEqual(len(names), 10)
        self.assertTrue({"sledge_decompile", "sledge_equiv", "sledge_audit", "sledge_taint", "sledge_patch"} <= names)

        r_eq = handle_request({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "sledge_equiv",
                       "arguments": {"binary_a": target("license"),
                                     "binary_b": arm64_target("license_arm64"),
                                     "input_size": 8}},
        })
        self.assertFalse(r_eq["result"]["isError"])
        eq_out = json.loads(r_eq["result"]["content"][0]["text"])
        self.assertTrue(eq_out["equivalent"])
        self.assertTrue(eq_out["proven"])


if __name__ == "__main__":
    unittest.main()
