"""Tests for zero-solver dynamic taint tracking, MCP taint/ARM64 IR tools,
and opt-in bounded ITE symbolic memory reads (--sym-mem)."""

import json
import unittest

from sledge.loader import load
from sledge.mcp_server import handle_request
from sledge.sym import SymbolicExecutor
from sledge.taint import trace_taint
from tests.common import HAVE_LINUX_TARGETS, HAVE_TARGETS, linux_target, target
from tests.test_arm64 import HAVE_ARM64_TARGETS, arm64_target


class TaintAndSymbolicMemoryTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
    def test_taint_x86_license_and_stack_smash(self):
        img = load(target("license"))
        t = trace_taint(img, bytes.fromhex("79de3f5a") + bytes(60))
        self.assertEqual(t["arch"], "x86_64")
        self.assertGreaterEqual(len(t["tainted_branches"]), 1)
        self.assertEqual(t["tainted_branches"][0]["offsets"], [0, 1, 2, 3])
        self.assertEqual(t["byte_influence"][0], ["branch"])

        img2 = load(target("stack_smash"))
        payload = bytes([40]) + b"A" * 24 + img2.symbol("win").to_bytes(8, "little") + bytes(31)
        t2 = trace_taint(img2, payload)
        self.assertGreaterEqual(len(t2["tainted_control_flow"]), 1)
        self.assertEqual(t2["tainted_control_flow"][0]["offsets"], list(range(25, 33)))
        self.assertIn("branch", t2["byte_influence"][0])
        self.assertIn("control_flow", t2["byte_influence"][25])

    @unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
    def test_taint_arm64_license_and_mcp_arm64_ir(self):
        img = load(arm64_target("license_arm64"))
        t = trace_taint(img, bytes.fromhex("79de3f5a") + bytes(60))
        self.assertEqual(t["arch"], "arm64")
        self.assertGreaterEqual(len(t["tainted_branches"]), 1)
        self.assertEqual(t["tainted_branches"][0]["offsets"], [0, 1, 2, 3])

        # MCP sledge_ir now works on ARM64 too
        r_ir = handle_request({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": {"name": "sledge_ir",
                       "arguments": {"binary": arm64_target("license_arm64"), "start": "win"}},
        })
        self.assertFalse(r_ir["result"]["isError"])
        out_ir = json.loads(r_ir["result"]["content"][0]["text"])
        self.assertEqual(out_ir["arch"], "arm64")
        self.assertEqual(out_ir["delta_rsp"], -32)

        # MCP sledge_taint works on ARM64
        r_t = handle_request({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "sledge_taint",
                       "arguments": {"binary": arm64_target("license_arm64"),
                                     "input_hex": "79de3f5a" + "00" * 12}},
        })
        self.assertFalse(r_t["result"]["isError"])
        out_t = json.loads(r_t["result"]["content"][0]["text"])
        self.assertEqual(out_t["tainted_branches"][0]["offsets"], [0, 1, 2, 3])

    @unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
    def test_bounded_ite_symbolic_memory_solves_pointer_call_in_fork_mode(self):
        img = load(linux_target("pointer_call"))
        win = img.symbol("win")
        # With symbolic_memory=True, even pure fork mode solves *(payload + (choice[0]&63))!
        res = SymbolicExecutor(img, input_size=72, symbolic_memory=True).explore("hijack", win)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["target"], win)
        self.assertIn("FLAG{symaddr}", res["concrete"]["stdout"])


if __name__ == "__main__":
    unittest.main()
