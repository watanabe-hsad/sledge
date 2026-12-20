"""Tests for Delta Debugging minimizer, interactive HTML report, and MCP server."""

import json
import os
import tempfile
import unittest

from sledge.loader import load
from sledge.mcp_server import handle_request
from sledge.minimize import minimize_input
from sledge.report import generate_html_report
from sledge.sym import SymbolicExecutor
from tests.common import HAVE_TARGETS, target


@unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
class MinimizerAndReportTest(unittest.TestCase):
    def test_minimize_license_to_exact_4_bytes(self):
        img = load(target("license"))
        win = img.symbol("win")
        res = SymbolicExecutor(img, input_size=64).explore("reach", win)
        # Pad with noisy trailing bytes to verify ddmin strips them cleanly
        noisy = res["input"][:4] + b"NOISE_PADDING_1234567890" * 2
        m = minimize_input(img, noisy, "reach", win)
        self.assertTrue(m["verified"])
        self.assertEqual(m["minimal_len"], 4)
        self.assertEqual([b["offset"] for b in m["active_bytes"]], [0, 1, 2, 3])
        self.assertTrue(all(b["role"] == "branch_guard" for b in m["active_bytes"]))
        self.assertIn("FLAG{x64_cracked}", m["concrete"]["stdout"])

    def test_minimize_stack_smash_attributes_guard_and_control(self):
        img = load(target("stack_smash"))
        win = img.symbol("win")
        res = SymbolicExecutor(img, input_size=64).explore("hijack", win)
        m = minimize_input(img, res["input"], "hijack", win,
                           controlled_offsets=res["controlled_offsets"])
        self.assertTrue(m["verified"])
        self.assertLess(m["minimal_len"], 64)
        roles = {b["offset"]: b["role"] for b in m["active_bytes"]}
        self.assertEqual(roles[0], "branch_guard")
        for off in range(25, 33):
            if off < m["minimal_len"]:
                self.assertEqual(roles.get(off), "control")

    def test_html_report_is_self_contained_and_contains_cfg_and_heatmap(self):
        img = load(target("license"))
        win = img.symbol("win")
        res = SymbolicExecutor(img).explore("reach", win)
        doc = generate_html_report(img, res, "reach", win, engine="sym")
        self.assertIn("<!DOCTYPE html>", doc)
        self.assertIn("Input Byte Attribution Heatmap", doc)
        self.assertIn("<svg class=\"cfg-svg\"", doc)
        self.assertIn("Micro-IR Lift &amp; Algebraic Summary", doc)
        self.assertIn("VERIFIED", doc)


@unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
class MCPServerTest(unittest.TestCase):
    def test_mcp_protocol_handshake_and_tool_calls(self):
        # 1) initialize
        r1 = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r1["id"], 1)
        self.assertEqual(r1["result"]["serverInfo"]["name"], "sledge")
        # 2) notification returns None
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        # 3) tools/list
        r2 = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in r2["result"]["tools"]}
        self.assertTrue({"sledge_info", "sledge_disasm", "sledge_ir",
                         "sledge_run", "sledge_minimize", "sledge_report"} <= names)
        # 4) tools/call sledge_info
        r3 = handle_request({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "sledge_info", "arguments": {"binary": target("license")}},
        })
        self.assertFalse(r3["result"]["isError"])
        info = json.loads(r3["result"]["content"][0]["text"])
        self.assertEqual(info["arch"], "x86_64")
        self.assertIn("_win", info["symbols"])
        # 5) tools/call sledge_run + sledge_minimize + sledge_report
        r4 = handle_request({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "sledge_run",
                       "arguments": {"binary": target("license"), "goal": "reach:win", "engine": "hybrid", "input_size": 16}},
        })
        run_out = json.loads(r4["result"]["content"][0]["text"])
        self.assertTrue(run_out["verified"])
        r5 = handle_request({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "sledge_minimize",
                       "arguments": {"binary": target("license"), "goal": "reach:win",
                                     "input_hex": run_out["input_hex"]}},
        })
        min_out = json.loads(r5["result"]["content"][0]["text"])
        self.assertEqual(min_out["minimal_len"], 4)
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as tf:
            out_path = tf.name
        self.addCleanup(lambda: os.path.exists(out_path) and os.unlink(out_path))
        r6 = handle_request({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "sledge_report",
                       "arguments": {"binary": target("license"), "goal": "reach:win", "output": out_path}},
        })
        rep_out = json.loads(r6["result"]["content"][0]["text"])
        self.assertTrue(rep_out["verified"])
        self.assertGreater(os.path.getsize(out_path), 4000)


if __name__ == "__main__":
    unittest.main()
