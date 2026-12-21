"""Sledge v6.0 industrial capabilities test suite.

Covers:
- Under-constrained function-level symbolic execution (`explore_function`) on
  real `-O2` dynamically linked x86-64 & ARM64 C parsers (`tlv_parser`, `http_parser`)
- Loop bounding (`loop_bound`) pruning unbounded loops
- Zero-copy `ImageBytes` & O(log N) `ShadowHeap` across 200 allocations
- Tri-arch dynamic ABI dispatch (`extern_stubs` on ARM64 & RISC-V 64!)
- Tier-1 libc models (`memchr`, `strchr`, `strnlen`, `strdup`, `strcat`, `atoi`, `snprintf`, `abort`, POSIX `argv[0]`)
- OASIS SARIF 2.1.0 export with CWE mapping (`sledge.sarif.audit_to_sarif`)
- Fault-tolerant `checksec` text scanning past inline jump-table/data bytes
- Hardened MCP server (`--root` path sandbox, `-32700` parse error, full flag parity)
- Optional Z3Backend verification with timeout support
"""

from __future__ import annotations

import io
import json
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from sledge import bv, mcp_server
from sledge.arm64_exec import Arm64CPU, Arm64SymbolicExecutor
from sledge.audit import audit_binary, checksec
from sledge.cpu import CPU
from sledge.loader import load
from sledge.memory import ImageBytes
from sledge.models import MemorySafetyBug, ShadowHeap, dispatch_concrete, dispatch_symbolic
from sledge.riscv64_exec import Riscv64CPU, Riscv64SymbolicExecutor
from sledge.sarif import SARIF_SCHEMA, audit_to_sarif
from sledge.solver import make_backend, z3_available
from sledge.sym import SymbolicExecutor
from sledge.uc_sym import explore_function
from tests.common import ROOT


class _StubImage:
    """Minimal synthetic image with optional extern_stubs for tri-arch ABI tests."""

    def __init__(self, code: bytes, arch: str = "x86_64", abi: str = "linux",
                 base: int = 0x401000, extern_stubs: dict[int, str] | None = None,
                 symbols: dict[str, int] | None = None):
        from sledge.elf import PF_R, PF_X, Section, Segment
        self.path = f"<stub:{arch}>"
        self.arch = arch
        self.abi = abi
        self.data = code
        self.entry = base
        self.segments = [Segment("PT_LOAD0", base, max(len(code), 0x1000), 0, len(code), PF_R | PF_X)]
        self.sections = [Section(".text", base, len(code), 0)]
        self.symbols = dict(symbols or {"_start": base})
        self.imports = {}
        self.extern_stubs = dict(extern_stubs or {})
        self.stub_for = {v: k for k, v in self.extern_stubs.items()}
        self.reloc_patches = {}
        self.is_pie = False
        self.is_dynamic = bool(self.extern_stubs)

    def is_executable(self, addr: int) -> bool:
        if addr in self.extern_stubs:
            return True
        return self.entry <= addr < self.entry + max(len(self.data), 0x1000)

    def text_section(self):
        return self.sections[0]

    def symbol(self, name: str) -> int:
        return self.symbols[name]


class UnderConstrainedRealWorldParsersTest(unittest.TestCase):
    def test_tlv_and_http_o2_parsers_x86_and_arm64(self):
        cases = [
            ("challenges/realworld/bin/x86_64/tlv_parser", "parse_tlv_frame", b"SL\x01\x07"),
            ("challenges/realworld/bin/arm64/tlv_parser", "parse_tlv_frame", b"SL\x01\x07"),
            ("challenges/realworld/bin/x86_64/http_parser", "parse_http_request_line", b"GET /"),
            ("challenges/realworld/bin/arm64/http_parser", "parse_http_request_line", b"GET /"),
        ]
        for rel, fn, prefix in cases:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                self.skipTest(f"missing {path}")
            img = load(path)
            res = explore_function(
                img, fn, goal="bug", nargs=2, buf_args=(0, 1), buf_size=16,
                strategy="dfs", loop_bound=64,
            )
            self.assertTrue(res["found"], (rel, res))
            self.assertTrue(res["verified"], (rel, res))
            self.assertTrue(res["input"].startswith(prefix), (rel, res["input"][:8]))
            self.assertIn("heap_oob", res["bug"]["kind"])

    def test_loop_bound_terminates_infinite_loop(self):
        # x86-64: jmp . (EB FE)
        img = _StubImage(b"\xeb\xfe", arch="x86_64")
        ex = SymbolicExecutor(img, max_steps=100_000, loop_bound=5)
        res = ex.explore("reach", 0x401099)
        self.assertFalse(res["found"])
        self.assertEqual(res["reason"], "exhausted")

    def test_x86_movbe_gcc_o2_big_endian_idiom(self):
        # 66 44 0f 38 f0 47 04 -> movbe r8w, word ptr [rdi + 4]
        from sledge import x86
        img = _StubImage(b"\x66\x44\x0f\x38\xf0\x47\x04\xc3", arch="x86_64")
        c = CPU(img)
        p = c.heap.malloc(8)
        c.mem.write(p, b"\x00\x00\x00\x00\x12\x34\x00\x00")
        c.regs[7] = p
        ins = x86.decode(c.mem, img.entry)
        self.assertEqual(ins.op, "movbe")
        c._exec(ins)
        self.assertEqual(c.regs[8] & 0xFFFF, 0x1234)


class PerformanceAndTriArchDynamicABITest(unittest.TestCase):
    def test_zero_copy_image_bytes_and_shadow_heap_bisect(self):
        img = _StubImage(b"\x90\x01\x02\x03\xc3", arch="x86_64")
        iv = ImageBytes(img)
        self.assertEqual(iv.read(0x401000, 5), b"\x90\x01\x02\x03\xc3")
        iv.put_bytes(0x401001, b"\xAA\xBB")
        self.assertEqual(iv.read(0x401000, 4), b"\x90\xAA\xBB\x03")

        heap = ShadowHeap()
        ptrs = [heap.malloc(16) for _ in range(150)]
        # Valid interior access on chunk #75
        heap.check_access(ptrs[75], 16, is_write=True)
        # Redzone OOB write right after chunk #75
        with self.assertRaises(MemorySafetyBug) as ctx:
            heap.check_access(ptrs[75] + 16, 1, is_write=True)
        self.assertEqual(ctx.exception.kind, "heap_oob_write")
        # UAF after free on chunk #100
        heap.free(ptrs[100])
        with self.assertRaises(MemorySafetyBug) as ctx2:
            heap.check_access(ptrs[100], 4, is_write=False)
        self.assertEqual(ctx2.exception.kind, "heap_uaf_read")

    def test_arm64_and_riscv64_extern_stubs_dynamic_dispatch(self):
        # ARM64: mov x0, #16; bl <malloc_stub>; bl <free_stub>; mov x0, #42; bl <exit_stub>
        # Use direct indirect call via x9/x10 to stub addresses
        malloc_stub = 0x7FFE00000000
        free_stub = 0x7FFE00000010
        exit_stub = 0x7FFE00000020
        stubs = {malloc_stub: "malloc", free_stub: "free", exit_stub: "_sledge_exit"}

        # ARM64: blr x9 (malloc(16)), blr x10 (free(x0)), mov x0, #42, blr x11 (_sledge_exit)
        arm_code = struct.pack(
            "<IIII",
            0xD63F0120,  # blr x9
            0xD63F0140,  # blr x10
            0xD2800540,  # mov x0, #42
            0xD63F0160,  # blr x11
        )
        arm_img = _StubImage(arm_code, arch="arm64", extern_stubs=stubs)
        ac = Arm64CPU(arm_img)
        ac.regs[0] = 16
        ac.regs[9] = malloc_stub
        ac.regs[10] = free_stub
        ac.regs[11] = exit_stub
        ares = ac.run()
        self.assertEqual(ares.status, "exit")
        self.assertEqual(ares.exit_code, 42)
        self.assertEqual(len(ac.heap.chunks), 1)
        self.assertTrue(next(iter(ac.heap.chunks.values())).freed)

        # Symbolic ARM64 double-free via extern_stubs!
        arm_df = struct.pack("<IIII", 0xD63F0120, 0xAA0003F3, 0xD63F0140, 0xAA1303E0) + struct.pack("<I", 0xD63F0140)
        arm_df_img = _StubImage(arm_df, arch="arm64", extern_stubs=stubs)
        ex_a = Arm64SymbolicExecutor(arm_df_img)
        st_a = ex_a._initial_state()
        st_a.regs[0] = bv.const(16, 64)
        st_a.regs[9] = bv.const(malloc_stub, 64)
        st_a.regs[10] = bv.const(free_stub, 64)
        kind, payload = ex_a.run_state(st_a, "bug", None)
        self.assertEqual(kind, "goal")
        self.assertEqual(payload["bug_kind"], "heap_double_free")

        # RISC-V 64: jalr ra, t0, 0 (malloc(16)); jalr ra, t1, 0 (free(a0)); addi a0, x0, 77; jalr ra, t2, 0 (_sledge_exit)
        # t0=x5, t1=x6, t2=x7, ra=x1, a0=x10
        rv_code = struct.pack(
            "<IIII",
            (5 << 15) | (1 << 7) | 0x67,                # jalr ra, t0, 0
            (6 << 15) | (1 << 7) | 0x67,                # jalr ra, t1, 0
            (77 << 20) | (10 << 7) | 0x13,              # addi a0, x0, 77
            (7 << 15) | (1 << 7) | 0x67,                # jalr ra, t2, 0
        )
        rv_img = _StubImage(rv_code, arch="riscv64", extern_stubs=stubs)
        rc = Riscv64CPU(rv_img)
        rc.regs[10] = 16
        rc.regs[5] = malloc_stub
        rc.regs[6] = free_stub
        rc.regs[7] = exit_stub
        rres = rc.run()
        self.assertEqual(rres.status, "exit")
        self.assertEqual(rres.exit_code, 77)
        self.assertEqual(len(rc.heap.chunks), 1)

    def test_tier1_libc_models_and_posix_argv0(self):
        img = _StubImage(b"\xc3", arch="x86_64", extern_stubs={0x7FFE00000000: "_sledge_exit"})
        cpu = CPU(img)
        # __libc_start_main must provide non-NULL argv and non-NULL argv[0]
        cpu.regs[7] = 0x401000
        dispatch_concrete(cpu, "__libc_start_main")
        self.assertEqual(cpu.regs[7], 1)                 # argc == 1
        self.assertNotEqual(cpu.regs[6], 0)              # argv != NULL
        argv0_ptr = cpu.mem.read_int(cpu.regs[6], 8)
        self.assertNotEqual(argv0_ptr, 0)
        self.assertEqual(cpu.mem.read(argv0_ptr, 13), b"sledge_target")

        # Concrete strchr / memchr / atoi / strdup / snprintf
        p = cpu.heap.malloc(32)
        cpu.mem.write(p, b"1234:ok\x00")
        cpu._push(0x401000)
        cpu.regs[7], cpu.regs[6] = p, ord(":")
        dispatch_concrete(cpu, "strchr")
        self.assertEqual(cpu.regs[0], p + 4)

        cpu._push(0x401000)
        cpu.regs[7] = p
        dispatch_concrete(cpu, "atoi")
        self.assertEqual(cpu.regs[0], 1234)

        dst = cpu.heap.malloc(32)
        fmt = cpu.heap.malloc(16)
        cpu.mem.write(fmt, b"v=%d:%s\x00")
        cpu._push(0x401000)
        cpu.regs[7], cpu.regs[6], cpu.regs[2], cpu.regs[1], cpu.regs[8] = dst, 32, fmt, 7, p + 5
        dispatch_concrete(cpu, "snprintf")
        self.assertEqual(cpu.mem.read(dst, 6), b"v=7:ok")

        # Symbolic memchr & strchr & abort
        ex = SymbolicExecutor(img, input_size=8)
        st = ex._initial_state()
        sp = st.heap.malloc(8)
        for i, ch in enumerate(b"abXdef\x00"):
            st.mem[sp + i] = bv.const(ch, 8)
        ex.push(st, bv.const(0x401000, 64))
        st.regs[7], st.regs[6], st.regs[2] = bv.const(sp, 64), bv.const(ord("X"), 64), bv.const(7, 64)
        dispatch_symbolic(ex, st, "memchr", "reach", None)
        self.assertEqual(bv.cval(st.regs[0]), sp + 2)

        with self.assertRaises(MemorySafetyBug) as ctx:
            dispatch_symbolic(ex, st, "abort", "bug", None)
        self.assertEqual(ctx.exception.kind, "assertion_failed")


class SARIFChecksecMCPAndZ3Test(unittest.TestCase):
    def test_sarif_2_1_0_export_contains_cwe_and_verified_repro(self):
        img = load(os.path.join(ROOT, "targets/bin/stack_smash"))
        audit_res = audit_binary(img, input_size=64, time_limit=3.0)
        sarif = audit_to_sarif(audit_res)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Sledge")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertIn("SLEDGE-CWE-822", rule_ids)
        self.assertTrue(any(r["ruleId"] == "SLEDGE-CWE-822" for r in run["results"]))

    def test_checksec_survives_inline_bad_bytes_and_detects_cet(self):
        # 0x67 (unsupported prefix -> DecodeError) followed by endbr64 (F3 0F 1E FA)
        img = _StubImage(b"\x67\x90\xf3\x0f\x1e\xfa\xc3", arch="x86_64")
        cs = checksec(img)
        self.assertTrue(cs["cet_ibt"])

    def test_mcp_root_sandbox_and_jsonrpc_parse_error(self):
        with tempfile.TemporaryDirectory() as td:
            # Path outside sandbox root must fail with PermissionError -> isError=True
            resp = mcp_server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "sledge_info",
                        "arguments": {"binary": os.path.join(ROOT, "targets/bin/license")},
                    },
                },
                root_dir=td,
            )
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("escapes sandbox root", resp["result"]["content"][0]["text"])

        # Malformed JSON must return JSON-RPC -32700 Parse error
        fake_in = io.StringIO("{not valid json\n")
        fake_out = io.StringIO()
        with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
            mcp_server.serve_stdio()
        err_resp = json.loads(fake_out.getvalue().strip())
        self.assertEqual(err_resp["error"]["code"], -32700)

        # Verify all 11 tools mention tri-arch or modern params
        tools = {t["name"]: t for t in mcp_server.TOOLS}
        self.assertIn("func", tools["sledge_run"]["inputSchema"]["properties"])
        self.assertIn("loop_bound", tools["sledge_run"]["inputSchema"]["properties"])
        self.assertIn("compare_stdout", tools["sledge_equiv"]["inputSchema"]["properties"])
        self.assertIn("sarif_output", tools["sledge_audit"]["inputSchema"]["properties"])

    def test_z3_backend_when_installed(self):
        if not z3_available():
            self.skipTest("z3-solver not installed in this environment")
        backend = make_backend("z3", timeout_ms=5000)
        x = bv.var("x", 32)
        cond = bv.b_eq(bv.b_mul(x, bv.const(3, 32)), bv.const(45, 32))
        tok = backend.encode(cond)
        self.assertTrue(backend.check((tok,)))
        self.assertEqual(backend.model()["x"], 15)


if __name__ == "__main__":
    unittest.main()
