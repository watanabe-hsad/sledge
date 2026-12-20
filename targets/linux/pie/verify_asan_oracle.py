#!/usr/bin/env python3
"""Fourth Oracle: compile real glibc-linked PIE ELF binaries with gcc, analyze
the UNINSTRUMENTED binaries with Sledge (--goal bug --engine hybrid), and
cross-verify every discovered input against a real -fsanitize=address build."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)

from sledge.hybrid import HybridEngine  # noqa: E402
from sledge.loader import load  # noqa: E402

CASES = [
    ("pie_heap_oob.c", 32, "heap_oob_write", "heap-buffer-overflow"),
    ("pie_heap_uaf.c", 16, "heap_uaf_write", "heap-use-after-free"),
    ("pie_double_free.c", 8, "heap_double_free", "double-free"),
]


def main() -> int:
    if not sys.platform.startswith("linux") or not shutil.which("gcc"):
        print("[skip] ASan fourth oracle requires Linux + gcc")
        return 0
    src_dir = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory(prefix="sledge_asan_") as tmp:
        for src_name, inp_size, want_sledge_bug, want_asan_tag in CASES:
            src = os.path.join(src_dir, src_name)
            plain_bin = os.path.join(tmp, src_name + ".pie")
            asan_bin = os.path.join(tmp, src_name + ".asan")
            # 1) Compile plain uninstrumented dynamic PIE binary (standard glibc)
            subprocess.run(
                ["gcc", "-fPIE", "-pie", "-O0", "-fno-stack-protector",
                 "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", src, "-o", plain_bin],
                check=True,
            )
            # 2) Compile real AddressSanitizer oracle binary
            subprocess.run(
                ["gcc", "-fPIE", "-pie", "-O0", "-fsanitize=address",
                 "-g", src, "-o", asan_bin],
                check=True,
            )
            # 3) Let Sledge discover the bug on the UNINSTRUMENTED PIE binary
            img = load(plain_bin)
            assert img.is_pie, f"{plain_bin} should be ET_DYN PIE"
            res = HybridEngine(img, input_size=inp_size, seed=0).explore(
                "bug", fuzz_budget=64, max_rounds=8)
            assert res.get("found") and res.get("verified"), f"Sledge failed on {src_name}: {res}"
            got_kind = res["bug"]["kind"]
            assert got_kind == want_sledge_bug, f"{src_name}: expected {want_sledge_bug}, got {got_kind}"
            # 4) Replay Sledge's exact input against real AddressSanitizer
            asan_run = subprocess.run(
                [asan_bin], input=res["input"], capture_output=True, timeout=10,
                env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0"},
            )
            stderr = asan_run.stderr.decode("latin-1", errors="replace")
            assert asan_run.returncode != 0 and want_asan_tag in stderr, (
                f"ASan mismatch on {src_name}: rc={asan_run.returncode}\n{stderr[:600]}"
            )
            print(f"[+] ASan oracle MATCH: {src_name:<18} "
                  f"Sledge={got_kind:<17} ASan={want_asan_tag:<21} "
                  f"input={res['input_hex']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
