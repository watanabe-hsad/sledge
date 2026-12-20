#!/usr/bin/env python3
"""Fourth Oracle: compile 6 real glibc-linked PIE ELF binaries with gcc, analyze
the UNINSTRUMENTED binaries with Sledge, and cross-verify every discovered input
against real AddressSanitizer (-fsanitize=address), real -fstack-protector-strong,
or native glibc execution."""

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
from sledge.sym import SymbolicExecutor  # noqa: E402

ASAN_CASES = [
    ("pie_heap_oob.c", 32, "heap_oob_write", "heap-buffer-overflow"),
    ("pie_heap_uaf.c", 16, "heap_uaf_write", "heap-use-after-free"),
    ("pie_double_free.c", 8, "heap_double_free", "double-free"),
    ("pie_int_overflow_alloc.c", 32, "heap_oob_write", "heap-buffer-overflow"),
]


def main() -> int:
    if not sys.platform.startswith("linux") or not shutil.which("gcc"):
        print("[skip] ASan fourth oracle requires Linux + gcc")
        return 0
    src_dir = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory(prefix="sledge_asan_") as tmp:
        # 1) 4 ASan heap-safety PIE targets (CWE-122, CWE-416, CWE-415, CWE-190->122)
        for src_name, inp_size, want_sledge_bug, want_asan_tag in ASAN_CASES:
            src = os.path.join(src_dir, src_name)
            plain_bin = os.path.join(tmp, src_name + ".pie")
            asan_bin = os.path.join(tmp, src_name + ".asan")
            subprocess.run(
                ["gcc", "-fPIE", "-pie", "-O0", "-fno-stack-protector",
                 "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", src, "-o", plain_bin],
                check=True,
            )
            subprocess.run(
                ["gcc", "-fPIE", "-pie", "-O0", "-fsanitize=address",
                 "-g", src, "-o", asan_bin],
                check=True,
            )
            img = load(plain_bin)
            assert img.is_pie, f"{plain_bin} should be ET_DYN PIE"
            res = HybridEngine(img, input_size=inp_size, seed=0).explore(
                "bug", fuzz_budget=64, max_rounds=8)
            assert res.get("found") and res.get("verified"), f"Sledge failed on {src_name}: {res}"
            got_kind = res["bug"]["kind"]
            assert got_kind == want_sledge_bug, f"{src_name}: expected {want_sledge_bug}, got {got_kind}"
            asan_run = subprocess.run(
                [asan_bin], input=res["input"], capture_output=True, timeout=10,
                env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0"},
            )
            stderr = asan_run.stderr.decode("latin-1", errors="replace")
            assert asan_run.returncode != 0 and want_asan_tag in stderr, (
                f"ASan mismatch on {src_name}: rc={asan_run.returncode}\n{stderr[:600]}"
            )
            print(f"[+] ASan oracle MATCH: {src_name:<26} "
                  f"Sledge={got_kind:<17} ASan={want_asan_tag:<21} "
                  f"input={res['input_hex'][:24]}...")

        # 2) Real -fstack-protector-strong canary PIE binary
        canary_src = os.path.join(src_dir, "pie_canary_guard.c")
        canary_bin = os.path.join(tmp, "pie_canary_guard.pie")
        subprocess.run(
            ["gcc", "-fPIE", "-pie", "-O0", "-fstack-protector-strong",
             "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", canary_src, "-o", canary_bin],
            check=True,
        )
        c_img = load(canary_bin)
        c_res = SymbolicExecutor(c_img, input_size=52).explore("bug")
        assert c_res.get("found") and c_res.get("verified"), f"Canary solve failed: {c_res}"
        assert c_res["bug"]["kind"] == "stack_canary_corrupted"
        hw_c = subprocess.run([canary_bin], input=c_res["input"], capture_output=True, timeout=10)
        assert hw_c.returncode < 0 or hw_c.returncode >= 128, f"Expected SIGABRT, got {hw_c.returncode}"
        print(f"[+] Canary oracle MATCH: pie_canary_guard.c       "
              f"Sledge=stack_canary_corrupted  native_rc={hw_c.returncode}")

        # 3) Real glibc strcmp vault PIE binary
        vault_src = os.path.join(src_dir, "pie_strcmp_vault.c")
        vault_bin = os.path.join(tmp, "pie_strcmp_vault.pie")
        subprocess.run(
            ["gcc", "-fPIE", "-pie", "-O0", "-fno-stack-protector",
             "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", vault_src, "-o", vault_bin],
            check=True,
        )
        v_img = load(vault_bin)
        v_res = SymbolicExecutor(v_img, input_size=24).explore("reach", v_img.symbol("win"))
        assert v_res.get("found") and v_res.get("verified"), f"Vault solve failed: {v_res}"
        hw_v = subprocess.run([vault_bin], input=v_res["input"], capture_output=True, timeout=10)
        assert hw_v.returncode == 0 and b"FLAG{pie_vault_unlocked}" in hw_v.stdout, (
            f"Native vault mismatch: rc={hw_v.returncode} out={hw_v.stdout!r}"
        )
        print(f"[+] Vault oracle MATCH:  pie_strcmp_vault.c       "
              f"Sledge=reach:win  native_out={hw_v.stdout!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
