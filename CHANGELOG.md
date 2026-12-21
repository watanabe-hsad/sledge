# Changelog

## v6.0.0 — Industrial Engine & Real-World Hardening
- **Under-constrained function-level symbolic execution (`sledge run --func`)**: target any function directly in large or dynamically linked x86-64, ARM64, or RISC-V 64 binaries with automatic ShadowHeap redzone buffers and concrete replay verification.
- **Loop bounding (`--loop-bound`)**: per-PC visit cap prevents infinite-loop path explosion in real parsers.
- **Zero-copy `ImageBytes`, O(log N) `ShadowHeap`, cached `CoverageFuzzer`**: eliminated O(binary_size) per-byte dict copies and per-fuzz cold CPU reinitialization.
- **Tri-arch dynamic ABI parity & Tier-1 libc models**: wired `extern_stubs` dispatch into ARM64 and RISC-V 64 concrete & symbolic engines; added POSIX-valid `argv[0]`, `memchr`, `strchr`, `strnlen`, `strdup`, `strcat`, `strncat`, `atoi`, `snprintf`, `abort`, `__assert_fail`; added ARM64 `-O2` `rev16`/`rev32`/`rev`/`rbit`/`clz`.
- **OASIS SARIF 2.1.0 & CI exit codes (`sledge audit --sarif --fail-on-finding`)**: maps verified findings to CWE IDs for GitHub Code Scanning; `sledge patch` exits non-zero when remediation verification fails; `checksec` survives inline data bytes.
- **Hardened MCP Server (`sledge mcp --root`)**: workspace path sandbox, JSON-RPC `-32700` parse error handling, bounded response truncation, and full v6 flag parity.
- **Real-world `-O2` C parser suite (`challenges/realworld/`)**: TLV binary protocol frame parser & HTTP/1.x request-line parser compiled at `-O2` across x86-64 and ARM64 (plus Linux PIE in CI) and `Z3Backend` timeout + CI tests.

## v5.0.0 — Soundness, Truth & RV64 RVC
- Micro-IR SSA temporaries (`GetTmp`/`PutTmp`) and full memory-equality differential oracle.
- Exact arbitrary-precision 64-bit signed division across x86-64, ARM64, RV64, and Micro-IR.
- RISC-V 64 16-bit RVC compressed instructions (verified against default `riscv64-linux-gnu-gcc` + `qemu-riscv64`).
- Symbolic exit-code + `--compare-stdout` + cross-arch function-level `check_function_equiv`.
- `PT_GNU_STACK`/`PT_GNU_RELRO` checksec, LUT dynamic taint propagation, weak-ref BV pool, bounded SAT VSIDS heap, Docker shell-injection fix.

## v4.0.0 — Tri-Architecture RISC-V 64 & Verified Patching
- Full RISC-V 64 (`RV64IM`) stack, 3-way `x86-64 == ARM64 == RV64` formal equivalence, `sledge patch`, HTML workbench, 11-tool MCP server.

## v3.0.0 – v3.1.0 — Decompiler, Formal Equiv, Audit & CTF Corpus
- Algebraic Micro-IR decompiler, cross-arch Miter equivalence, one-command `sledge audit`, BFS/cov search, 10-binary dual-arch CTF corpus, 6 real GCC PIE ASan oracle targets.

## v2.0.0 – v2.1.0 — Solver, Micro-IR, CoW Memory, Hybrid & ARM64
- CDCL 2WL/LBD hardening, optional Z3 backend, Micro-IR + bit-exact differential oracle, CoW paged memory, Shadow Heap, Driller-style hybrid engine, native Apple Silicon ARM64, dynamic taint, bounded ITE `--sym-mem`, Delta Debugging minimizer.
