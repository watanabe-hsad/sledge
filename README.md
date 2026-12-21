# Sledge

[![tests](https://github.com/watanabe-hsad/sledge/actions/workflows/ci.yml/badge.svg)](https://github.com/watanabe-hsad/sledge/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Arch: x86-64 · ARM64 · RISC-V 64](https://img.shields.io/badge/arch-x86--64%20%7C%20ARM64%20%7C%20RISC--V%2064-purple.svg)](#tri-architecture-support)
[![Zero Required Dependencies](https://img.shields.io/badge/dependencies-zero%20required-brightgreen.svg)](#pluggable-solver-backends)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-orange.svg)](#mcp-server-for-ai-agents)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey.svg)](LICENSE)

**English** | [中文](README.zh-CN.md) | [5-Minute Tutorial](docs/TUTORIAL.md) | [Changelog](CHANGELOG.md) | [Security](SECURITY.md)

**Auditable tri-architecture (`x86-64` · `ARM64` · `RISC-V 64 / RV64IMC`) symbolic, under-constrained, and hybrid binary analysis, Micro-IR decompiler, formal equivalence verifier, binary patcher, SARIF 2.1.0 auditor, and sandboxed MCP server — built from scratch in pure Python.**

Sledge pairs a compact, zero-dependency execution stack (Mach-O & static/PIE ELF64 loader, x86-64 & AArch64 decoders, unified Micro-IR lifter, Copy-on-Write paged memory, Shadow Heap memory-safety checker, coverage-guided fuzzer, Delta Debugging minimizer, interactive HTML reporter, MCP server, Tseitin bit-blaster, and CDCL SAT solver) with **independent hardware & concrete verification oracles** so no result is ever accepted without proof.

---

## Highlights

- **Under-Constrained Function-Level Execution (`sledge run --func`) & Loop Bounding (`--loop-bound`)**: jump straight into any function inside a real `-O2` dynamically linked binary (no `_start` needed) with automatic redzone-guarded `ShadowHeap` symbolic buffers (`--buf-args`), per-PC loop bounds, and concrete replay verification — proven on real `-O2` TLV & HTTP C parsers across x86-64 and ARM64 (`challenges/realworld/`).
- **Tri-Architecture (`x86-64` + `ARM64` + `RISC-V 64 / RV64IMC`)**: transparently loads, disassembles, lifts to Micro-IR, decompiles, taints, patches, and executes x86-64, ARM64, and RISC-V 64 binaries (including 16-bit RVC compressed instructions and tri-arch dynamic ABI `extern_stubs` dispatch) — with **3-way cross-architecture formal equivalence proofs** (`x86-64 == ARM64 == RISC-V 64`) and native Apple Silicon + QEMU RV64GC CI verification.
- **Verified Binary Patching Engine (`sledge patch`)**: applies architecture-native `nop`, `ret0`, `invert_branch`, or raw-byte patches across x86-64/ARM64/RISC-V 64 and automatically verifies vulnerability elimination (rejecting crashing patches) against the triggering input and formal equivalence checks.
- **Three Exploration Engines**: fork-based symbolic execution (`--engine sym`), sound model-guided concolic execution (`--engine concolic`), and Driller-style **coverage-guided fuzzing + frontier-prioritized concolic drilling** (`--engine hybrid`).
- **Real Binary Formats**: 64-bit Mach-O (`x86_64` & `arm64`), static ELF64 (`ET_EXEC`), and **PIE/dynamic ELF64 (`ET_DYN`)** with `PT_GNU_STACK`/`PT_GNU_RELRO` parsing, tri-arch `.rela` relocation, and synthetic PLT/GOT stub binding.
- **Shadow Heap & Libc Semantic Models**: models `malloc`/`calloc`/`realloc`/`free`, `strcpy`/`strncpy`, signed `strcmp`/`strncmp`/`memcmp`, newline-constrained `gets`/`fgets`, and TLS `fs:0x28` stack canaries to catch real **heap OOB, UAF, double-free, and stack-canary corruption** (`--goal bug`).
- **Unified Tri-Architecture Micro-IR**: lifts **x86-64, ARM64, and RISC-V 64** basic blocks into the same SSA-temporary-backed orthogonal bit-vector IR with algebraic register/stack-delta summarization (`sledge ir --summary`) — differentially verified bit-exact (GPRs, flags, AND memory) against all three concrete CPUs.
- **Zero-Solver Dynamic Taint & Bounded Symbolic Memory**: millisecond byte-level provenance tracking across branches, addresses, lookup tables (index-taint propagation), and indirect control flow (`sledge taint`), plus opt-in bounded ITE symbolic array reads in fork mode (`--sym-mem`).
- **Five Independent Verification Oracles**: `objdump` instruction boundaries, real hardware CPU differential testing (Apple Silicon / Rosetta / Linux / QEMU RV64GC), concrete replay, **real GCC-compiled PIE binaries cross-verified against AddressSanitizer (`-fsanitize=address`)**, and **Micro-IR vs CPU bit-exact equivalence**.
- **Pluggable Constraint Solver**: deterministic built-in CDCL SAT solver (2-watched-literals with `learnt[1]` invariant, stale-watch pruning, bounded VSIDS heap, 1-UIP, LBD clause reduction, Luby restarts, incremental assumptions, weak-ref BV hash-consing) plus an optional **Z3 SMT backend** (`--backend auto|cdcl|z3`).
- **Tri-Architecture Algebraic Decompiler (`sledge decompile`)**: recovers intra-procedural CFGs and lifts x86-64, ARM64 & RISC-V 64 machine code via Micro-IR into readable C-like pseudocode with resolved symbols, string literals, signed/unsigned operators, and preserved pre-terminator register updates.
- **Cross-Architecture Formal Equivalence & Patch Verification (`sledge equiv`)**: builds bit-vector Miter formulas to **mathematically prove** whole-program (exit code + symbolic exit code + optional `--compare-stdout`) or **function-level (`--func`)** equivalence across architectures (**x86-64 vs ARM64 vs RV64**), or synthesize a verified concrete divergence/patch witness.
- **One-Command Security Auditor & SARIF 2.1.0 (`sledge audit --sarif`)**: fault-tolerant `checksec` (`PIE`, `NX` via `PT_GNU_STACK`, `RELRO`, `Canary`, `CET`), dangerous sink scan, automated verified memory-safety & hijack discovery, CI gate (`--fail-on-finding`), and CWE-mapped OASIS SARIF 2.1.0 export for GitHub Code Scanning.
- **Input Minimization, Visual Workbench & Sandboxed MCP Server**: built-in Delta Debugging + per-byte role attribution (`sledge minimize`), offline interactive HTML workbench (`sledge report`), and a workspace-sandboxed JSON-RPC 2.0 **MCP server** (`sledge mcp --root`, 11 tools).

---

## Quick Demos

### 1. Native Apple Silicon ARM64 Hybrid Execution & Hardware Differential Verification

```console
$ python3 -m sledge run targets/arm64/bin/license_arm64 --goal reach:win --engine hybrid --input-size 16
[+] PATH FOUND: reach 0x100000480 (win)
    input      : 79de3f5a000000000000000000000000
    verified   : yes -- concrete arm64 run executed 0x100000480
    stdout     : 'FLAG{arm64_cracked}\n'
    cost       : 203 fuzz execs, 81 edges, 1 concolic drills, 0.497s

$ python3 -m sledge diff targets/arm64/bin/license_arm64 --trials 30
[=] differential: 30/30 agree (0 native timeouts skipped)
```

### 2. Delta Debugging Minimization & Per-Byte Role Attribution (`sledge minimize`)

Strips noise bytes in `O(k log n)` concrete replays and tags every essential byte as `branch_guard`, `control`, or `data`:

```console
$ python3 -m sledge minimize targets/bin/stack_smash --goal hijack:win
[+] minimized  : 64 B -> 30 B (trimmed 34 B, zeroed 0 B, 55 replays)
    minimal_hex: 3f000000000000000000000000000000000000000000000000d002000001
    verified   : yes
      byte[ 0] = 0x3f ('?')  role=branch_guard
      byte[25] = 0xd0 ('.')  role=control
      byte[26] = 0x02 ('.')  role=control
      byte[27] = 0x00 ('.')  role=control
      byte[28] = 0x00 ('.')  role=control
      byte[29] = 0x01 ('.')  role=control
```

### 3. Unified Micro-IR Lifting & Algebraic Block Summary (`sledge ir`)

```console
$ python3 -m sledge ir targets/bin/license --start win --summary
; block 0x1000003b0 (7 insns -> 10 IR stmts)
;   0x1000003b0: push       rbp
;   0x1000003b1: mov        rbp rsp
;   0x1000003b4: mov        edi 0x2000004
;   0x1000003b9: mov        esi 0x1
;   0x1000003be: lea        rdx qword [rip+0x2b]
;   0x1000003c5: mov        ecx 0x12
;   0x1000003ca: call       0x100000360
  store64((sub rsp:64, 0x8:64)) = rbp:64
  rsp = (sub rsp:64, 0x8:64)
  rbp = rsp:64
  rdi = zext64(0x2000004:32)
  rsi = zext64(0x1:32)
  rdx = (add 0x2b:64, 0x1000003c5:64)
  rcx = zext64(0x12:32)
  store64((sub rsp:64, 0x8:64)) = 0x1000003cf:64
  rsp = (sub rsp:64, 0x8:64)
  call 0x100000360:64 (ret=0x1000003cf)
; summary: terminator=call delta_rsp=-16
;   rcx <- 0x12
;   rdx <- 0x1000003f0
;   rsp <- (rsp - 0x10)
;   rbp <- (rsp - 0x8)
;   rsi <- 0x1
;   rdi <- 0x2000004
```

### 4. Interactive HTML Visual Report (`sledge report`) & PIE Shadow Heap Audit

```console
$ python3 -m sledge report targets/bin/license --goal reach:win --engine hybrid --out report.html
[+] HTML report written to report.html (found=True, verified=True)
```

Generates a self-contained dark-mode HTML file containing:
- Clickable **Input Byte-Attribution Heatmap** (`control` / `branch_guard` / `data` / `pad`)
- Interactive **SVG Control-Flow Graph (CFG)** of executed basic blocks with click-to-inspect disassembly
- Lifted **Micro-IR & algebraic block summary**
- **Shadow Heap audit table** (`LIVE`/`FREED` chunks and exact OOB/UAF/double-free violation details)

### 5. Zero-Solver Byte-Level Taint Tracking (`sledge taint`) & Bounded Symbolic Memory (`--sym-mem`)

```console
$ python3 -m sledge taint targets/bin/stack_smash \
    --input-hex 28414141414141414141414141414141414141414141414141d002000001000000
[+] taint trace (x86_64): 633 steps, status=halt, 0.0066s
    tainted branches     : 41
      0x1000003ec jae    taken=False <- bytes [0]
    tainted control flow : 1
      0x1000003c6 ret   target=0x1000002d0 <- bytes [25, 26, 27, 28, 29, 30, 31, 32]
    byte influence       : 9 active input offsets (byte[0]->branch, byte[25..32]->control_flow)

$ python3 -m sledge run targets/linux/bin/pointer_call --goal hijack:win --sym-mem --input-size 72
[+] PATH FOUND: control-flow hijack -> rip = 0x401028 (win)
    verified   : yes -- concrete x86-64 run executed 0x401028
    stdout     : 'FLAG{symaddr}\n'
    cost       : 1 states, 0 forks, 65 feasibility queries, 26 conflicts, backend=cdcl, 0.0321s
```

### 6. Tri-Arch Algebraic Decompiler (`sledge decompile`), Cross-Arch Formal Equivalence (`sledge equiv`) & SARIF Audit (`sledge audit`)

```console
$ python3 -m sledge decompile targets/arm64/bin/license_arm64 --func win
// Decompiled by Sledge Micro-IR (arm64) @ 0x100000480
u64 win(void) {
    local_18 = 1;
    sys3(4, 1, flag /* "FLAG{arm64_cracked}\n" */, 0x14);
  loc_1000004a8:
    sys3(stack_8, 0, 0, 0);
  ...
}

$ python3 -m sledge equiv targets/bin/license targets/arm64/bin/license_arm64 --input-size 8
[+] PROVEN EQUIVALENT: targets/bin/license (x86_64) == targets/arm64/bin/license_arm64 (arm64)
    cost       : 2 x 2 paths, 2 miter queries, backend=cdcl, 0.0151s

$ python3 -m sledge equiv targets/bin/license targets/riscv64/bin/license_rv64 --input-size 8
[+] PROVEN EQUIVALENT: targets/bin/license (x86_64) == targets/riscv64/bin/license_rv64 (riscv64)
    cost       : 2 x 2 paths, 2 miter queries, backend=cdcl, 0.0135s

$ python3 -m sledge patch targets/bin/stack_smash --out /tmp/fixed --ret0 copy \
    --verify-goal hijack:win --trigger-hex 3f000000000000000000000000000000000000000000000000d002000001000000
[+] patched (x86_64): targets/bin/stack_smash -> /tmp/fixed
    ret0           @ 0x1000003d0 (file 0x3d0): 554889 -> 31c0c3
    trigger_check  : orig=exit -> patched=exit (verified_fixed=YES)

$ python3 -m sledge audit targets/bin/stack_smash
[=] Sledge Security Audit: targets/bin/stack_smash
    arch/abi   : x86_64 (macho)  dynamic=no
    hardening  : PIE=OFF  NX=on  Canary=OFF  CET=off
    verdict    : VULNERABLE_VERIFIED (1 verified findings, 0.0439s)
      [1] CONTROL-FLOW HIJACK: controlled input bytes [25, 26, 27, 28, 29, 30, 31, 32]
```

---

## Architecture

```mermaid
flowchart LR
    BIN["Mach-O (x86-64 / ARM64)<br/>Static & PIE/Dynamic ELF64 (x86-64 / ARM64 / RV64)"] --> L["Loader<br/>Segments · Relocs · GOT Stubs · Zero-Copy ImageBytes"]
    L --> D["Tri-Arch Decoders<br/>x86-64 (XMM/fs:) · ARM64 (rev/clz) · RISC-V 64 (RV64IMC)"]
    D --> IR["Micro-IR Lifters<br/>lift_x86 · lift_arm64 · lift_riscv64 · summarize_block"]
    D --> C["Concrete CPU<br/>Bit-Exact Flags · Edge Cov · CMP Log · Cached icache"]
    D --> S["Symbolic / Under-Constrained / Concolic Core<br/>64-bit BV · CoW Paged Memory · Loop Bound"]
    C <--> H["Hybrid Engine (Driller)<br/>Coverage Fuzzer <-> Frontier Concolic Drill"]
    S <--> H
    C --> M["O(log N) Shadow Heap & Tri-Arch Libc Models<br/>OOB · UAF · Double-Free · Canary · Assertion"]
    S --> M
    S --> SB["SolverBackend<br/>Builtin CDCL (2WL+LBD) | Z3 (Timeout)"]
    SB -->|Model| I["Candidate Input"]
    I --> C
    C -->|"Verified Replay"| P["Minimizer · SARIF 2.1.0 · HTML Report · Sandboxed MCP"]
    C -. "Differential Oracle" .-> R["Real CPU (Apple Silicon / Linux / QEMU RV64GC)"]
    D -. "Boundary Oracle" .-> O["objdump / llvm-objdump"]
```

---

## Core Subsystems

### Tri-Architecture Support (`sledge/x86.py`, `sledge/arm64.py`, `sledge/riscv64.py`)
- **x86-64**: integer ALU, shifts/rotates, `mul`/`imul`/`div`/`idiv`, `bswap`, `bt`, `xchg`, `rep movs`/`stos`, `endbr64`, `-O2` XMM data movement/zeroing, and `fs:` TLS stack-canary slots.
- **ARM64 (AArch64)**: fixed-width 32-bit decoder (`DecodeBitMasks`, `add/sub/and/orr/eor/madd/udiv/sdiv/ubfm/sbfm/csel`, `ldr/str/ldur/stur/ldp/stp`, `b/bl/b.cond/cbz/cbnz/tbz/tbnz/br/blr/ret`, `adr/adrp`, `svc #0x80` macOS & `svc #0` Linux syscalls).
- **RISC-V 64 (RV64IMC)**: full RV64I base integer ISA + RV64M multiply/divide + 16-bit RVC compressed instructions (`c.addi/c.li/c.mv/c.add/c.beqz/c.sdsp/c.ldsp/c.jr/...`), Micro-IR lifting, decompilation, taint, patching, and CI `gcc-riscv64-linux-gnu` (RV64IM + default RV64GC) + `qemu-riscv64` verification.

### Pluggable Solver Backends (`sledge/sat.py`, `sledge/bitblast.py`, `sledge/solver.py`)
- **Built-in CDCL (`--backend cdcl`, default)**: zero dependencies; 2-watched-literal propagation preserving the highest-level `learnt[1]` invariant, 1-UIP conflict analysis, LBD clause reduction, VSIDS + phase saving, Luby restarts, and incremental assumptions.
- **Optional Z3 SMT (`--backend z3` / `auto`)**: install with `pip install -e ".[z3]"` for heavy nonlinear constraints.

### PIE / Dynamic ELF & Shadow Heap (`sledge/elf.py`, `sledge/models.py`)
- Supports `ET_DYN` (PIE mapped at `0x555555554000`), parses `.dynsym`/`.dynstr`/`.rela.plt`/`.rela.dyn`, and binds external symbols to deterministic stubs in `0x7FFE00000000`.
- Models `__libc_start_main`, `__stack_chk_fail`, `malloc`, `calloc`, `realloc`, `free`, `read`, `write`, `gets`, `fgets`, `puts`, `printf`, `memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strlen`, `strcmp`, `memcmp`, `exit`, `_exit`.
- `ShadowHeap` guards every dynamic chunk with redzones and checks every heap read, write, and `free()` for `heap_oob_read`, `heap_oob_write`, `heap_uaf_read`, `heap_uaf_write`, `heap_double_free`, and `heap_invalid_free`.

### MCP Server for AI Agents (`sledge/mcp_server.py`)
Run `python3 -m sledge mcp` to expose Sledge over stdio (JSON-RPC 2.0) to any MCP-compatible agent client:

```json
{
  "mcpServers": {
    "sledge": {
      "command": "python3",
      "args": ["-m", "sledge", "mcp"]
    }
  }
}
```

Exposed tools (11): `sledge_info`, `sledge_disasm`, `sledge_ir`, `sledge_decompile`, `sledge_taint`, `sledge_run`, `sledge_equiv`, `sledge_audit`, `sledge_patch`, `sledge_minimize`, `sledge_report`.

---

## Five Independent Verification Oracles

| Oracle | Scope | Verification |
|---|---|---|
| 1. `objdump` / `llvm-objdump` | Every instruction boundary across x86-64, ARM64 & RV64 targets | 100% exact match |
| 2. Real Hardware / QEMU CPU | Apple Silicon ARM64 (`sledge diff`), native Linux x86-64, QEMU RV64GC | 100% exact match |
| 3. Concrete Replay | Every finding from `sym`, `--func`, `concolic`, `hybrid`, `rop`, `minimize` | Mandatory `verified=yes` |
| 4. Real GCC PIE + ASan / Canary / glibc | 6 uninstrumented `gcc -fPIE -pie` binaries (`targets/linux/pie/`) + `-O2` parsers in CI | Matches real ASan (`heap-buffer-overflow`, `heap-use-after-free`, `double-free`, CWE-190 wrap), real `-fstack-protector-strong` `SIGABRT`, and real glibc `strcmp` |
| 5. Micro-IR vs CPU Differential | `ir.exec_ir_concrete()` vs `CPU`, `Arm64CPU` & `Riscv64CPU` (`tests/test_ir_diff.py`, `test_v4.py`) | Bit-exact GPRs, flags, memory & PC across all 3 architectures |

---

## Benchmarks & Verification

| Target | Arch / Format | Type | Engine | Goal | Cost / Time | Verified |
|---|---|---|---|---|---|---|
| `stack_smash` (`-O0`) | x86-64 Mach-O | Unbounded stack copy | `sym` | `hijack:win` | 65 states / 42 ms | **yes** (`FLAG{x64_owned}`) |
| `stack_smash_O1` | x86-64 Mach-O | `-O1` partial overwrite | `sym` | `hijack:win` | 85 states / 157 ms | **yes** (`FLAG{x64_owned}`) |
| `dispatch` | x86-64 Mach-O | Function pointer overflow | `sym` | `hijack:win` | 65 states / 39 ms | **yes** (`FLAG{x64_dispatch}`) |
| `license` | x86-64 Mach-O | 32-bit FNV-like hash | `sym` / `hybrid` | `reach:win` | 2 states (7 ms) / 1 drill (191 ms) | **yes** (`FLAG{x64_cracked}`) |
| `license_arm64` | **ARM64** Mach-O | 32-bit FNV-like hash | `sym` / `hybrid` | `reach:win` | 1 drill (160 ms) / native M-series CPU | **yes** (`FLAG{arm64_cracked}`) |
| `license_rv64` | **RISC-V 64** ELF | 32-bit FNV-like hash | `sym` / `hybrid` | `reach:win` | 1 drill / 3-way equiv + QEMU RV64 CI | **yes** (`FLAG{rv64_cracked}`) |
| `stack_arm64` | **ARM64** Mach-O | Saved LR (`x30`) overwrite | `sym` | `hijack:win` | bytes `[25..32]` | **yes** (`FLAG{arm64_owned}`) |
| `dispatch_arm64` | **ARM64** Mach-O | Indirect `blr x8` hijack | `sym` | `hijack:win` | bytes `[25..32]` | **yes** (`FLAG{arm64_dispatch}`) |
| `pointer_call` | x86-64 ELF | Symbolic indirect load | `concolic` | `hijack:win` | 1 path / 3 ms | **yes** (`FLAG{symaddr}`) |
| `getit_port` | x86-64 ELF | CSAW 2018 `get_it` port | `concolic` | `hijack:give_shell` | 1 path / 28 ms | **yes** (`execve`) |
| `mul_overflow` | x86-64 ELF | Bounds on `n`, copy `4*n` | `sym` | `hijack:win` | 118 states / 45 ms | **yes** (`FLAG{mul_overflow}`) |
| `heap_overflow` | x86-64 ELF | Adjacent-object overwrite | `sym` | `hijack:win` | 1 state / 1 ms | **yes** (`FLAG{heap_overflow}`) |
| `rop_only` | x86-64 ELF | Stack overflow (no `win`) | `rop` | `rop` | offset 72 / 4 ms | **yes** (`execve`) |
| `arx_cipher` | **x86-64 & ARM64** | 4-round ARX block cipher | `sym` | `reach:win` | 3 states, 166 conflicts / 57–62 ms | **yes** (`SLEDGE30` → `FLAG{arx_4rounds_broken}`) |
| `switch_vm` | **x86-64 & ARM64** | 7-opcode Bytecode VM crackme | `sym` | `reach:win` | 31 states / 26 ms | **yes** (`OK30` → `FLAG{vm_bytecode_owned}`) |
| `bomb_recursion` | **x86-64 & ARM64** | CMU Bomb Phase 4 recursion | `bfs` | `reach:win` | 49 states / 30–32 ms | **yes** (`FLAG{bomb_phase4_defused}`) |
| `maze_ctf` | **x86-64 & ARM64** | 2D ASCII Maze pathfinding | `bfs` | `reach:win` | 889 states / 1.36–1.45 s | **yes** (`DDSSDDSS` → `FLAG{maze_escaped}`) |
| `bomb_cipher` | **x86-64 & ARM64** | CMU Bomb Phase 5 LUT cipher | `sym-mem` | `reach:win` | 127 states / 2.85–4.06 s | **yes** (`FLAG{bomb_phase5_defused}`) |
| `tlv_parser` (`-O2`) | **x86-64 & ARM64** | Real `-O2` binary TLV protocol parser | `--func` | `bug` (`parse_tlv_frame`) | 28–29 states / 21–24 ms | **yes** (`heap_oob_read`, CWE-125) |
| `http_parser` (`-O2`) | **x86-64 & ARM64** | Real `-O2` HTTP/1.x request-line parser | `--func` | `bug` (`parse_http_request_line`) | 29–39 states / 55 ms | **yes** (`heap_oob_read`, CWE-125) |
| Real GCC PIE suite (6) | x86-64 PIE ELF | OOB / UAF / Double-Free / CWE-190 / Canary / `strcmp` | `sym` / `hybrid` | `bug` / `reach` | CI verified vs ASan & native glibc | **yes** (`verify_asan_oracle.py`) |

---

## Installation & CLI Reference

```bash
pip install -e .             # Zero required dependencies (Python 3.10+)
pip install -e ".[z3]"       # Optional Z3 SMT backend
```

```bash
python3 -m sledge info     <binary>                                        # Arch, segments, PIE, GOT imports, symbols
python3 -m sledge disasm   <binary> [--start SYM]                          # Disassemble x86-64, ARM64, or RISC-V 64
python3 -m sledge ir       <binary> [--start SYM] --summary                # Lift x86-64 / ARM64 / RV64 to Micro-IR + summary
python3 -m sledge taint    <binary> --input-hex <hex>                      # Zero-solver byte-level taint analysis (with LUT propagation)
python3 -m sledge run      <binary> --goal reach:win --engine hybrid       # sym | concolic | hybrid (--backend cdcl|z3|auto --sym-mem --loop-bound)
python3 -m sledge run      <bin> --func parse_tlv_frame --buf-args 0,1 --buf-size 16 --goal bug  # Under-constrained function analysis
python3 -m sledge decompile <binary> [--func SYM]                          # Decompile x86-64, ARM64, or RV64 to C-like pseudocode
python3 -m sledge equiv    <bin_a> <bin_b> [--func SYM] [--compare-stdout] # Formal whole-program / function equivalence proof
python3 -m sledge audit    <binary> [--sarif out.sarif] [--fail-on-finding]# Checksec + verified vulnerability audit + SARIF 2.1.0
python3 -m sledge patch    <binary> --out fixed --ret0 vuln --verify-goal bug --trigger-hex <hex>  # Verified binary patcher
python3 -m sledge minimize <binary> --goal hijack:win                      # Delta Debugging + per-byte attribution
python3 -m sledge report   <binary> --goal reach:win --out report.html     # Self-contained interactive HTML report
python3 -m sledge fuzz     <binary> --goal reach:win --guided              # Edge-coverage + CMP-dictionary fuzzer
python3 -m sledge diff     <binary> --trials 200                           # Differential oracle vs native CPU
python3 -m sledge mcp      [--root /allowed/workspace]                     # Start sandboxed stdio JSON-RPC 2.0 MCP server
```

---

## Module Map

| Module | Role |
|---|---|
| `sledge/macho.py`, `sledge/elf.py`, `sledge/loader.py` | 64-bit Mach-O (`x86_64`/`arm64`), static ELF64 & PIE/dynamic ELF64 loader |
| `sledge/x86.py`, `sledge/arm64.py`, `sledge/riscv64.py` | Explicit-failure x86-64, AArch64, and RV64IM instruction decoders |
| `sledge/ir.py`, `sledge/lift_x86.py`, `sledge/lift_arm64.py`, `sledge/lift_riscv64.py` | Tri-arch bit-vector Micro-IR, lifters, concrete IR evaluator, and block summarizer |
| `sledge/cpu.py`, `sledge/arm64_exec.py`, `sledge/riscv64_exec.py`, `sledge/taint.py` | Bit-exact concrete/symbolic x86-64, ARM64 & RISC-V 64 engines and zero-solver dynamic taint |
| `sledge/memory.py`, `sledge/models.py` | Copy-on-Write paged memory (`CoWMemory`), libc semantic models, and `ShadowHeap` |
| `sledge/bv.py`, `sledge/bitblast.py`, `sledge/sat.py`, `sledge/solver.py` | Hash-consed BV DAG, Tseitin bit-blaster, CDCL SAT solver (2WL+1-UIP+LBD), and `SolverBackend` |
| `sledge/sym.py`, `sledge/hybrid.py` | Symbolic/concolic explorer, `CoverageFuzzer`, and Driller-style `HybridEngine` |
| `sledge/decompile.py`, `sledge/equiv.py`, `sledge/audit.py`, `sledge/patch.py` | Tri-arch Micro-IR decompiler, formal Miter equivalence/patch verifier, checksec auditor, and binary patcher |
| `sledge/minimize.py`, `sledge/report.py`, `sledge/mcp_server.py` | Delta Debugging minimizer, interactive HTML workbench report, and 11-tool stdio MCP server |
| `sledge/rop.py`, `sledge/cli.py` | Gadget verifier and unified CLI |

---

## Explicit Boundaries

- **Model-based libc**: external dynamic imports are handled via explicit semantic models in `sledge/models.py`; unmodeled imports fail loudly rather than jumping to unmapped memory.
- **Instruction scope**: covers compiler-emitted integer, bit, string, and basic XMM data-movement instructions on x86-64, and the integer/branch/load-store/syscall subset on ARM64; floating-point arithmetic and privileged instructions abort the path and increment `unsupported`.
- **Symbolic memory**: `sym` requires concrete addresses; `concolic` concretizes soundly (appending `addr == c` to the path condition and branching on `addr != c`) rather than encoding full SMT array theory.

MIT License.
