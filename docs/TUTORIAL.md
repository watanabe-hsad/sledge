# Sledge Tutorial — From Zero to Verified Binary Analysis in 5 Minutes

## 1. Install

```bash
git clone https://github.com/watanabe-hsad/sledge.git
cd sledge
pip install -e .              # zero required dependencies (pure Python 3.10+)
# Optional: pip install -e ".[z3]"  for the Z3 SMT backend
```

## 2. When to Use Sledge vs. angr / KLEE / AFL++ / CodeQL

| Tool | Best For | Trade-off |
|---|---|---|
| **Sledge** | Auditable, zero-dependency tri-arch (`x86-64`/`ARM64`/`RV64`) analysis, under-constrained function bug hunting (`--func`), cross-arch formal equivalence (`sledge equiv`), verified patching, SARIF CI, and AI-agent MCP workflows | Pure Python interpreter & compact libc model; not meant for 100 MB GUI apps from `_start` |
| **angr** | Huge plugin ecosystem, VEX IR, full Linux syscall/SimProcedure library | Heavy dependency tree, harder to audit end-to-end |
| **KLEE** | Source-level LLVM bitcode symbolic execution | Requires C/C++ source & LLVM bitcode |
| **AFL++** | High-throughput native coverage-guided fuzzing (10k–100k exec/s) | No built-in formal equivalence or SMT constraint solving |
| **CodeQL** | Repo-scale static source code querying | Source-only; does not execute compiled machine code |

## 3. Walkthrough

### Step 1: Crack a binary with Hybrid Execution (Fuzzing + Concolic Drilling)
```bash
python3 -m sledge run targets/bin/license --goal reach:win --engine hybrid --input-size 16
```

### Step 2: Audit a Real `-O2` C Function Directly (No `_start` Needed!)
Point Sledge directly at `parse_tlv_frame(const uint8_t *pkt, uint8_t *out)` inside an `-O2` dynamically linked binary:
```bash
python3 -m sledge run challenges/realworld/bin/x86_64/tlv_parser \
  --func parse_tlv_frame --nargs 2 --buf-args 0,1 --buf-size 16 \
  --goal bug --strategy dfs --loop-bound 64
```
Sledge allocates two redzone-guarded 16-byte symbolic ShadowHeap buffers, solves the TLV magic header (`"SL\x01\x07"`) + length field (`0x000b`), catches the exact `heap_oob_read`, and replays it on the concrete CPU to verify.

### Step 3: One-Command Security Audit + SARIF 2.1.0 for GitHub Code Scanning
```bash
python3 -m sledge audit targets/bin/stack_smash --sarif audit.sarif --fail-on-finding
```

### Step 4: Cross-Architecture Formal Equivalence (`x86-64 == ARM64 == RISC-V 64`)
```bash
# Whole-program equivalence
python3 -m sledge equiv targets/bin/license targets/arm64/bin/license_arm64 --input-size 8

# Strict mode including stdout output bytes
python3 -m sledge equiv targets/bin/license targets/arm64/bin/license_arm64 --input-size 8 --compare-stdout

# Function-level equivalence
python3 -m sledge equiv binary_a binary_b --func check_fn --nargs 2 --width 32
```

### Step 5: Verified Binary Patching & Interactive HTML Workbench
```bash
python3 -m sledge patch targets/bin/stack_smash --out /tmp/fixed.bin \
  --ret0 copy --verify-goal hijack:win \
  --trigger-hex 3f000000000000000000000000000000000000000000000000d002000001000000

python3 -m sledge report targets/bin/license --goal reach:win --engine hybrid --out report.html
```

### Step 6: Sandboxed MCP Server for AI Agents
```bash
python3 -m sledge mcp --root /path/to/allowed/workspace
```
