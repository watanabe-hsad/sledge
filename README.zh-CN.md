# Sledge

[![tests](https://github.com/watanabe-hsad/sledge/actions/workflows/ci.yml/badge.svg)](https://github.com/watanabe-hsad/sledge/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Arch: x86-64 · ARM64 · RISC-V 64](https://img.shields.io/badge/arch-x86--64%20%7C%20ARM64%20%7C%20RISC--V%2064-purple.svg)](#三架构支持)
[![Zero Required Dependencies](https://img.shields.io/badge/dependencies-zero%20required-brightgreen.svg)](#可插拔求解器后端)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-orange.svg)](#mcp-server接入-ai-agent)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey.svg)](LICENSE)

[English](README.md) | **中文** | [5 分钟上手教程](docs/TUTORIAL.md) | [更新日志](CHANGELOG.md) | [安全策略](SECURITY.md)

**面向真实 `x86-64`、`ARM64` 与 `RISC-V 64 (RV64IMC)` 二进制的可审计符号/欠约束函数级/混合执行、Micro-IR 反编译器、三架构形式化等价证明、自动验证式二进制补丁、SARIF 2.1.0 审计与沙箱化 MCP Server —— 纯 Python 从零构建。**

Sledge 集成了零依赖的全栈二进制分析能力（双架构加载器与解码器、统一 Micro-IR 提升器、写时拷贝分页内存、Shadow Heap 内存安全检测器、覆盖率引导 Fuzzer、Delta Debugging 输入最小化器、交互式 HTML 报告生成器、MCP Server、Tseitin 位爆破器与 CDCL SAT 求解器），并强制每条结论都通过**独立硬件与具体回放 Oracle 交叉验证**。

---

## 核心亮点

- **欠约束函数级符号执行（`sledge run --func`）与循环界限（`--loop-bound`）**：无需从 `_start` 启动即可直接切入真实 `-O2` 动态链接二进制中的任意目标函数，自动在 `ShadowHeap` 上分配红区保护的符号缓冲区（`--buf-args`）并控制回边展开上限，已在 x86-64 与 ARM64 真实 `-O2` TLV/HTTP C 解析器上毫秒级检出并回放验证越界漏洞（`challenges/realworld/`）。
- **三架构统一栈（`x86-64` + 原生 `ARM64` + `RISC-V 64 / RV64IMC`）**：一套引擎透明加载、反汇编、提升 Micro-IR、反编译、污点追踪、修补并执行三大主流 64 位架构（完整支持 16 位 RVC 压缩指令与三架构动态库 ABI 桩分发），支持 **x86-64 == ARM64 == RISC-V 64 三向跨架构形式化等价证明**，并在 CI 接入 Apple Silicon 真机与 `gcc-riscv64`（RV64IM + RV64GC/RVC）+ `qemu-riscv64` 交叉验证。
- **验证式二进制修补引擎（`sledge patch`）**：跨三架构原生生成 `nop`（含 RVC 2 字节 `c.nop`）、`ret0`、`invert_branch` 或原始字节补丁，自动重放触发输入验证漏洞消除（严格拒绝引发崩溃的坏补丁）并可联动形式化等价校验。
- **三引擎协同**：分叉式符号执行（`--engine sym`）、带完整路径约束的 Concolic 执行（`--engine concolic`），以及 Driller 风格的 **覆盖率引导 Fuzzing + 未探索前沿优先 Concolic 钻探混合引擎**（`--engine hybrid`）。
- **覆盖真实二进制格式**：支持 64 位 Mach-O（`x86_64` 与 `arm64`）、静态 ELF64（`ET_EXEC`）以及 **PIE/动态链接 ELF64（`ET_DYN`）**（解析 `PT_GNU_STACK` / `PT_GNU_RELRO`、三架构 `.rela` 重定位与 GOT 桩拦截）。
- **Shadow Heap 与 libc 语义模型**：内置 `malloc`/`calloc`/`realloc`/`free`、`strcpy`/`strncpy`、带符号比较语义的 `strcmp`/`strncmp`/`memcmp`、带换行符约束的 `gets`/`fgets` 及 TLS `fs:0x28` 栈 Canary 模型，自动检出并验证 **堆越界读写（OOB）、释放后重用（UAF）、双重释放（Double Free）与栈 Canary 破坏**（`--goal bug`）。
- **统一三架构 Micro-IR**：将 **x86-64、ARM64 与 RISC-V 64** 基本块统一提升为带 SSA 临时变量的正交位向量 IR，自动计算代数级寄存器转移方程与栈偏移（`sledge ir --summary`），并与三架构具体 CPU 做逐指令寄存器、标志位与内存全量位精确差分证明。
- **零求解器动态污点与有界符号内存**：毫秒级逐字节污点追踪（`sledge taint`，精准定位影响分支、地址、查表 LUT 索引传播与间接控制流的输入偏移），并支持在分叉模式下按需启用有界 ITE 符号数组读取（`--sym-mem`）。
- **五重独立验证 Oracle**：`objdump` 指令边界对齐、真机硬件 CPU 差分（Apple Silicon / Rosetta / Linux / QEMU RV64GC）、具体解释器回放、**真实 `gcc -fPIE -pie` 动态二进制与真机 AddressSanitizer（ASan）交叉校验**，以及 **Micro-IR vs CPU 位精确等价差分**。
- **可插拔求解器后端**：内置零依赖确定性 CDCL SAT 求解器（严格维护 `learnt[1]` 不变量的 2WL、陈旧 Watch 清理、有界 VSIDS 堆、1-UIP 冲突学习、LBD 子句回收、Luby 重启、增量 Assumptions 与弱引用 BV 池），同时支持无缝切换 **Z3 SMT 后端**（`--backend auto|cdcl|z3`）。
- **三架构代数反编译器（`sledge decompile`）**：从 x86-64、ARM64 与 RISC-V 64 机器码自动恢复函数 CFG，通过 Micro-IR 化简并输出带符号名、字符串字面量、有/无符号比较算子及完整终结前寄存器赋值的伪 C 代码。
- **跨架构形式化等价证明与补丁验证（`sledge equiv`）**：基于位向量 Miter 公式**数学证明**整程序（含符号退出码与可选 `--compare-stdout`）或**函数级（`--func`）**行为等价（支持 **x86-64 vs ARM64 vs RV64**！），或合成经过双方回放验证的差异/补丁反例。
- **一键二进制安全审计与 SARIF 2.1.0（`sledge audit --sarif`）**：容错式 `checksec`（`PIE`、基于 `PT_GNU_STACK` 的 `NX`、`RELRO`、`Canary`、`CET`）、高危函数扫描、自动验证式漏洞发现、CI 门禁退出码（`--fail-on-finding`）及带 CWE 映射的标准 SARIF 2.1.0 导出（直连 GitHub Code Scanning）。
- **输入最小化、可视化工作台与沙箱化 MCP Server**：内置 Delta Debugging + 逐字节角色归因（`sledge minimize`）、离线单文件交互式 HTML 工作台（`sledge report`）以及带目录沙箱（`--root`）的零依赖 JSON-RPC 2.0 **MCP Server**（`sledge mcp`，11 个工具）。

---

## 快速体验

### 1. Apple Silicon 原生 ARM64 混合执行与真机差分验证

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

### 2. Delta Debugging 输入最小化与逐字节角色归因（`sledge minimize`）

在 `O(k log n)` 次具体回放内剥离所有噪声字节，并精准标注每个有效字节的角色（`branch_guard` / `control` / `data`）：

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

### 3. 统一 Micro-IR 提升与基本块代数摘要（`sledge ir`）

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

### 4. 离线交互式 HTML 可视化报告（`sledge report`）

```console
$ python3 -m sledge report targets/bin/license --goal reach:win --engine hybrid --out report.html
[+] HTML report written to report.html (found=True, verified=True)
```

生成的单文件暗色主题 HTML 报告完全离线可用，包含：
- 可点击检查的 **输入字节归因热力图**（`control` / `branch_guard` / `data` / `pad`）
- 可点击查看反汇编的 **SVG 控制流执行图（CFG）**
- **Micro-IR 提升与代数摘要视图**
- **Shadow Heap 内存审计表**（chunk 基址、大小、`LIVE`/`FREED` 状态及 OOB/UAF 精确告警）

### 5. 零求解器逐字节动态污点（`sledge taint`）与有界 ITE 符号内存（`--sym-mem`）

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

### 6. 三架构反编译（`sledge decompile`）、跨架构形式化等价证明（`sledge equiv`）与 SARIF 审计（`sledge audit`）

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

## 系统架构

```mermaid
flowchart LR
    BIN["Mach-O (x86-64 / ARM64)<br/>静态 & PIE/动态 ELF64 (x86-64 / ARM64 / RV64)"] --> L["加载器<br/>段 · 重定位 · GOT 桩 · 零拷贝 ImageBytes"]
    L --> D["三架构解码器<br/>x86-64 (XMM/fs:) · ARM64 (rev/clz) · RISC-V 64 (RV64IMC)"]
    D --> IR["Micro-IR 提升器<br/>lift_x86 · lift_arm64 · lift_riscv64 · summarize_block"]
    D --> C["具体 CPU 解释器<br/>位精确标志 · 边覆盖率 · CMP 反馈 · 缓存 icache"]
    D --> S["符号 / 函数级 / Concolic 引擎<br/>64 位位向量 · CoW 分页内存 · 循环界限"]
    C <--> H["混合引擎 (Driller)<br/>覆盖率 Fuzz <-> 前沿优先 Concolic"]
    S <--> H
    C --> M["O(log N) Shadow Heap & 三架构 Libc 模型<br/>OOB · UAF · Double-Free · Canary · Assertion"]
    S --> M
    S --> SB["SolverBackend<br/>自研 CDCL (2WL+LBD) | Z3 (超时保护)"]
    SB -->|求解模型| I["候选输入"]
    I --> C
    C -->|"回放验证通过"| P["最小化器 · SARIF 2.1.0 · HTML 战报 · 沙箱 MCP"]
    C -. "差分测试 Oracle" .-> R["真机 CPU（Apple Silicon / Linux / QEMU RV64GC）"]
    D -. "指令边界 Oracle" .-> O["objdump / llvm-objdump"]
```

---

## 核心子系统

### 三架构支持（`x86.py`、`arm64.py`、`riscv64.py`）
- **x86-64**：整数 ALU、移位/循环移位、`mul`/`imul`/`div`/`idiv`、`bswap`、`bt`、`xchg`、`rep movs`/`stos`、`endbr64`、`-O2` XMM 数据搬移/清零及 `fs:` TLS 栈 Canary 读取。
- **ARM64（AArch64）**：定长 32 位解码器（`DecodeBitMasks`、`add/sub/and/orr/eor/madd/udiv/sdiv/ubfm/sbfm/csel`、`ldr/str/ldur/stur/ldp/stp`、`b/bl/b.cond/cbz/cbnz/tbz/tbnz/br/blr/ret`、`adr/adrp`、macOS `svc #0x80` 与 Linux `svc #0` 系统调用）。
- **RISC-V 64（RV64IM）**：完整 RV64I 基础整数指令集 + RV64M 乘除扩展（`lui/auipc/jal/jalr`、B-type 分支、加载/存储、64 位与 32 位 `W` 后缀算术、`ecall` Linux 系统调用），完整打通 Micro-IR、反编译、污点、修补与 CI `gcc-riscv64-linux-gnu` + `qemu-riscv64` 校验。

### 可插拔求解器后端（`sat.py`、`bitblast.py`、`solver.py`）
- **内置 CDCL（`--backend cdcl`，默认零依赖）**：2-Watched Literals 单位传播（严格维护最高决策层 `learnt[1]` 监听不变量）、1-UIP 冲突分析、LBD 学习子句回收、VSIDS + 相位保存、Luby 重启、增量 Assumptions。
- **可选 Z3 SMT（`--backend z3` / `auto`）**：通过 `pip install -e ".[z3]"` 启用，应对重型非线性与字级位向量约束。

### PIE / 动态 ELF 与 Shadow Heap（`elf.py`、`models.py`）
- 支持 `ET_DYN`（PIE 固定映射至 `0x555555554000`），解析 `.dynsym`/`.dynstr`/`.rela.plt`/`.rela.dyn`，将外部导入绑定到 `0x7FFE00000000` 处的虚拟桩。
- 双模式建模 `__libc_start_main`、`__stack_chk_fail`、`malloc`、`calloc`、`realloc`、`free`、`read`、`write`、`gets`、`fgets`、`puts`、`printf`、`memcpy`、`memmove`、`memset`、`strcpy`、`strncpy`、`strlen`、`strcmp`、`memcmp`、`exit`、`_exit`。
- `ShadowHeap` 为每个动态 chunk 添加红区隔离，在每次堆读写与 `free()` 时检测 `heap_oob_read`、`heap_oob_write`、`heap_uaf_read`、`heap_uaf_write`、`heap_double_free` 与 `heap_invalid_free`。

### MCP Server（接入 AI Agent，`mcp_server.py`）
通过 `python3 -m sledge mcp` 启动基于 stdio 的 JSON-RPC 2.0 MCP 服务，把 Sledge 变成 AI 安全 Agent 的确定性程序分析与验证外脑：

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

提供 11 个标准 MCP 工具：`sledge_info`、`sledge_disasm`、`sledge_ir`、`sledge_decompile`、`sledge_taint`、`sledge_run`、`sledge_equiv`、`sledge_audit`、`sledge_patch`、`sledge_minimize`、`sledge_report`。

---

## 五重独立验证 Oracle

| Oracle | 覆盖范围 | 验证结果 |
|---|---|---|
| 1. `objdump` / `llvm-objdump` | x86-64 与 ARM64 目标的全部指令边界 | 100% 精确一致 |
| 2. 真机硬件 CPU | Apple Silicon ARM64（`sledge diff`）、Rosetta x86-64、原生 Linux x86-64 | 100% 一致 |
| 3. 具体解释器回放 | `sym`、`concolic`、`hybrid`、`rop`、`minimize` 的每条结论 | 强制 `verified=yes` |
| 4. 真实 GCC PIE + ASan / Canary / glibc | CI 编译 6 个未插桩 `gcc -fPIE -pie` 靶标（`targets/linux/pie/`） | 与真机 ASan（OOB / UAF / Double-Free / CWE-190 整数回绕）、真机 `-fstack-protector-strong` `SIGABRT` 及真机 glibc `strcmp` 100% 匹配 |
| 5. Micro-IR vs CPU 位精确差分 | `ir.exec_ir_concrete()` 对比 `CPU` 与 `Arm64CPU`（`tests/test_ir_diff.py`） | x86-64 与 ARM64 寄存器、标志位与 PC 逐位一致 |

---

## 基准与验证结果

| 靶标 | 架构 / 格式 | 类型 | 引擎 | 目标 | 开销 / 耗时 | 验证状态 |
|---|---|---|---|---|---|---|
| `stack_smash` (`-O0`) | x86-64 Mach-O | 无界栈拷贝 | `sym` | `hijack:win` | 65 状态 / 42 ms | **通过**（`FLAG{x64_owned}`） |
| `stack_smash_O1` | x86-64 Mach-O | `-O1` 部分覆盖 | `sym` | `hijack:win` | 85 状态 / 157 ms | **通过**（`FLAG{x64_owned}`） |
| `dispatch` | x86-64 Mach-O | 函数指针溢出 | `sym` | `hijack:win` | 65 状态 / 39 ms | **通过**（`FLAG{x64_dispatch}`） |
| `license` | x86-64 Mach-O | 32 位哈希校验 | `sym` / `hybrid` | `reach:win` | 2 状态 (7 ms) / 1 钻探 (191 ms) | **通过**（`FLAG{x64_cracked}`） |
| `license_arm64` | **ARM64** Mach-O | 32 位哈希校验 | `sym` / `hybrid` | `reach:win` | 1 钻探 (160 ms) / 原生 M 芯片真机 | **通过**（`FLAG{arm64_cracked}`） |
| `license_rv64` | **RISC-V 64** ELF | 32 位哈希校验 | `sym` / `hybrid` | `reach:win` | 1 钻探 / 三架构等价 + QEMU RV64 CI | **通过**（`FLAG{rv64_cracked}`） |
| `stack_arm64` | **ARM64** Mach-O | 保存的 LR（`x30`）覆盖 | `sym` | `hijack:win` | 字节 `[25..32]` | **通过**（`FLAG{arm64_owned}`） |
| `dispatch_arm64` | **ARM64** Mach-O | 间接调用 `blr x8` 劫持 | `sym` | `hijack:win` | 字节 `[25..32]` | **通过**（`FLAG{arm64_dispatch}`） |
| `pointer_call` | x86-64 ELF | 符号化地址间接调用 | `concolic` | `hijack:win` | 1 路径 / 3 ms | **通过**（`FLAG{symaddr}`） |
| `getit_port` | x86-64 ELF | CSAW 2018 `get_it` 移植 | `concolic` | `hijack:give_shell` | 1 路径 / 28 ms | **通过**（`execve`） |
| `mul_overflow` | x86-64 ELF | 校验 `n`、拷贝 `4*n` | `sym` | `hijack:win` | 118 状态 / 45 ms | **通过**（`FLAG{mul_overflow}`） |
| `heap_overflow` | x86-64 ELF | 相邻对象覆盖 | `sym` | `hijack:win` | 1 状态 / 1 ms | **通过**（`FLAG{heap_overflow}`） |
| `rop_only` | x86-64 ELF | 无 `win` 栈溢出 | `rop` | `rop` | offset 72 / 4 ms | **通过**（`execve`） |
| `arx_cipher` | **x86-64 & ARM64** | 4 轮 ARX 分组密码 Crackme | `sym` | `reach:win` | 3 状态、166 冲突 / 57–62 ms | **通过**（`SLEDGE30` → `FLAG{arx_4rounds_broken}`） |
| `switch_vm` | **x86-64 & ARM64** | 7 指令字节码 VM Crackme | `sym` | `reach:win` | 31 状态 / 26 ms | **通过**（`OK30` → `FLAG{vm_bytecode_owned}`） |
| `bomb_recursion` | **x86-64 & ARM64** | CMU Bomb Phase 4 递归二分 | `bfs` | `reach:win` | 49 状态 / 30–32 ms | **通过**（`FLAG{bomb_phase4_defused}`） |
| `maze_ctf` | **x86-64 & ARM64** | 2D ASCII 迷宫路径求解 | `bfs` | `reach:win` | 889 状态 / 1.36–1.45 s | **通过**（`DDSSDDSS` → `FLAG{maze_escaped}`） |
| `bomb_cipher` | **x86-64 & ARM64** | CMU Bomb Phase 5 查表替换 | `sym-mem` | `reach:win` | 127 状态 / 2.85–4.06 s | **通过**（`FLAG{bomb_phase5_defused}`） |
| `tlv_parser` (`-O2`) | **x86-64 & ARM64** | 真实 `-O2` 二进制 TLV 协议帧解析器 | `--func` | `bug` (`parse_tlv_frame`) | 28–29 状态 / 21–24 ms | **通过**（`heap_oob_read`, CWE-125） |
| `http_parser` (`-O2`) | **x86-64 & ARM64** | 真实 `-O2` HTTP/1.x 请求行解析器 | `--func` | `bug` (`parse_http_request_line`) | 29–39 状态 / 55 ms | **通过**（`heap_oob_read`, CWE-125） |
| 真实 GCC PIE 套件 (6) | x86-64 PIE ELF | OOB / UAF / Double-Free / CWE-190 / Canary / `strcmp` | `sym` / `hybrid` | `bug` / `reach` | CI 真机 ASan 与 glibc 验证 | **通过**（`verify_asan_oracle.py`） |

---

## 安装与命令行速查

```bash
pip install -e .             # 零必需依赖（Python 3.10+）
pip install -e ".[z3]"       # 可选：启用 Z3 SMT 后端
```

```bash
python3 -m sledge info     <binary>                                        # 架构、段信息、PIE、GOT 导入与符号表
python3 -m sledge disasm   <binary> [--start SYM]                          # 反汇编 x86-64 / ARM64 / RISC-V 64 代码段
python3 -m sledge ir       <binary> [--start SYM] --summary                # 提升三架构到 Micro-IR 并打印代数摘要
python3 -m sledge taint    <binary> --input-hex <hex>                      # 零求解器逐字节动态污点追踪（支持 LUT 传播）
python3 -m sledge run      <binary> --goal reach:win --engine hybrid       # sym | concolic | hybrid (--backend cdcl|z3|auto --sym-mem --loop-bound)
python3 -m sledge run      <bin> --func parse_tlv_frame --buf-args 0,1 --buf-size 16 --goal bug  # 欠约束函数级漏洞挖掘
python3 -m sledge decompile <binary> [--func SYM]                          # 反编译三架构函数为伪 C 代码
python3 -m sledge equiv    <bin_a> <bin_b> [--func SYM] [--compare-stdout] # 整程序 / 函数级形式化等价证明
python3 -m sledge audit    <binary> [--sarif out.sarif] [--fail-on-finding]# Checksec + 验证式安全审计 + SARIF 2.1.0 导出
python3 -m sledge patch    <binary> --out fixed --ret0 vuln --verify-goal bug --trigger-hex <hex>  # 验证式二进制修补
python3 -m sledge minimize <binary> --goal hijack:win                      # Delta Debugging 最小化与字节归因
python3 -m sledge report   <binary> --goal reach:win --out report.html     # 生成离线交互式 HTML 报告
python3 -m sledge fuzz     <binary> --goal reach:win --guided              # 边覆盖率 + CMP 字典引导 Fuzzer
python3 -m sledge diff     <binary> --trials 200                           # 与真机 CPU 随机差分测试
python3 -m sledge mcp      [--root /allowed/workspace]                     # 启动带目录沙箱的 stdio JSON-RPC 2.0 MCP Server
```

---

## 模块地图

| 模块 | 职责 |
|---|---|
| `sledge/macho.py`、`sledge/elf.py`、`sledge/loader.py` | 64 位 Mach-O（`x86_64`/`arm64`）、静态 ELF64 与 PIE/动态 ELF64 加载器 |
| `sledge/x86.py`、`sledge/arm64.py`、`sledge/riscv64.py` | 显式失败的 x86-64、AArch64 与 RV64IM 指令解码器 |
| `sledge/ir.py`、`sledge/lift_x86.py`、`sledge/lift_arm64.py`、`sledge/lift_riscv64.py` | 三架构位向量 Micro-IR、提升器、具体 IR 解释器与基本块代数摘要器 |
| `sledge/cpu.py`、`sledge/arm64_exec.py`、`sledge/riscv64_exec.py`、`sledge/taint.py` | 位精确 x86-64 / ARM64 / RISC-V 64 引擎与零求解器动态污点追踪 |
| `sledge/memory.py`、`sledge/models.py` | 写时拷贝分页内存（`CoWMemory`）、libc 语义模型与 `ShadowHeap` |
| `sledge/bv.py`、`sledge/bitblast.py`、`sledge/sat.py`、`sledge/solver.py` | Hash-consed BV DAG、Tseitin 位爆破、CDCL 求解器（2WL+1-UIP+LBD）与 `SolverBackend` |
| `sledge/sym.py`、`sledge/hybrid.py` | 符号/Concolic 引擎、`CoverageFuzzer` 与 Driller 风格 `HybridEngine` |
| `sledge/decompile.py`、`sledge/equiv.py`、`sledge/audit.py`、`sledge/patch.py` | 三架构 Micro-IR 反编译器、形式化 Miter 等价/补丁验证器、Checksec 审计器与二进制修补引擎 |
| `sledge/minimize.py`、`sledge/report.py`、`sledge/mcp_server.py` | Delta Debugging 最小化器、交互式 HTML 工作台战报与 11 工具 stdio MCP Server |
| `sledge/rop.py`、`sledge/cli.py` | Gadget 验证器与命令行统一入口 |

---

## 设计边界（显式强制）

- **基于语义模型的 libc 拦截**：外部动态导入通过 `sledge/models.py` 精确建模；未建模的外部符号会显式报错中止路径，绝不静默跳过。
- **指令覆盖范围**：覆盖编译器常见整数、位操作、串操作及基础 XMM 数据搬移/清零指令（x86-64）以及整数/分支/访存/系统调用子集（ARM64）；浮点算术与特权指令会中止当前路径并计入 `unsupported`。
- **符号化内存**：`sym` 要求具体地址；`concolic` 通过带等式路径约束的模型具体化与不等式分支可靠处理符号地址，而非引入完整 SMT 数组理论。

MIT 协议。
