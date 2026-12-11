# Sledge

[![tests](https://github.com/watanabe-hsad/sledge/actions/workflows/test.yml/badge.svg)](https://github.com/watanabe-hsad/sledge/actions/workflows/test.yml)

**Symbolic execution and exploit synthesis for real x86-64 binaries — built from
scratch.** Its own Mach-O loader, x86-64 decoder, CPU interpreter, bit-blaster
and CDCL SAT solver. No capstone, no unicorn, no angr, no z3.

You compile a vulnerable C program, point Sledge at it, and it hands back the
exact input bytes that make the saved return address (or function pointer)
point at `win`. Then it replays those bytes on the **actual CPU** and the binary
prints its own flag.

```
$ python3 -m sledge run targets/bin/stack_smash --goal hijack:win
[+] PATH FOUND: control-flow hijack -> rip = 0x1000002d0 (win)
    input      : 3f000000000000000000000000000000000000000000000000d00200000100...
    controlled : input bytes [25, 26, 27, 28, 29, 30, 31, 32]
    verified   : yes -- concrete x86-64 run executed 0x1000002d0
    stdout     : 'FLAG{x64_owned}\n'
    cost       : 65 states, 64 forks, 128 feasibility queries, 0 conflicts, 0.04s
```

That is not a fuzzer, and it is not "the solver thinks this might work". The
input is replayed by the same binary running natively on the x86-64 CPU; the
flag in `stdout` was written by the target's own `write(2)` syscall.

## Results

| target | build | bug | goal | states | queries | conflicts | time | native proof |
|---|---|---|---|---|---|---|---|---|
| `stack_smash` | -O0 | unguarded stack copy | `hijack:win` | 65 | 128 | 0 | 0.04 s | `FLAG{x64_owned}` |
| `stack_smash_O1` | -O1 | same bug, new frame layout | `hijack:win` | 85 | 86 | 29 | 0.15 s | `FLAG{x64_owned}` |
| `dispatch` | -O0 | overflow into function pointer | `hijack:win` | 65 | 128 | 0 | 0.04 s | `FLAG{x64_dispatch}` |
| `license` | -O0 | 32-bit hash check | `reach:win` | 2 | 2 | 0 | 0.006 s | `FLAG{x64_cracked}` |

Random search against the same binaries (`sledge fuzz`): 20,000 inputs per
target, **0** goal hits. It trips over the stack overflow 12,213 times and never
turns a crash into a controlled jump; Sledge lands a 64-bit address exactly.

## What makes it more than a demo

* **Real compiler output, not a toy ISA.** Targets are freestanding C compiled
  by clang to x86-64 and linked statically. The decoder handles ModRM/SIB, REX,
  RIP-relative addressing, the `0F` map, group opcodes, `setcc`/`cmovcc`,
  `movzx/movsx/movsxd`, `imul`, and the compiler's multi-byte nops. Unknown
  bytes raise an error with the address and raw encoding — nothing is guessed.
* **Real proof.** The concrete interpreter is differentially tested against the
  real CPU on random inputs (400/400 across four binaries: same stdout, same
  exit codes, same crash/no-crash). The final exploit is additionally replayed
  natively in the test suite.
* **The offsets are discovered, not configured.** `controlled_offsets` is the
  set of input bytes the symbolic RIP actually depends on. On the -O0 build it
  is `[25..32]`; rebuild the same source at -O1 and the engine reports `[41,42]`
  because it exploits a *partial* overwrite of the return address (see below).
* **Solver and semantics are ours.** The engine runs on a 400-line CDCL SAT
  solver and a Tseitin bit-blaster. Path conditions are passed as solver
  assumptions, so learned clauses accelerate every subsequent path.

## The -O1 story (why the offsets matter)

At -O0 the vulnerable function lays out `char buf[16]` exactly 24 bytes below
the saved return address, so eight input bytes control RIP.

At -O1 clang reorders the frame: `buf` sits at `rbp-0x20`, the saved `rbx` at
`rbp-8`, and a full overwrite would need 48 bytes. But the original return
address is `0x100000372` and `win` is `0x1000002d0`: they share the high six
bytes. Sledge finds the **two-byte** partial overwrite instead:

```
original RIP : 00 00 00 01 00 00 03 72
win          : 00 00 00 01 00 00 02 d0
                                  ^^^^^ needed: input bytes 41..42
```

The reported `controlled_offsets` is exactly `[41, 42]`, and the binary jumps to
`win` natively. A hardcoded "return address is at offset 24" would have missed
this; the engine derives it from the actual memory graph.

## Architecture

```mermaid
flowchart LR
    M["Mach-O<br/>LC_SEGMENT_64 · LC_SYMTAB"] --> L["loader<br/>paged memory"]
    L --> D["x86-64 decoder<br/>ModRM/SIB/REX/rip-rel"]
    D --> C["concrete interpreter<br/>bit-exact flags · syscalls"]
    D --> S["symbolic engine<br/>64-bit bit-vectors"]
    S -->|"path conditions as assumptions"| B["bit-blaster<br/>Tseitin CNF"]
    B --> SAT["CDCL solver<br/>1-UIP · VSIDS · Luby"]
    SAT -->|model| I["input bytes"]
    I --> C
    C -->|"executed win / crash at target"| P["verified proof"]
    C -. "differential fuzz" .-> R["real CPU (Rosetta)"]
    D -. "boundary oracle" .-> O["objdump"]
```

**Loader** (`macho.py`) parses the 64-bit Mach-O header, segments, sections,
symbol table and entry point, then maps segments into paged byte-addressable
memory. **Decoder** (`x86.py`) turns bytes into typed instructions. **CPU**
(`cpu.py`) implements the integer subset with bit-exact CF/PF/AF/ZF/SF/OF,
sub-register write semantics, and the macOS syscall ABI (`read`/`write`/`exit`).
**Symbolic engine** (`sym.py`) executes the same instructions over bit-vectors,
forks on data-dependent branches, prunes with SAT feasibility queries, and
treats a symbolic `ret` / `jmp` / indirect `call` target as a goal.

Goals: `hijack` (any attacker-controlled RIP), `hijack:SYM` (RIP equals a
symbol's address), `reach:SYM` (execution reaches a symbol).

## Verification: three independent oracles

| oracle | what it checks | result |
|---|---|---|
| `objdump -d` | every instruction boundary in every binary | **322/322** exact (92+60+75+95) |
| real x86-64 CPU (Rosetta) | interpreter semantics on random inputs | **400/400** agree (4 binaries × 100) |
| the target binary itself | the synthesized exploit actually runs | every demo prints its flag natively |

```
$ python3 -m unittest discover -s tests -t .
Ran 27 tests in 0.9s
OK
```

CI runs the engine, decoder oracle and all demos on Linux; the two native
oracles (real-CPU differential, native exploit replay) need macOS + Rosetta and
run in the same suite locally. The binaries in `targets/bin/` are the exact
build outputs of `targets/build.sh`, committed so the engine can be tried
without an Apple toolchain.

The differential oracle is the important one: it compares stdout, exit code and
crash/no-crash between our interpreter and the real processor. A flag or branch
bug shows up as a divergent run, not as a mysterious wrong exploit.

## Targets

All targets are freestanding C (`-ffreestanding`, raw `syscall`), built by
`sh targets/build.sh`:

| file | bug |
|---|---|
| `targets/stack_smash.c` | attacker length copied into `char buf[16]`; saved RIP follows |
| `targets/dispatch.c` | copy overflows `struct obj.data[32]` into `obj.handler`, then `obj.handler()` is called |
| `targets/license.c` | hash check `((x ^ 0xdeadbeef) * 0x01000193) ^ 0x5a5a5a5a == 0x12345678` |
| `targets/stack_smash_O1` | the first target rebuilt at -O1 (same source, new layout) |

## Usage

```bash
sh targets/build.sh                                    # build the binaries
python3 -m sledge info   targets/bin/dispatch          # segments + symbols
python3 -m sledge disasm targets/bin/dispatch          # real disassembly
python3 -m sledge run    targets/bin/dispatch --goal hijack:win
python3 -m sledge run    targets/bin/license --goal reach:win
python3 -m sledge diff   targets/bin/stack_smash --trials 200
python3 -m sledge fuzz   targets/bin/stack_smash --goal hijack:win --trials 20000
```

`--json` emits the witness: input hex, target address, controlled byte offsets,
concrete replay result and solver statistics.

## Supported subset

`mov`, `lea` (arithmetic, symbolic registers allowed), `add/adc/sub/sbb/and/or/
xor/cmp/test`, `inc/dec/neg/not`, `shl/shr/sar` (constant counts), `imul`
(2/3-operand), `movzx`, `movsx`, `movsxd`, `cdqe/cwde/cqo/cdq`, `setcc`,
`cmovcc`, `push/pop`, `call/ret/jmp/jcc/leave`, `nop` (incl. multi-byte),
`syscall`.

Memory operands must have concrete addresses; a symbolic address aborts that
path with `unsupported` instead of being approximated.

## Limits (deliberate and enforced)

* No SSE/x87/floating point, no `div`/`idiv`, no one-operand `imul`; unsupported
  instructions abort the path and are counted.
* Concrete addresses only: no symbolic heap, no array theory, no sym-linked-list
  targets.
* Syscalls: `read`/`write`/`exit`; only `read(0, ...)` is modelled symbolically.
* Static binaries only — no dyld/PLT; targets must not depend on the kernel's
  argc/argv layout.
* Single-threaded, one shared solver; each fork copies the sparse memory map.
* This is not an angr replacement: it is a small, auditable engine whose claims
  are checked against independent oracles.

## Layout

```
sledge/
  sledge/macho.py    Mach-O 64 loader
  sledge/x86.py      decoder + disassembler
  sledge/cpu.py      concrete interpreter (ground truth)
  sledge/sym.py      symbolic executor, path pruning, goals, proof
  sledge/sat.py      400-line CDCL SAT solver
  sledge/bv.py       hash-consed bit-vector IR
  sledge/bitblast.py Tseitin CNF encoder
  targets/*.c        freestanding x86-64 test binaries
  tests/             27 tests: decoder oracle, CPU differential, exploits
```

MIT licensed.
