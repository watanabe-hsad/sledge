"""External library semantic models and Shadow Heap memory-safety checker.

Instead of emulating ``ld.so`` and ``glibc`` instruction-by-instruction, Sledge
binds dynamic ELF imports to synthetic stub addresses and dispatches them here
across **all three architectures** (x86-64 SysV, ARM64 AAPCS64, RISC-V 64 LP64)
for both concrete (:class:`sledge.cpu.CPU`) and symbolic
(:class:`sledge.sym.SymbolicExecutor`) execution.

:class:`ShadowHeap` tracks every dynamic allocation ``(base, size, freed)`` with
redzone guards between chunks and detects:
- ``heap_oob_read`` / ``heap_oob_write``
- ``heap_uaf_read`` / ``heap_uaf_write``
- ``heap_double_free`` / ``heap_invalid_free``
- ``stack_canary_corrupted`` / ``assertion_failed``
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass

from . import bv

HEAP_BASE = 0x600000000000
HEAP_END = 0x600010000000
REDZONE = 0x20
MASK64 = 0xFFFFFFFFFFFFFFFF
STACK_CANARY = 0x51ED6E00CAFEC0DE

# ABI register layouts: (arg0..arg5, ret_reg)
_ABI_SPEC = {
    "x86_64": ((7, 6, 2, 1, 8, 9), 0),
    "arm64": ((0, 1, 2, 3, 4, 5), 0),
    "riscv64": ((10, 11, 12, 13, 14, 15), 10),
}


class MemorySafetyBug(Exception):
    """Raised when concrete or symbolic execution hits a memory-safety violation."""

    def __init__(self, kind: str, addr: int = 0, detail: str = ""):
        super().__init__(f"{kind} at {addr:#x}" + (f": {detail}" if detail else ""))
        self.kind = kind
        self.addr = addr
        self.detail = detail


@dataclass(slots=True)
class HeapChunk:
    base: int
    size: int
    freed: bool = False


class ShadowHeap:
    """Deterministic allocator with redzone guards and O(log N) OOB/UAF/double-free checks."""

    __slots__ = ("next_addr", "chunks", "_bases")

    def __init__(self, next_addr: int = HEAP_BASE + REDZONE,
                 chunks: dict[int, HeapChunk] | None = None,
                 _bases: list[int] | None = None):
        self.next_addr = next_addr
        self.chunks: dict[int, HeapChunk] = chunks if chunks is not None else {}
        if _bases is not None:
            self._bases = _bases
        else:
            self._bases = sorted(self.chunks.keys())

    def clone(self) -> "ShadowHeap":
        if not self.chunks:
            return ShadowHeap(self.next_addr)
        return ShadowHeap(
            self.next_addr,
            {k: HeapChunk(v.base, v.size, v.freed) for k, v in self.chunks.items()},
            list(self._bases),
        )

    @staticmethod
    def in_heap(addr: int) -> bool:
        return HEAP_BASE <= addr < HEAP_END

    def malloc(self, size: int) -> int:
        size = max(0, size & MASK64)
        if size > 0x100000:
            return 0
        base = self.next_addr
        aligned = (max(size, 1) + 0xF) & ~0xF
        self.chunks[base] = HeapChunk(base, size, freed=False)
        self._bases.append(base)
        self.next_addr = base + aligned + REDZONE
        return base

    def free(self, ptr: int) -> None:
        if ptr == 0:
            return
        chunk = self.chunks.get(ptr)
        if chunk is None:
            raise MemorySafetyBug("heap_invalid_free", ptr, "pointer was never allocated")
        if chunk.freed:
            raise MemorySafetyBug("heap_double_free", ptr, f"chunk size={chunk.size}")
        chunk.freed = True

    def check_access(self, addr: int, size: int, is_write: bool) -> None:
        """Verify that ``[addr, addr + size)`` falls strictly inside one live chunk (O(log N))."""
        if not (HEAP_BASE <= addr < HEAP_END):
            return
        op = "write" if is_write else "read"
        bases = self._bases
        if not bases:
            raise MemorySafetyBug(f"heap_oob_{op}", addr, "access to unallocated heap address")
        end = addr + size
        idx = bisect.bisect_right(bases, addr)
        # Candidate chunks: chunk right before/at addr (idx-1) and chunk right after addr (idx)
        for ci in (idx - 1, idx):
            if 0 <= ci < len(bases):
                ch = self.chunks[bases[ci]]
                if ch.base <= addr < ch.base + ch.size:
                    if ch.freed:
                        raise MemorySafetyBug(
                            f"heap_uaf_{op}", addr,
                            f"access to freed chunk [{ch.base:#x}, {ch.base + ch.size:#x})",
                        )
                    if end > ch.base + ch.size:
                        raise MemorySafetyBug(
                            f"heap_oob_{op}", addr,
                            f"{size}B {op} overflows chunk [{ch.base:#x}, {ch.base + ch.size:#x})",
                        )
                    return
                if ch.base - REDZONE <= addr < ch.base + ch.size + REDZONE:
                    kind = f"heap_uaf_{op}" if ch.freed else f"heap_oob_{op}"
                    raise MemorySafetyBug(
                        kind, addr,
                        f"{op} hit redzone near chunk [{ch.base:#x}, {ch.base + ch.size:#x})",
                    )
        raise MemorySafetyBug(f"heap_oob_{op}", addr, "access to unallocated heap address")


# ---------------------------------------------------------- ABI helpers
def _arch_of(image) -> str:
    return getattr(image, "arch", "x86_64")


def _abi_args_concrete(cpu) -> tuple[int, int, int, int, int, int]:
    regs_idx, _ = _ABI_SPEC[_arch_of(cpu.image)]
    return tuple(cpu.regs[i] for i in regs_idx)


def _abi_set_ret_concrete(cpu, val: int) -> None:
    _, ret_idx = _ABI_SPEC[_arch_of(cpu.image)]
    cpu.regs[ret_idx] = val & MASK64


def _abi_return_concrete(cpu) -> None:
    arch = _arch_of(cpu.image)
    if arch == "arm64":
        cpu.rip = cpu.regs[30] & MASK64
    elif arch == "riscv64":
        cpu.rip = cpu.regs[1] & MASK64
    else:
        cpu.rip = cpu._pop()


def _abi_args_sym(ex, st) -> tuple[bv.BV, bv.BV, bv.BV, bv.BV, bv.BV, bv.BV]:
    regs_idx, _ = _ABI_SPEC[_arch_of(ex.image)]
    return tuple(st.regs[i] for i in regs_idx)


def _abi_set_ret_sym(ex, st, val: bv.BV) -> None:
    _, ret_idx = _ABI_SPEC[_arch_of(ex.image)]
    st.regs[ret_idx] = val


def _abi_return_sym(ex, st, goal: str, extra_addr):
    arch = _arch_of(ex.image)
    if arch == "arm64":
        ret_target = st.regs[30]
    elif arch == "riscv64":
        ret_target = st.regs[1]
    else:
        ret_target = ex.pop(st)
    if ret_target.op == "const":
        st.rip = ret_target.args[0]
        return None
    return ex._hijack(st, ret_target, goal, extra_addr, st.input_pos)


def _abi_sp_idx(arch: str) -> int:
    return 31 if arch == "arm64" else (2 if arch == "riscv64" else 4)


# ------------------------------------------------------------ concrete models
def _read_cstr_concrete(cpu, addr: int, limit: int = 4096) -> bytes:
    out = bytearray()
    for i in range(limit):
        cpu.heap.check_access(addr + i, 1, is_write=False)
        b = cpu.mem.rb(addr + i)
        if b == 0:
            break
        out.append(b)
    return bytes(out)


def _format_printf_concrete(cpu, fmt: bytes, args: tuple[int, ...]) -> bytes:
    """Minimal safe printf/snprintf formatter supporting %s, %d, %u, %x, %c, %%."""
    out = bytearray()
    ai = 0
    i = 0
    n = len(fmt)
    while i < n:
        ch = fmt[i]
        if ch != 0x25 or i + 1 >= n:  # '%'
            out.append(ch)
            i += 1
            continue
        i += 1
        # Skip simple flags/width/length modifiers
        while i < n and fmt[i] in b"-+ 0#0123456789.hlz":
            i += 1
        if i >= n:
            break
        spec = chr(fmt[i])
        i += 1
        if spec == "%":
            out.append(0x25)
            continue
        val = args[ai] if ai < len(args) else 0
        ai += 1
        if spec == "s":
            if val == 0:
                out.extend(b"(null)")
            else:
                out.extend(_read_cstr_concrete(cpu, val, limit=1024))
        elif spec in ("d", "i"):
            s = val - (1 << 64) if val & (1 << 63) else val
            out.extend(str(s).encode("ascii"))
        elif spec == "u":
            out.extend(str(val & MASK64).encode("ascii"))
        elif spec in ("x", "X", "p"):
            txt = f"{val & MASK64:x}" if spec != "X" else f"{val & MASK64:X}"
            if spec == "p":
                txt = "0x" + txt
            out.extend(txt.encode("ascii"))
        elif spec == "c":
            out.append(val & 0xFF)
        else:
            out.extend(f"%{spec}".encode("ascii"))
    return bytes(out)


def dispatch_concrete(cpu, name: str) -> str | None:
    """Execute a libc semantic model on concrete CPU (x86-64, ARM64, or RISC-V 64)."""
    arch = _arch_of(cpu.image)
    arg0, arg1, arg2, arg3, arg4, arg5 = _abi_args_concrete(cpu)
    arg_regs, ret_idx = _ABI_SPEC[arch]

    if name == "__libc_start_main":
        # arg0 = main; populate POSIX-valid argc=1, argv=[&"sledge_target", NULL], envp=[NULL]
        stubs = getattr(cpu.image, "stub_for", {})
        exit_stub = stubs.get("_sledge_exit") or stubs.get("exit", 0)
        sp_idx = _abi_sp_idx(arch)
        sp = (cpu.regs[sp_idx] - 0x40) & ~0xF
        prog_addr = sp + 0x20
        argv_addr = sp
        envp_addr = sp + 0x18
        cpu.mem.write(prog_addr, b"sledge_target\x00")
        cpu.mem.write_int(argv_addr, 8, prog_addr)
        cpu.mem.write_int(argv_addr + 8, 8, 0)
        cpu.mem.write_int(envp_addr, 8, 0)
        cpu.regs[sp_idx] = sp
        cpu.regs[arg_regs[0]] = 1
        cpu.regs[arg_regs[1]] = argv_addr
        cpu.regs[arg_regs[2]] = envp_addr
        if arch == "arm64":
            cpu.regs[30] = exit_stub
        elif arch == "riscv64":
            cpu.regs[1] = exit_stub
        else:
            cpu._push(exit_stub)
        cpu.rip = arg0
        return None

    if name == "_sledge_exit":
        cpu.exit_code = cpu.regs[ret_idx] & 0xFFFFFFFF
        return "exit"

    if name in ("exit", "_exit"):
        cpu.exit_code = arg0 & 0xFFFFFFFF
        return "exit"

    if name == "__stack_chk_fail":
        raise MemorySafetyBug("stack_canary_corrupted", cpu.rip, "__stack_chk_fail called")

    if name in ("abort", "__assert_fail"):
        raise MemorySafetyBug("assertion_failed", cpu.rip, f"{name} called")

    if name == "malloc":
        _abi_set_ret_concrete(cpu, cpu.heap.malloc(arg0))
    elif name == "calloc":
        total = (arg0 * arg1) & MASK64
        ptr = cpu.heap.malloc(total)
        if ptr and total:
            cpu.mem.write(ptr, bytes(total))
        _abi_set_ret_concrete(cpu, ptr)
    elif name == "realloc":
        if arg0 == 0:
            _abi_set_ret_concrete(cpu, cpu.heap.malloc(arg1))
        elif arg1 == 0:
            cpu.heap.free(arg0)
            _abi_set_ret_concrete(cpu, 0)
        else:
            old = cpu.heap.chunks.get(arg0)
            if old is None or old.freed:
                raise MemorySafetyBug("heap_uaf_read", arg0, "realloc on invalid/freed chunk")
            new_ptr = cpu.heap.malloc(arg1)
            if new_ptr == 0:
                _abi_set_ret_concrete(cpu, 0)
            else:
                copy_n = min(old.size, arg1)
                if copy_n:
                    cpu.mem.write(new_ptr, cpu.mem.read(arg0, copy_n))
                cpu.heap.free(arg0)
                _abi_set_ret_concrete(cpu, new_ptr)
    elif name == "free":
        cpu.heap.free(arg0)
        _abi_set_ret_concrete(cpu, 0)
    elif name in ("read", "__read_chk"):
        cpu.heap.check_access(arg1, arg2, is_write=True)
        if arg0 != 0:
            _abi_set_ret_concrete(cpu, (-9) & MASK64)
        else:
            data = cpu.stdin[cpu.in_pos:cpu.in_pos + arg2]
            if data:
                cpu.mem.write(arg1, data)
                cpu.in_pos += len(data)
            _abi_set_ret_concrete(cpu, len(data))
    elif name == "write":
        cpu.heap.check_access(arg1, arg2, is_write=False)
        if arg0 in (1, 2):
            cpu.stdout += cpu.mem.read(arg1, arg2)
            _abi_set_ret_concrete(cpu, arg2)
        else:
            _abi_set_ret_concrete(cpu, (-9) & MASK64)
    elif name == "gets":
        i = 0
        while cpu.in_pos < len(cpu.stdin):
            b = cpu.stdin[cpu.in_pos]
            cpu.in_pos += 1
            if b == 0x0A:
                break
            cpu.heap.check_access(arg0 + i, 1, is_write=True)
            cpu.mem.wb(arg0 + i, b)
            i += 1
        cpu.heap.check_access(arg0 + i, 1, is_write=True)
        cpu.mem.wb(arg0 + i, 0)
        _abi_set_ret_concrete(cpu, arg0)
    elif name == "fgets":
        n = max(0, arg1 - 1)
        i = 0
        while i < n and cpu.in_pos < len(cpu.stdin):
            b = cpu.stdin[cpu.in_pos]
            cpu.in_pos += 1
            cpu.heap.check_access(arg0 + i, 1, is_write=True)
            cpu.mem.wb(arg0 + i, b)
            i += 1
            if b == 0x0A:
                break
        if arg1 > 0:
            cpu.heap.check_access(arg0 + i, 1, is_write=True)
            cpu.mem.wb(arg0 + i, 0)
        _abi_set_ret_concrete(cpu, arg0 if i > 0 else 0)
    elif name == "puts":
        s = _read_cstr_concrete(cpu, arg0)
        cpu.stdout += s + b"\n"
        _abi_set_ret_concrete(cpu, len(s) + 1)
    elif name in ("printf", "__printf_chk"):
        fmt_addr = arg1 if name == "__printf_chk" else arg0
        vargs = (arg2, arg3, arg4, arg5) if name == "__printf_chk" else (arg1, arg2, arg3, arg4, arg5)
        rendered = _format_printf_concrete(cpu, _read_cstr_concrete(cpu, fmt_addr), vargs)
        cpu.stdout += rendered
        _abi_set_ret_concrete(cpu, len(rendered))
    elif name in ("snprintf", "__snprintf_chk"):
        if name == "__snprintf_chk":
            dst, cap, fmt_addr, vargs = arg0, arg1, arg4, (arg5,)
        else:
            dst, cap, fmt_addr, vargs = arg0, arg1, arg2, (arg3, arg4, arg5)
        rendered = _format_printf_concrete(cpu, _read_cstr_concrete(cpu, fmt_addr), vargs)
        if cap > 0:
            out = rendered[:cap - 1] + b"\x00"
            cpu.heap.check_access(dst, len(out), is_write=True)
            cpu.mem.write(dst, out)
        _abi_set_ret_concrete(cpu, len(rendered))
    elif name in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
        n = arg2 & MASK64
        if n:
            cpu.heap.check_access(arg1, n, is_write=False)
            cpu.heap.check_access(arg0, n, is_write=True)
            blob = cpu.mem.read(arg1, n)
            cpu.mem.write(arg0, blob)
        _abi_set_ret_concrete(cpu, arg0)
    elif name in ("memset", "__memset_chk"):
        n = arg2 & MASK64
        if n:
            cpu.heap.check_access(arg0, n, is_write=True)
            cpu.mem.write(arg0, bytes([arg1 & 0xFF]) * n)
        _abi_set_ret_concrete(cpu, arg0)
    elif name == "memchr":
        needle = arg1 & 0xFF
        n = arg2 & MASK64
        found = 0
        for i in range(n):
            cpu.heap.check_access(arg0 + i, 1, is_write=False)
            if cpu.mem.rb(arg0 + i) == needle:
                found = (arg0 + i) & MASK64
                break
        _abi_set_ret_concrete(cpu, found)
    elif name == "strchr":
        needle = arg1 & 0xFF
        found = 0
        for i in range(4096):
            cpu.heap.check_access(arg0 + i, 1, is_write=False)
            b = cpu.mem.rb(arg0 + i)
            if b == needle:
                found = (arg0 + i) & MASK64
                break
            if b == 0:
                break
        _abi_set_ret_concrete(cpu, found)
    elif name == "strlen":
        _abi_set_ret_concrete(cpu, len(_read_cstr_concrete(cpu, arg0)))
    elif name == "strnlen":
        _abi_set_ret_concrete(cpu, len(_read_cstr_concrete(cpu, arg0, limit=min(arg1 & MASK64, 4096))))
    elif name == "strdup":
        s = _read_cstr_concrete(cpu, arg0) + b"\x00"
        ptr = cpu.heap.malloc(len(s))
        if ptr:
            cpu.mem.write(ptr, s)
        _abi_set_ret_concrete(cpu, ptr)
    elif name in ("strcpy", "__strcpy_chk"):
        s = _read_cstr_concrete(cpu, arg1) + b"\x00"
        cpu.heap.check_access(arg0, len(s), is_write=True)
        cpu.mem.write(arg0, s)
        _abi_set_ret_concrete(cpu, arg0)
    elif name in ("strncpy", "__strncpy_chk"):
        n = arg2 & MASK64
        src = _read_cstr_concrete(cpu, arg1, limit=n)
        out = src[:n].ljust(n, b"\x00")
        if n:
            cpu.heap.check_access(arg0, n, is_write=True)
            cpu.mem.write(arg0, out)
        _abi_set_ret_concrete(cpu, arg0)
    elif name in ("strcat", "strncat"):
        dst_len = len(_read_cstr_concrete(cpu, arg0))
        src = _read_cstr_concrete(cpu, arg1, limit=(arg2 & MASK64) if name == "strncat" else 4096) + b"\x00"
        cpu.heap.check_access(arg0 + dst_len, len(src), is_write=True)
        cpu.mem.write(arg0 + dst_len, src)
        _abi_set_ret_concrete(cpu, arg0)
    elif name == "atoi":
        s = _read_cstr_concrete(cpu, arg0, limit=64).lstrip()
        sign = 1
        if s.startswith(b"-"):
            sign, s = -1, s[1:]
        elif s.startswith(b"+"):
            s = s[1:]
        val = 0
        for b in s:
            if 48 <= b <= 57:
                val = val * 10 + (b - 48)
            else:
                break
        _abi_set_ret_concrete(cpu, (sign * val) & 0xFFFFFFFF)
    elif name == "strcmp":
        a = _read_cstr_concrete(cpu, arg0)
        b = _read_cstr_concrete(cpu, arg1)
        _abi_set_ret_concrete(cpu, 0 if a == b else (1 if a > b else ((-1) & MASK64)))
    elif name == "strncmp":
        n = arg2 & MASK64
        a = _read_cstr_concrete(cpu, arg0, limit=n)
        b = _read_cstr_concrete(cpu, arg1, limit=n)
        _abi_set_ret_concrete(cpu, 0 if a == b else (1 if a > b else ((-1) & MASK64)))
    elif name == "memcmp":
        n = arg2 & MASK64
        if n:
            cpu.heap.check_access(arg0, n, is_write=False)
            cpu.heap.check_access(arg1, n, is_write=False)
            a = cpu.mem.read(arg0, n)
            b = cpu.mem.read(arg1, n)
        else:
            a = b = b""
        _abi_set_ret_concrete(cpu, 0 if a == b else (1 if a > b else ((-1) & MASK64)))
    else:
        raise ValueError(f"unmodeled external symbol {name!r}")

    _abi_return_concrete(cpu)
    return None


# ------------------------------------------------------------ symbolic models
def _c(v: int, size: int = 8) -> bv.BV:
    return bv.const(v & ((1 << (size * 8)) - 1), size * 8)


def _sym_read_byte(ex, st, addr: int) -> bv.BV:
    st.heap.check_access(addr, 1, is_write=False)
    return ex._read_mem(st, addr, 1)


def _sym_write_byte(ex, st, addr: int, val: bv.BV) -> None:
    st.heap.check_access(addr, 1, is_write=True)
    st.mem[addr] = val


def _chunk_rem(st, ptr: int) -> int | None:
    if not st.heap.in_heap(ptr):
        return None
    for ch in st.heap.chunks.values():
        if ch.base <= ptr < ch.base + ch.size and not ch.freed:
            return ch.base + ch.size - ptr
    return None


def dispatch_symbolic(ex, st, name: str, goal: str, extra_addr):
    """Execute a libc semantic model on symbolic executor (x86-64, ARM64, or RISC-V 64)."""
    arch = _arch_of(ex.image)
    arg0, arg1, arg2, arg3, arg4, arg5 = _abi_args_sym(ex, st)
    arg_regs, _ = _ABI_SPEC[arch]

    if name == "__libc_start_main":
        main_addr = ex._addr(arg0, st)
        stubs = getattr(ex.image, "stub_for", {})
        exit_stub = stubs.get("_sledge_exit") or stubs.get("exit", 0)
        sp_idx = _abi_sp_idx(arch)
        sp = (ex._addr(st.regs[sp_idx], st) - 0x40) & ~0xF
        prog_addr = sp + 0x20
        argv_addr = sp
        envp_addr = sp + 0x18
        for i, b in enumerate(b"sledge_target\x00"):
            st.mem[prog_addr + i] = bv.const(b, 8)
        ex._write_mem(st, argv_addr, 8, _c(prog_addr))
        ex._write_mem(st, argv_addr + 8, 8, _c(0))
        ex._write_mem(st, envp_addr, 8, _c(0))
        st.regs[sp_idx] = _c(sp)
        st.regs[arg_regs[0]] = _c(1)
        st.regs[arg_regs[1]] = _c(argv_addr)
        st.regs[arg_regs[2]] = _c(envp_addr)
        if arch == "arm64":
            st.regs[30] = _c(exit_stub)
        elif arch == "riscv64":
            st.regs[1] = _c(exit_stub)
        else:
            ex.push(st, _c(exit_stub))
        st.rip = main_addr
        return None

    if name in ("exit", "_exit", "_sledge_exit"):
        return ("halt", None)

    if name == "__stack_chk_fail":
        raise MemorySafetyBug("stack_canary_corrupted", st.rip, "__stack_chk_fail called")

    if name in ("abort", "__assert_fail"):
        raise MemorySafetyBug("assertion_failed", st.rip, f"{name} called")

    if name == "malloc":
        sz = ex._addr(arg0, st)
        _abi_set_ret_sym(ex, st, _c(st.heap.malloc(sz)))
    elif name == "calloc":
        nmemb = ex._addr(arg0, st)
        sz = ex._addr(arg1, st)
        total = (nmemb * sz) & MASK64
        ptr = st.heap.malloc(total)
        if ptr and total:
            for i in range(total):
                st.mem[ptr + i] = bv.const(0, 8)
        _abi_set_ret_sym(ex, st, _c(ptr))
    elif name == "realloc":
        ptr = ex._addr(arg0, st)
        sz = ex._addr(arg1, st)
        if ptr == 0:
            _abi_set_ret_sym(ex, st, _c(st.heap.malloc(sz)))
        elif sz == 0:
            st.heap.free(ptr)
            _abi_set_ret_sym(ex, st, _c(0))
        else:
            old = st.heap.chunks.get(ptr)
            if old is None or old.freed:
                raise MemorySafetyBug("heap_uaf_read", ptr, "realloc on invalid/freed chunk")
            new_ptr = st.heap.malloc(sz)
            if new_ptr == 0:
                _abi_set_ret_sym(ex, st, _c(0))
            else:
                copy_n = min(old.size, sz)
                for i in range(copy_n):
                    st.mem[new_ptr + i] = ex._read_mem(st, ptr + i, 1)
                st.heap.free(ptr)
                _abi_set_ret_sym(ex, st, _c(new_ptr))
    elif name == "free":
        ptr = ex._addr(arg0, st)
        st.heap.free(ptr)
        _abi_set_ret_sym(ex, st, _c(0))
    elif name in ("read", "__read_chk"):
        fd = ex._addr(arg0, st)
        buf = ex._addr(arg1, st)
        count = ex._addr(arg2, st)
        if fd != 0:
            _abi_set_ret_sym(ex, st, _c(-9))
        else:
            remaining = max(0, ex.input_size - st.input_pos) if ex.input_size else count
            got = min(count, remaining)
            st.heap.check_access(buf, got, is_write=True)
            for i in range(got):
                st.mem[buf + i] = ex._fresh_input_byte(st.input_pos + i)
            st.input_pos += got
            _abi_set_ret_sym(ex, st, _c(got))
    elif name == "write":
        if arg1.op == "const" and arg2.op == "const" and arg2.args[0] > 0:
            buf, cnt = arg1.args[0], arg2.args[0]
            st.heap.check_access(buf, cnt, is_write=False)
            hook = getattr(ex, "_stdout_hook", None)
            if hook is not None and arg0.op == "const" and arg0.args[0] in (1, 2):
                n = min(cnt, 4096)
                hook(st, [ex._read_mem(st, buf + i, 1) for i in range(n)])
        _abi_set_ret_sym(ex, st, arg2 if arg2.op == "const" else _c(0))
    elif name == "gets":
        buf = ex._addr(arg0, st)
        remaining = max(0, ex.input_size - st.input_pos)
        for i in range(remaining):
            b = ex._fresh_input_byte(st.input_pos + i)
            st.path = st.path + (ex.backend.encode(bv.b_ne(b, bv.const(0x0A, 8))),)
            _sym_write_byte(ex, st, buf + i, b)
        _sym_write_byte(ex, st, buf + remaining, bv.const(0, 8))
        st.input_pos += remaining
        _abi_set_ret_sym(ex, st, arg0)
    elif name == "fgets":
        buf = ex._addr(arg0, st)
        n = max(0, ex._addr(arg1, st) - 1)
        remaining = max(0, ex.input_size - st.input_pos)
        got = min(n, remaining)
        for i in range(got):
            b = ex._fresh_input_byte(st.input_pos + i)
            st.path = st.path + (ex.backend.encode(bv.b_ne(b, bv.const(0x0A, 8))),)
            _sym_write_byte(ex, st, buf + i, b)
        if n >= 0:
            _sym_write_byte(ex, st, buf + got, bv.const(0, 8))
        st.input_pos += got
        _abi_set_ret_sym(ex, st, arg0)
    elif name in ("puts", "printf", "__printf_chk"):
        ptr_node = arg1 if name == "__printf_chk" else arg0
        out_bvs: list[bv.BV] = []
        if ptr_node.op == "const":
            ptr = ptr_node.args[0]
            for i in range(4096):
                b = _sym_read_byte(ex, st, ptr + i)
                if bv.is_const(b) and bv.cval(b) == 0:
                    break
                out_bvs.append(b)
            hook = getattr(ex, "_stdout_hook", None)
            if hook is not None:
                hook(st, out_bvs + ([bv.const(0x0A, 8)] if name == "puts" else []))
        _abi_set_ret_sym(ex, st, _c(len(out_bvs) + (1 if name == "puts" else 0)))
    elif name in ("snprintf", "__snprintf_chk"):
        dst = ex._addr(arg0, st)
        cap = ex._addr(arg1, st)
        fmt_ptr = ex._addr(arg4 if name == "__snprintf_chk" else arg2, st)
        raw: list[bv.BV] = []
        for i in range(256):
            b = _sym_read_byte(ex, st, fmt_ptr + i)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
            raw.append(b)
        if cap > 0:
            wrote = min(len(raw), cap - 1)
            for i in range(wrote):
                _sym_write_byte(ex, st, dst + i, raw[i])
            _sym_write_byte(ex, st, dst + wrote, bv.const(0, 8))
        _abi_set_ret_sym(ex, st, _c(len(raw)))
    elif name in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
        dst = ex._addr(arg0, st)
        src = ex._addr(arg1, st)
        n = ex._addr(arg2, st)
        if n > 0x4000:
            raise ValueError(f"oversized memcpy ({n})")
        if n:
            st.heap.check_access(src, n, is_write=False)
            st.heap.check_access(dst, n, is_write=True)
            tmp = [ex._read_mem(st, src + i, 1) for i in range(n)]
            for i, b in enumerate(tmp):
                st.mem[dst + i] = b
        _abi_set_ret_sym(ex, st, arg0)
    elif name in ("memset", "__memset_chk"):
        dst = ex._addr(arg0, st)
        val = bv.b_extract(arg1, 7, 0)
        n = ex._addr(arg2, st)
        if n > 0x4000:
            raise ValueError(f"oversized memset ({n})")
        if n:
            st.heap.check_access(dst, n, is_write=True)
            for i in range(n):
                st.mem[dst + i] = val
        _abi_set_ret_sym(ex, st, arg0)
    elif name == "memchr":
        ptr = ex._addr(arg0, st)
        needle = bv.b_extract(arg1, 7, 0)
        n = min(ex._addr(arg2, st), 256)
        res = _c(0)
        for i in range(n - 1, -1, -1):
            b = _sym_read_byte(ex, st, ptr + i)
            res = bv.b_ite(bv.b_eq(b, needle), _c(ptr + i), res)
        _abi_set_ret_sym(ex, st, res)
    elif name == "strchr":
        ptr = ex._addr(arg0, st)
        needle = bv.b_extract(arg1, 7, 0)
        limit = _chunk_rem(st, ptr) or 256
        limit = min(limit, 256)
        buf_bvs: list[bv.BV] = []
        for i in range(limit):
            b = _sym_read_byte(ex, st, ptr + i)
            buf_bvs.append(b)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
        res = _c(0)
        for i in range(len(buf_bvs) - 1, -1, -1):
            b = buf_bvs[i]
            res = bv.b_ite(bv.b_eq(b, needle), _c(ptr + i),
                           bv.b_ite(bv.b_eq(b, bv.const(0, 8)), _c(0), res))
        _abi_set_ret_sym(ex, st, res)
    elif name in ("strlen", "strnlen"):
        ptr = ex._addr(arg0, st)
        cap = min(ex._addr(arg1, st), 4096) if name == "strnlen" else 4096
        rem = _chunk_rem(st, ptr)
        if rem is not None:
            cap = min(cap, rem)
        # Build symbolic length up to first NUL byte
        buf_bvs = []
        for i in range(min(cap, 256)):
            b = _sym_read_byte(ex, st, ptr + i)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
            buf_bvs.append(b)
        res = _c(len(buf_bvs))
        for i in range(len(buf_bvs) - 1, -1, -1):
            if not bv.is_const(buf_bvs[i]):
                res = bv.b_ite(bv.b_eq(buf_bvs[i], bv.const(0, 8)), _c(i), res)
        _abi_set_ret_sym(ex, st, res)
    elif name == "strdup":
        src = ex._addr(arg0, st)
        rem = _chunk_rem(st, src) or 256
        buf_bvs = []
        for i in range(min(rem, 256)):
            b = _sym_read_byte(ex, st, src + i)
            buf_bvs.append(b)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
        if not buf_bvs or not (bv.is_const(buf_bvs[-1]) and bv.cval(buf_bvs[-1]) == 0):
            buf_bvs.append(bv.const(0, 8))
        ptr = st.heap.malloc(len(buf_bvs))
        if ptr:
            for i, b in enumerate(buf_bvs):
                st.mem[ptr + i] = b
        _abi_set_ret_sym(ex, st, _c(ptr))
    elif name in ("strcpy", "__strcpy_chk"):
        dst = ex._addr(arg0, st)
        src = ex._addr(arg1, st)
        rem = _chunk_rem(st, src)
        limit = min(rem, 256) if rem is not None else 256
        for i in range(limit):
            b = _sym_read_byte(ex, st, src + i)
            _sym_write_byte(ex, st, dst + i, b)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
        _abi_set_ret_sym(ex, st, arg0)
    elif name in ("strncpy", "__strncpy_chk"):
        dst = ex._addr(arg0, st)
        src = ex._addr(arg1, st)
        n = ex._addr(arg2, st)
        if n > 0x4000:
            raise ValueError(f"oversized strncpy ({n})")
        ended = False
        for i in range(n):
            if not ended:
                b = _sym_read_byte(ex, st, src + i)
                if bv.is_const(b) and bv.cval(b) == 0:
                    ended = True
            else:
                b = bv.const(0, 8)
            _sym_write_byte(ex, st, dst + i, b)
        _abi_set_ret_sym(ex, st, arg0)
    elif name in ("strcat", "strncat"):
        dst = ex._addr(arg0, st)
        src = ex._addr(arg1, st)
        dst_len = 0
        while dst_len < 256:
            b = _sym_read_byte(ex, st, dst + dst_len)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
            dst_len += 1
        max_src = min(ex._addr(arg2, st), 256) if name == "strncat" else 256
        rem = _chunk_rem(st, src)
        if rem is not None:
            max_src = min(max_src, rem)
        for i in range(max_src):
            b = _sym_read_byte(ex, st, src + i)
            _sym_write_byte(ex, st, dst + dst_len + i, b)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
        else:
            _sym_write_byte(ex, st, dst + dst_len + max_src, bv.const(0, 8))
        _abi_set_ret_sym(ex, st, arg0)
    elif name == "atoi":
        ptr = ex._addr(arg0, st)
        acc = _c(0)
        for i in range(8):
            b = _sym_read_byte(ex, st, ptr + i)
            if bv.is_const(b) and not (48 <= bv.cval(b) <= 57):
                break
            is_dig = bv.b_and(bv.b_ule(bv.const(48, 8), b), bv.b_ule(b, bv.const(57, 8)))
            dig = bv.b_zext(bv.b_sub(b, bv.const(48, 8)), 64)
            acc = bv.b_ite(is_dig, bv.b_add(bv.b_mul(acc, _c(10)), dig), acc)
        _abi_set_ret_sym(ex, st, acc)
    elif name in ("strcmp", "strncmp"):
        a_ptr = ex._addr(arg0, st)
        b_ptr = ex._addr(arg1, st)
        limit = min(ex._addr(arg2, st), 256) if name == "strncmp" else 256
        rem_a, rem_b = _chunk_rem(st, a_ptr), _chunk_rem(st, b_ptr)
        if rem_a is not None:
            limit = min(limit, rem_a)
        if rem_b is not None:
            limit = min(limit, rem_b)
        pairs: list[tuple[bv.BV, bv.BV]] = []
        for i in range(limit):
            ba = _sym_read_byte(ex, st, a_ptr + i)
            bb = _sym_read_byte(ex, st, b_ptr + i)
            pairs.append((ba, bb))
            if (bv.is_const(ba) and bv.cval(ba) == 0) or (bv.is_const(bb) and bv.cval(bb) == 0):
                break
        res = _c(0)
        for ba, bb in reversed(pairs):
            eq_branch = bv.b_ite(bv.b_eq(ba, bv.const(0, 8)), _c(0), res)
            res = bv.b_ite(bv.b_ult(ba, bb), _c(-1), bv.b_ite(bv.b_eq(ba, bb), eq_branch, _c(1)))
        _abi_set_ret_sym(ex, st, res)
    elif name == "memcmp":
        a_ptr = ex._addr(arg0, st)
        b_ptr = ex._addr(arg1, st)
        n = ex._addr(arg2, st)
        if n > 0x1000:
            raise ValueError(f"oversized memcmp ({n})")
        pairs = [(_sym_read_byte(ex, st, a_ptr + i), _sym_read_byte(ex, st, b_ptr + i))
                 for i in range(n)]
        res = _c(0)
        for ba, bb in reversed(pairs):
            res = bv.b_ite(bv.b_ult(ba, bb), _c(-1), bv.b_ite(bv.b_eq(ba, bb), res, _c(1)))
        _abi_set_ret_sym(ex, st, res)
    else:
        raise ValueError(f"unmodeled external symbol {name!r}")

    return _abi_return_sym(ex, st, goal, extra_addr)
