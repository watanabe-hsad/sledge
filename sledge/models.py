"""External library semantic models and Shadow Heap memory-safety checker.

Instead of emulating ``ld.so`` and ``glibc`` instruction-by-instruction, Sledge
binds dynamic ELF imports to synthetic stub addresses and dispatches them here
for both concrete (:class:`sledge.cpu.CPU`) and symbolic
(:class:`sledge.sym.SymbolicExecutor`) execution.

:class:`ShadowHeap` tracks every dynamic allocation ``(base, size, freed)`` with
redzone guards between chunks and detects:
- ``heap_oob_read`` / ``heap_oob_write``
- ``heap_uaf_read`` / ``heap_uaf_write``
- ``heap_double_free`` / ``heap_invalid_free``
"""

from __future__ import annotations

from dataclasses import dataclass

from . import bv

HEAP_BASE = 0x600000000000
HEAP_END = 0x600010000000
REDZONE = 0x20
MASK64 = 0xFFFFFFFFFFFFFFFF
STACK_CANARY = 0x51ED6E00CAFEC0DE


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
    """Deterministic allocator with redzone guards and OOB/UAF/double-free checks."""

    __slots__ = ("next_addr", "chunks")

    def __init__(self, next_addr: int = HEAP_BASE + REDZONE,
                 chunks: dict[int, HeapChunk] | None = None):
        self.next_addr = next_addr
        self.chunks: dict[int, HeapChunk] = chunks if chunks is not None else {}

    def clone(self) -> "ShadowHeap":
        return ShadowHeap(
            self.next_addr,
            {k: HeapChunk(v.base, v.size, v.freed) for k, v in self.chunks.items()},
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
        """Verify that ``[addr, addr + size)`` falls strictly inside one live chunk."""
        if not self.in_heap(addr):
            return
        op = "write" if is_write else "read"
        end = addr + size
        for ch in self.chunks.values():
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


def dispatch_concrete(cpu, name: str) -> str | None:
    """Execute a libc semantic model on :class:`sledge.cpu.CPU` (SysV AMD64 ABI)."""
    rdi, rsi, rdx, rcx = cpu.regs[7], cpu.regs[6], cpu.regs[2], cpu.regs[1]

    if name == "__libc_start_main":
        # rdi = main; set argc=1, argv=NULL, push synthetic exit return
        stubs = getattr(cpu.image, "stub_for", {})
        exit_stub = stubs.get("_sledge_exit") or stubs.get("exit", 0)
        cpu.regs[7] = 1
        cpu.regs[6] = 0
        cpu.regs[2] = 0
        cpu._push(exit_stub)
        cpu.rip = rdi
        return None

    if name == "_sledge_exit":
        cpu.exit_code = cpu.regs[0] & 0xFFFFFFFF
        return "exit"

    if name in ("exit", "_exit"):
        cpu.exit_code = rdi & 0xFFFFFFFF
        return "exit"

    if name == "__stack_chk_fail":
        raise MemorySafetyBug("stack_canary_corrupted", cpu.rip, "__stack_chk_fail called")

    if name == "malloc":
        cpu.regs[0] = cpu.heap.malloc(rdi)
    elif name == "calloc":
        total = (rdi * rsi) & MASK64
        ptr = cpu.heap.malloc(total)
        if ptr and total:
            cpu.mem.write(ptr, bytes(total))
        cpu.regs[0] = ptr
    elif name == "realloc":
        if rdi == 0:
            cpu.regs[0] = cpu.heap.malloc(rsi)
        elif rsi == 0:
            cpu.heap.free(rdi)
            cpu.regs[0] = 0
        else:
            old = cpu.heap.chunks.get(rdi)
            if old is None or old.freed:
                raise MemorySafetyBug("heap_uaf_read", rdi, "realloc on invalid/freed chunk")
            new_ptr = cpu.heap.malloc(rsi)
            if new_ptr == 0:
                cpu.regs[0] = 0
            else:
                copy_n = min(old.size, rsi)
                if copy_n:
                    cpu.mem.write(new_ptr, cpu.mem.read(rdi, copy_n))
                cpu.heap.free(rdi)
                cpu.regs[0] = new_ptr
    elif name == "free":
        cpu.heap.free(rdi)
        cpu.regs[0] = 0
    elif name in ("read", "__read_chk"):
        cpu.heap.check_access(rsi, rdx, is_write=True)
        cpu._sys_read(rdi, rsi, rdx)
    elif name == "write":
        cpu.heap.check_access(rsi, rdx, is_write=False)
        cpu._sys_write(rdi, rsi, rdx)
    elif name == "gets":
        i = 0
        while cpu.in_pos < len(cpu.stdin):
            b = cpu.stdin[cpu.in_pos]
            cpu.in_pos += 1
            if b == 0x0A:
                break
            cpu.heap.check_access(rdi + i, 1, is_write=True)
            cpu.mem.wb(rdi + i, b)
            i += 1
        cpu.heap.check_access(rdi + i, 1, is_write=True)
        cpu.mem.wb(rdi + i, 0)
        cpu.regs[0] = rdi
    elif name == "fgets":
        n = max(0, rsi - 1)
        i = 0
        while i < n and cpu.in_pos < len(cpu.stdin):
            b = cpu.stdin[cpu.in_pos]
            cpu.in_pos += 1
            cpu.heap.check_access(rdi + i, 1, is_write=True)
            cpu.mem.wb(rdi + i, b)
            i += 1
            if b == 0x0A:
                break
        if rsi > 0:
            cpu.heap.check_access(rdi + i, 1, is_write=True)
            cpu.mem.wb(rdi + i, 0)
        cpu.regs[0] = rdi if i > 0 else 0
    elif name == "puts":
        s = _read_cstr_concrete(cpu, rdi)
        cpu.stdout += s + b"\n"
        cpu.regs[0] = len(s) + 1
    elif name == "printf":
        s = _read_cstr_concrete(cpu, rdi)
        cpu.stdout += s
        cpu.regs[0] = len(s)
    elif name in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
        n = rdx & MASK64
        if n:
            cpu.heap.check_access(rsi, n, is_write=False)
            cpu.heap.check_access(rdi, n, is_write=True)
            blob = cpu.mem.read(rsi, n)
            cpu.mem.write(rdi, blob)
        cpu.regs[0] = rdi
    elif name in ("memset", "__memset_chk"):
        n = rdx & MASK64
        if n:
            cpu.heap.check_access(rdi, n, is_write=True)
            cpu.mem.write(rdi, bytes([rsi & 0xFF]) * n)
        cpu.regs[0] = rdi
    elif name == "strlen":
        cpu.regs[0] = len(_read_cstr_concrete(cpu, rdi))
    elif name == "strcpy":
        s = _read_cstr_concrete(cpu, rsi) + b"\x00"
        cpu.heap.check_access(rdi, len(s), is_write=True)
        cpu.mem.write(rdi, s)
        cpu.regs[0] = rdi
    elif name == "strncpy":
        n = rdx & MASK64
        src = _read_cstr_concrete(cpu, rsi, limit=n)
        out = src[:n].ljust(n, b"\x00")
        if n:
            cpu.heap.check_access(rdi, n, is_write=True)
            cpu.mem.write(rdi, out)
        cpu.regs[0] = rdi
    elif name == "strcmp":
        a = _read_cstr_concrete(cpu, rdi)
        b = _read_cstr_concrete(cpu, rsi)
        cpu.regs[0] = 0 if a == b else (1 if a > b else ((-1) & MASK64))
    elif name == "strncmp":
        n = rdx & MASK64
        a = _read_cstr_concrete(cpu, rdi, limit=n)
        b = _read_cstr_concrete(cpu, rsi, limit=n)
        cpu.regs[0] = 0 if a == b else (1 if a > b else ((-1) & MASK64))
    elif name == "memcmp":
        n = rdx & MASK64
        if n:
            cpu.heap.check_access(rdi, n, is_write=False)
            cpu.heap.check_access(rsi, n, is_write=False)
            a = cpu.mem.read(rdi, n)
            b = cpu.mem.read(rsi, n)
        else:
            a = b = b""
        cpu.regs[0] = 0 if a == b else (1 if a > b else ((-1) & MASK64))
    else:
        raise ValueError(f"unmodeled external symbol {name!r}")

    cpu.rip = cpu._pop()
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


def dispatch_symbolic(ex, st, name: str, goal: str, extra_addr):
    """Execute a libc semantic model on :class:`sledge.sym.SymbolicExecutor`."""
    rdi, rsi, rdx = st.regs[7], st.regs[6], st.regs[2]

    if name == "__libc_start_main":
        main_addr = ex._addr(rdi, st)
        stubs = getattr(ex.image, "stub_for", {})
        exit_stub = stubs.get("_sledge_exit") or stubs.get("exit", 0)
        st.regs[7] = _c(1)
        st.regs[6] = _c(0)
        st.regs[2] = _c(0)
        ex.push(st, _c(exit_stub))
        st.rip = main_addr
        return None

    if name in ("exit", "_exit", "_sledge_exit"):
        return ("halt", None)

    if name == "__stack_chk_fail":
        raise MemorySafetyBug("stack_canary_corrupted", st.rip, "__stack_chk_fail called")

    if name == "malloc":
        sz = ex._addr(rdi, st)
        st.regs[0] = _c(st.heap.malloc(sz))
    elif name == "calloc":
        nmemb = ex._addr(rdi, st)
        sz = ex._addr(rsi, st)
        total = (nmemb * sz) & MASK64
        ptr = st.heap.malloc(total)
        if ptr and total:
            for i in range(total):
                st.mem[ptr + i] = bv.const(0, 8)
        st.regs[0] = _c(ptr)
    elif name == "realloc":
        ptr = ex._addr(rdi, st)
        sz = ex._addr(rsi, st)
        if ptr == 0:
            st.regs[0] = _c(st.heap.malloc(sz))
        elif sz == 0:
            st.heap.free(ptr)
            st.regs[0] = _c(0)
        else:
            old = st.heap.chunks.get(ptr)
            if old is None or old.freed:
                raise MemorySafetyBug("heap_uaf_read", ptr, "realloc on invalid/freed chunk")
            new_ptr = st.heap.malloc(sz)
            if new_ptr == 0:
                st.regs[0] = _c(0)
            else:
                copy_n = min(old.size, sz)
                for i in range(copy_n):
                    st.mem[new_ptr + i] = ex._read_mem(st, ptr + i, 1)
                st.heap.free(ptr)
                st.regs[0] = _c(new_ptr)
    elif name == "free":
        ptr = ex._addr(rdi, st)
        st.heap.free(ptr)
        st.regs[0] = _c(0)
    elif name in ("read", "__read_chk"):
        fd = ex._addr(rdi, st)
        buf = ex._addr(rsi, st)
        count = ex._addr(rdx, st)
        if fd != 0:
            st.regs[0] = _c(-9)
        else:
            remaining = max(0, ex.input_size - st.input_pos) if ex.input_size else count
            got = min(count, remaining)
            st.heap.check_access(buf, got, is_write=True)
            for i in range(got):
                st.mem[buf + i] = ex._fresh_input_byte(st.input_pos + i)
            st.input_pos += got
            st.regs[0] = _c(got)
    elif name == "write":
        if rsi.op == "const" and rdx.op == "const" and rdx.args[0] > 0:
            buf, cnt = rsi.args[0], rdx.args[0]
            st.heap.check_access(buf, cnt, is_write=False)
            hook = getattr(ex, "_stdout_hook", None)
            if hook is not None and rdi.op == "const" and rdi.args[0] in (1, 2):
                n = min(cnt, 4096)
                hook(st, [ex._read_mem(st, buf + i, 1) for i in range(n)])
        st.regs[0] = rdx if rdx.op == "const" else _c(0)
    elif name == "gets":
        buf = ex._addr(rdi, st)
        remaining = max(0, ex.input_size - st.input_pos)
        for i in range(remaining):
            b = ex._fresh_input_byte(st.input_pos + i)
            st.path = st.path + (ex.backend.encode(bv.b_ne(b, bv.const(0x0A, 8))),)
            _sym_write_byte(ex, st, buf + i, b)
        _sym_write_byte(ex, st, buf + remaining, bv.const(0, 8))
        st.input_pos += remaining
        st.regs[0] = rdi
    elif name == "fgets":
        buf = ex._addr(rdi, st)
        n = max(0, ex._addr(rsi, st) - 1)
        remaining = max(0, ex.input_size - st.input_pos)
        got = min(n, remaining)
        for i in range(got):
            b = ex._fresh_input_byte(st.input_pos + i)
            st.path = st.path + (ex.backend.encode(bv.b_ne(b, bv.const(0x0A, 8))),)
            _sym_write_byte(ex, st, buf + i, b)
        if n >= 0:
            _sym_write_byte(ex, st, buf + got, bv.const(0, 8))
        st.input_pos += got
        st.regs[0] = rdi
    elif name in ("puts", "printf"):
        out_bvs: list[bv.BV] = []
        if rdi.op == "const":
            ptr = rdi.args[0]
            for i in range(4096):
                b = _sym_read_byte(ex, st, ptr + i)
                if bv.is_const(b) and bv.cval(b) == 0:
                    break
                out_bvs.append(b)
            hook = getattr(ex, "_stdout_hook", None)
            if hook is not None:
                hook(st, out_bvs + ([bv.const(0x0A, 8)] if name == "puts" else []))
        st.regs[0] = _c(len(out_bvs) + (1 if name == "puts" else 0))
    elif name in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
        dst = ex._addr(rdi, st)
        src = ex._addr(rsi, st)
        n = ex._addr(rdx, st)
        if n > 0x4000:
            raise ValueError(f"oversized memcpy ({n})")
        if n:
            st.heap.check_access(src, n, is_write=False)
            st.heap.check_access(dst, n, is_write=True)
            tmp = [ex._read_mem(st, src + i, 1) for i in range(n)]
            for i, b in enumerate(tmp):
                st.mem[dst + i] = b
        st.regs[0] = rdi
    elif name in ("memset", "__memset_chk"):
        dst = ex._addr(rdi, st)
        val = bv.b_extract(rsi, 7, 0)
        n = ex._addr(rdx, st)
        if n > 0x4000:
            raise ValueError(f"oversized memset ({n})")
        if n:
            st.heap.check_access(dst, n, is_write=True)
            for i in range(n):
                st.mem[dst + i] = val
        st.regs[0] = rdi
    elif name == "strlen":
        ptr = ex._addr(rdi, st)
        length = 0
        while length < 4096:
            b = _sym_read_byte(ex, st, ptr + length)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
            if not bv.is_const(b) and ex.model is not None and (bv.evaluate(b, ex.model) & 0xFF) == 0:
                break
            length += 1
        st.regs[0] = _c(length)
    elif name == "strcpy":
        dst = ex._addr(rdi, st)
        src = ex._addr(rsi, st)
        for i in range(256):
            b = _sym_read_byte(ex, st, src + i)
            _sym_write_byte(ex, st, dst + i, b)
            if bv.is_const(b) and bv.cval(b) == 0:
                break
        st.regs[0] = rdi
    elif name == "strncpy":
        dst = ex._addr(rdi, st)
        src = ex._addr(rsi, st)
        n = ex._addr(rdx, st)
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
        st.regs[0] = rdi
    elif name in ("strcmp", "strncmp"):
        a_ptr = ex._addr(rdi, st)
        b_ptr = ex._addr(rsi, st)
        limit = min(ex._addr(rdx, st), 256) if name == "strncmp" else 256
        # Bound scan to live heap chunk sizes if comparing two symbolic buffers
        def _chunk_rem(ptr: int) -> int | None:
            if not st.heap.in_heap(ptr):
                return None
            for ch in st.heap.chunks.values():
                if ch.base <= ptr < ch.base + ch.size and not ch.freed:
                    return ch.base + ch.size - ptr
            return None
        rem_a, rem_b = _chunk_rem(a_ptr), _chunk_rem(b_ptr)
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
            # If ba == bb == 0, strings ended equally; otherwise continue with rest
            eq_branch = bv.b_ite(bv.b_eq(ba, bv.const(0, 8)), _c(0), res)
            res = bv.b_ite(bv.b_ult(ba, bb), _c(-1), bv.b_ite(bv.b_eq(ba, bb), eq_branch, _c(1)))
        st.regs[0] = res
    elif name == "memcmp":
        a_ptr = ex._addr(rdi, st)
        b_ptr = ex._addr(rsi, st)
        n = ex._addr(rdx, st)
        if n > 0x1000:
            raise ValueError(f"oversized memcmp ({n})")
        pairs = [(_sym_read_byte(ex, st, a_ptr + i), _sym_read_byte(ex, st, b_ptr + i))
                 for i in range(n)]
        res = _c(0)
        for ba, bb in reversed(pairs):
            res = bv.b_ite(bv.b_ult(ba, bb), _c(-1), bv.b_ite(bv.b_eq(ba, bb), res, _c(1)))
        st.regs[0] = res
    else:
        raise ValueError(f"unmodeled external symbol {name!r}")

    ret_target = ex.pop(st)
    if ret_target.op == "const":
        st.rip = ret_target.args[0]
        return None
    return ex._hijack(st, ret_target, goal, extra_addr, st.input_pos)
