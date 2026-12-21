"""Copy-on-Write (CoW) paged memory for fast state forking.

Instead of copying the entire sparse memory dictionary on every symbolic branch,
``CoWMemory`` organizes symbolic/concrete bytes into fixed-size pages (256 B).
``clone()`` duplicates only the page-table map (O(pages)); individual pages are
shared by reference across sibling states and copied lazily on write.
"""

from __future__ import annotations


class CoWMemory:
    """Sparse Copy-on-Write paged byte memory."""

    PAGE_BITS = 8
    PAGE_SIZE = 1 << PAGE_BITS
    PAGE_MASK = PAGE_SIZE - 1

    __slots__ = ("_pages", "_shared")

    def __init__(self, _pages: dict[int, dict[int, object]] | None = None,
                 _shared: set[int] | None = None):
        self._pages: dict[int, dict[int, object]] = _pages if _pages is not None else {}
        self._shared: set[int] = _shared if _shared is not None else set()

    def clone(self) -> "CoWMemory":
        """O(pages) structural copy: marks all existing pages copy-on-write."""
        keys = set(self._pages.keys())
        self._shared |= keys
        return CoWMemory(dict(self._pages), set(keys))

    def get(self, addr: int, default=None):
        page = self._pages.get(addr >> self.PAGE_BITS)
        if page is None:
            return default
        return page.get(addr & self.PAGE_MASK, default)

    def __getitem__(self, addr: int):
        page = self._pages[addr >> self.PAGE_BITS]
        return page[addr & self.PAGE_MASK]

    def __setitem__(self, addr: int, value) -> None:
        pno = addr >> self.PAGE_BITS
        page = self._pages.get(pno)
        if page is None:
            page = {}
            self._pages[pno] = page
        elif pno in self._shared:
            page = dict(page)
            self._pages[pno] = page
            self._shared.discard(pno)
        page[addr & self.PAGE_MASK] = value

    def __contains__(self, addr: int) -> bool:
        page = self._pages.get(addr >> self.PAGE_BITS)
        return page is not None and (addr & self.PAGE_MASK) in page

    def __len__(self) -> int:
        return sum(len(p) for p in self._pages.values())

    @property
    def page_count(self) -> int:
        return len(self._pages)


class ImageBytes:
    """Zero-copy read-only byte view over a loaded binary image plus small overlays.

    Replaces O(binary_size) per-byte Python dicts with O(segments) slice lookups
    so constructing a ``SymbolicExecutor`` on large binaries is O(1) in time & RAM.
    """

    __slots__ = ("_segs", "_overlays")

    def __init__(self, image, overlays: dict[int, int] | None = None):
        segs = []
        data = image.data
        for seg in image.segments:
            if seg.filesize:
                end = seg.vmaddr + seg.filesize
                segs.append((seg.vmaddr, end, memoryview(data)[seg.fileoff:seg.fileoff + seg.filesize]))
        self._segs = tuple(segs)
        self._overlays: dict[int, int] = dict(overlays) if overlays else {}

    def put_bytes(self, addr: int, raw: bytes) -> None:
        ov = self._overlays
        for i, b in enumerate(raw):
            ov[addr + i] = b

    def get(self, addr: int, default: int = 0) -> int:
        v = self._overlays.get(addr)
        if v is not None:
            return v
        for start, end, mv in self._segs:
            if start <= addr < end:
                return mv[addr - start]
        return default

    def rb(self, addr: int) -> int:
        return self.get(addr, 0)

    def read(self, addr: int, n: int) -> bytes:
        ov = self._overlays
        if not ov:
            for start, end, mv in self._segs:
                if start <= addr and addr + n <= end:
                    off = addr - start
                    return bytes(mv[off:off + n])
        return bytes(self.get(addr + i, 0) for i in range(n))

    def read_int(self, addr: int, size: int) -> int:
        return int.from_bytes(self.read(addr, size), "little")

