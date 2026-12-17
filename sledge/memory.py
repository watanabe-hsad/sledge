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
