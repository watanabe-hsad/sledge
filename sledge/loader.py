"""Format detection: Mach-O 64 or static ELF64."""

from __future__ import annotations

from .elf import ELF
from .macho import MachO


def load(path: str):
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic == b"\x7fELF":
        return ELF(path)
    return MachO(path)
