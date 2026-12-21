"""Sledge: symbolic, concolic, and hybrid binary analysis for x86-64 Mach-O & ELF."""

from .macho import MachO
from .elf import ELF
from .loader import load
from .cpu import CPU
from .sym import SymbolicExecutor
from .hybrid import CoverageFuzzer, HybridEngine
from .audit import audit_binary, checksec
from .decompile import decompile_function
from .equiv import check_function_equiv, check_program_equiv
from .minimize import minimize_input
from .patch import patch_binary
from .report import generate_html_report
from .taint import trace_taint
from .models import ShadowHeap, MemorySafetyBug
from .solver import SolverBackend, BuiltinCDCLBackend, make_backend

__all__ = [
    "MachO", "ELF", "load", "CPU", "SymbolicExecutor",
    "CoverageFuzzer", "HybridEngine", "minimize_input", "generate_html_report",
    "trace_taint", "decompile_function", "check_program_equiv", "check_function_equiv",
    "audit_binary", "checksec", "patch_binary",
    "ShadowHeap", "MemorySafetyBug", "SolverBackend", "BuiltinCDCLBackend",
    "make_backend",
]
__version__ = "5.0.0"
