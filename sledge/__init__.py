"""Sledge: tri-architecture (x86-64, ARM64 & RISC-V 64) symbolic, under-constrained & hybrid binary analysis."""

__version__ = "6.0.0"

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
from .sarif import audit_to_sarif
from .taint import trace_taint
from .uc_sym import explore_function
from .models import ShadowHeap, MemorySafetyBug
from .solver import SolverBackend, BuiltinCDCLBackend, make_backend

__all__ = [
    "MachO", "ELF", "load", "CPU", "SymbolicExecutor",
    "CoverageFuzzer", "HybridEngine", "minimize_input", "generate_html_report",
    "audit_to_sarif", "explore_function",
    "trace_taint", "decompile_function", "check_program_equiv", "check_function_equiv",
    "audit_binary", "checksec", "patch_binary",
    "ShadowHeap", "MemorySafetyBug", "SolverBackend", "BuiltinCDCLBackend",
    "make_backend",
]
