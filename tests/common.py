"""Shared fixtures: build the x86-64 targets, detect native execution."""

import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "targets", "bin")


def ensure_targets() -> bool:
    names = ("stack_smash", "stack_smash_O1", "license", "dispatch")
    if all(os.path.exists(os.path.join(BIN, n)) for n in names):
        return True
    script = os.path.join(ROOT, "targets", "build.sh")
    if not os.path.exists(script):
        return False
    try:
        return subprocess.run(["sh", script], capture_output=True).returncode == 0
    except OSError:
        return False


def target(name: str) -> str:
    return os.path.join(BIN, name)


def native_ok() -> bool:
    try:
        return subprocess.run(["arch", "-x86_64", "/usr/bin/true"],
                              capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


HAVE_TARGETS = ensure_targets()
HAVE_NATIVE = native_ok()
