"""Shared fixtures: build the x86-64 targets, detect native execution."""

import os
import shutil
import subprocess
import sys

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


LINUX_BIN = os.path.join(ROOT, "targets", "linux", "bin")


def linux_target(name: str) -> str:
    return os.path.join(LINUX_BIN, name)


def ensure_linux_targets() -> bool:
    names = ("pointer_call", "getit_port")
    if all(os.path.exists(linux_target(n)) for n in names):
        return True
    script = os.path.join(ROOT, "targets", "linux", "build.sh")
    if not os.path.exists(script):
        return False
    try:
        return subprocess.run(["sh", script], capture_output=True, timeout=600).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def native_ok() -> bool:
    try:
        return subprocess.run(["arch", "-x86_64", "/usr/bin/true"],
                              capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


HAVE_TARGETS = ensure_targets()
HAVE_NATIVE = native_ok()
HAVE_LINUX_TARGETS = ensure_linux_targets()


def native_command(image, path, timeout=10):
    if getattr(image, "abi", "macho") == "macho":
        return ["arch", "-x86_64", path]
    if sys.platform.startswith("linux"):
        return [path]
    if shutil.which("docker"):
        directory = os.path.dirname(os.path.abspath(path))
        base = os.path.basename(path)
        return ["docker", "run", "--rm", "--platform", "linux/amd64", "-i",
                "--label", "sledge=1",
                "-v", f"{directory}:/w:ro", "-w", "/w", "alpine:3.20",
                "sh", "-c", f"timeout {timeout} ./{base}"]
    return None


def run_native(image, path, data, timeout=60):
    cmd = native_command(image, path, timeout=max(2, int(timeout) - 1))
    if cmd is None:
        raise RuntimeError("no native execution path")
    return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)


HAVE_LINUX_NATIVE = sys.platform.startswith("linux") or shutil.which("docker") is not None
