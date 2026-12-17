"""Input minimization (Delta Debugging) and per-byte role attribution.

Given a verified triggering input for any x86-64 or ARM64 binary:
1. Binary-chunk Delta Debugging zeroes out all irrelevant noise bytes in
   O(k log n) concrete replays.
2. Trailing unused bytes are trimmed to produce the shortest verified input.
3. Each remaining active byte is probed to attribute its role:
   - ``control``      : directly controls an indirect branch / return target
   - ``branch_guard`` : steers conditional branches (hashes, magic values, bounds)
   - ``data``         : required data byte without altering the control-flow edges
"""

from __future__ import annotations

from .cpu import CPU
from .hybrid import _check_goal


def _replay(image, data: bytes, goal: str, extra_addr: int | None,
            want_bug_kind: str | None = None, max_steps: int = 100_000):
    cpu = CPU(image, data, max_steps=max_steps, record=True, track_cov=True)
    res = cpu.run()
    ok = _check_goal(cpu, res, goal, extra_addr)
    if ok and goal == "bug" and want_bug_kind is not None:
        ok = (cpu.bug is not None and cpu.bug.kind == want_bug_kind)
    return ok, cpu, res


def _zero_range_dd(buf: bytearray, lo: int, hi: int, check_fn) -> None:
    """Recursively zero out irrelevant byte ranges using binary splitting."""
    if lo >= hi:
        return
    if not any(buf[lo:hi]):
        return
    saved = bytes(buf[lo:hi])
    buf[lo:hi] = bytes(hi - lo)
    if check_fn(bytes(buf)):
        return
    buf[lo:hi] = saved
    if hi - lo == 1:
        return
    mid = (lo + hi) // 2
    _zero_range_dd(buf, lo, mid, check_fn)
    _zero_range_dd(buf, mid, hi, check_fn)


def minimize_input(image, data: bytes, goal: str, extra_addr: int | None = None,
                   controlled_offsets: list[int] | tuple[int, ...] = (),
                   max_steps: int = 100_000) -> dict:
    """Minimize ``data`` and attribute every essential byte's role."""
    runs = 0
    ok, base_cpu, base_res = _replay(image, data, goal, extra_addr, max_steps=max_steps)
    runs += 1
    if not ok:
        return {
            "verified": False,
            "reason": "initial input does not satisfy goal",
            "original_len": len(data),
            "minimal_len": len(data),
            "minimal_input": data,
            "minimal_hex": data.hex(),
            "active_bytes": [],
            "replay_runs": runs,
        }

    want_bug = base_cpu.bug.kind if (goal == "bug" and base_cpu.bug is not None) else None

    def check(cand: bytes) -> bool:
        nonlocal runs
        runs += 1
        hit, _, _ = _replay(image, cand, goal, extra_addr,
                            want_bug_kind=want_bug, max_steps=max_steps)
        return hit

    # 1) Zero out all irrelevant non-zero bytes via recursive ddmin splitting
    buf = bytearray(data)
    _zero_range_dd(buf, 0, len(buf), check)

    # 2) Trim trailing bytes via binary search while preserving goal verification
    lo_len, hi_len = 0, len(buf)
    best_len = len(buf)
    while lo_len <= hi_len:
        mid = (lo_len + hi_len) // 2
        if check(bytes(buf[:mid])):
            best_len = mid
            hi_len = mid - 1
        else:
            lo_len = mid + 1
    minimal = bytes(buf[:best_len])

    # 3) Re-run baseline on minimal input and attribute each essential byte
    ok_min, min_cpu, min_res = _replay(image, minimal, goal, extra_addr,
                                       want_bug_kind=want_bug, max_steps=max_steps)
    runs += 1
    base_edges = min_cpu.edges
    ctrl_set = set(controlled_offsets)
    active: list[dict] = []

    for i, b in enumerate(minimal):
        probe = bytearray(minimal)
        probe[i] = b ^ 0xFF
        hit, p_cpu, _ = _replay(image, bytes(probe), goal, extra_addr,
                                want_bug_kind=want_bug, max_steps=max_steps)
        runs += 1
        if not hit or i in ctrl_set:
            if i in ctrl_set:
                role = "control"
            elif p_cpu.edges != base_edges:
                role = "branch_guard"
            else:
                role = "data"
            ch = chr(b) if 32 <= b < 127 else "."
            active.append({
                "offset": i,
                "value": b,
                "hex": f"{b:02x}",
                "ascii": ch,
                "role": role,
            })

    zeroed = sum(1 for a, b in zip(data, minimal) if a != 0 and b == 0)
    return {
        "verified": bool(ok_min),
        "original_len": len(data),
        "minimal_len": len(minimal),
        "minimal_input": minimal,
        "minimal_hex": minimal.hex(),
        "trimmed_bytes": len(data) - len(minimal),
        "zeroed_bytes": zeroed,
        "active_bytes": active,
        "replay_runs": runs,
        "concrete": {
            "status": min_res.status,
            "pc": min_res.pc,
            "steps": min_res.steps,
            "stdout": min_res.stdout.decode("latin-1"),
            "cause": min_res.cause,
        },
    }
