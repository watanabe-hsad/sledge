"""A compact CDCL SAT solver.

Literals are non-zero integers: variable ``v >= 1`` owns the positive literal
``v`` and the negative literal ``-v``.  Watch lists are indexed with
``2*v + (1 if lit < 0 else 0)``.

Implemented: two-watched-literal unit propagation, first-UIP clause learning
with non-chronological backjumping, VSIDS branching with phase saving, Luby
restarts, and assumption support (used by the symbolic executor for
incremental feasibility queries on one shared clause database).
"""

from __future__ import annotations

import heapq


class Solver:
    """Deterministic CDCL SAT solver with 2WL, 1-UIP, LBD reduction, and assumptions."""

    RESTART_BASE = 64
    REDUCE_INTERVAL = 2000

    def __init__(self, var_decay: float = 0.95):
        self.var_decay = var_decay
        self.nvars = 0
        self.clauses: list[list[int] | None] = []
        self.is_learnt: list[bool] = []
        self.lbd: list[int] = []
        self.watches: list[list[int]] = [[], []]  # two slots per variable
        self.value: list[int] = [0]      # 1 true, -1 false, 0 unassigned
        self.level: list[int] = [0]
        self.reason: list[int | None] = [None]
        self.activity: list[float] = [0.0]
        self.phase: list[bool] = [False]
        self.seen: list[int] = [0]
        self.lbd_seen: list[int] = [0]
        self.stamp = 0
        self.lbd_stamp = 0
        self.trail: list[int] = []
        self.trail_lim: list[int] = []
        self.qhead = 0
        self.heap: list[tuple[float, int]] = []
        self.in_heap: list[bool] = [False]
        self.ok = True
        self.model: list[int] | None = None
        self.var_inc = 1.0
        self.learnt_count = 0
        self._next_reduce = self.REDUCE_INTERVAL
        self.stats = {
            "conflicts": 0,
            "decisions": 0,
            "propagations": 0,
            "restarts": 0,
            "solve_calls": 0,
            "reductions": 0,
        }

    # ------------------------------------------------------------- variables
    @staticmethod
    def lit_index(lit: int) -> int:
        return 2 * (lit if lit > 0 else -lit) + (1 if lit < 0 else 0)

    def new_var(self) -> int:
        self.nvars += 1
        v = self.nvars
        self.value.append(0)
        self.level.append(0)
        self.reason.append(None)
        self.activity.append(0.0)
        self.phase.append(False)
        self.seen.append(0)
        self.watches.append([])
        self.watches.append([])
        self.in_heap.append(True)
        heapq.heappush(self.heap, (0.0, v))
        return v

    def value_of(self, lit: int) -> int:
        val = self.value[lit if lit > 0 else -lit]
        return val if lit > 0 else -val

    # --------------------------------------------------------------- clauses
    def _ensure_var(self, v: int) -> None:
        while self.nvars < v:
            self.new_var()

    def add_clause(self, lits) -> bool:
        """Add a clause implied by the problem.  Returns False on conflict."""
        if not self.ok:
            return False
        out: list[int] = []
        present = set()
        for lit in lits:
            if lit == 0:
                raise ValueError("literal 0 is not allowed")
            if -lit in present:
                return True  # tautology
            if lit in present:
                continue
            present.add(lit)
            v = lit if lit > 0 else -lit
            if v > self.nvars:
                self._ensure_var(v)
            if self.level[v] == 0:
                val = self.value_of(lit)
                if val > 0:
                    return True          # already satisfied
                if val < 0:
                    continue             # falsified at level 0: drop
            out.append(lit)
        if not out:
            self.ok = False
            return False
        if len(out) == 1:
            if not self.enqueue(out[0], None):
                self.ok = False
                return False
            if self.propagate() is not None:
                self.ok = False
                return False
            return True
        ci = len(self.clauses)
        self.clauses.append(out)
        self.is_learnt.append(False)
        self.lbd.append(0)
        self.watches[self.lit_index(out[0])].append(ci)
        self.watches[self.lit_index(out[1])].append(ci)
        return True

    def add_clauses(self, clauses) -> bool:
        for c in clauses:
            if not self.add_clause(c):
                return False
        return True

    def _compute_lbd(self, clause: list[int]) -> int:
        """Literal Block Distance: number of distinct decision levels in clause."""
        self.lbd_stamp += 1
        st = self.lbd_stamp
        lbd_seen = self.lbd_seen
        levels = self.level
        needed = len(self.trail_lim) + 2
        if len(lbd_seen) < needed:
            lbd_seen.extend([0] * (needed - len(lbd_seen)))
        score = 0
        for lit in clause:
            lvl = levels[lit if lit > 0 else -lit]
            if lbd_seen[lvl] != st:
                lbd_seen[lvl] = st
                score += 1
        return score

    def _add_learnt(self, learnt: list[int], glue: int) -> int:
        ci = len(self.clauses)
        self.clauses.append(learnt)
        self.is_learnt.append(True)
        self.lbd.append(glue)
        self.learnt_count += 1
        if len(learnt) > 1:
            self.watches[self.lit_index(learnt[0])].append(ci)
            self.watches[self.lit_index(learnt[1])].append(ci)
        return ci

    def _reduce_db(self) -> None:
        """Evict low-utility (high-LBD) learned clauses not locked as reasons."""
        locked = set(r for r in self.reason if r is not None)
        candidates = [
            (self.lbd[ci], len(c), ci)
            for ci, c in enumerate(self.clauses)
            if c is not None and self.is_learnt[ci] and len(c) > 2
            and self.lbd[ci] > 2 and ci not in locked
        ]
        if len(candidates) < 64:
            return
        candidates.sort(reverse=True)
        drop_n = len(candidates) // 2
        for _, _, ci in candidates[:drop_n]:
            self.clauses[ci] = None
            self.learnt_count -= 1
        # compact watch lists from deleted entries
        clauses = self.clauses
        for ws in self.watches:
            if ws:
                ws[:] = [ci for ci in ws if clauses[ci] is not None]
        self.stats["reductions"] += 1

    # ------------------------------------------------------------ assignment
    def enqueue(self, lit: int, reason: int | None) -> bool:
        v = lit if lit > 0 else -lit
        val = 1 if lit > 0 else -1
        if self.value[v] != 0:
            return self.value[v] == val
        self.value[v] = val
        self.level[v] = len(self.trail_lim)
        self.reason[v] = reason
        self.trail.append(lit)
        return True

    def propagate(self) -> int | None:
        """Unit propagation.  Returns a conflicting clause index or None."""
        trail = self.trail
        watches = self.watches
        value = self.value
        clauses = self.clauses
        stats = self.stats
        while self.qhead < len(trail):
            p = trail[self.qhead]
            self.qhead += 1
            fl = -p
            ws = watches[self.lit_index(fl)]
            i = 0
            j = 0
            n = len(ws)
            while i < n:
                ci = ws[i]
                i += 1
                c = clauses[ci]
                if c is None:
                    continue
                if c[0] == fl:
                    c[0], c[1] = c[1], c[0]
                if c[1] != fl:      # stale watch entry: prune it
                    continue
                first = c[0]
                vf = value[first if first > 0 else -first]
                if first < 0:
                    vf = -vf
                if vf > 0:          # clause already satisfied
                    ws[j] = ci
                    j += 1
                    continue
                found = False
                for k in range(2, len(c)):
                    q = c[k]
                    vq = value[q if q > 0 else -q]
                    if q < 0:
                        vq = -vq
                    if vq >= 0:     # literal is not false
                        c[1], c[k] = c[k], c[1]
                        watches[self.lit_index(c[1])].append(ci)
                        found = True
                        break
                if found:
                    continue
                ws[j] = ci
                j += 1
                if vf < 0:          # conflict
                    ws[j:] = ws[i:]
                    self.qhead = len(trail)
                    return ci
                self.enqueue(first, ci)
                stats["propagations"] += 1
            del ws[j:]
        return None

    def cancel_until(self, level: int) -> None:
        if len(self.trail_lim) <= level:
            return
        lim = self.trail_lim[level]
        heap = self.heap
        activity = self.activity
        for i in range(len(self.trail) - 1, lim - 1, -1):
            lit = self.trail[i]
            v = lit if lit > 0 else -lit
            self.phase[v] = lit > 0
            self.value[v] = 0
            self.reason[v] = None
            if not self.in_heap[v]:
                self.in_heap[v] = True
                heapq.heappush(heap, (-activity[v], v))
        del self.trail[lim:]
        del self.trail_lim[level:]
        self.qhead = lim

    # --------------------------------------------------------------- search
    def _bump(self, v: int) -> None:
        act = self.activity[v] + self.var_inc
        self.activity[v] = act
        if act > 1e100:
            for i in range(1, self.nvars + 1):
                self.activity[i] *= 1e-100
                self.in_heap[i] = True
            self.var_inc *= 1e-100
            self.heap = [(-self.activity[i], i) for i in range(1, self.nvars + 1)]
            heapq.heapify(self.heap)
            return
        if self.value[v] == 0:
            self.in_heap[v] = True
            heapq.heappush(self.heap, (-act, v))
            if len(self.heap) > max(64, 4 * self.nvars):
                for i in range(1, self.nvars + 1):
                    self.in_heap[i] = (self.value[i] == 0)
                self.heap = [(-self.activity[i], i) for i in range(1, self.nvars + 1) if self.value[i] == 0]
                heapq.heapify(self.heap)

    def analyze(self, confl: int) -> tuple[list[int], int]:
        """First-UIP conflict analysis: (learned clause, backjump level)."""
        self.stamp += 1
        stamp = self.stamp
        seen = self.seen
        learnt: list[int] = [0]
        counter = 0
        p = 0
        idx = len(self.trail) - 1
        cur = len(self.trail_lim)
        c = self.clauses[confl]
        while True:
            for q in c:
                if q == p:
                    continue
                v = q if q > 0 else -q
                if seen[v] == stamp or self.level[v] == 0:
                    continue
                seen[v] = stamp
                if self.level[v] == cur:
                    counter += 1
                else:
                    learnt.append(q)
            while True:
                p = self.trail[idx]
                idx -= 1
                v = p if p > 0 else -p
                if seen[v] == stamp:
                    break
            seen[v] = 0
            counter -= 1
            if counter <= 0:
                break
            r = self.reason[v]
            if r is None:
                break
            c = self.clauses[r]
        learnt[0] = -p
        # Preserve the 2-watched-literal invariant: swap a literal from the
        # highest backjump decision level into learnt[1].
        bt = 0
        if len(learnt) > 1:
            best_idx = 1
            bt = self.level[learnt[1] if learnt[1] > 0 else -learnt[1]]
            for idx_q in range(2, len(learnt)):
                q = learnt[idx_q]
                lvl = self.level[q if q > 0 else -q]
                if lvl > bt:
                    bt = lvl
                    best_idx = idx_q
            if best_idx != 1:
                learnt[1], learnt[best_idx] = learnt[best_idx], learnt[1]
        for q in learnt:
            self._bump(q if q > 0 else -q)
        return learnt, bt

    @staticmethod
    def luby(y: int, x: int) -> int:
        size = 1
        seq = 0
        while size < x + 1:
            seq += 1
            size = 2 * size + 1
        while size - 1 != x:
            size = (size - 1) >> 1
            seq -= 1
            x = x % size
        return y ** seq

    def pick_branch(self) -> int | None:
        heap = self.heap
        value = self.value
        phase = self.phase
        in_heap = self.in_heap
        while heap:
            _, v = heapq.heappop(heap)
            in_heap[v] = False
            if value[v] == 0:
                return v if phase[v] else -v
        for v in range(1, self.nvars + 1):
            if value[v] == 0:
                return v if phase[v] else -v
        return None

    def solve(self, assumptions=()) -> bool:
        """Solve under ``assumptions``.  Learned clauses stay valid globally."""
        self.stats["solve_calls"] += 1
        self.model = None
        if not self.ok:
            return False
        self.cancel_until(0)
        if self.propagate() is not None:
            self.ok = False
            return False
        nassum = len(assumptions)
        restarts = 0
        conflicts = 0
        limit = self.RESTART_BASE * self.luby(2, restarts)
        while True:
            confl = self.propagate()
            if confl is not None:
                conflicts += 1
                self.stats["conflicts"] += 1
                self.var_inc *= 1.0 / self.var_decay
                if not self.trail_lim:
                    self.ok = False
                    return False
                learnt, bt = self.analyze(confl)
                glue = self._compute_lbd(learnt)
                self.cancel_until(bt)
                ci = self._add_learnt(learnt, glue)
                self.enqueue(learnt[0], ci if len(learnt) > 1 else None)
                if self.stats["conflicts"] >= self._next_reduce:
                    self._next_reduce = self.stats["conflicts"] + self.REDUCE_INTERVAL
                    self._reduce_db()
                continue
            if len(self.trail_lim) < nassum:
                a = assumptions[len(self.trail_lim)]
                val = self.value_of(a)
                if val < 0:
                    self.cancel_until(0)
                    return False
                self.trail_lim.append(len(self.trail))
                if val == 0:
                    self.enqueue(a, None)
                continue
            if conflicts >= limit:
                conflicts = 0
                restarts += 1
                self.stats["restarts"] += 1
                limit = self.RESTART_BASE * self.luby(2, restarts)
                self.cancel_until(0)
                continue
            lit = self.pick_branch()
            if lit is None:
                self.stats["decisions"] += 1
                self.model = [0] + [1 if x > 0 else -1 for x in self.value[1:]]
                self.cancel_until(0)
                return True
            self.stats["decisions"] += 1
            self.trail_lim.append(len(self.trail))
            self.enqueue(lit, None)

    # ---------------------------------------------------------------- helpers
    def model_value(self, lit: int) -> bool:
        """Truth value of ``lit`` in the current model."""
        if self.model is None:
            raise ValueError("no model available")
        val = self.model[lit if lit > 0 else -lit]
        return val > 0 if lit > 0 else val < 0
