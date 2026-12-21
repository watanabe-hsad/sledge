"""Self-contained interactive HTML visual report generator (``sledge report``).

Produces a zero-dependency, offline-ready single-file HTML report featuring:
- Verification summary cards (arch, format, engine, goal, solver cost)
- Interactive Input Byte-Attribution Heatmap (control / branch_guard / data / pad)
- SVG Control-Flow Graph (CFG) of executed basic blocks along the verified trace
- Disassembly & Micro-IR side-by-side view (with algebraic block summary)
- Shadow Heap allocation & memory-safety audit table
"""

from __future__ import annotations

import html
import os

from . import arm64, ir, lift_arm64, lift_riscv64, lift_x86, riscv64, x86
from .audit import checksec
from .cpu import CPU
from .decompile import decompile_function
from .minimize import minimize_input
from .taint import trace_taint


def _decode_one(arch: str, mem, pc: int):
    if arch == "arm64":
        return arm64.decode(mem, pc)
    if arch == "riscv64":
        return riscv64.decode(mem, pc)
    return x86.decode(mem, pc)


def _extract_cfg(image, visited: list[int], mem) -> tuple[list[dict], list[tuple[int, int]]]:
    """Group a linear execution trace into deduplicated basic blocks and edges."""
    if not visited:
        return [], []
    arch = getattr(image, "arch", "x86_64")
    # Identify block leaders: first PC, targets of jumps/calls/branches, fallthroughs
    leaders: set[int] = {visited[0]}
    prev_end: dict[int, int] = {}
    for i in range(len(visited) - 1):
        pc, nxt = visited[i], visited[i + 1]
        if pc in getattr(image, "extern_stubs", {}):
            leaders.add(pc)
            leaders.add(nxt)
            continue
        try:
            insn = _decode_one(arch, mem, pc)
            fall = pc + insn.length
        except Exception:
            fall = pc + (4 if arch == "arm64" else 1)
        prev_end[pc] = fall
        if nxt != fall:
            leaders.add(nxt)

    # Walk trace and record blocks & transitions
    blocks_map: dict[int, dict] = {}
    edges_set: set[tuple[int, int]] = set()
    order: list[int] = []

    cur_start = visited[0]
    cur_pcs = [visited[0]]
    for i in range(1, len(visited)):
        pc = visited[i]
        if pc in leaders or pc != prev_end.get(visited[i - 1], -1):
            if cur_start not in blocks_map:
                order.append(cur_start)
                blocks_map[cur_start] = {"start": cur_start, "pcs": list(cur_pcs), "hits": 0}
            blocks_map[cur_start]["hits"] += 1
            edges_set.add((cur_start, pc))
            cur_start = pc
            cur_pcs = [pc]
        else:
            cur_pcs.append(pc)
    if cur_start not in blocks_map:
        order.append(cur_start)
        blocks_map[cur_start] = {"start": cur_start, "pcs": list(cur_pcs), "hits": 0}
    blocks_map[cur_start]["hits"] += 1

    # Decorate blocks with labels & decoded disassembly (cap at 24 blocks for readability)
    rev_sym = {}
    for name, val in image.symbols.items():
        rev_sym.setdefault(val, name)
    for stub_addr, name in getattr(image, "extern_stubs", {}).items():
        rev_sym[stub_addr] = f"{name}@PLT"

    blocks: list[dict] = []
    shown = set(order[:24])
    for addr in order[:24]:
        b = blocks_map[addr]
        lines = []
        for pc in b["pcs"][:10]:
            if pc in getattr(image, "extern_stubs", {}):
                lines.append(f"{pc:#x}: <extern {image.extern_stubs[pc]}>")
            else:
                try:
                    lines.append(repr(_decode_one(arch, mem, pc)))
                except Exception:
                    lines.append(f"{pc:#x}: <unreadable>")
        if len(b["pcs"]) > 10:
            lines.append(f"... (+{len(b['pcs']) - 10} more insns)")
        blocks.append({
            "start": addr,
            "label": rev_sym.get(addr, f"bb_{addr:x}"),
            "hits": b["hits"],
            "n_insns": len(b["pcs"]),
            "lines": lines,
        })
    edges = [(s, d) for (s, d) in sorted(edges_set) if s in shown and d in shown]
    return blocks, edges


def _render_cfg_svg(blocks: list[dict], edges: list[tuple[int, int]],
                    entry: int, goal_pc: int) -> str:
    if not blocks:
        return '<div class="empty">No executed basic blocks recorded.</div>'
    cols = 3
    box_w, box_h = 250, 74
    gap_x, gap_y = 48, 42
    pad = 24
    pos: dict[int, tuple[int, int]] = {}
    for idx, b in enumerate(blocks):
        r, c = divmod(idx, cols)
        x = pad + c * (box_w + gap_x)
        y = pad + r * (box_h + gap_y)
        pos[b["start"]] = (x, y)

    rows = (len(blocks) + cols - 1) // cols
    svg_w = pad * 2 + min(len(blocks), cols) * box_w + max(0, min(len(blocks), cols) - 1) * gap_x
    svg_h = pad * 2 + rows * box_h + max(0, rows - 1) * gap_y

    parts = [
        f'<svg class="cfg-svg" viewBox="0 0 {svg_w} {svg_h}" width="100%" height="{min(svg_h, 520)}">',
        '<defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>',
    ]
    for s, d in edges:
        if s not in pos or d not in pos:
            continue
        x1, y1 = pos[s]
        x2, y2 = pos[d]
        sx, sy = x1 + box_w / 2, y1 + box_h
        tx, ty = x2 + box_w / 2, y2
        if s == d:
            parts.append(
                f'<path d="M {x1 + box_w} {y1 + 20} C {x1 + box_w + 28} {y1 + 5}, '
                f'{x1 + box_w + 28} {y1 + 55}, {x1 + box_w} {y1 + 45}" '
                f'fill="none" stroke="#38bdf8" stroke-width="1.6" marker-end="url(#arr)"/>'
            )
        else:
            mid_y = (sy + ty) / 2
            parts.append(
                f'<path d="M {sx} {sy} C {sx} {mid_y}, {tx} {mid_y}, {tx} {ty}" '
                f'fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#arr)"/>'
            )
    for idx, b in enumerate(blocks):
        x, y = pos[b["start"]]
        if b["start"] == goal_pc:
            stroke, badge = "#f43f5e", "GOAL"
        elif b["start"] == entry:
            stroke, badge = "#38bdf8", "ENTRY"
        else:
            stroke, badge = "#22c55e", f"{b['hits']}x"
        lbl = html.escape(b["label"][:26])
        addr_s = f"{b['start']:#x}"
        parts.append(
            f'<g class="cfg-node" data-idx="{idx}" onclick="selectBlock({idx})" style="cursor:pointer">'
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="10" '
            f'fill="#111827" stroke="{stroke}" stroke-width="2"/>'
            f'<text x="{x + 12}" y="{y + 24}" fill="#f8fafc" font-size="13" font-weight="600" '
            f'font-family="ui-monospace,monospace">{lbl}</text>'
            f'<text x="{x + 12}" y="{y + 44}" fill="#94a3b8" font-size="11" '
            f'font-family="ui-monospace,monospace">{addr_s} · {b["n_insns"]} insns</text>'
            f'<text x="{x + box_w - 12}" y="{y + 24}" text-anchor="end" fill="{stroke}" '
            f'font-size="11" font-weight="700" font-family="ui-monospace,monospace">{badge}</text>'
            f'</g>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def generate_html_report(image, result: dict, goal: str, extra_addr: int | None = None,
                         engine: str = "sym", minimize: bool = True) -> str:
    """Build a standalone interactive HTML report string from a Sledge run result."""
    arch = getattr(image, "arch", "x86_64")
    abi = getattr(image, "abi", "macho")
    raw_in: bytes = result.get("input", b"")
    ctrl = result.get("controlled_offsets", [])

    min_info = None
    if minimize and result.get("found") and raw_in:
        min_info = minimize_input(image, raw_in, goal, extra_addr, controlled_offsets=ctrl)

    replay_in = min_info["minimal_input"] if (min_info and min_info["verified"]) else raw_in
    cpu = CPU(image, replay_in, record=True, track_cov=True)
    c_res = cpu.run()
    goal_pc = result.get("target") if goal in ("reach", "hijack") else c_res.pc

    blocks, edges = _extract_cfg(image, cpu.visited, cpu.mem)
    cfg_svg = _render_cfg_svg(blocks, edges, image.entry, goal_pc or 0)

    # Byte attribution heatmap
    role_map = {}
    if min_info:
        for item in min_info["active_bytes"]:
            role_map[item["offset"]] = item["role"]
    for off in ctrl:
        role_map.setdefault(off, "control")

    byte_cells = []
    for i, b in enumerate(replay_in):
        role = role_map.get(i, "pad")
        ch = chr(b) if 32 <= b < 127 else "."
        byte_cells.append(
            f'<div class="bcell role-{role}" title="offset {i}: 0x{b:02x} ({b}) \'{html.escape(ch)}\' [{role}]" '
            f'onclick="showByte({i}, \'{b:02x}\', {b}, \'{html.escape(ch)}\', \'{role}\')">'
            f'<span class="boff">{i}</span><span class="bhex">{b:02x}</span></div>'
        )
    heatmap_html = "".join(byte_cells) if byte_cells else '<div class="empty">Empty input</div>'

    # Micro-IR preview (x86_64, arm64, and riscv64!)
    ir_text = ""
    try:
        target_start = goal_pc if (goal_pc and image.is_executable(goal_pc)) else image.entry
        if arch == "arm64":
            insns, stmts = lift_arm64.lift_block(cpu.mem, target_start, max_insns=24)
        elif arch == "riscv64":
            insns, stmts = lift_riscv64.lift_block(cpu.mem, target_start, max_insns=24)
        else:
            insns, stmts = lift_x86.lift_block(cpu.mem, target_start, max_insns=24)
        s = ir.summarize_block(stmts, arch=arch)
        lines = [f"; block {target_start:#x} ({arch}: {len(insns)} insns -> {len(stmts)} IR stmts)"]
        lines.extend(f";   {ins!r}" for ins in insns)
        lines.append(ir.pretty(stmts))
        sp_lbl = "delta_sp" if arch in ("arm64", "riscv64") else "delta_rsp"
        lines.append(f"; summary: terminator={s['terminator']} {sp_lbl}={s['delta_rsp']}")
        for rname, expr in s["writes"].items():
            lines.append(f";   {rname} <- {expr}")
        ir_text = "\n".join(lines)
    except Exception as exc:
        ir_text = f"; IR lifting unavailable for target block: {exc}"

    # Decompiled C-like pseudocode + Checksec badges + Dynamic taint
    try:
        dec_code = decompile_function(image, start=image.entry)["code"]
    except Exception as exc:
        dec_code = f"// Decompilation unavailable: {exc}"

    cs = checksec(image)
    cs_badges = " ".join([
        f'<span class="pill {"ok" if cs["pie"] else "err"}">PIE:{"ON" if cs["pie"] else "OFF"}</span>',
        f'<span class="pill {"ok" if cs["nx"] else "err"}">NX:{"ON" if cs["nx"] else "OFF"}</span>',
        f'<span class="pill {"ok" if cs["canary"] else "err"}">CANARY:{"ON" if cs["canary"] else "OFF"}</span>',
    ])
    taint_summary = ""
    if replay_in:
        try:
            t_res = trace_taint(image, replay_in)
            taint_summary = (
                f"{len(t_res['tainted_branches'])} tainted branches · "
                f"{len(t_res['tainted_addresses'])} tainted addrs · "
                f"{len(t_res['tainted_control_flow'])} tainted CF sinks"
            )
        except Exception:
            taint_summary = "unavailable"

    # Shadow Heap table
    heap_rows = []
    for base, ch in sorted(cpu.heap.chunks.items()):
        state_cls = "freed" if ch.freed else "live"
        state_lbl = "FREED" if ch.freed else "LIVE"
        heap_rows.append(
            f"<tr><td>{base:#x}</td><td>{ch.size} B</td>"
            f"<td>{base + ch.size:#x}</td><td><span class='pill {state_cls}'>{state_lbl}</span></td></tr>"
        )
    heap_html = (
        "<table><thead><tr><th>Chunk Base</th><th>Size</th><th>End</th><th>State</th></tr></thead>"
        f"<tbody>{''.join(heap_rows)}</tbody></table>"
        if heap_rows else '<div class="empty">No dynamic heap allocations during execution.</div>'
    )

    # Serialize block disassembly for click-to-inspect
    import json
    blocks_json = json.dumps([
        {"label": b["label"], "addr": f"{b['start']:#x}", "hits": b["hits"], "code": "\n".join(b["lines"])}
        for b in blocks
    ])

    verified_badge = '<span class="pill ok">VERIFIED</span>' if result.get("verified") else '<span class="pill err">UNVERIFIED</span>'
    st = result.get("stats", {})
    bug_info = result.get("bug")
    bug_banner = ""
    if bug_info:
        bug_banner = (
            f'<div class="banner"><strong>Memory Safety Violation:</strong> '
            f'<code>{html.escape(bug_info["kind"])}</code> at <code>{bug_info["addr"]:#x}</code> — '
            f'{html.escape(bug_info["detail"])}</div>'
        )
    min_summary = (
        f"{min_info['original_len']} B -> <strong>{min_info['minimal_len']} B</strong> "
        f"({len(min_info['active_bytes'])} active bytes, {min_info['replay_runs']} replays)"
        if min_info else f"{len(raw_in)} B"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Sledge Analysis Report — {html.escape(os.path.basename(image.path))}</title>
<style>
:root {{
  --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #e2e8f0; --muted: #94a3b8;
  --blue: #38bdf8; --green: #22c55e; --red: #f43f5e; --amber: #f59e0b; --purple: #a855f7;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 28px; background: var(--bg); color: var(--text);
       font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.5; }}
.wrap {{ max-width: 1180px; margin: 0 auto; }}
header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
          border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 22px; }}
h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.02em; }}
h2 {{ margin: 0 0 12px 0; font-size: 15px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--blue); }}
.sub {{ color: var(--muted); font-size: 13px; font-family: ui-monospace, monospace; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 22px; }}
.card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
.metric-label {{ font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; }}
.metric-val {{ font-size: 20px; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }}
.section {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 20px; }}
.pill {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; font-family: ui-monospace, monospace; }}
.pill.ok {{ background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.4); }}
.pill.err {{ background: rgba(244,63,94,.16); color: #fb7185; border: 1px solid rgba(244,63,94,.4); }}
.pill.live {{ background: rgba(56,189,248,.16); color: #38bdf8; }}
.pill.freed {{ background: rgba(244,63,94,.16); color: #fb7185; }}
.banner {{ background: rgba(244,63,94,.12); border: 1px solid rgba(244,63,94,.4); border-radius: 10px;
           padding: 12px 16px; margin-bottom: 20px; font-size: 14px; }}
.heatmap {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }}
.bcell {{ width: 42px; padding: 5px 4px; border-radius: 7px; text-align: center; cursor: pointer;
          font-family: ui-monospace, monospace; border: 1px solid var(--border); transition: transform .1s; }}
.bcell:hover {{ transform: translateY(-2px); }}
.boff {{ display: block; font-size: 9px; color: var(--muted); }}
.bhex {{ display: block; font-size: 13px; font-weight: 700; }}
.role-control {{ background: rgba(244,63,94,.22); border-color: #f43f5e; color: #fda4af; }}
.role-branch_guard {{ background: rgba(245,158,11,.22); border-color: #f59e0b; color: #fcd34d; }}
.role-data {{ background: rgba(56,189,248,.22); border-color: #38bdf8; color: #7dd3fc; }}
.role-pad {{ background: #0f172a; color: #64748b; }}
.legend {{ display: flex; gap: 16px; flex-wrap: wrap; font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
.dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 3px; margin-right: 5px; }}
.inspector {{ margin-top: 12px; padding: 10px 14px; background: #0f172a; border-radius: 8px;
              font-family: ui-monospace, monospace; font-size: 12px; color: #cbd5e1; }}
pre {{ margin: 0; padding: 14px; background: #0f172a; border-radius: 8px; overflow-x: auto;
       font-family: ui-monospace, monospace; font-size: 12px; color: #cbd5e1; }}
table {{ width: 100%; border-collapse: collapse; font-family: ui-monospace, monospace; font-size: 13px; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
.empty {{ color: var(--muted); font-size: 13px; font-style: italic; }}
.split {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 18px; }}
@media (max-width: 900px) {{ .split {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Sledge Binary Analysis Report</h1>
      <div class="sub">{html.escape(image.path)} · {arch} · {abi} · entry={image.entry:#x}</div>
    </div>
    <div>{cs_badges} {verified_badge}</div>
  </header>

  {bug_banner}

  <div class="grid">
    <div class="card"><div class="metric-label">Engine / Goal</div><div class="metric-val">{html.escape(engine)} / {html.escape(goal)}</div></div>
    <div class="card"><div class="metric-label">Concrete Status</div><div class="metric-val">{html.escape(c_res.status)} ({c_res.steps} steps)</div></div>
    <div class="card"><div class="metric-label">Covered Edges</div><div class="metric-val">{len(cpu.edges)} edges</div></div>
    <div class="card"><div class="metric-label">Input Minimization</div><div class="metric-val" style="font-size:14px">{min_summary}</div></div>
    <div class="card"><div class="metric-label">Elapsed</div><div class="metric-val">{st.get('elapsed', 0)}s</div></div>
  </div>

  <div class="section">
    <h2>Input Byte Attribution Heatmap</h2>
    <div class="legend">
      <span><i class="dot" style="background:#f43f5e"></i>control (PC / target)</span>
      <span><i class="dot" style="background:#f59e0b"></i>branch_guard (checks / hashes)</span>
      <span><i class="dot" style="background:#38bdf8"></i>data (required byte)</span>
      <span><i class="dot" style="background:#334155"></i>pad (unused)</span>
    </div>
    <div class="heatmap">{heatmap_html}</div>
    <div id="byte-info" class="inspector">Click any byte cell above to inspect offset, value, and attributed role. Minimal hex: {html.escape(replay_in.hex())}</div>
  </div>

  <div class="section">
    <h2>Executed Control-Flow Graph ({len(blocks)} blocks, {len(edges)} edges)</h2>
    <div class="split">
      <div>{cfg_svg}</div>
      <div>
        <div class="metric-label" style="margin-bottom:8px">Block Disassembly Inspector (click a node)</div>
        <pre id="block-code">Click any CFG block to view its decoded instructions.</pre>
      </div>
    </div>
  </div>

  <div class="section">
    <div class="split">
      <div>
        <h2>Decompiled Pseudocode ({arch})</h2>
        <pre>{html.escape(dec_code)}</pre>
      </div>
      <div>
        <h2>Micro-IR Lift &amp; Algebraic Summary ({arch})</h2>
        <pre>{html.escape(ir_text)}</pre>
      </div>
    </div>
    <div class="inspector" style="margin-top:12px">Dynamic Taint Summary: {html.escape(taint_summary or 'n/a')}</div>
  </div>

  <div class="section">
    <h2>Shadow Heap Audit</h2>
    {heap_html}
  </div>
</div>
<script>
const BLOCKS = {blocks_json};
function selectBlock(idx) {{
  const b = BLOCKS[idx];
  if (!b) return;
  document.getElementById("block-code").textContent =
    `; ${{b.label}} @ ${{b.addr}} (executed ${{b.hits}}x)\\n` + b.code;
}}
function showByte(off, hex, dec, asc, role) {{
  document.getElementById("byte-info").textContent =
    `offset=${{off}} | hex=0x${{hex}} | dec=${{dec}} | ascii='${{asc}}' | role=${{role}}`;
}}
if (BLOCKS.length > 0) selectBlock(0);
</script>
</body>
</html>
"""
