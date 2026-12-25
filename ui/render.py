#!/usr/bin/env python3
"""Renders atomicdbg JSON reports as a self-contained HTML page.

    ui/render.py report.json [-o out.html]

Accepts two kinds of report:
- `adbg check --json`: drawn as an execution graph. Threads are columns, with
  reads-from, synchronizes-with and modification-order edges.
- `adbg reorder --json`: shows which operations of each function must stay
  ordered, and which may swap.
It only reads the JSON. The core tools do not depend on it.
"""
import argparse, html, json, pathlib, sys

CSS = """
:root { --bg:#fff; --fg:#1d1f23; --muted:#6b7280; --line:#d6d9de; --card:#f6f7f9;
        --rf:#2563eb; --sw:#059669; --mo:#9ca3af; --bad:#dc2626; --stale:#d97706; --swap:#d97706; }
@media (prefers-color-scheme: dark) { :root { --bg:#16181c; --fg:#e5e7eb; --muted:#9ca3af; --line:#33373e;
        --card:#1f2228; --rf:#60a5fa; --sw:#34d399; --mo:#6b7280; --bad:#f87171; --stale:#fbbf24; --swap:#fbbf24; } }
body { background:var(--bg); color:var(--fg); font:14px/1.45 system-ui, sans-serif; margin:0; padding:16px; }
h1 { font-size:18px; margin:0 0 4px } h2 { font-size:15px; margin:0 0 8px }
.muted { color:var(--muted) } .bad { color:var(--bad) } code, .mono { font-family:ui-monospace, monospace; font-size:12px }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; margin:12px 0; overflow-x:auto }
.legend span { margin-right:14px; white-space:nowrap } .legend i { display:inline-block; width:18px; height:3px; vertical-align:middle; margin-right:4px }
label { margin-right:12px; cursor:pointer }
svg text { fill:var(--fg); font:12px ui-monospace, monospace }
svg .tid { font-weight:600 } svg .ev:hover rect { stroke:var(--fg) }
svg rect.box { fill:var(--bg); stroke:var(--line) } svg rect.fail { stroke:var(--bad); stroke-width:2 }
svg rect.stale { stroke:var(--stale); stroke-width:2 }
.e { fill:none; stroke-width:1.5 } .rf { stroke:var(--rf) } .sw { stroke:var(--sw); stroke-width:2.5 }
.mo { stroke:var(--mo); stroke-dasharray:4 3 } .must { stroke:var(--sw) } .swap { stroke:var(--swap); stroke-dasharray:5 3 }
.hide-rf .rf, .hide-sw .sw, .hide-mo .mo, .hide-must .must, .hide-swap .swap { display:none }
ul.notes li { margin:4px 0 }
"""

TOGGLE_JS = """
for (const c of document.querySelectorAll('input[data-edge]'))
  c.addEventListener('change', () => document.body.classList.toggle('hide-' + c.dataset.edge, !c.checked));
"""

esc = html.escape


def page(title, body, toggles):
    boxes = "".join(f'<label><input type="checkbox" data-edge="{k}" checked> {v}</label>' for k, v in toggles)
    return (f"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' "
            f"content='width=device-width,initial-scale=1'><title>{esc(title)}</title><style>{CSS}</style></head>"
            f"<body><div>{boxes}</div>{body}<script>{TOGGLE_JS}</script></body></html>")


def where(src):
    return f"{pathlib.Path(src['file']).name}:{src['line']}" if src else ""


def render_check(d):
    ev = d["events"]
    limit = 800
    shown = ev[:limit]
    tids = sorted({e["tid"] for e in shown})
    col = {t: i for i, t in enumerate(tids)}
    W, H, X0, Y0 = 420, 24, 10, 36
    x = lambda e: X0 + col[e["tid"]] * W
    y = lambda i: Y0 + i * H
    parts = [f'<text class="tid" x="{X0 + col[t] * W + 4}" y="20">T{t}</text>' for t in tids]
    for e in shown:
        cls = "box" + (" fail" if e["id"] == d.get("fail_event") else "") + (" stale" if e["stale"] else "")
        tip = f"#{e['id']}  {e['label']}\n{where(e['src'])}  {e['src']['text'] if e['src'] else ''}"
        parts.append(f'<g class="ev"><title>{esc(tip)}</title><rect class="{cls}" x="{x(e)}" y="{y(e["id"]) - 15}" '
                     f'width="{W - 30}" height="20" rx="4"/><text x="{x(e) + 6}" y="{y(e["id"])}">'
                     f'#{e["id"]} {esc(e["label"][:52])}</text></g>')
    for g in d["edges"]:
        if g["type"] == "po" or g["from"] >= limit or g["to"] >= limit:
            continue
        a, b = ev[g["from"]], ev[g["to"]]
        ya, yb = y(a["id"]) - 5, y(b["id"]) - 5
        if a["tid"] == b["tid"]:  # same column: loop out to the right
            xr = x(a) + W - 30
            path = f"M{xr},{ya} C{xr + 24},{ya} {xr + 24},{yb} {xr},{yb}"
        else:
            xa = x(a) + (W - 30 if col[a["tid"]] < col[b["tid"]] else 0)
            xb = x(b) + (0 if col[a["tid"]] < col[b["tid"]] else W - 30)
            path = f"M{xa},{ya} C{(xa + xb) / 2},{ya} {(xa + xb) / 2},{yb} {xb},{yb}"
        parts.append(f'<path class="e {g["type"]}" d="{path}" marker-end="url(#arr-{g["type"]})"><title>'
                     f'{g["type"]}: #{a["id"]} -> #{b["id"]}</title></path>')
    markers = "".join(f'<marker id="arr-{t}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
                      f'orient="auto"><path d="M0,0L10,5L0,10z" style="fill:var(--{t})"/></marker>' for t in ("rf", "sw", "mo"))
    svg = (f'<svg width="{len(tids) * W + 20}" height="{y(len(shown)) + 10}"><defs>{markers}</defs>'
           + "".join(parts) + "</svg>")
    status = {"pass": "PASS", "incomplete": "INCOMPLETE"}.get(d["result"]) or f'FAIL ({d["status"]})'
    head = (f'<h1>{esc(d["test"])}: <span class="{"" if d["result"] == "pass" else "bad"}">{status}</span></h1>'
            f'<div>{esc(d["message"])}</div>'
            f'<div class="muted">{d["executions"]} executions, preemption bound {d["preemption_bound"]}'
            f'{" (stopped early)" if d["result"] == "pass" and not d["complete"] else ""}{"  at " + esc(where(d["fail_src"])) if d.get("fail_src") else ""}</div>')
    more = f'<div class="muted">showing the first {limit} of {len(ev)} events</div>' if len(ev) > limit else ""
    legend = ('<div class="legend muted"><span><i style="background:var(--rf)"></i>reads from</span>'
              '<span><i style="background:var(--sw)"></i>synchronizes with</span>'
              '<span><i style="background:var(--mo)"></i>modification order</span>'
              '<span><i style="background:var(--stale)"></i>stale read</span>'
              '<span><i style="background:var(--bad)"></i>failing event</span></div>')
    body = head + (f'<div class="card">{legend}{more}{svg}</div>' if ev else "")
    if d.get("output"):
        body += f'<div class="card"><h2>Program output</h2><pre class="mono">{esc(d["output"])}</pre></div>'
    return page(d["test"], body, [("rf", "reads-from"), ("sw", "synchronizes-with"), ("mo", "modification order")])


def render_reorder(d):
    cards = []
    for f in d["functions"]:
        ops = f["ops"]
        H, Y0 = 26, 14
        pos = {o["id"]: i for i, o in enumerate(ops)}
        y = lambda i: Y0 + pos[i] * H
        span = lambda a, b: abs(pos[b] - pos[a])
        musts = [(e["from"], e["to"], e["reason"]) for e in f["must_precede"]]
        swaps = [(a, b, f"may swap: {pos[a] + 1} and {pos[b] + 1}") for a, b in f["may_swap"]]
        swaps += [(a, b, f"one part of a read-modify-write may swap: {pos[a] + 1} and {pos[b] + 1}") for a, b in f["may_swap_part"]]
        # Arcs bulge by span, scaled to fit a gutter: must-precede arcs on the
        # left of the operations, may-swap arcs on the right.
        gutter = lambda es: min(30 + 10 * max((span(a, b) for a, b, _ in es), default=0), 320)
        GL, GR = gutter(musts), gutter(swaps)
        TW = 60 + 7 * max((len(o["label"]) for o in ops), default=0)
        parts = []
        for o in ops:
            bold = ' style="font-weight:600"' if o["atomic"] or o["kind"] == "fence" else ""
            parts.append(f'<g><title>{esc(o["text"])}</title><text x="{GL}" y="{y(o["id"]) + 4}"{bold}>'
                         f'{pos[o["id"]] + 1:>2}  L{o["line"]:<4} {esc(o["label"])}</text></g>')

        def arcs(es, x, side, cls, arrow):
            longest = max((span(a, b) for a, b, _ in es), default=1) or 1
            for a, b, tip in es:
                dx = side * (12 + (gutter(es) - 20) * span(a, b) / longest)
                ya, yb = y(a), y(b)
                parts.append(f'<path class="e {cls}" d="M{x},{ya} C{x + dx},{ya} {x + dx},{yb} {x},{yb}"'
                             + (' marker-end="url(#arr-sw)"' if arrow else "") + f'><title>{esc(tip)}</title></path>')

        arcs(musts, GL - 8, -1, "must", True)
        arcs(swaps, GL + TW, 1, "swap", False)
        marker = ('<marker id="arr-sw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
                  'orient="auto"><path d="M0,0L10,5L0,10z" style="fill:var(--sw)"/></marker>')
        svg = f'<svg width="{GL + TW + GR}" height="{Y0 + len(ops) * H}"><defs>{marker}</defs>{"".join(parts)}</svg>'
        notes = "".join(f"<li>{esc(n)}</li>" for n in f["notes"])
        cards.append(f'<div class="card"><h2><code>{esc(f["name"])}</code> <span class="muted">'
                     f'{esc(pathlib.Path(f["file"]).name)}:{f["line_start"]}-{f["line_end"]}</span></h2>{svg}'
                     + (f'<ul class="notes">{notes}</ul>' if notes else "") + "</div>")
    legend = ('<div class="legend muted"><span><i style="background:var(--sw)"></i>must stay in this order '
              '(hover for the rule)</span><span><i style="background:var(--swap)"></i>may be reordered</span></div>')
    return page("Reorder analysis", "<h1>Reordering analysis</h1>" + legend + "".join(cards),
                [("must", "must precede"), ("swap", "may swap")])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report")
    ap.add_argument("-o", "--out", help="output HTML (default: report name with .html)")
    a = ap.parse_args()
    d = json.loads(pathlib.Path(a.report).read_text())
    if d.get("tool") != "atomicdbg":
        sys.exit("not an atomicdbg report")
    out = pathlib.Path(a.out or pathlib.Path(a.report).with_suffix(".html"))
    out.write_text(render_check(d) if d["kind"] == "check" else render_reorder(d))
    print(out)


if __name__ == "__main__":
    main()
