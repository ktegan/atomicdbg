#!/usr/bin/env python3
"""Generates C11 litmus tests with diyone7: classic shapes with every
combination of memory orders on their accesses, and with fences in place of
program order.

  validate/gen_corpus.py OUTDIR [--max-events N] [--rmw | --deps | --early]

--rmw writes variants of each two-thread test instead. Each replaces one store
by an exchange of the same value, with the store's order or with acq_rel.
diy7's C exchange edge only places an RMW inside the cycle. It cannot place one
before stores, as in a seqlock writer.

--deps writes tests with dependencies instead. It uses the shapes that have a
load before a store, and puts one of two dependencies between them:
- data: the stored value is 1 + (r ^ r), which is always 1
- control: the load decides whether the store happens
Compare these with cat/cpp20-promising-ctrl.cat.

--early writes tests where a thread reads its own write, which hardware may do
before other threads see the write. A variant of each reads with an RMW.
"""
import argparse, concurrent.futures, itertools, os, pathlib, re, subprocess, sys

# Cycles of diy edges. Pod: program order, different locations; Pos: same
# location; Rfe/Fre/Wse: reads-from, from-reads, coherence between threads; Rfi/Fri:
# within a thread.
SHAPES = {
    "MP": "PodWW Rfe PodRR Fre",
    "SB": "PodWR Fre PodWR Fre",
    "LB": "PodRW Rfe PodRW Rfe",
    "S": "PodWW Rfe PodRW Wse",
    "R": "PodWW Wse PodWR Fre",
    "2+2W": "PodWW Wse PodWW Wse",
    "WRC": "Rfe PodRW Rfe PodRR Fre",
    "ISA2": "PodWW Rfe PodRW Rfe PodRR Fre",
    "IRIW": "Rfe PodRR Fre Rfe PodRR Fre",
    "RWC": "Rfe PodRR Fre PodWR Fre",
    "WWC": "Rfe PodRW Wse Rfe PodRW Wse",
    "W+RWC": "PodWW Rfe PodRR Fre PodWR Fre",
    "Z6.3": "PodWW Wse PodWW Rfe PodRR Fre",
    "3.SB": "PodWR Fre PodWR Fre PodWR Fre",
    "3.LB": "PodRW Rfe PodRW Rfe PodRW Rfe",
    "3.2W": "PodWW Wse PodWW Wse PodWW Wse",
    "CoRR": "Rfe PosRR Fre",
    "CoRW2": "Rfe PosRW Wse",
    "CoWR": "PosWR Fre Wse",
}
EARLY = {
    "SB+rfi": "Rfi PodRR Fre PodWR Fre",
    "SB+rfis": "Rfi PodRR Fre Rfi PodRR Fre",
    "SB+po+rfi": "PodWW Rfi PodRR Fre PodWR Fre",
    "R+rfi": "PodWW Wse Rfi PodRR Fre",
    "S+rfi": "PodWW Rfe PodRW Rfi PodRW Wse",
    "MP+rfi": "PodWW Rfe PodRW Rfi PodRR Fre",
    "2+2W+rfi": "PodWW Wse Rfi PodRW Wse",
    "MP+fri+rfi": "PodWW Rfe Fri Rfi PodRR Fre",
    "SB+fri+rfi": "PodWR Fri Rfi PodRR Fre PodWR Fre",
}
ORDERS = {"W": ["Rlx", "Rel", "Sc"], "R": ["Rlx", "Acq", "Sc"]}
FENCES = ["Rel", "Acq", "AR", "Sc"]


DEPS = ["DpDatadW", "DpCtrldW"]


def dirs(edge):
    """(source, target) direction of an edge."""
    if edge in DEPS: return "R", "W"
    if edge[:3] in ("Pod", "Pos"): return edge[3], edge[4]
    return {"Rfe": ("W", "R"), "Rfi": ("W", "R"), "Fri": ("R", "W"), "Fre": ("R", "W"), "Wse": ("W", "W")}[edge]


def cycles(shape, max_events):
    edges = shape.split()
    if len(edges) > max_events: return
    ev = [dirs(e)[0] for e in edges]  # event i is the source of edge i
    for ords in itertools.product(*(ORDERS[d] for d in ev)):
        out = []
        for i, e in enumerate(edges):
            out.append(e + ords[i] + ords[(i + 1) % len(edges)])
        yield out
    # Fences between relaxed accesses, one kind per test.
    pods = [i for i, e in enumerate(edges) if e.startswith("Pod")]
    for f in FENCES:
        out = []
        for i, e in enumerate(edges):
            if i in pods: out.append(f"Fence{f}d{e[3:5]}")
            else: out.append(e + "RlxRlx")
        yield out


def early_cycles(shape):
    """Every combination of orders, without seq_cst for the longer shapes."""
    edges = shape.split()
    ev = [dirs(e)[0] for e in edges]
    for ords in itertools.product(*(ORDERS[d][:3 if len(edges) <= 5 else 2] for d in ev)):
        yield [e + ords[i] + ords[(i + 1) % len(edges)] for i, e in enumerate(edges)]


def dep_cycles(shape):
    """Every way to put a dependency on some of the shape's load-store pairs:
    with every order of the four accesses for two threads, all relaxed for more."""
    edges = shape.split()
    ways = [["PodRW", *DEPS] if e == "PodRW" else [e] for e in edges]
    for es in itertools.product(*ways):
        if list(es) == edges: continue
        ev = [dirs(e)[0] for e in es]
        for ords in itertools.product(*(ORDERS[d][:2] if len(edges) <= 4 else ["Rlx"] for d in ev)):
            yield [e + ords[i] + ords[(i + 1) % len(es)] for i, e in enumerate(es)]


def render(cycle):
    """The litmus test for a cycle, or None if diyone7 rejects it."""
    r = subprocess.run(["diyone7", "-arch", "C", "-oneloc", *cycle], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 and (r.stdout.startswith("C ") or "\nC " in r.stdout) else None


STORE = re.compile(r"atomic_store_explicit\((\w+),(-?\d+),memory_order_(\w+)\);")


def xchg_variants(text):
    name = text.split()[1]
    if len(re.findall(r"^P\d+\s*\(", text, re.M)) > 2: return
    for k, m in enumerate(STORE.finditer(text)):
        for o in sorted({m[3], "acq_rel" if m[3] != "seq_cst" else "seq_cst"}):
            new = f"{name}+xchg{k}{o.replace('_', '')}"
            body = text[:m.start()] + f"int x{k} = atomic_exchange_explicit({m[1]},{m[2]},memory_order_{o});" + text[m.end():]
            yield new, body.replace(f"C {name}", f"C {new}", 1)


LOAD = re.compile(r"atomic_load_explicit\((\w+),memory_order_(\w+)\)")


def rmw_reads(text):
    """The test with an exchange for each load of a thread's own write. It writes the same value again."""
    def thread(t):
        def rmw(m):
            own = [s[2] for s in STORE.finditer(t[:m.start()]) if s[1] == m[1]]
            return f"atomic_exchange_explicit({m[1]},{own[-1]},memory_order_{m[2]})" if own else m[0]
        return LOAD.sub(rmw, t)
    head, *threads = re.split(r"(?m)^(?=P\d+\s*\()", text)
    name = text.split()[1]
    return f"{name}+rmw", (head + "".join(map(thread, threads))).replace(f"C {name}", f"C {name}+rmw", 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--max-events", type=int, default=6)
    ap.add_argument("--rmw", action="store_true", help="write the exchange variants of two-thread tests")
    ap.add_argument("--deps", action="store_true", help="write the tests with dependencies")
    ap.add_argument("--early", action="store_true", help="write the tests where a thread reads its own write")
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.early: todo = [c for s in EARLY.values() for c in early_cycles(s)]
    else: todo = [c for s in SHAPES.values() for c in (dep_cycles(s) if a.deps else cycles(s, a.max_events))]
    names, rejected, written = set(), [], 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as ex:
        for cycle, text in zip(todo, ex.map(render, todo)):
            if not text:
                rejected.append(" ".join(cycle))
                continue
            text = text[text.index("C "):] if not text.startswith("C ") else text
            name = text.split()[1]
            if name in names: continue
            names.add(name)
            # diyone7 writes r & 128. herd7 cannot solve a cycle of those, even without axioms.
            if a.deps: text = re.sub(r"\((\w+) & 128\)", r"(\1 ^ \1)", text)
            tests = xchg_variants(text) if a.rmw else [(name, text), rmw_reads(text)] if a.early else [(name, text)]
            for new, body in tests:
                (out / (re.sub(r"[^\w+.=-]", "_", new) + ".litmus")).write_text(body)
                written += 1
    print(f"{written} tests from {len(todo)} cycles in {out}")
    for c in rejected: print(f"  diyone7 rejects {c}")
    return 1 if rejected or not written else 0


if __name__ == "__main__":
    sys.exit(main())
