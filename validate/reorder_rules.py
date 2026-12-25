#!/usr/bin/env python3
"""Compares what `adbg reorder` says about two operations with what the checker
finds. The programs are all X; M; Y where X is an operation on x, Y one on y,
and M nothing, a fence or an operation on x, y or c. For each part of X and Y a
second thread tries to see them out of order.

  ordered, but seen out of order   an error in `adbg reorder`
  not ordered, and never seen so   counted per kind of M: `adbg reorder` may be too careful.
                                   Most of these need a third thread that also writes x or y.

usage: reorder_rules.py DIR [--model M] [--jobs N]"""
import argparse, collections, concurrent.futures, itertools, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ADBG = str(ROOT / "adbg")
ORDERS = {"st": ["relaxed", "release", "seq_cst"], "ld": ["relaxed", "acquire", "seq_cst"],
          "rmw": ["relaxed", "acquire", "release", "acq_rel", "seq_cst"]}
OPS = [(k, o) for k in ORDERS for o in ORDERS[k]]
MIDDLE = [("none", "", "")] + [("fence", "", o) for o in ("acquire", "release", "acq_rel", "seq_cst")] + \
         [(k, loc, o) for loc in "xyc" for k, o in OPS]


def code(kind, loc, order, value, result="(void)"):
    o = f"memory_order_{order}"
    return {"none": "", "fence": f"atomic_thread_fence({o});", "st": f"{loc}.store({value}, {o});",
            "ld": f"{result}{loc}.load({o});", "rmw": f"{result}{loc}.exchange({value}, {o});"}[kind]


def claims(d, part, programs):
    """What `adbg reorder` says: (program, part of X, part of Y) -> ordered."""
    src = "#include <atomic>\nstd::atomic<int> x, y, c; using namespace std;\n"
    queries = []
    for i, (X, M, Y) in programs:
        line = src.count("\n") + 2
        queries += ["--query", f"{line},{line + 2}"]
        src += f"void f{i}() {{\n{code(X[0], 'x', X[1], 1)}\n{code(*M, 5)}\n{code(Y[0], 'y', Y[1], 1)}\n}}\n"
    f = d / f"claims{part}.cpp"
    f.write_text(src)
    out = subprocess.run([ADBG, "reorder", f, *queries], capture_output=True, text=True, check=True).stdout
    blocks = re.split(r"^f(\d+)  \(.*$", out, flags=re.M)[1:]
    said = {int(i): b for i, b in zip(blocks[::2], blocks[1::2])}
    found = {}
    for i, (X, _, Y) in programs:
        ordered = re.findall(r"^      (load|store|)(?: of )?line \d+ -> (load|store|)(?: of )?line \d+: ", said[i], re.M)
        if "in program order" not in said[i] and "CAN be" not in said[i]: sys.exit(f"{f}: no answer for f{i}")
        named = lambda p, op: {"load": "ld", "store": "st"}.get(p) or op[0]
        for px, py in itertools.product(parts(X), parts(Y)):
            found[i, px, py] = (px, py) in {(named(p, X), named(q, Y)) for p, q in ordered}
    return found


def parts(op):
    return ["ld", "st"] if op[0] == "rmw" else [op[0]]


# The second thread, and what shows that Y came before X.
OBSERVERS = {("st", "st"): ("p = y.load(memory_order_acquire); q = x.load(memory_order_relaxed);", "p == 1 && q == 0"),
             ("st", "ld"): ("y.store(9, memory_order_relaxed); atomic_thread_fence(memory_order_seq_cst); q = x.load(memory_order_relaxed);",
                            "b == 0 && q == 0"),
             ("ld", "ld"): ("y.store(9, memory_order_relaxed); x.store(9, memory_order_release);", "a == 9 && b == 0"),
             ("ld", "st"): ("if (y.load(memory_order_acquire) == 1) x.store(9, memory_order_release);", "a == 9")}


def seen(d, part, tests, model):
    """The tests in which the checker sees Y before X. Kept in DIR, for the next run."""
    done = d / f"seen{part}.{model}.txt"
    if done.exists(): return set(done.read_text().split())
    src = "#include <atomicdbg.h>\n#include <atomic>\n#include <thread>\nusing namespace std;\n"
    for name, (X, M, Y), pair in tests:
        other, bad = OBSERVERS[pair]
        src += (f"ADBG_TEST({name}) {{\n  atomic<int> x{{0}}, y{{0}}, c{{0}}; int a = -1, b = -1, p = -1, q = -1;\n"
                f"  thread t([&] {{ {code(X[0], 'x', X[1], 1, 'a = ')} {code(*M, 5)} {code(Y[0], 'y', Y[1], 1, 'b = ')} }});\n"
                f"  thread u([&] {{ {other} }});\n  t.join(); u.join();\n  ADBG_ASSERT(!({bad}));\n}}\n")
    f = d / f"seen{part}.cpp"
    f.write_text(src)
    r = subprocess.run([ADBG, "check", f, "--model", model, "--quiet", "--bound", "-1"], capture_output=True, text=True)
    status = {n: (s, l) for s, n, l in re.findall(r"^(PASS|FAIL)  (\w+)  (.*)$", r.stdout, re.M)}
    if len(status) != len(tests): sys.exit(f"{f}: {len(status)} of {len(tests)} results\n{r.stdout[-500:]}{r.stderr[-2000:]}")
    odd = [n for n, (s, l) in status.items() if s == "FAIL" and "(assertion" not in l]
    if odd: sys.exit(f"{f}: unexpected failures: {odd[:5]}")
    names = {n for n, (s, _) in status.items() if s == "FAIL"}
    done.write_text("\n".join(names))
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=pathlib.Path)
    ap.add_argument("--model", default="c++")
    ap.add_argument("--jobs", type=int, default=8)
    a = ap.parse_args()
    a.dir.mkdir(parents=True, exist_ok=True)
    programs = list(itertools.product(OPS, MIDDLE, OPS))
    numbered = list(enumerate(programs))
    ordered = {}
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        for c in pool.map(lambda i: claims(a.dir, i, numbered[i:i + 40]), range(0, len(numbered), 40)): ordered.update(c)
    tests = [(f"t{i}_{px}_{py}", programs[i], (px, py)) for i, px, py in ordered]
    chunks = [tests[i::a.jobs * 4] for i in range(a.jobs * 4)]
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        reordered = set().union(*pool.map(lambda c: seen(a.dir, c[0], c[1], a.model), enumerate(chunks)))
    errors, careful = [], collections.Counter()
    for (i, px, py), (name, P, _) in zip(ordered, tests):
        if ordered[i, px, py] and name in reordered: errors.append((P, px, py))
        hidden = py == "ld" and P[1][:2] in (("st", "y"), ("rmw", "y"))  # Y reads M's store
        if not ordered[i, px, py] and name not in reordered and not hidden: careful[px, py, " ".join(P[1])] += 1
    print(f"{len(tests)} pairs: {sum(ordered.values())} ordered, {len(reordered)} seen out of order, {len(errors)} errors")
    for e in errors[:40]: print("  ERROR", *e)
    print("not ordered, but never seen out of order:", sum(careful.values()))
    for k, n in careful.most_common(60): print("  ", n, *k)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
