#!/usr/bin/env python3
"""Checks execution graphs written by `adbg check --graphs FILE` against the
C++20 axioms (see axioms.py), independently of the runtime.

  validate/check.py FILE... [--racy-ub] [--max-print N]

Exit status 1 if an execution breaks an axiom of its model or cannot be read,
or if there are none.
"""
import argparse, json, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import axioms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--racy-ub", action="store_true",
                    help="treat racy-scope accesses as plain (UB under C++23) instead of P1478 per-byte atomics")
    ap.add_argument("--max-print", type=int, default=5)
    a = ap.parse_args()
    total = bad = cut = 0
    by_axiom = {}
    for f in a.files:
        for k, line in enumerate(open(f)):
            try:
                g = json.loads(line)
            except json.JSONDecodeError:  # cut off: the writing child was killed
                print(f"{f}:{k + 1}: cut-off line, not checked")
                cut += 1
                continue
            total += 1
            probs = axioms.Graph(g, racy_atomic=not a.racy_ub).check(g.get("model", "c++"), g.get("status", "ok"))
            if not probs: continue
            bad += 1
            for p in probs: by_axiom[p["axiom"]] = by_axiom.get(p["axiom"], 0) + 1
            if bad <= a.max_print:
                print(f"{f}:{k + 1}: {g.get('status')} execution breaks {len(probs)} axiom(s)")
                for p in probs[:3]:
                    print(f"  {p['axiom']}: {p['message']}\n    {p['cite']}")
    print(f"{total} executions checked, {bad} inconsistent" + (f" ({by_axiom})" if by_axiom else ""))
    return 1 if bad or cut or not total else 0


if __name__ == "__main__":
    sys.exit(main())
