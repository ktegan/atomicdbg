#!/usr/bin/env python3
"""Checks execution graphs written by `adbg check --graphs FILE` against the
C++20 axioms (see axioms.py), independently of the runtime.

  validate/check_graphs.py FILE... [--racy-ub] [--max-print N]

Exit status 1 if an execution breaks an axiom of its model or cannot be read,
or if there are none.
"""
import argparse, collections, json, sys

import axioms, verdict


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--racy-ub", action="store_true",
                    help="treat racy-scope accesses as plain (UB under C++23) instead of P1478 per-byte atomics")
    ap.add_argument("--max-print", type=int, default=5)
    a = ap.parse_args()
    total, cut, bad, by_axiom = 0, 0, [], collections.Counter()
    for file in a.files:
        for k, line in enumerate(open(file), 1):
            try:
                g = json.loads(line)
            except json.JSONDecodeError:  # cut off: the writing child was killed
                cut += 1
                continue
            total += 1
            if not (problems := axioms.Graph(g, racy_atomic=not a.racy_ub).check(g["base_model"], g["status"])): continue
            by_axiom.update(p["axiom"] for p in problems)
            bad.append(f"{file}:{k}: {g['status']} execution breaks {len(problems)} axiom(s)" +
                       "".join(f"\n    {p['axiom']}: {p['message']}\n      {p['cite']}" for p in problems[:3]))
    print(f"{total} executions checked, {len(bad)} inconsistent" + (f" ({dict(by_axiom)})" if by_axiom else ""))
    return verdict.finish(total, bad, {"lines cut off": cut}, show=a.max_print)


if __name__ == "__main__":
    sys.exit(main())
