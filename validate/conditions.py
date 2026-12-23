#!/usr/bin/env python3
"""Evaluates each test's final condition over the outcomes in herd_diff.py
reports: for every report, whether atomicdbg's outcomes and herd7's satisfy
the `exists` clause.

  validate/conditions.py build/litmus/seqlock/rc11.json build/litmus/seqlock/c++.json ...
"""
import json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import litmus


def main():
    reports = [(pathlib.Path(p).stem, json.loads(pathlib.Path(p).read_text())) for p in sys.argv[1:]]
    tests = sorted({t for _, r in reports for t in r["results"]})
    print(f"{'test':<40}" + "".join(f"{n:>14}{'(herd)':>9}" for n, _ in reports))
    for t in tests:
        row = f"{t:<40}"
        for _, r in reports:
            d = r["results"].get(t)
            if not d:
                row += f"{'-':>14}{'-':>9}"
                continue
            c = litmus.parse(pathlib.Path(d["file"]).read_text())
            sat = lambda sts: ("yes" if litmus.holds(c["cond"], map(litmus.state, sts)) else "no") if sts else "-"
            row += f"{sat(d['adbg'] if d['adbg_status'] == 'ok' else []):>14}{sat(d['herd']):>9}"
        print(row)


if __name__ == "__main__":
    main()
