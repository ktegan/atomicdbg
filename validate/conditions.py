#!/usr/bin/env python3
"""Evaluates each test's final condition over the outcomes in herd_diff.py
reports: for every report, whether atomicdbg's outcomes and herd7's satisfy
the `exists` clause.

  validate/conditions.py build/litmus/seqlock/rc11.json build/litmus/seqlock/c++.json ...
"""
import json, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import litmus


def holds(cond, st):
    """cond: herd condition text; st: "k=v; ..." outcome."""
    vals = dict(kv.split("=") for kv in st.replace(" ", "").rstrip(";").split(";") if kv)
    py = re.sub(r"(\[?[\w:]+\]?)\s*(!?=)\s*(-?\d+)",
                lambda m: f"(vals.get({m[1].strip('[]')!r}) {'!=' if m[2] == '!=' else '=='} {m[3]!r})", cond)
    py = py.replace("/\\", " and ").replace("\\/", " or ").replace("~", " not ")
    return eval(py, {"vals": vals})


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
            sat = lambda sts: ("yes" if any(holds(c["cond"], s) for s in sts) else "no") if sts else "-"
            row += f"{sat(d['adbg'] if d['adbg_status'] == 'ok' else []):>14}{sat(d['herd']):>9}"
        print(row)


if __name__ == "__main__":
    main()
