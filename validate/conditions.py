#!/usr/bin/env python3
"""Prints whether atomicdbg's outcomes and herd7's satisfy each test's final
condition, for each report of herd_diff.py.

  validate/conditions.py build/litmus/seqlock/rc11.json build/litmus/seqlock/c++.json ...
"""
import argparse, pathlib

import litmus, report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reports", nargs="+")
    reports = {pathlib.Path(f).stem: report.load(f).tests for f in ap.parse_args().reports}
    satisfied = lambda cond, states: ("yes" if litmus.holds(cond, states) else "no") if states else "-"
    print(f"{'test':<40}" + "".join(f"{name:>14}{'(herd)':>9}" for name in reports))
    for name in sorted(set().union(*reports.values())):
        row = f"{name:<40}"
        for tests in reports.values():
            ours = herd = "-"
            if t := tests.get(name):
                cond = litmus.parse(t.file.read_text()).cond
                ours, herd = satisfied(cond, t.states if t.status == "ok" else ()), satisfied(cond, t.herd_states)
            row += f"{ours:>14}{herd:>9}"
        print(row)


if __name__ == "__main__":
    main()
