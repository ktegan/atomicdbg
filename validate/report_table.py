#!/usr/bin/env python3
"""Summarizes herd_diff.py reports as a markdown table for RESULTS.md.

  validate/report_table.py build/litmus/rc11.json build/litmus/c++.json ...

One row per report: the reference, how many tests ran, how they compared, and
how many of atomicdbg's passing searches were exhaustive. A failing search ends
at a concrete execution, so it does not count.
"""
import argparse, pathlib

import report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reports", nargs="+")
    print("| report | revision | reference | tests | result | passing searches exhaustive | not translated |")
    print("|---|---|---|---|---|---|---|")
    for f in ap.parse_args().reports:
        r = report.load(f)
        reference = f"herd7 `{r.cat}`" if r.cat else f"herd7 {r.model} model, standard mappings"
        counts = ", ".join(f"{kind} {n}" for kind, n in sorted(r.counts.items(), key=lambda kn: -kn[1]))
        passed = [t for t in r.tests.values() if t.status == "ok"]
        print(f"| `{pathlib.Path(f).name}` | {r.revision} | {reference} vs `--model {r.model}` | {len(r.tests)} | {counts} | "
              f"{sum(t.how == 'exhaustive' for t in passed)}/{len(passed)} | {len(r.unsupported)} |")


if __name__ == "__main__":
    main()
