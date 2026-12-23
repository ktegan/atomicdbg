#!/usr/bin/env python3
"""Summarizes herd_diff.py reports as a markdown table for RESULTS.md.

  validate/results.py build/litmus/rc11.json build/litmus/c++.json ...

One row per report: the reference, how many tests ran, how they compared, and
how many of atomicdbg's passing searches were exhaustive. A failing search ends
at a concrete execution, so it does not count.
"""
import json, sys, pathlib


def main():
    print("| report | reference | tests | result | passing searches exhaustive | not translated |")
    print("|---|---|---|---|---|---|")
    for f in sys.argv[1:]:
        r = json.loads(pathlib.Path(f).read_text())
        res = r.get("results", {})
        ref = f"herd7 `{r['cat']}`" if r.get("cat") else f"herd7 {r['model']} model, standard mappings"
        ref += f" vs `--model {r['model']}`"
        counts = ", ".join(f"{k} {v}" for k, v in sorted(r["counts"].items(), key=lambda kv: -kv[1]))
        exh = sum(1 for x in res.values() if x.get("adbg_status") == "ok" and x.get("adbg_how") == "exhaustive")
        ran = sum(1 for x in res.values() if x.get("adbg_status") == "ok")
        print(f"| `{pathlib.Path(f).name}` | {ref} | {sum(r['counts'].values())} | {counts} | {exh}/{ran} | {len(r.get('unsupported', {}))} |")


if __name__ == "__main__":
    main()
