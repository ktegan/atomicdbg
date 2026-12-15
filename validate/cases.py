#!/usr/bin/env python3
"""Checks a C file of ADBG_TEST cases with atomicdbg and with GenMC and
compares the verdicts with each other and with the file's expectations.

  validate/cases.py FILE.c [--model rc11|c++] [--genmc PATH]

Conventions in FILE.c: each case is `CASE(name)` (ADBG_TEST under atomicdbg,
a plain function otherwise); `main` calls RUN_CASE(), which GenMC gets as
-DRUN_CASE=name; `// expect name: assertion|data_race` lines give the
expected failures, and unlisted cases are expected to pass.

GenMC (Kokologiannakis et al.) implements RC11 and explores loops without a
bound, so an agreeing verdict is independent evidence for both the model
and the completeness of atomicdbg's exploration.
"""
import argparse, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def adbg(path, model):
    out = subprocess.run([str(ROOT / "adbg"), "check", path, "--quiet", "--bound", "-1", "--model", model],
                         capture_output=True, text=True).stdout
    res = {}
    for l in out.splitlines():
        if m := re.match(r"PASS\s+(\w+)\s+(.*)", l): res[m[1]] = ("pass", m[2])
        elif m := re.match(r"FAIL\s+(\w+)\s+\((\w+)", l): res[m[1]] = (m[2], "")
        elif m := re.match(r"INCOMPLETE\s+(\w+)\s+(.*)", l): res[m[1]] = ("incomplete", m[2])
    return res


def genmc(exe, path, case):
    r = subprocess.run([exe, "--disable-estimation", "--", f"-DRUN_CASE={case}", path],
                       capture_output=True, text=True, timeout=3600)
    out = r.stdout + r.stderr
    n = re.search(r"complete executions explored: (\d+)", out)
    n = f"{n[1]} executions" if n else ""
    if "No errors were detected" in out: return ("pass", n)
    if re.search(r"Assertion violation", out): return ("assertion", n)
    if re.search(r"[Rr]ace|conflicts with event", out): return ("data_race", n)
    return ("error", out.strip().splitlines()[-1] if out.strip() else "no output")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--model", default="rc11")
    ap.add_argument("--genmc", default=str(ROOT / "build/genmc-src/Release/bin/genmc"))
    a = ap.parse_args()
    src = pathlib.Path(a.file).read_text()
    cases = re.findall(r"^CASE\((\w+)\)", src, re.M)
    expect = dict(re.findall(r"^// expect (\w+): (\w+)", src, re.M))
    ours = adbg(a.file, a.model)
    bad = 0
    print(f"{'case':24} {'expected':10} {'atomicdbg':12} {'GenMC (rc11)':12}")
    for c in cases:
        e = expect.get(c, "pass")
        o = ours.get(c, ("missing", ""))
        g = genmc(a.genmc, a.file, c) if pathlib.Path(a.genmc).exists() else ("-", "")
        ok = o[0] == e and g[0] in (e, "-")
        bad += not ok
        print(f"{c:24} {e:10} {o[0]:12} {g[0]:12} {'' if ok else 'DISAGREE'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
