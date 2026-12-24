#!/usr/bin/env python3
"""Checks a C file of ADBG_TEST cases with atomicdbg and with GenMC and
compares the verdicts with each other and with the file's expectations.

  validate/genmc_diff.py FILE.c [--model rc11|c++]

Conventions in FILE.c:
- Each case is `CASE(name)`. This is ADBG_TEST under atomicdbg, and a plain
  function otherwise.
- `main` calls RUN_CASE(). GenMC gets it as -DRUN_CASE=name.
- `// expect name: assertion|data_race` lines give the expected failures. Cases
  not listed must pass.

GenMC implements RC11 and explores loops without a bound. If it agrees, that is
independent evidence for the model, and for the completeness of atomicdbg's
search.
"""
import argparse, pathlib, re, sys

import adbg_run, genmc, verdict


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--model", default="rc11")
    a = ap.parse_args()
    source = pathlib.Path(a.file).read_text()
    cases = re.findall(r"^CASE\((\w+)\)", source, re.M)
    expect = dict(re.findall(r"^// expect (\w+): (\w+)", source, re.M))
    ours, output = adbg_run.check(a.file, "--quiet", "--bound", -1, "--model", a.model, timeout=None)
    problems = [f"expectation for {name}, which is no case" for name in expect.keys() - set(cases)]
    print(f"{'case':24} {'expected':10} {'atomicdbg':12} {'GenMC (rc11)':12} atomicdbg's search")
    for name in cases:
        want = expect.get(name, "ok")
        r = ours.get(name) or adbg_run.Result("no result", output[-300:])
        theirs = genmc.run(a.file, defines=[f"RUN_CASE={name}"])[0] if genmc.EXE.exists() else "-"
        print(f"{name:24} {want:10} {r.status:12} {theirs:12} {r.how}")
        if r.status != want: problems.append(f"{name}: atomicdbg says {r.status}, expected {want}")
        elif want == "ok" and not r.complete: problems.append(f"{name}: atomicdbg did not finish: {r.how}")
        if theirs not in (want, "-"): problems.append(f"{name}: GenMC says {theirs}, expected {want}")
    missing = {} if genmc.EXE.exists() else {"GenMC not found": len(cases)}
    return verdict.finish(len(cases), problems, missing, allowed=missing)


if __name__ == "__main__":
    sys.exit(main())
