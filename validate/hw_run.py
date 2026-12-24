#!/usr/bin/env python3
"""Runs C11 litmus tests on this machine with litmus7, compiled by gcc -O2.
atomicdbg must allow every final state observed.

  validate/hw_run.py --adbg-from REPORT.json [--runs N] [--size N] [TEST.litmus | DIR]...

REPORT.json comes from `validate/herd_diff.py --arch x86 --report ...`, or
aarch64 or riscv on such a machine. It has the states atomicdbg allows. If the
hardware shows a state that
atomicdbg forbids, the model has a bug. States that atomicdbg allows and the
hardware never showed are listed as "allowed, not seen".

validate/expected-hw.txt lists the tests that litmus7 cannot run.
"""
import argparse, json, os, pathlib, platform, re, subprocess, sys, tempfile

import litmus, report, verdict

MACH = {"x86_64": "x86_64", "aarch64": "aarch64", "riscv64": "riscv"}  # litmus7's names
MODEL = {"x86_64": "x86", "aarch64": "aarch64", "riscv64": "riscv"}


def run_litmus7(files, work, runs, size, jobs):
    """({test: {state: times seen}}, {test: how often its condition held})"""
    gen = subprocess.run(["litmus7", "-mach", MACH[platform.machine()], "-c11", "true", "-a", str(jobs),
                          "-r", str(runs), "-s", str(size), "-o", str(work)] + [str(f) for f in files],
                         check=True, capture_output=True, text=True)
    if "Non compliant topology" in gen.stderr:  # litmus7 then skips every test but exits 0
        sys.exit(f"litmus7: {gen.stderr.strip().splitlines()[0]}\n--jobs must be a multiple of the SMT width")
    subprocess.run(["make", "-j", str(jobs)], cwd=work, capture_output=True, text=True)
    out = subprocess.run(["sh", "run.sh"], cwd=work, capture_output=True, text=True).stdout
    res, obs, cur, hist = {}, {}, None, False
    for l in out.splitlines():
        if m := re.match(r"Observation (\S+) (\w+) (\d+) (\d+)", l):
            obs[m[1]] = f"{m[2]} ({m[3]} of {int(m[3]) + int(m[4])})"
        if m := re.match(r"Test (\S+) ", l):
            cur, hist = res.setdefault(m[1], {}), False
        elif l.startswith("Histogram"):
            hist = True
        elif hist and (m := re.match(r"(\d+)\s*[*:]>(.*)", l)):
            cur[litmus.state(m[2])] = int(m[1])
        else:
            hist = False
    return res, obs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="run only these of the report's tests")
    ap.add_argument("--adbg-from", metavar="REPORT", required=True, help="atomicdbg's outcomes: a --report of herd_diff.py")
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--size", type=int, default=100000)
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--report", metavar="FILE", help="write the comparison as JSON")
    ap.add_argument("--conditions", action="store_true", help="print how often each test's condition held")
    a = ap.parse_args()
    ours = report.load(a.adbg_from, [MODEL[platform.machine()]])
    want = {f.resolve() for f in litmus.find(a.paths)}
    allowed = {name: t for name, t in sorted(ours.tests.items()) if t.status == "ok" and (not a.paths or t.file.resolve() in want)}
    names, seen, observations = list(allowed), {}, {}
    for i in range(0, len(names), a.batch):
        with tempfile.TemporaryDirectory() as tmp:
            found = run_litmus7([allowed[n].file for n in names[i:i + a.batch]], pathlib.Path(tmp), a.runs, a.size, a.jobs)
        seen |= {n: states for n, states in found[0].items() if states}
        observations |= found[1]
        print(f"  {min(i + a.batch, len(names))}/{len(names)} tests run", file=sys.stderr)
    ran = [n for n in names if n in seen]
    known = verdict.expected(pathlib.Path(__file__).parent / "expected-hw.txt")
    missing = [n for n in names if n not in seen]
    new = [n for n in missing if n not in known]
    problems = [f"atomicdbg forbids an outcome of {n}: {litmus.fmt(s)} seen {times} times"
                for n in ran for s, times in seen[n].items() if s not in allowed[n].states]
    print(f"{platform.machine()} hardware vs atomicdbg --model {ours.model}: {len(ran)} tests run, "
          f"{sum(sum(seen[n].values()) for n in ran)} iterations")
    print(f"  states atomicdbg allows that were not seen: {sum(len(allowed[n].states - seen[n].keys()) for n in ran)}")
    for n in names if a.conditions else (): print(f"  condition {observations.get(n, '?'):<22} {n}")
    if a.report:
        text = {n: {litmus.fmt(s): times for s, times in states.items()} for n, states in seen.items()}
        pathlib.Path(a.report).write_text(json.dumps(dict(seen=text, observations=observations, bad=problems, missing=missing), indent=1))
    for n in new[:10]: print(f"  not built or not run: {n}")
    expected = "in expected-hw.txt"
    return verdict.finish(len(ran), problems, {"not built or not run": len(new), expected: len(missing) - len(new)}, allowed=[expected])


if __name__ == "__main__":
    sys.exit(main())
