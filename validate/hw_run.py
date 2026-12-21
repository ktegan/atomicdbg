#!/usr/bin/env python3
"""Runs C11 litmus tests natively with litmus7 (compiled by gcc -O2, so the
real compiler and this machine's hardware) and checks every observed final
state against the states atomicdbg allows.

  validate/hw_run.py --report REPORT.json [--runs N] [--size N] [TEST.litmus | DIR]...

REPORT.json comes from `validate/herd_diff.py --arch x86 --report ...` (or
aarch64/riscv on such a machine): its `results[test].adbg` are the states
atomicdbg allows under --model x86. A state seen on the hardware that
atomicdbg forbids is a model bug. States atomicdbg allows and the hardware
never showed are listed as "allowed, not seen" (rare or not produced here).
"""
import argparse, json, os, pathlib, platform, re, shutil, subprocess, sys, tempfile

MACH = {"x86_64": "x86_64", "aarch64": "aarch64", "riscv64": "riscv"}


def state(text):
    return " ".join(sorted(f"{k.strip().strip('[]')}={int(v)};" for k, v in
                           (kv.split("=") for kv in text.strip().rstrip(";").split(";") if kv.strip())))


def run_litmus7(files, work, runs, size, jobs):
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
            cur[state(m[2])] = int(m[1])
        else:
            hist = False
    return res, obs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--report", required=True)
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--size", type=int, default=100000)
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--out", help="write the comparison as JSON")
    ap.add_argument("--conditions", action="store_true", help="print how often each test's condition held")
    a = ap.parse_args()
    rep = json.loads(pathlib.Path(a.report).read_text())
    results = {k: v for k, v in rep["results"].items() if v["adbg_status"] == "ok"}
    if a.paths:
        want = {pathlib.Path(p).stem for x in a.paths for p in
                ([x] if x.endswith(".litmus") else pathlib.Path(x).rglob("*.litmus"))}
        results = {k: v for k, v in results.items() if pathlib.Path(v["file"]).stem in want}
    names = sorted(results)
    seen, obs = {}, {}
    for i in range(0, len(names), a.batch):
        with tempfile.TemporaryDirectory() as tmp:
            files = [results[n]["file"] for n in names[i:i + a.batch]]
            st, ob = run_litmus7(files, pathlib.Path(tmp), a.runs, a.size, a.jobs)
            seen.update(st), obs.update(ob)
        print(f"  {min(i + a.batch, len(names))}/{len(names)} tests run", file=sys.stderr)
    bad, unseen, missing = [], 0, []
    for n in names:
        if n not in seen: missing.append(n); continue
        allowed = set(results[n]["adbg"])
        for st, cnt in seen[n].items():
            if st not in allowed: bad.append((n, st, cnt))
        unseen += len(allowed - set(seen[n]))
    print(f"{platform.machine()} hardware vs atomicdbg --model {rep['model']}: {len(names) - len(missing)} tests run, "
          f"{sum(sum(v.values()) for v in seen.values())} iterations")
    print(f"  states seen that atomicdbg forbids: {len(bad)}")
    for n, st, cnt in bad[:30]: print(f"    MODEL BUG  {n}: {st} seen {cnt} times")
    print(f"  states atomicdbg allows that were not seen: {unseen}")
    if missing: print(f"  tests that did not build or run: {len(missing)} (e.g. {missing[:3]})")
    if a.conditions:
        for n in names: print(f"  condition {obs.get(n, '?'):<22} {n}")
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(dict(seen=seen, observations=obs, bad=bad, missing=missing), indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
