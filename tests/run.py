#!/usr/bin/env python3
"""Runs tests/litmus/*.cpp and examples/*_test.cpp and checks each test's result,
then the `// reorder` expectations in tests/reorder/*.cpp and the tool checks in
tests/tools.py. Arguments filter by file or case name.

Each test is expected to pass unless the file has a line
    // expect <test_name>: <status>
<status> is a report status such as data_race, deadlock or assertion, or one of
    incomplete  no execution finished
    bounded     passes, but the search must not claim to be exhaustive
    cut_off     passes, but the search was stopped before it finished
A line
    // args <test_name>: <flags>
runs that test with extra `adbg check` flags. Tests run in parallel.
"""
import json, os, pathlib, re, shlex, subprocess, sys, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
ADBG = ROOT / "adbg"
sys.path.insert(0, str(ROOT / "tests"))
import tools


def check(f, extra=()):
    """Runs `adbg check`; returns {test: status}."""
    try:
        r = subprocess.run([sys.executable, str(ADBG), "check", str(f), "--quiet", *extra],
                           capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return {}, "timed out after 600 s"
    got = {}
    for line in r.stdout.splitlines():
        m = re.match(r"(PASS|FAIL|INCOMPLETE)  (\w+)(?:  (.*))?", line)
        if not m: continue
        rest = m[3] or ""
        if m[1] == "PASS": got[m[2]] = "exhaustive" if "(exhaustive)" in rest else "cut_off" if "not exhaustive" in rest else "bounded"
        elif m[1] == "INCOMPLETE": got[m[2]] = "incomplete"
        else: got[m[2]] = re.match(r"\((\w+)", rest)[1]
    return got, (r.stderr or r.stdout).strip()[-300:]


def matches(status, want):
    return status == want or (want == "ok" and status in ("exhaustive", "bounded"))


def main():
    filters = sys.argv[1:]
    wanted = lambda s: not filters or any(a in s for a in filters)
    files = sorted((ROOT / "tests" / "litmus").glob("*.cpp")) + sorted((ROOT / "examples").glob("*_test.cpp"))
    subprocess.run([sys.executable, str(ADBG), "build"], check=True)
    times = load_times()
    cases, jobs, follow = [], {}, {}
    for f in filter(lambda f: wanted(str(f)), files):
        src = f.read_text()
        expect = dict(re.findall(r"//\s*expect\s+(\w+):\s*(\w+)", src))
        args = dict(re.findall(r"//\s*args\s+(\w+):\s*(.*)", src))
        keys = []
        for name in re.findall(r"ADBG_TEST\((\w+)\)", src):
            key = f"{f.relative_to(ROOT)}::{name}"
            cases.append((key, name, expect.get(name, "ok")))
            jobs[key] = lambda f=f, a=["--test", name, *shlex.split(args.get(name, ""))]: check(f, a)
            keys.append(key)
        # The file's quickest test compiles it; the others then find the binary in adbg's cache.
        if keys:
            first = min(keys, key=lambda k: times.get(k, 0))
            follow[first] = [k for k in keys if k != first]
    reorders = [f for f in sorted((ROOT / "tests" / "reorder").glob("*.cpp")) if wanted(str(f))]
    tool_cases = [c for c in tools.CASES if wanted("tools.py::" + c.__name__)]
    for f in reorders: jobs[f"{f.relative_to(ROOT)}::reorder"] = lambda f=f: check_reorder(f)
    for c in tool_cases: jobs[f"tests/tools.py::{c.__name__}"] = lambda c=c: run_tool(c)
    results = run_jobs(jobs, follow, times)
    bad = total = 0
    for key, name, want in cases:
        got, err = results[key] if isinstance(results[key], tuple) else ({}, repr(results[key]))
        total += 1
        status = got.get(name, "error: " + err)
        ok = matches(status, want)
        bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} {key}  {status}{'' if ok else f'  (expected {want})'}")
    for f in reorders:
        r = results[f"{f.relative_to(ROOT)}::reorder"]
        n, b, out = r if isinstance(r, tuple) else (1, 1, f"BAD  {f.relative_to(ROOT)}: {r!r}\n")
        print(out, end="")
        total += n
        bad += b
    for c in tool_cases:
        ok, detail = results[f"tests/tools.py::{c.__name__}"]
        total += 1
        bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} tests/tools.py::{c.__name__}")
        if not ok: print("     " + detail.strip()[-600:].replace("\n", "\n     "))
    print(f"\n{total - bad}/{total} as expected")
    return 1 if bad or not total else 0


TIMES = ROOT / "build" / "test-times.json"  # seconds each job took in the last run


def load_times():
    try:
        return json.loads(TIMES.read_text())
    except (OSError, ValueError):
        return {}


def run_jobs(jobs, follow, times):
    """Runs jobs ({key: fn}) on all cores, longest first by the last run's times
    (new jobs first of all). The jobs in follow[key] wait for job key.
    Returns {key: result} and records the times."""
    waiting = {k for v in follow.values() for k in v}
    ready = [k for k in jobs if k not in waiting]
    results, left, cv = {}, len(jobs), threading.Condition()

    def worker():
        nonlocal left
        while True:
            with cv:
                while not ready and left: cv.wait()
                if not ready: return
                ready.sort(key=lambda k: times.get(k, float("inf")))
                key = ready.pop()
            start = time.time()
            try:
                r = jobs[key]()
            except Exception as e:  # each kind of job reports it as its failure
                r = e
            with cv:
                results[key], times[key] = r, time.time() - start
                left -= 1
                ready.extend(follow.get(key, []))
                cv.notify_all()

    workers = [threading.Thread(target=worker) for _ in range(os.cpu_count() or 4)]
    for w in workers: w.start()
    for w in workers: w.join()
    TIMES.parent.mkdir(exist_ok=True)
    TIMES.write_text(json.dumps(times, indent=0, sort_keys=True))
    return results


def run_tool(case):
    try:
        return case()
    except Exception as e:
        return False, repr(e)


RESULTS = {"CAN be reordered": "swap", "always in program order": "fixed", "never both executed": "exclusive",
           "no memory operation": "none"}


def check_reorder(f):
    """Checks `// reorder FUNC: A B RESULT` lines against `adbg reorder --query`."""
    lines = f.read_text().splitlines()
    marks = {m: i + 1 for i, l in enumerate(lines) for m in re.findall(r"//.*@(\w+)", l)}
    cases = re.findall(r"//\s*reorder\s+(\w+):\s*(\w+)\s+(\w+)\s+(\w+)", f.read_text())
    bad, out = 0, ""
    for func in dict.fromkeys(c[0] for c in cases):
        mine = [c for c in cases if c[0] == func]
        cmd = [sys.executable, str(ADBG), "reorder", str(f), "--func", func]
        for _, a, b, _ in mine: cmd += ["--query", f"{marks[a]},{marks[b]}"]
        res = subprocess.run(cmd, capture_output=True, text=True).stdout
        got = [v for l in res.splitlines() for k, v in RESULTS.items() if k in l]
        for i, (_, a, b, want) in enumerate(mine):
            status = got[i] if i < len(got) else "missing"
            ok = status == want
            bad += not ok
            out += (f"{'ok  ' if ok else 'BAD '} {f.relative_to(ROOT)}::{func} {a} {b}  {status}"
                    f"{'' if ok else f'  (expected {want})'}\n")
    return len(cases), bad, out


if __name__ == "__main__":
    sys.exit(main())
