#!/usr/bin/env python3
"""Runs tests/litmus/*.cpp and examples/*_test.cpp and checks each test's result,
then the `// reorder` expectations in tests/reorder/*.cpp and the tool checks in
tests/tools.py. Arguments filter by file or case name.

Each test is expected to pass unless the file has a line
    // expect <test_name>: <status>
where <status> is a report status such as data_race, deadlock or assertion,
`incomplete` (no execution finished), or `bounded` (passes, but the search
must not claim to be exhaustive). A line
    // args <test_name>: <flags>
runs that test with extra `adbg check` flags.
"""
import pathlib, re, shlex, subprocess, sys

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
        if m[1] == "PASS": got[m[2]] = "exhaustive" if "(exhaustive)" in rest else "bounded"
        elif m[1] == "INCOMPLETE": got[m[2]] = "incomplete"
        else: got[m[2]] = re.match(r"\((\w+)", rest)[1]
    return got, (r.stderr or r.stdout).strip()[-300:]


def matches(status, want):
    return status == want or (want == "ok" and status in ("exhaustive", "bounded"))


def main():
    filters = sys.argv[1:]
    wanted = lambda s: not filters or any(a in s for a in filters)
    files = sorted((ROOT / "tests" / "litmus").glob("*.cpp")) + sorted((ROOT / "examples").glob("*_test.cpp"))
    bad = total = 0
    for f in filter(lambda f: wanted(str(f)), files):
        src = f.read_text()
        expect = dict(re.findall(r"//\s*expect\s+(\w+):\s*(\w+)", src))
        args = dict(re.findall(r"//\s*args\s+(\w+):\s*(.*)", src))
        names = re.findall(r"ADBG_TEST\((\w+)\)", src)
        if args: # run tests one at a time
            got, err = {}, ""
            for n in names:
                g, err = check(f, ["--test", n, *shlex.split(args.get(n, ""))])
                got.update(g)
        else:
            got, err = check(f)
        for name in names:
            total += 1
            status = got.get(name, "error: " + err)
            want = expect.get(name, "ok")
            ok = matches(status, want)
            bad += not ok
            print(f"{'ok  ' if ok else 'BAD '} {f.relative_to(ROOT)}::{name}  "
                  f"{status}{'' if ok else f'  (expected {want})'}", flush=True)
    for f in sorted((ROOT / "tests" / "reorder").glob("*.cpp")):
        if not wanted(str(f)): continue
        n, b = check_reorder(f)
        total += n
        bad += b
    for case in tools.CASES:
        if not wanted("tools.py::" + case.__name__): continue
        total += 1
        try:
            ok, detail = case()
        except Exception as e:
            ok, detail = False, repr(e)
        bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} tests/tools.py::{case.__name__}", flush=True)
        if not ok: print("     " + detail.strip()[-600:].replace("\n", "\n     "))
    print(f"\n{total - bad}/{total} as expected")
    return 1 if bad else 0


RESULTS = {"CAN be reordered": "swap", "always in program order": "fixed", "never both executed": "exclusive",
           "no memory operation": "none"}


def check_reorder(f):
    """Checks `// reorder FUNC: A B RESULT` lines against `adbg reorder --query`."""
    lines = f.read_text().splitlines()
    marks = {m: i + 1 for i, l in enumerate(lines) for m in re.findall(r"//.*@(\w+)", l)}
    cases = re.findall(r"//\s*reorder\s+(\w+):\s*(\w+)\s+(\w+)\s+(\w+)", f.read_text())
    bad = 0
    for func in dict.fromkeys(c[0] for c in cases):
        mine = [c for c in cases if c[0] == func]
        cmd = [sys.executable, str(ADBG), "reorder", str(f), "--func", func]
        for _, a, b, _ in mine: cmd += ["--query", f"{marks[a]},{marks[b]}"]
        out = subprocess.run(cmd, capture_output=True, text=True).stdout
        got = [v for l in out.splitlines() for k, v in RESULTS.items() if k in l]
        for i, (_, a, b, want) in enumerate(mine):
            status = got[i] if i < len(got) else "missing"
            ok = status == want
            bad += not ok
            print(f"{'ok  ' if ok else 'BAD '} {f.relative_to(ROOT)}::{func} {a} {b}  {status}"
                  f"{'' if ok else f'  (expected {want})'}", flush=True)
    return len(cases), bad


if __name__ == "__main__":
    sys.exit(main())
