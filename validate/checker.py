"""Runs `adbg check` and reads its result lines. Used by the validation scripts and tests/run.py."""
import pathlib, re, subprocess, sys

ADBG = pathlib.Path(__file__).resolve().parent.parent / "adbg"


def parse(out):
    """{test: result} from the output of `adbg check`. A result has
    status    "ok", "incomplete", or the kind of failure
    how       what the search covered, as printed, for status ok
    execs     number of executions, for status ok
    outcomes  the outcome lines, "name=value; ..."
    analysis  reads that need no promises, may need them, are not covered; None if not printed
    detail    the message of a failure"""
    res, cur = {}, None
    for l in out.splitlines():
        if m := re.match(r"(PASS|FAIL|INCOMPLETE)  (\S+)", l):
            cur = res[m[2]] = dict(status="incomplete", how="", execs=0, outcomes=[], analysis=None, detail="")
            rest = l[m.end():]
            if m[1] == "PASS":
                m = re.match(r"  (\d+) executions \((.*)\)", rest)
                cur.update(status="ok", execs=int(m[1]), how=m[2])
            elif m[1] == "FAIL":
                cur["status"] = re.match(r"  \((\w+)", rest)[1]
            else:
                cur["detail"] = rest.strip()
        elif cur is None: continue
        elif re.match(r"\s{8}\S.*;$", l): cur["outcomes"].append(l.strip())
        elif m := re.match(r"\s+promise analysis: (\d+) reads need no.*?, (\d+) may, (\d+) not covered", l):
            cur["analysis"] = tuple(map(int, m.groups()))
        elif cur["status"] != "ok" and not cur["detail"]: cur["detail"] = l.strip()
    return res


def check(file, *args, timeout=600, env=None):
    """Runs `adbg check FILE ARGS...`. Returns (results, stdout, stderr)."""
    r = subprocess.run([sys.executable, str(ADBG), "check", str(file), *map(str, args)],
                       capture_output=True, text=True, timeout=timeout, env=env)
    return parse(r.stdout), r.stdout, r.stderr
