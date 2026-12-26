"""Runs atomicdbg, for the validation scripts and tests/run.py."""
import dataclasses, json, pathlib, subprocess, sys, tempfile

import axioms, litmus

ROOT = pathlib.Path(__file__).resolve().parent.parent
ADBG = ROOT / "adbg"
TIMEOUT = 3600  # seconds for one run of run_tests


@dataclasses.dataclass
class Result:
    """What atomicdbg found out about one test."""
    status: str                       # "ok", "incomplete", or the kind of failure
    message: str = ""                 # what failed
    how: str = ""                     # of a pass: how far the search went, "exhaustive" or the limits it met
    limits: list = ()                 # of a pass: the kinds of those limits (docs/json-format.md)
    complete: bool = False            # the search finished, perhaps within limits
    executions: int = 0
    cut_off: int = 0                  # how many of them were cut off
    states: frozenset = frozenset()   # the ADBG_OBSERVE values, a litmus.state for each outcome
    analysis: tuple | None = None     # reads that need no promises, may need them, are not covered
    # With an axiom check of the execution graphs:
    graphs: int | None = None         # number checked
    inconsistent: list = ()           # the first broken axiom of each inconsistent graph

    @property
    def exhaustive(self):
        return self.how == "exhaustive"

    @property
    def unchecked(self):
        """The number of executions whose graph should have been checked and was not."""
        return max(0, self.executions - self.cut_off - self.graphs) if self.graphs is not None else 0


def read(line):
    """(test, Result) from a line of a --results file."""
    r = json.loads(line)
    how = r.get("how", "")
    if not r["outcomes_complete"]: how += "; not all outcomes were recorded"
    if not r["deterministic"]: how += "; the test is not deterministic"
    a = r.get("promise_analysis")
    return r["test"], Result(status="incomplete" if r["result"] == "incomplete" else r["status"], message=r["message"], how=how,
                             limits=r.get("limit_kinds", []), complete=r["complete"], executions=r["executions"], cut_off=r["cut_off"],
                             states=frozenset(frozenset(o.items()) for o in r["outcomes"] if o),
                             analysis=a and (a["cleared"], a["may"], a["uncovered"]))


def check(file, *args, timeout=600, env=None):
    """Runs `adbg check FILE ARGS...`. Returns ({test: Result}, its output). A
    test without a result means that adbg failed."""
    with tempfile.TemporaryDirectory() as tmp:
        results = pathlib.Path(tmp) / "results.jsonl"
        r = subprocess.run([sys.executable, str(ADBG), "check", str(file), "--results", str(results), *map(str, args)],
                           capture_output=True, text=True, timeout=timeout, env=env)
        lines = results.read_text().splitlines() if results.exists() else []
    return dict(map(read, lines)), r.stdout + r.stderr


def check_graphs(path):
    """{test: (graphs checked, the first broken axiom of each inconsistent one)}
    for a --graphs file. A line cut off with its writer does not count."""
    found = {}
    with open(path) as f:
        for line in f:
            try:
                g = json.loads(line)
            except json.JSONDecodeError:
                continue
            n, bad = found.get(g["test"], (0, []))
            problems = axioms.Graph(g).check(g["base_model"], g["status"])
            found[g["test"]] = n + 1, bad + [p["message"] for p in problems[:1]]
    return found


def run_tests(tests, model, work, pool=None):
    """Searches ADBG_TESTs exhaustively. tests is {name: source}; they are
    compiled together, after litmus.PRELUDE. Returns {name: Result}, with
    status "timeout" or "build_error" for a test without an answer. With a
    process pool, every execution graph is also checked against the axioms."""
    name = next(iter(tests))
    source, graphs = work / f"{name}.cpp", work / f"{name}.jsonl"
    source.write_text(litmus.PRELUDE + "\n".join(tests.values()))
    graphs.unlink(missing_ok=True)
    try:
        results, output = check(source, "--std=c++23", "--bound", -1, "--model", model, "--max-execs", 200000,
                                *(["--graphs", graphs] if pool else []), timeout=TIMEOUT)
        failure, part = Result("build_error", output[-500:]), (len(tests) + 1) // 2
    except subprocess.TimeoutExpired:  # then run the tests one by one to find the slow ones
        results, failure, part = {}, Result("timeout", f"no result after {TIMEOUT} s"), 1
    if pool:
        found = pool.submit(check_graphs, str(graphs)).result() if graphs.exists() else {}
        for t, r in results.items(): r.graphs, r.inconsistent = found.get(t, (0, []))
        graphs.unlink(missing_ok=True)  # can be hundreds of MB
    missing = [t for t in tests if t not in results]
    if missing == [name] == list(tests): return {name: failure}
    for i in range(0, len(missing), part):
        results |= run_tests({t: tests[t] for t in missing[i:i + part]}, model, work, pool)
    return results
