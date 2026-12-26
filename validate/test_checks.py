#!/usr/bin/env python3
"""Unit tests of how the validation scripts judge results: each kind of
difference is recognized, and a check that compared nothing does not pass."""
import contextlib, io, json, pathlib, sys, tempfile

import adbg_run, analysis_fuzz, herd7, herd_diff, litmus, verdict

A, B = (litmus.state(f"x={v};") for v in (0, 1))


def ours(*states, status="ok", how="exhaustive", complete=True, executions=2, **more):
    return adbg_run.Result(status, how=how, complete=complete, executions=executions, states=frozenset(states), **more)


def theirs(*states, undefined=False, executions=2):
    return herd7.Answer(frozenset(states), undefined, executions, "Sometimes")


def classify():
    cut = dict(how="exhaustive up to 2 preemptions", limits=["bound"])
    cases = [
        ("match", theirs(A, B), ours(A, B), None),
        ("match", theirs(undefined=True), ours(status="data_race"), None),
        ("unsound", theirs(A), ours(A, B), None),
        ("unsound", theirs(A), ours(A, B, **cut), None),  # a limit does not excuse a state too many
        ("incomplete", theirs(A, B), ours(A), None),
        ("not_exhaustive", theirs(A, B), ours(A, **cut), None),
        ("count_differs", theirs(A), ours(A, executions=3), None),
        ("race_missed", theirs(A, undefined=True), ours(A), None),
        ("race_extra", theirs(A), ours(status="data_race"), None),
        ("adbg_timeout", theirs(A), ours(status="timeout"), None),
        ("herd_error", herd7.Error("no output"), ours(A), None),
        ("inconsistent_graph", theirs(A), ours(A, graphs=2, inconsistent=["coherence"]), None),
        ("graphs_unchecked", theirs(A), ours(A, graphs=1), None),
        ("match", theirs(A), ours(A, graphs=1, cut_off=1), None),  # an execution cut off has no graph
        ("not_translated", litmus.Unsupported("fetch_add"), ours(A), "x86"),
        ("hardware_allows_more", theirs(A, B), ours(A), "x86"),
        ("allows_more_than_hardware", theirs(A), ours(A, B), "x86"),
        ("match", theirs(A), ours(A, executions=9), "x86"),
    ]
    return [f"{want}: got {got}" for want, h, r, arch in cases if (got := herd_diff.classify(h, r, arch)[0]) != want]


def compare():
    stopped, capped = dict(how="stopped", complete=False), dict(how="exhaustive up to ...", limits=["offers"])
    wrong = ours(status="error", message="the promise analysis is wrong about x")
    cases = [  # with the analysis, without it, then the field of the Comparison that must be set
        (ours(A), ours(A), None),
        (ours(A), ours(A, B), "difference"),
        (ours(A, B), ours(A), "difference"),
        (ours(A), ours(A, executions=3), "difference"),
        (ours(A), ours(status="assertion"), "difference"),
        (wrong, wrong, "difference"),
        (None, ours(A), "difference"),
        (ours(A), ours(A, B, **stopped), "inconclusive"),
        (ours(status="hang"), ours(A), "inconclusive"),
        (ours(A, B), ours(A, **capped), "subset"),
        (ours(A), ours(A, B, **capped), "difference"),
    ]
    bad = []
    for k, (fast, slow, want) in enumerate(cases):
        c = analysis_fuzz.compare(fast, slow)
        got = next((f for f in ("difference", "inconclusive", "subset") if getattr(c, f)), None)
        if got != want: bad.append(f"compare case {k}: expected {want}, got {got} {c.difference}")
    if analysis_fuzz.compare(None, ours(A)).caught: bad.append("a crash counts as a planted bug that was caught")
    return bad


def finish():
    cases = [((1, []), 0), ((0, []), 1), ((1, ["a"]), 1), ((1, [], {"no herd7": 1}), 1), ((1, [], {"no herd7": 1}, ["no herd7"]), 0),
             ((1, [], {"no herd7": 0}), 0)]
    with contextlib.redirect_stdout(io.StringIO()):
        return [f"finish{args}: got {got}, expected {want}" for args, want in cases if (got := verdict.finish(*args)) != want]


def cut_graphs():
    """A graph cut off with its writer does not count as checked."""
    graph = json.dumps(dict(test="t", status="ok", base_model="rc11", events=[], locations=[]))
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "g.jsonl"
        f.write_text(graph + "\n" + graph[:40] + "\n")
        found = adbg_run.check_graphs(f)
    return [] if found == {"t": (1, [])} else [f"check_graphs: {found}"]


def main():
    bad = [b for test in (classify, compare, finish, cut_graphs) for b in test()]
    for b in bad: print(f"FAIL {b}")
    print("checks judge as expected" if not bad else f"{len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
