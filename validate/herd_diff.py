#!/usr/bin/env python3
"""Compares atomicdbg with herd7 on C11 litmus tests.

For each test, herd7 lists the final states the reference model allows, and
says whether a data race makes the test undefined. atomicdbg must list the same
states, or report the race. It searches exhaustively, and records states with
ADBG_OBSERVE. Each execution it explores is also checked against the axioms
(axioms.py).

  validate/herd_diff.py [--model rc11|c++] [--cat FILE] [--jobs N] DIR_OR_FILE...
  validate/herd_diff.py --arch aarch64|x86|riscv DIR_OR_FILE...

With --arch, herd7 runs its model of that architecture, on the test compiled
with the standard mappings (mappings.py). atomicdbg runs with --model ARCH, and
must allow every state the hardware model allows. It may allow more, because
the compiler may reorder.

validate/expected-MODEL.txt lists the known differences with their reasons. Any
other difference makes the run fail. classify() names the kinds of difference.
"""
import argparse, collections, concurrent.futures, dataclasses, hashlib, json, os, pathlib, re, sys, tempfile, threading

import adbg_run, herd7, litmus, mappings, report, verdict

ROOT = adbg_run.ROOT
CATS = {"rc11": "rc11-cpp20.cat", "c++": "cpp20-promising.cat"}
CHUNK = 40  # tests per program
RMW = re.compile(r"\batomic_(exchange|fetch_|compare_exchange)")
HARMLESS = {"not_translated", "allows_more_than_hardware", "race_extra"}  # with --arch


def classify(herd, ours, arch=None):
    """(kind, details) of the comparison of herd7's Answer, or the exception
    that stands for it, with atomicdbg's Result. The kinds are
    match                      the same states, or the same data race
    unsound                    atomicdbg finds a state that herd7 does not
    incomplete                 atomicdbg misses a state
    race_missed, race_extra    only one of them reports a data race
    count_differs              the same states, but another number of executions
    not_exhaustive             atomicdbg's search was limited
    inconsistent_graph         an execution of atomicdbg breaks an axiom
    graphs_unchecked           not every execution was checked against the axioms
    herd_error, adbg_STATUS    there is no result to compare
    and with --arch
    not_translated             there is no mapping for the test
    hardware_allows_more       atomicdbg misses a state of the hardware model
    allows_more_than_hardware  atomicdbg finds a state that the hardware model does not"""
    if ours.inconsistent: return "inconsistent_graph", ours.inconsistent[0]
    if ours.unchecked: return "graphs_unchecked", f"{ours.unchecked} of {ours.executions}"
    if isinstance(herd, litmus.Unsupported): return "not_translated", str(herd)
    if isinstance(herd, herd7.Error): return "herd_error", str(herd)
    race = ours.status == "data_race"
    if herd.undefined: return ("match", "") if race else ("race_missed", ours.status)
    if race: return "race_extra", ""
    if ours.status != "ok": return "adbg_" + ours.status, ours.message
    extra, missing = ours.states - herd.states, herd.states - ours.states
    states = "; ".join([f"atomicdbg only: {litmus.fmt(s)}" for s in extra] + [f"herd7 only: {litmus.fmt(s)}" for s in missing])
    if extra and not arch: return "unsound", states
    if not ours.exhaustive: return "not_exhaustive", ours.how
    if missing: return "hardware_allows_more" if arch else "incomplete", states
    if extra: return "allows_more_than_hardware", states
    if not arch and None not in (ours.executions, herd.executions) and ours.executions != herd.executions:
        return "count_differs", f"atomicdbg {ours.executions} executions, herd7 {herd.executions}"
    return "match", ""


def run_herd(t, cat, arch, work):
    """herd7's Answer for test t, or the exception that says why there is none."""
    try:
        if not arch: return herd7.run(t.file, cat)
        text, names = mappings.translate(t, arch)
        path = work / f"{litmus.ident(t.name)}.{arch}.litmus"
        path.write_text(text)
        return herd7.run(path, cat, lambda name: names.get(name, name))
    except (litmus.Unsupported, herd7.Error) as e:
        return e


class Cache:
    """Finished answers, in a JSON lines file. herd7's depend on the test, the
    model and the translation. atomicdbg's are kept only at a clean revision."""
    TYPES = {t.__name__: t for t in (adbg_run.Result, herd7.Answer, herd7.Error, litmus.Unsupported)}

    def __init__(self, path, model, cat, check):
        self.path, self.lock, self.found = path and pathlib.Path(path), threading.Lock(), {}
        files = [ROOT / "validate" / f for f in ("mappings.py", "litmus.py", "herd7.py")]
        if cat: files += [*sorted(herd7.CAT.glob("*.cat")), *filter(pathlib.Path.exists, [pathlib.Path(cat)])]
        rev = report.revision()
        self.context = {"herd": repr((model, cat, [f.read_bytes() for f in files])),
                        "adbg": repr((model, check, rev)) if rev and "dirty" not in rev else None}
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                try: key, value = json.loads(line)
                except ValueError: continue  # a line cut off by a restart
                self.found[key] = value

    def key(self, side, t):
        context = self.context[side]
        return context and hashlib.sha1(repr((side, context, t.file.read_bytes())).encode()).hexdigest()

    def get(self, side, t):
        """The answer of `side`, "herd" or "adbg", for test t, or None."""
        if not (found := self.found.get(self.key(side, t))): return None
        name, value = found
        if isinstance(value, str): return self.TYPES[name](value)
        return self.TYPES[name](**{**value, "states": frozenset(map(litmus.state, value["states"]))})

    def put(self, side, t, answer):
        """Keeps an answer that another run would give too."""
        if not self.path or not (key := self.key(side, t)): return
        if isinstance(answer, adbg_run.Result) and (answer.status == "timeout" or answer.unchecked): return
        value = str(answer)
        if not isinstance(answer, Exception):
            value = {**dataclasses.asdict(answer), "states": sorted(map(litmus.fmt, answer.states))}
        with self.lock, self.path.open("a") as out: out.write(json.dumps([key, [type(answer).__name__, value]]) + "\n")


def run_all(tests, model, cat, arch, jobs, cache, known, check):
    """({tag: herd7's Answer or an exception}, {tag: atomicdbg's Result}). known has Results to use as they are."""
    herd, ours = {}, dict(known)
    # On disk, as the graphs are large. Python checks the axioms, so that needs processes.
    with (tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp, concurrent.futures.ProcessPoolExecutor(jobs) as pool,
          concurrent.futures.ThreadPoolExecutor(jobs) as ex):
        work = pathlib.Path(tmp)

        def one_herd(tag):
            if (r := cache.get("herd", tests[tag])) is None: cache.put("herd", tests[tag], r := run_herd(tests[tag], cat, arch, work))
            herd[tag] = r

        def some_adbg(tags):
            for tag, r in adbg_run.run_tests({t: tests[t].source for t in tags}, model, work, pool if check else None).items():
                cache.put("adbg", tests[tag], r)
                ours[tag] = r

        for tag, t in tests.items():
            if tag not in ours and (r := cache.get("adbg", t)) is not None: ours[tag] = r
        todo = [t for t in tests if t not in ours]
        jobs = [ex.submit(one_herd, t) for t in tests]
        jobs += [ex.submit(some_adbg, todo[i:i + CHUNK]) for i in range(0, len(todo), CHUNK)]
        for j in concurrent.futures.as_completed(jobs): j.result()
    return herd, ours


def without_rmws(path, tests):
    """Results of tests without RMWs from a Report on another hardware model: the models differ only in RMWs."""
    old = report.load(path, mappings.ARCHS).tests
    return {tag: adbg_run.Result(r.status, how=r.how, executions=r.executions, states=r.states) for tag, t in tests.items()
            if not RMW.search(t.file.read_text()) and (r := old.get(t.name))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--model", default="rc11", choices=sorted(CATS))
    ap.add_argument("--arch", choices=sorted(mappings.ARCHS), help="compare with herd7's model of this hardware")
    ap.add_argument("--cat", help="herd7 model (default: validate/cat/ for --model)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--expected", help="known differences (default validate/expected-MODEL.txt)")
    ap.add_argument("--report", metavar="FILE", help="write the full comparison as JSON")
    ap.add_argument("--no-check", action="store_true", help="do not check each execution graph against the axioms")
    ap.add_argument("--cache", metavar="FILE",
                    help="JSON lines of finished results, appended as they finish and reused by a rerun "
                         "(atomicdbg's only at the same git revision with a clean tree)")
    ap.add_argument("--racy", action="store_true",
                    help="check racy scopes: atomicdbg gets plain variables in racy scopes for the locations with only relaxed "
                         "loads and stores. Tests without any are left out")
    ap.add_argument("--adbg-from", metavar="REPORT",
                    help="take atomicdbg's results for tests without RMWs from an earlier --report of another "
                         "hardware model instead of running them (they differ only in RMWs)")
    a = ap.parse_args()
    if a.adbg_from and not a.arch: ap.error("--adbg-from needs --arch")
    model = a.arch or a.model
    cat = a.cat or (None if a.arch else CATS[model])
    expected = verdict.expected(pathlib.Path(a.expected or ROOT / f"validate/expected-{model}.txt"))
    tests, unsupported = litmus.load(a.paths, litmus.racy) if a.racy else litmus.load(a.paths)
    known = without_rmws(a.adbg_from, tests) if a.adbg_from else {}
    herd, ours = run_all(tests, model, cat, a.arch, a.jobs, Cache(a.cache, model, cat, (not a.no_check, a.racy)), known, not a.no_check)

    diffs, results, counts = [], {}, collections.Counter()
    for tag, t in tests.items():
        h, r = herd[tag], ours[tag]
        answered = isinstance(h, herd7.Answer)
        results[t.name] = report.Test(t.file, r.status, r.how, r.executions, r.states, h.executions if answered else None,
                                      h.states if answered else frozenset())
        kind, info = classify(h, r, a.arch)
        counts[kind] += 1
        if kind != "match": diffs.append(dict(test=t.name, file=str(t.file), kind=kind, info=info, expected=expected.get(t.name)))
    if a.report: report.Report(model, cat, results, dict(counts), diffs, unsupported).save(a.report)

    print(f"herd7 {cat or a.arch} vs atomicdbg --model {model}: {len(tests)} tests, {len(unsupported)} outside the supported C subset")
    for kind, n in sorted(counts.items()): print(f"  {kind}: {n}")
    if not a.no_check: print(f"  execution graphs checked: {sum(r.graphs or 0 for r in ours.values())}")
    differs = {d["test"] for d in diffs}
    for name in sorted(expected.keys() & results.keys() - differs): print(f"  expected difference no longer seen: {name}")
    new = [d for d in diffs if d["expected"] != d["kind"] and not (a.arch and d["kind"] in HARMLESS)]
    none = {"not_translated", "herd_error"} | {k for k in counts if k.startswith("adbg_")}
    return verdict.finish(sum(n for k, n in counts.items() if k not in none), [f"{d['kind']}  {d['test']}  {d['info'][:300]}" for d in new])


if __name__ == "__main__":
    sys.exit(main())
