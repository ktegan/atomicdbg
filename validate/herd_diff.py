#!/usr/bin/env python3
"""Compares atomicdbg with herd7 on C11 litmus tests.

For each test, herd7 lists the final states the reference model allows, and
says whether a data race makes the test undefined. atomicdbg must list the same
states, or report the race. It searches exhaustively, and records states with
ADBG_OBSERVE.

  validate/herd_diff.py [--model rc11|c++] [--cat FILE] [--jobs N] DIR_OR_FILE...
  validate/herd_diff.py --arch aarch64|x86|riscv DIR_OR_FILE...

"unsound" means atomicdbg finds a state that herd7 does not. "incomplete" means
it misses one.

With --arch, herd7 runs its model of that architecture, on the test compiled
with the standard mappings (asm.py). atomicdbg runs with --model ARCH, and must
allow every state the hardware model allows. It may allow more, because the
compiler may reorder.

validate/expected-MODEL.txt lists the known differences with their reasons. Any
other difference makes the run fail.
"""
import argparse, concurrent.futures, hashlib, json, os, pathlib, re, subprocess, sys, tempfile, threading
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import asm, axioms, litmus

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATS = {"rc11": "rc11-cpp20.cat", "c++": "cpp20-promising.cat"}
CHUNK = 40
RMW = re.compile(r"\batomic_(exchange|fetch_|compare_exchange)")  # the hardware models differ only in RMWs
TIMEOUT = 3600  # seconds for one adbg run (a chunk, or one test)
CHECKERS = None  # process pool for check_graphs: the axioms are pure Python


def check_graphs(path, tests):
    """{test: [first problem of each inconsistent graph]} and the count of
    cut-off lines in a graph file."""
    bad, unreadable = {}, 0
    for line in open(path):
        try:
            g = json.loads(line)
        except json.JSONDecodeError:  # cut off: the writing child was killed
            unreadable += 1
            continue
        if g["test"] in tests and (probs := axioms.Graph(g).check(g["model"], g["status"])):
            bad.setdefault(g["test"], []).append(probs[0]["message"])
    return bad, unreadable


def herd(path, cat, t=None, arch=None, work=None):
    """States herd7 allows and its number of executions. With arch, test t is translated to that
    architecture first and register names are mapped back."""
    names = {}
    if arch:
        try:
            text, names = asm.translate(t, arch)
        except litmus.Unsupported as e:
            return dict(error=f"not translated to {arch}: {e}", unsupported=True)
        path = work / (litmus.ident(t["name"]) + f".{arch}.litmus")
        path.write_text(text)
    r = subprocess.run(["herd7", "-I", str(ROOT / "validate/cat")] + (["-model", cat] if cat else []) + [str(path)],
                       capture_output=True, text=True, timeout=600)
    lines = r.stdout.splitlines()
    for i, l in enumerate(lines):
        if l.startswith("States "):
            n = int(l.split()[1])
            try:
                states = {frozenset((names.get(k, k), v) for k, v in state(x)) for x in lines[i + 1:i + 1 + n]}
            except ValueError:  # a symbolic value: it depends only on itself
                return dict(error="a value out of thin air")
            pn = re.search(r"Positive: (\d+) Negative: (\d+)", r.stdout)
            return dict(states=states, undef=any(x.strip() in ("Undef", "Flag *undef*") for x in lines),
                        execs=pn and int(pn[1]) + int(pn[2]))
    return dict(error=(r.stderr or r.stdout).strip()[-300:])


def state(text):
    """'1:r0=0; x=1;' -> frozenset of (name, value)."""
    return frozenset((k.strip().strip("[]"), int(v)) for k, v in
                     (kv.split("=") for kv in text.strip().rstrip(";").split(";") if kv.strip()))


def run_adbg(tests, model, work, check):
    """tests: [(tag, source)]. Returns {tag: result}. With check, every
    execution graph is also checked against the axioms (axioms.py)."""
    src = litmus.PRELUDE + "\n".join(s for _, s in tests)
    f = work / f"{tests[0][0]}.cpp"
    f.write_text(src)
    graphs = work / f"{tests[0][0]}.jsonl"
    graphs.unlink(missing_ok=True)
    try:
        r = subprocess.run([str(ROOT / "adbg"), "check", str(f), "--std=c++23", "--bound", "-1", "--model", model,
                            "--max-execs", "200000"] + (["--graphs", str(graphs)] if check else []),
                           capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:  # run the tests one by one to find the slow ones
        graphs.unlink(missing_ok=True)
        if len(tests) == 1: return {tests[0][0]: dict(status="timeout", detail=f"no result after {TIMEOUT} s")}
        res = {}
        for t in tests:
            r2 = run_adbg([t], model, work, check)
            res["_unreadable"] = res.get("_unreadable", 0) + r2.pop("_unreadable", 0)
            res.update(r2)
        return res
    res, cur = {}, None
    for l in r.stdout.splitlines():
        if m := re.match(r"PASS  (\S+)  (\d+) executions \((.*)\)", l):
            cur = res[m[1]] = dict(status="ok", states=set(), how=m[3], execs=int(m[2]))
        elif m := re.match(r"FAIL  (\S+)  \((\w+),", l):
            cur = res[m[1]] = dict(status=m[2])
        elif m := re.match(r"INCOMPLETE  (\S+)", l):
            cur = res[m[1]] = dict(status="incomplete")
        elif cur is not None and "states" in cur and re.match(r"\s{8}\S.*;$", l):
            cur["states"].add(state(l))
    if check and graphs.exists():
        bad, res["_unreadable"] = CHECKERS.submit(check_graphs, str(graphs), set(res)).result()
        for t, msgs in bad.items(): res[t]["inconsistent"] = msgs
        graphs.unlink()  # can be hundreds of MB
    missing = [t for t, _ in tests if t not in res]
    if missing and len(tests) > 1:  # a compile error: split to find it
        h = len(tests) // 2
        for part in (tests[:h], tests[h:]):
            r2 = run_adbg(part, model, work, check)
            res["_unreadable"] = res.get("_unreadable", 0) + r2.pop("_unreadable", 0)
            res.update(r2)
    elif missing:
        res[tests[0][0]] = dict(status="build_error", detail=(r.stderr + r.stdout)[-500:])
    return res


class Cache:
    """Results by kind ("herd" or "adbg") and test file contents, kept in a JSON lines file."""

    def __init__(self, path, model, cat, check):
        self.path, self.lock, self.d = path and pathlib.Path(path), threading.Lock(), {}
        rev = subprocess.run(["git", "-C", str(ROOT), "describe", "--always", "--dirty"], capture_output=True, text=True).stdout.strip()
        tr = [(ROOT / "validate" / f).read_bytes() for f in ("asm.py", "litmus.py")]  # the translation to herd7's input
        if cat:  # and the model with the files it includes
            tr += [p.read_bytes() for p in sorted((ROOT / "validate" / "cat").glob("*.cat"))]
            if pathlib.Path(cat).exists(): tr.append(pathlib.Path(cat).read_bytes())
        self.ctx = {"herd": repr((model, cat, tr)), "adbg": repr((model, check, rev)) if rev and "dirty" not in rev else None}
        if self.path and self.path.exists():
            for l in self.path.read_text().splitlines():
                try: k, v = json.loads(l)
                except ValueError: continue  # a line cut off by a restart
                self.d[k] = v

    def key(self, kind, f):
        ctx = self.ctx[kind]
        return ctx and hashlib.sha1(repr((kind, ctx, pathlib.Path(f).read_bytes())).encode()).hexdigest()

    def get(self, kind, f):
        v = self.d.get(self.key(kind, f)) if self.path else None
        return v and {**v, "states": {frozenset(map(tuple, s)) for s in v["states"]}} if v and "states" in v else v

    def put(self, kind, f, r):
        if self.path and r.get("status") != "timeout" and (k := self.key(kind, f)):
            v = {**r, "states": [sorted(s) for s in r["states"]]} if "states" in r else r
            with self.lock, self.path.open("a") as out: out.write(json.dumps([k, v]) + "\n")
        return r


def fmt(st):
    return " ".join(f"{k}={v};" for k, v in sorted(st))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--model", default="rc11", choices=sorted(CATS))
    ap.add_argument("--arch", choices=sorted(asm.ARCHS), help="compare with herd7's model of this hardware")
    ap.add_argument("--cat", help="herd7 model (default: validate/cat/ for --model)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--expected", help="known differences (default validate/expected-MODEL.txt)")
    ap.add_argument("--report", help="write the full comparison as JSON")
    ap.add_argument("--no-check", action="store_true", help="do not check each execution graph against the axioms")
    ap.add_argument("--cache", metavar="FILE",
                    help="JSON lines of finished results, appended as they finish and reused by a rerun "
                         "(atomicdbg's only at the same git revision with a clean tree)")
    ap.add_argument("--adbg-from", metavar="REPORT",
                    help="take atomicdbg's results for tests without RMWs from an earlier --report of another "
                         "hardware model instead of running them (they differ only in RMWs)")
    a = ap.parse_args()
    if a.arch: a.model = a.arch
    cat = a.cat or (None if a.arch else CATS[a.model])
    files = sorted(p for x in a.paths for p in ([pathlib.Path(x)] if x.endswith(".litmus") else pathlib.Path(x).rglob("*.litmus")))
    exp_file = pathlib.Path(a.expected or ROOT / f"validate/expected-{a.model}.txt")
    expected = {}
    if exp_file.exists():
        for l in exp_file.read_text().splitlines():
            l = l.split("#")[0].strip()
            if l: name, kind, _ = l.split(None, 2); expected[name] = kind

    tests, unsupported = {}, {}
    for f in files:
        try:
            t = litmus.parse(f.read_text())
        except litmus.Unsupported as e:
            unsupported[f.stem] = str(e); continue
        tag = "t" + str(len(tests)) + "_" + litmus.ident(t["name"])[:60]
        try:
            tests[tag] = (t, f, litmus.translate(t, tag))
        except litmus.Unsupported as e:
            unsupported[t["name"]] = str(e)

    cache = Cache(a.cache, a.model, cat, not a.no_check)
    global CHECKERS
    CHECKERS = concurrent.futures.ProcessPoolExecutor(a.jobs)
    with CHECKERS, concurrent.futures.ThreadPoolExecutor(a.jobs) as ex, tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:  # on disk: graphs are large
        def herd_cached(tag, t, f):
            if (r := cache.get("herd", f)) is None: r = cache.put("herd", f, herd(f, cat, t, a.arch, pathlib.Path(tmp)))
            return r
        hf = {tag: ex.submit(herd_cached, tag, t, f) for tag, (t, f, _) in tests.items()}
        adbg = {}
        for tag, (_, f, _) in tests.items():
            if (r := cache.get("adbg", f)) is not None: adbg[tag] = r
        if a.adbg_from:
            old = json.loads(pathlib.Path(a.adbg_from).read_text())["results"]
            for tag, (t, f, _) in tests.items():
                if tag not in adbg and not RMW.search(f.read_text()) and (r := old.get(t["name"])):
                    adbg[tag] = dict(status=r["adbg_status"], states={state(x) for x in r["adbg"]}, how=r.get("adbg_how", "exhaustive"))
        tags = [t for t in tests if t not in adbg]
        chunks = [tags[i:i + CHUNK] for i in range(0, len(tags), CHUNK)]
        af = [ex.submit(run_adbg, [(t, tests[t][2]) for t in c], a.model, pathlib.Path(tmp), not a.no_check) for c in chunks]
        for x in concurrent.futures.as_completed(af):
            r = x.result()
            adbg["_unreadable"] = adbg.get("_unreadable", 0) + r.pop("_unreadable", 0)
            for t, v in r.items():
                if t in tests: cache.put("adbg", tests[t][1], v)
            adbg.update(r)
        hres = {t: x.result() for t, x in hf.items()}

    counts, diffs, results = {}, [], {}
    for tag, (t, f, _) in tests.items():
        h, d, name = hres[tag], adbg.get(tag, dict(status="missing")), t["name"]
        results[name] = dict(file=str(f), adbg_status=d["status"], adbg_how=d.get("how", ""),
                             adbg_execs=d.get("execs"), herd_execs=h.get("execs"),
                             adbg=sorted(fmt(x) for x in d.get("states", ())),
                             herd=sorted(fmt(x) for x in h.get("states", ())))
        if h.get("unsupported"): kind, info = "not_translated", h["error"]
        elif "error" in h: kind, info = "herd_error", h["error"]
        elif h["undef"]: kind, info = ("match", "") if d["status"] == "data_race" else ("race_missed", d["status"])
        elif d["status"] == "data_race": kind, info = "race_extra", ""
        elif d["status"] != "ok": kind, info = "adbg_" + d["status"], d.get("detail", "")
        else:
            extra, missing = d["states"] - h["states"], h["states"] - d["states"]
            if a.arch:  # the hardware model must not allow more than atomicdbg
                kind = "hardware_allows_more" if missing else "allows_more_than_hardware" if extra else "match"
            else:
                kind = "unsound" if extra else "incomplete" if missing else "match"
            info = "; ".join([f"atomicdbg only: {fmt(s)}" for s in extra] + [f"herd only: {fmt(s)}" for s in missing])
            if d.get("how", "exhaustive") != "exhaustive": kind, info = "not_exhaustive", d["how"]
            if kind == "match" and not a.arch and None not in (d.get("execs"), h.get("execs")) and d["execs"] != h["execs"]:
                kind, info = "count_differs", f"atomicdbg {d['execs']} executions, herd7 {h['execs']}"
        if d.get("inconsistent"): kind, info = "inconsistent_graph", d["inconsistent"][0]
        counts[kind] = counts.get(kind, 0) + 1
        if kind != "match": diffs.append(dict(test=name, file=str(f), kind=kind, info=info, expected=expected.get(name)))

    print(f"herd7 {cat or a.arch} vs atomicdbg --model {a.model}: {len(tests)} tests, {len(unsupported)} not translated")
    for k, n in sorted(counts.items()): print(f"  {k}: {n}")
    if adbg.get("_unreadable"): print(f"  execution graphs cut off and not checked: {adbg['_unreadable']}")
    benign = {"not_translated", "allows_more_than_hardware"}
    if a.arch: benign.add("race_extra")  # a C++ data race stays undefined behaviour; hardware models have no races
    new = [x for x in diffs if x["expected"] != x["kind"] and x["kind"] not in benign]
    for x in new[:40]: print(f"  NEW {x['kind']}  {x['test']}  {x['info'][:300]}")
    if len(new) > 40: print(f"  ... {len(new) - 40} more")
    gone = sorted(set(expected) & set(results) - {x["test"] for x in diffs})
    for g in gone: print(f"  expected difference no longer seen: {g}")
    if a.report:
        pathlib.Path(a.report).write_text(json.dumps(dict(cat=cat, model=a.model, counts=counts, diffs=diffs,
                                                          unsupported=unsupported, results=results), indent=1))
    if not tests: print("  no tests found")
    return 1 if new or adbg.get("_unreadable") or not tests else 0


if __name__ == "__main__":
    sys.exit(main())
