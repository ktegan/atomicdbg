#!/usr/bin/env python3
"""Checks atomicdbg --model c++ against two published models.

  validate/bounds.py [--jobs N] [--report FILE] [--adbg-from REPORT] [DIR_OR_FILE...]   (default: validate/models)

The C++20 axioms (herd7, cat/cpp20.cat) must allow every final state
atomicdbg finds. atomicdbg must find every final state that IMM allows (GenMC
--imm). IMM is a model of the hardware C++ compiles to.

GenMC's IMM uses RC11's weaker rule for seq_cst accesses. So states that
rc11.cat allows and C++20 forbids are ignored.

The summary counts the states atomicdbg allows beyond RC11, and how many of
them IMM allows.

A test with an "Expect=" line is also checked against that line, one verdict
per model on its final condition: A allowed, F forbidden, - not checked.
  rc11.cat   herd7's own rc11.cat
  rc11       cat/rc11-cpp20.cat and atomicdbg --model rc11
  cpp20      cat/cpp20.cat
  promising  cat/cpp20-promising.cat
  imm        GenMC --imm
  c++        atomicdbg --model c++
AArch64 tests have an "Expect: Never" or "Expect: Sometimes" comment, checked
with herd7's own AArch64 model.
Checks that need herd7 or GenMC are skipped, with a note, if it is missing.
"""
import argparse, collections, concurrent.futures, dataclasses, json, os, pathlib, re, shutil, sys, tempfile

import adbg_run, genmc, herd7, litmus, report, verdict

ROOT = adbg_run.ROOT
CATS = {"rc11.cat": "rc11.cat", "rc11": "rc11-cpp20.cat", "cpp20": "cpp20.cat", "promising": "cpp20-promising.cat"}
CHUNK = 40  # tests per program


@dataclasses.dataclass
class Case:
    """A test, what is expected of it, and what each tool says."""
    test: litmus.Test
    c: str                  # the test for GenMC
    expect: dict            # {model: "A", "F" or "-"}, from its Expect= line
    ours: dict = dataclasses.field(default_factory=dict)  # {"c++" or "rc11": atomicdbg's Result}
    herd: dict = dataclasses.field(default_factory=dict)  # {a key of CATS: herd7's Answer, or its Error}
    imm: bool = False       # whether GenMC was asked
    # What IMM allows. None: GenMC gave no answer.
    outside: bool | None = None      # a state that atomicdbg does not find
    condition: bool | None = None     # the test's final condition
    beyond_rc11: dict = dataclasses.field(default_factory=dict)  # each state that atomicdbg finds and RC11 forbids

    def states(self, cat):
        """The states a herd7 model allows; None without an answer."""
        return self.herd[cat].states if isinstance(self.herd.get(cat), herd7.Answer) else None

    @property
    def undefined(self):
        return isinstance(self.herd.get("cpp20"), herd7.Answer) and self.herd["cpp20"].undefined


def c_expr(cond):
    """A herd7 final condition as a C expression."""
    e = re.sub(r"\[?\b(?:(\d+):)?([A-Za-z_]\w*)\b\]?\s*=\s*(-?\d+)",
               lambda m: f"({f'out_{m[1]}_{m[2]}' if m[1] else 'f_' + m[2]} == {m[3]})", cond)
    return e.replace("/\\", "&&").replace("\\/", "||").replace("~", "!")


def c_states(states):
    return " || ".join("(" + " && ".join(c_expr(f"{k}={v}") for k, v in sorted(s)) + ")" for s in states) or "0"


def genmc_source(t):
    """Test t as a C program for GenMC that asserts CHECK of its final state."""
    types = {v: ty for _, ps, _ in t.threads for ty, v in ps}
    if any("*" in ty for ty in types.values()): raise litmus.Unsupported("pointer-valued locations")
    out = ["#include <stdatomic.h>\n#include <pthread.h>\n#include <assert.h>"]
    for v, ty in types.items():
        ty = types[v] = re.sub(r"\b(const|volatile)\b", "", ty).strip()
        out.append(f"{ty} g_{v} = {t.init.get(v, ('', 0))[1]};")
    for n, ps, body in t.threads:
        rs = t.registers(n)
        out += [f"int out_{n}_{r};" for r in rs]
        out.append(f"void *P{n}(void *arg_) {{" + "".join(f" {ty} *{v} = &g_{v};" for ty, v in ps) +
                   litmus.thread_body(ps, body, rs) + "".join(f" out_{n}_{r} = {r};" for r in rs) + " return 0; }")
    out.append("int main() {")
    out += [f"  pthread_t t{n}; pthread_create(&t{n}, 0, P{n}, 0);" for n, _, _ in t.threads]
    out += [f"  pthread_join(t{n}, 0);" for n, _, _ in t.threads]
    out += [f"  int f_{o} = " + (f"atomic_load_explicit(&g_{o}, memory_order_relaxed);" if "atomic" in types[o] else f"g_{o};")
            for o in t.observed if ":" not in o]
    return "\n".join(out + ["  assert(CHECK);", "}\n"])


def imm_allows(source, expr, work):
    """Whether IMM has an execution whose final state satisfies expr; None if GenMC gives no answer."""
    with tempfile.NamedTemporaryFile("w", suffix=".c", dir=work) as f:
        f.write(source.replace("assert(CHECK)", f"assert(!({expr}))"))
        f.flush()
        return {"assertion": True, "ok": False}.get(genmc.run(f.name, "--imm", "--disable-race-detection", timeout=600)[0])


def load(paths):
    """({tag: Case}, {AArch64 test file: its expected verdict}, problems, number of files left out)"""
    files = litmus.find(paths)
    texts = {f: f.read_text() for f in files}
    arm = {f: re.search(r"Expect: (\w+)", text)[1] for f, text in texts.items() if text.startswith("AArch64")}
    cases, problems = {}, []
    tests, _ = litmus.load([f for f in files if f not in arm])
    for tag, t in tests.items():
        line = re.search(r"^Expect=(.*)$", texts[t.file], re.M)
        expect = dict(x.split("=") for x in line[1].split()) if line else {}
        if unknown := expect.keys() - CATS - {"imm", "c++"}: sys.exit(f"{t.file}: Expect= names unknown models {sorted(unknown)}")
        try:
            cases[tag] = Case(t, genmc_source(t), expect)
        except litmus.Unsupported:
            pass
    left_out = set(files) - arm.keys() - {c.test.file for c in cases.values()}
    problems += [f"{f.name}: cannot be translated, and has an Expect= line" for f in left_out if re.search(r"^Expect=", texts[f], re.M)]
    return cases, arm, problems, len(left_out)


def run_all(cases, known, jobs, use_herd7, use_genmc):
    """Fills in the answers of each Case. known has atomicdbg's c++ Results to use as they are."""
    curated = [tag for tag, c in cases.items() if c.expect]
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp, concurrent.futures.ThreadPoolExecutor(jobs) as ex:
        work = pathlib.Path(tmp)

        def ours(model, tags):
            (d := work / f"{model}-{tags[0]}").mkdir()
            for tag, r in adbg_run.run_tests({t: cases[t].test.source for t in tags}, model, d).items(): cases[tag].ours[model] = r

        def herd(case, cat):
            try: case.herd[cat] = herd7.run(case.test.file, CATS[cat])
            except herd7.Error as e: case.herd[cat] = e

        def imm(case):
            case.imm = True
            states = case.ours["c++"].states
            weak = (case.states("rc11.cat") or frozenset()) - (case.states("cpp20") or frozenset())  # RC11's seq_cst rule is weaker
            case.outside = imm_allows(case.c, f"!({c_states(states | weak)})", work)
            if case.expect: case.condition = imm_allows(case.c, c_expr(case.test.cond), work)
            beyond = states - rc11 if (rc11 := case.states("rc11")) is not None else ()
            case.beyond_rc11 = {s: imm_allows(case.c, c_states([s]), work) for s in beyond}

        for tag, r in known.items(): cases[tag].ours["c++"] = r
        todo = []
        for model, tags in ("c++", [t for t in cases if t not in known]), ("rc11", curated):
            n = max(1, min(CHUNK, -(-len(tags) // jobs)))
            todo += [ex.submit(ours, model, tags[i:i + n]) for i in range(0, len(tags), n)]
        if use_herd7:
            todo += [ex.submit(herd, c, cat) for c in cases.values() for cat in (CATS if c.expect else ("rc11.cat", "rc11", "cpp20"))]
        for x in todo: x.result()
        asked = []
        for c in cases.values() if use_genmc else ():
            # Without herd7, nothing says which states only RC11's seq_cst rule allows.
            known_weak = not use_herd7 and (c.expect.get("imm"), c.expect.get("cpp20")) == ("A", "F")
            if c.ours["c++"].status == "ok" and not c.undefined and not known_weak: asked.append(ex.submit(imm, c))
        for x in asked: x.result()


def judge(case, n):
    """The problems of a Case, as texts. Counts what was compared in n. Returns
    also {model: whether it allows the test's condition}."""
    name, r, bad = case.test.name, case.ours["c++"], []
    if case.undefined or r.status == "data_race":
        n["racy"] += 1
        if case.herd and not (case.undefined and r.status == "data_race"): bad.append(f"{name}: only one of herd7 and atomicdbg finds a data race")
        return bad, {}
    if r.status != "ok" or not r.exhaustive: return [f"{name}: atomicdbg gives no complete answer: {r.status} {r.how or r.message}"], {}
    n["compared"] += 1
    # herd7 leaves out executions whose values depend on each other. A test says so with cpp20=-.
    if case.expect.get("cpp20") != "-" and "cpp20" in case.herd:
        if (axioms := case.states("cpp20")) is None: bad.append(f"{name}: no answer from herd7: {case.herd['cpp20']}")
        else:
            if extra := r.states - axioms: bad.append(f"{name}: not allowed by the C++20 axioms: " + "; ".join(map(litmus.fmt, extra)))
            n["states only the C++20 axioms allow"] += len(axioms - r.states)
    if case.imm:
        n["states only RC11's seq_cst rule allows"] += len((case.states("rc11.cat") or frozenset()) - (case.states("cpp20") or frozenset()))
        if case.outside is None: bad.append(f"{name}: no answer from GenMC")
        elif case.outside: bad.append(f"{name}: IMM allows a state atomicdbg does not")
        for s, ok in case.beyond_rc11.items():
            if ok is None: bad.append(f"{name}: no answer from GenMC for {litmus.fmt(s)}")
            else: n["states beyond RC11 that IMM allows" if ok else "states beyond RC11 that IMM forbids"] += 1
    allowed = {"c++": litmus.holds(case.test.cond, r.states)}
    if case.expect:
        rc11 = case.ours["rc11"]
        for cat in case.herd: allowed[cat] = litmus.holds(case.test.cond, s) if (s := case.states(cat)) is not None else None
        ours = litmus.holds(case.test.cond, rc11.states) if rc11.status == "ok" else None
        if allowed.setdefault("rc11", ours) != ours: bad.append(f"{name}: rc11-cpp20.cat and atomicdbg --model rc11 differ")
        if case.imm: allowed["imm"] = case.condition
        for model, want in case.expect.items():
            if model not in allowed or want == "-": continue
            n["verdicts"] += 1
            have = {True: "A", False: "F", None: "none"}[allowed[model]]
            if have != want: bad.append(f"{name}: {model} gives {have}, expected {want}")
    return bad, allowed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", default=[str(ROOT / "validate/models")])
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--adbg-from", metavar="REPORT",
                    help="take atomicdbg's c++ results from a --report of herd_diff.py --model c++, where it has them")
    ap.add_argument("--report", metavar="FILE", help="write every test's states and verdicts as JSON")
    a = ap.parse_args()
    use_herd7, use_genmc = bool(shutil.which("herd7")), genmc.EXE.exists()
    cases, arm, problems, left_out = load(a.paths)
    n = collections.Counter()
    known = {}
    if a.adbg_from:
        old = report.load(a.adbg_from, ["c++"]).tests
        known = {tag: adbg_run.Result(r.status, how=r.how, executions=r.executions, states=r.states)
                 for tag, c in cases.items() if (r := old.get(c.test.name))}
    run_all(cases, known, a.jobs, use_herd7, use_genmc)
    for f, want in arm.items() if use_herd7 else ():
        n["AArch64 verdicts"] += 1
        if (have := herd7.run(f).observation) != want: problems.append(f"{f.stem} (AArch64): herd7 says {have}, expected {want}")
    out = {}
    for c in cases.values():
        bad, allowed = judge(c, n)
        problems += bad
        axioms = c.states("cpp20")
        out[c.test.name] = dict(verdicts=allowed, states=sorted(map(litmus.fmt, c.ours["c++"].states)),
                                beyond_rc11={litmus.fmt(s): ok for s, ok in c.beyond_rc11.items()},
                                axioms_only=axioms and sorted(map(litmus.fmt, axioms - c.ours["c++"].states)))
    if a.report: pathlib.Path(a.report).write_text(json.dumps(out, indent=1))
    print(f"{len(cases)} tests, {left_out} not translated")
    for k, v in sorted(n.items()): print(f"  {k}: {v}")
    missing = {} if use_herd7 else {"C++20 axioms: herd7 not found": len(cases)}
    if not use_genmc: missing["IMM: GenMC not found"] = len(cases)
    return verdict.finish(n["compared"] + n["racy"], problems, missing, allowed=missing)


if __name__ == "__main__":
    sys.exit(main())
