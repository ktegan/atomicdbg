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
import argparse, collections, concurrent.futures, json, os, pathlib, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import herd_diff, litmus

ROOT = herd_diff.ROOT
GENMC = ROOT / "build/genmc-src/Release/bin/genmc"
CATS = {"rc11.cat": "rc11.cat", "rc11": "rc11-cpp20.cat", "cpp20": "cpp20.cat", "promising": "cpp20-promising.cat"}


def c_expr(cond):
    """A herd7 final condition as a C expression."""
    e = re.sub(r"\[?\b(?:(\d+):)?([A-Za-z_]\w*)\b\]?\s*=\s*(-?\d+)",
               lambda m: f"({f'out_{m[1]}_{m[2]}' if m[1] else 'f_' + m[2]} == {m[3]})", cond)
    return e.replace("/\\", "&&").replace("\\/", "||").replace("~", "!")


def c_states(states):
    return " || ".join("(" + " && ".join(c_expr(f"{k}={v}") for k, v in sorted(s)) + ")" for s in states) or "0"


def genmc_source(t):
    """Test t as a C program for GenMC that asserts CHECK of its final state."""
    types = {v: ty for _, ps, _ in t["threads"] for ty, v in ps}
    if any("*" in ty for ty in types.values()): raise litmus.Unsupported("pointer-valued locations")
    out = ["#include <stdatomic.h>\n#include <pthread.h>\n#include <assert.h>"]
    for v, ty in types.items():
        ty = types[v] = re.sub(r"\b(const|volatile)\b", "", ty).strip()
        out.append(f"{ty} g_{v} = {t['init'].get(v, ('', 0))[1]};")
    for n, ps, body in t["threads"]:
        rs = [o.split(":")[1] for o in t["observed"] if o.startswith(f"{n}:")]
        out += [f"int out_{n}_{r};" for r in rs]
        out.append(f"void *P{n}(void *arg_) {{" + "".join(f" {ty} *{v} = &g_{v};" for ty, v in ps) +
                   litmus.thread_body(ps, body, rs) + "".join(f" out_{n}_{r} = {r};" for r in rs) + " return 0; }")
    out.append("int main() {")
    out += [f"  pthread_t t{n}; pthread_create(&t{n}, 0, P{n}, 0);" for n, _, _ in t["threads"]]
    out += [f"  pthread_join(t{n}, 0);" for n, _, _ in t["threads"]]
    out += [f"  int f_{o} = " + (f"atomic_load_explicit(&g_{o}, memory_order_relaxed);" if "atomic" in types[o] else f"g_{o};")
            for o in t["observed"] if ":" not in o]
    return "\n".join(out + ["  assert(CHECK);", "}\n"])


def imm_allows(src, expr, work):
    """Whether IMM has an execution whose final state satisfies expr; None if GenMC gives no answer."""
    with tempfile.NamedTemporaryFile("w", suffix=".c", dir=work, delete=False) as f:
        f.write(src.replace("assert(CHECK)", f"assert(!({expr}))"))
    r = subprocess.run([str(GENMC), "--imm", "--disable-estimation", "--disable-race-detection", "--", f.name],
                       capture_output=True, text=True, timeout=600)
    os.unlink(f.name)
    if "Assertion violation" in r.stdout + r.stderr: return True
    return False if r.returncode == 0 and "No errors were detected" in r.stdout + r.stderr else None


def holds(t, states):
    """Whether some state satisfies the test's condition."""
    names = lambda s: {(f"out_{k.replace(':', '_')}" if ":" in k else "f_" + k): v for k, v in s}
    e = c_expr(t["cond"]).replace("&&", " and ").replace("||", " or ").replace("!(", " not (")
    return any(eval(e, {"__builtins__": {}}, names(s)) for s in states)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", default=[str(ROOT / "validate/models")])
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--adbg-from", metavar="REPORT",
                    help="take atomicdbg's c++ results from a --report of herd_diff.py --model c++, where it has them")
    ap.add_argument("--report", help="write every test's states and verdicts as JSON")
    a = ap.parse_args()
    herd7, genmc = shutil.which("herd7"), GENMC.exists()
    files = sorted(p for x in a.paths for p in ([pathlib.Path(x)] if x.endswith(".litmus") else pathlib.Path(x).rglob("*.litmus")))
    tests, arm, skipped = {}, {}, 0
    for f in files:
        text = f.read_text()
        if text.startswith("AArch64"):
            arm[f] = re.search(r"Expect: (\w+)", text)[1]
            continue
        try:
            t = litmus.parse(text)
            tag = f"t{len(tests)}_{litmus.ident(t['name'])[:60]}"
            t.update(file=f, cpp=litmus.translate(t, tag), c=genmc_source(t))
        except litmus.Unsupported:
            skipped += 1
            continue
        m = re.search(r"^Expect=(.*)$", text, re.M)
        t["expect"] = dict(x.split("=") for x in m[1].split()) if m else {}
        if unknown := set(t["expect"]) - set(CATS) - {"imm", "c++"}: sys.exit(f"{f}: Expect= names unknown models {sorted(unknown)}")
        tests[tag] = t

    bad, n, report = [], collections.Counter(), {}
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex, tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        work = pathlib.Path(tmp)
        def adbg(model, tags):
            d = work / f"{model}-{tags[0]}"
            d.mkdir()
            return herd_diff.run_adbg([(g, tests[g]["cpp"]) for g in tags], model, d, False)
        def in_chunks(model, tags):
            n = max(1, min(herd_diff.CHUNK, -(-len(tags) // a.jobs)))
            return [ex.submit(adbg, model, tags[i:i + n]) for i in range(0, len(tags), n)]
        done = {}
        if a.adbg_from:
            old = json.loads(pathlib.Path(a.adbg_from).read_text())["results"]
            done = {g: dict(status=r["adbg_status"], states={herd_diff.state(x) for x in r["adbg"]}, how=r["adbg_how"])
                    for g, t in tests.items() if (r := old.get(t["name"]))}
        if herd7:
            for f, want in arm.items():
                out = subprocess.run(["herd7", str(f)], capture_output=True, text=True).stdout
                n["AArch64 verdicts"] += 1
                if f"Observation {f.stem} {want} " not in out: bad.append(f"{f.stem} (AArch64): expected {want}")
        curated = [g for g, t in tests.items() if t["expect"]]
        runs = {"c++": in_chunks("c++", [g for g in tests if g not in done]), "rc11": in_chunks("rc11", curated)}
        cats = {(g, c): ex.submit(herd_diff.herd, t["file"], CATS[c]) for g, t in tests.items()
                for c in (CATS if t["expect"] else ("rc11.cat", "rc11", "cpp20"))} if herd7 else {}
        found = {m: {g: r for x in rs for g, r in x.result().items() if g in tests} for m, rs in runs.items()}
        found["c++"].update(done)
        cats = {k: x.result() for k, x in cats.items()}
        imm = {}
        if genmc:
            for g, t in tests.items():
                if found["c++"][g]["status"] != "ok" or cats.get((g, "cpp20"), {}).get("undef"): continue
                states = found["c++"][g]["states"]
                beyond = states - cats[g, "rc11"].get("states", states) if herd7 else ()
                weak = cats[g, "rc11.cat"].get("states", set()) - cats[g, "cpp20"].get("states", set()) if herd7 else set()
                if not herd7 and (t["expect"].get("imm"), t["expect"].get("cpp20")) == ("A", "F"): continue
                n["states only RC11's seq_cst rule allows"] += len(weak)
                imm[g] = dict(outside=ex.submit(imm_allows, t["c"], f"!({c_states(states | weak)})", work),
                              cond=ex.submit(imm_allows, t["c"], c_expr(t["cond"]), work) if t["expect"] else None,
                              beyond={s: ex.submit(imm_allows, t["c"], c_states([s]), work) for s in beyond})
            imm = {g: dict(outside=r["outside"].result(), cond=r["cond"] and r["cond"].result(),
                           beyond={s: x.result() for s, x in r["beyond"].items()}) for g, r in imm.items()}

    for g, t in tests.items():
        r, name = found["c++"][g], t["name"]
        up = cats.get((g, "cpp20"), {})
        if up.get("undef") or r["status"] == "data_race":
            n["racy"] += 1
            if herd7 and (r["status"] != "data_race" or not up.get("undef")): bad.append(f"{name}: only one of herd7 and atomicdbg finds a data race")
            continue
        if r["status"] != "ok" or r["how"] != "exhaustive":
            bad.append(f"{name}: atomicdbg gives no complete answer: {r['status']} {r.get('how') or r.get('detail', '')}")
            continue
        n["compared"] += 1
        states, i = r["states"], imm.get(g)
        # herd7 leaves out executions whose values depend on each other
        unevaluated = t["expect"].get("cpp20") == "-"
        if "error" in up: n["herd7 error"] += 1
        elif up and not unevaluated:
            if extra := states - up["states"]:
                bad.append(f"{name}: not allowed by the C++20 axioms: " + "; ".join(map(herd_diff.fmt, extra)))
            n["states only the C++20 axioms allow"] += len(up["states"] - states)
        if i:
            if i["outside"] is None: bad.append(f"{name}: no answer from GenMC")
            elif i["outside"]: bad.append(f"{name}: IMM allows a state atomicdbg does not")
            for s, ok in i["beyond"].items():
                if ok is None:
                    bad.append(f"{name}: no answer from GenMC for {herd_diff.fmt(s)}")
                    continue
                n["states beyond RC11 that IMM allows" if ok else "states beyond RC11 that IMM forbids"] += 1
        got = {"c++": holds(t, states)}
        if t["expect"]:
            low = found["rc11"][g]
            got["rc11"] = holds(t, low["states"]) if low["status"] == "ok" else None
            for c in CATS:
                if (g, c) not in cats: continue
                h = cats[g, c]
                v = holds(t, h["states"]) if "states" in h else None
                if c == "rc11" and v != got[c]: bad.append(f"{name}: rc11-cpp20.cat and atomicdbg --model rc11 differ")
                got[c] = v
            if i: got["imm"] = i["cond"]
            for m, want in t["expect"].items():
                if m in got and want != "-":
                    n["verdicts"] += 1
                    have = {True: "A", False: "F", None: "none"}[got[m]]
                    if have != want: bad.append(f"{name}: {m} gives {have}, expected {want}")
        report[name] = dict(verdicts=got, states=sorted(map(herd_diff.fmt, states)),
                            beyond_rc11={herd_diff.fmt(s): ok for s, ok in i["beyond"].items()} if i else None,
                            axioms_only=sorted(map(herd_diff.fmt, up["states"] - states)) if "states" in up else None)
    if a.report: pathlib.Path(a.report).write_text(json.dumps(report, indent=1))
    print(f"{len(tests)} tests, {skipped} not translated")
    for k, v in sorted(n.items()): print(f"  {k}: {v}")
    if not herd7: print("  herd7 not found: the C++20 axioms were not checked")
    if not genmc: print("  GenMC not found: IMM was not checked")
    for b in bad[:60]: print(f"  WRONG {b}")
    if len(bad) > 60: print(f"  ... {len(bad) - 60} more")
    return 1 if bad or not tests else 0


if __name__ == "__main__":
    sys.exit(main())
