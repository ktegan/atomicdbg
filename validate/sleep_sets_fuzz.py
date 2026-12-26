#!/usr/bin/env python3
"""Differential tests of the sleep sets (runtime/commute.cpp).

Searches random small programs twice with --bound -1: with one process, which
uses sleep sets, and with --jobs 2, which does not. The verdict, the outcomes
and the execution graphs must be the same. The graphs may differ in the
numbers of the threads and in the idle passes of wait loops.

  validate/sleep_sets_fuzz.py OUTDIR [--seconds 60 | --files N] [--jobs N] [--seed S] [--model M...]

OUTDIR gets the programs that differed. Exits 1 if there are any.
"""
import argparse, collections, concurrent.futures, json, pathlib, random, sys, tempfile, time

import adbg_run

TESTS = 12  # in one file, as compiling takes longer than the searches
HEAD = """#include <atomicdbg.h>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>
using std::atomic_ref;
constexpr auto rlx = std::memory_order_relaxed, acq = std::memory_order_acquire, rel = std::memory_order_release,
               ar = std::memory_order_acq_rel, sc = std::memory_order_seq_cst;
struct G {
  alignas(8) int w[2] = {};
  std::atomic<int> x{0}, y{0};
  std::atomic<int *> p{nullptr};
  std::mutex m;
  int d = 0, racy[2] = {};
};
"""


class Program:
    """Writes one random ADBG_TEST. A flavour adds operations of one kind, or of all, to the basic ones."""
    FLAVOURS = ["sizes", "heap", "locks", "racy", "wait", "nested"]

    def __init__(self, rng, name):
        self.rng, self.name, self.registers = rng, name, 0
        self.flavour = rng.choice(["basic", "all", *self.FLAVOURS])

    def register(self):
        self.registers += 1
        return f"r[{self.registers - 1}]"

    def load(self): return self.rng.choice(["rlx", "acq", "sc"])
    def store(self): return self.rng.choice(["rlx", "rel", "sc"])
    def rmw(self): return self.rng.choice(["rlx", "ar", "sc"])

    def operation(self, nested=False):
        rng, r = self.rng, self.register
        v, other = rng.sample("xy", 2)
        k, i = rng.randint(1, 2), rng.randint(0, 1)
        choices = {
            "basic": [
                lambda: f"{r()} = g.{v}.load({self.load()});",
                lambda: f"g.{v}.store({k}, {self.store()});",
                lambda: f"{r()} = g.{v}.fetch_add({k}, {self.rmw()});",
                lambda: f"{{ int e = {i}; {r()} = g.{v}.compare_exchange_{rng.choice(['strong', 'weak'])}(e, {k}, {self.rmw()}, rlx); }}",
                lambda: f"std::atomic_thread_fence({rng.choice(['acq', 'rel', 'sc'])});",
                lambda: f"if (g.{v}.load({self.load()}) == {k}) g.{other}.store({k + 1}, {self.store()});",
                lambda: f"g.{other}.store(g.{v}.load({self.load()}) + {i}, {self.store()});"],
            "sizes": [
                lambda: f"{r()} = atomic_ref(*(long *)g.w).load({self.load()}) >> {32 * i};",
                lambda: f"atomic_ref(*(long *)g.w).store({k}L << {32 * i}, {self.store()});",
                lambda: f"atomic_ref(g.w[{i}]).store({k}, {self.store()});",
                lambda: f"{r()} = atomic_ref(g.w[{i}]).load({self.load()});",
                lambda: f"atomic_ref(g.w[{i}]).fetch_add(1, {self.rmw()});"],
            "heap": [
                lambda: f"{{ int *q = new int({k}); {r()} = *q; delete q; }}",
                lambda: f"{{ int *o = g.p.exchange(new int({k}), ar); if (o) {r()} = *o; delete o; }}",
                lambda: f"{r()} = g.p.load({self.load()}) != nullptr;"],
            "locks": [
                lambda: f"{{ std::lock_guard l(g.m); {r()} = g.d++; }}",
                lambda: f"if (g.m.try_lock()) {{ g.d = {k}; g.m.unlock(); }}"],
            "racy": [
                lambda: f"{{ adbg::RacyScope s; g.racy[{i}] = {k}; }}",
                lambda: f"{{ adbg::RacyScope s; int t[2]; memcpy(t, g.racy, 8); {r()} = t[0] * 10 + t[1]; }}"],
            "wait": [
                lambda: f"g.{v}.wait(0, {rng.choice(['rlx', 'acq'])});",
                lambda: f"g.{v}.store(1, {self.store()}); g.{v}.notify_{rng.choice(['one', 'all'])}();",
                lambda: f"while (!g.{v}.load({self.load()})) {{}}",
                lambda: f"while (!g.{v}.load({self.load()}) && !g.{other}.load({self.load()})) {{}}",
                lambda: f"for (int e = 0; !g.{v}.compare_exchange_{rng.choice(['strong', 'weak'])}(e, {k}, {self.rmw()}, rlx); e = 0) {{}}",
                lambda: f"{{ int s, t; do {{ s = g.{v}.load(acq); t = g.{other}.load({self.load()}); }} while (g.{v}.load({self.load()}) != s); {r()} = s * 10 + t; }}"],
            "nested": [] if nested else [
                lambda: f"{{ std::thread t([&] {{ {self.operation(True)} }}); {self.operation(True)} t.join(); }}"],
        }
        extra = {"basic": [], "all": self.FLAVOURS}.get(self.flavour, [self.flavour])
        return rng.choice(choices["basic"] + [c for f in extra for c in choices[f]] * 2)()

    def source(self):
        n = self.rng.choice([2, 2, 3])
        threads = [" ".join(self.operation() for _ in range(self.rng.randint(1, 3 if n == 2 else 2))) for _ in range(n)]
        lines = ["G g;", f"long r[{self.registers + 1}] = {{}};",
                 *[f"std::thread t{i}([&] {{ {c} }});" for i, c in enumerate(threads)],
                 *[f"t{i}.join();" for i in range(n)],
                 *[f'ADBG_OBSERVE("r{i}", r[{i}]);' for i in range(self.registers)],
                 'ADBG_OBSERVE("x", g.x.load());', 'ADBG_OBSERVE("y", g.y.load());']
        return f"ADBG_TEST({self.name}) {{\n  " + "\n  ".join(lines) + "\n}\n"


def canonical(graph):
    """A line of a --graphs file without what may differ: numbers of threads and idle passes."""
    events = graph["events"]
    name, started = {0: "0"}, collections.Counter()
    todo = [e for e in events if e["kind"] == "spawn"]
    while todo:  # a thread's name says who started it
        rest = []
        for e in todo:
            if e["tid"] not in name:
                rest.append(e)
                continue
            started[e["tid"]] += 1
            name[e["other"]] = f"{name[e['tid']]}.{started[e['tid']]}"
        assert len(rest) < len(todo), "a thread that nobody started"
        todo = rest
    # An idle pass reads the same writes as the pass before, of one variable or two.
    # Plain reads, as of the pointer to the variable, are left out.
    loads, dropped = collections.defaultdict(list), set()  # each thread's loads since it did something else
    for e in events:
        if e["kind"] == "read": continue
        run = loads[e["tid"]]
        if e["kind"] != "load":
            run.clear()
            continue
        run.append((e["loc"], e["rf"], e["id"]))
        for n in 1, 2:
            if len(run) >= 2 * n and [l[:2] for l in run[-n:]] == [l[:2] for l in run[-2 * n:-n]]:
                dropped |= {l[2] for l in run[-n:]}
                del run[-n:]
                break
    kept = [e for e in events if e["kind"] != "read" and e["id"] not in dropped]
    position, length = {}, collections.Counter()
    for e in kept:
        position[e["id"]] = name[e["tid"]], length[e["tid"]]
        length[e["tid"]] += 1
    location = {l["id"]: "heap" if l["name"].startswith("0x") else l["name"] for l in graph["locations"]}
    def describe(e):
        value = "pointer" if e["value"] > 1 << 32 else e["value"]
        other = name[e["other"]] if e["kind"] in ("spawn", "join") else None
        return (position[e["id"]], e["kind"], e["order"], location.get(e["loc"]), value,
                position.get(e["rf"], e["rf"]), position.get(e["mo_next"], e["mo_next"]), other)
    return frozenset(map(describe, kept))


def graphs(file, test, model, jobs, work):
    path = work / "graphs.jsonl"
    path.unlink(missing_ok=True)
    adbg_run.check(file, "--test", test, "--model", model, "--bound", -1, "--jobs", jobs, "--graphs", path)
    with open(path) as f: return {canonical(json.loads(line)) for line in f}


def compare(file, model, work):
    """Returns (the number of tests compared, [what differed])."""
    limit = 3000
    (a, output), (b, _) = [adbg_run.check(file, "--model", model, "--bound", -1, "--max-execs", limit, "--jobs", j) for j in (1, 2)]
    if len(a) != TESTS or len(b) != TESTS: return 0, [f"no results: {output[-500:]}"]
    compared, differ = 0, []
    for t in a:
        x, y = a[t], b[t]
        if "ok" in (x.status, y.status) and x.status != y.status:
            if (x if x.status == "ok" else y).complete: differ.append(f"{t}: {x.status}, without sleep sets {y.status}")
            continue
        if x.status != "ok": compared += 1  # a search ends at a failure, and not always at the same one
        elif x.complete and y.complete:
            compared += 1
            if x.states != y.states: differ.append(f"{t}: {len(x.states)} outcomes, without sleep sets {len(y.states)}")
            elif x.executions != y.executions and graphs(file, t, model, 1, work) != graphs(file, t, model, 2, work):
                differ.append(f"{t}: other graphs; {x.executions} executions, without sleep sets {y.executions}")
    return compared, differ


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir", type=pathlib.Path)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--files", type=int, help=f"stop after this many files of {TESTS} programs, not by the time")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--model", nargs="+", default=["rc11", "c++", "aarch64", "x86"])
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)
    end = time.monotonic() + (float("inf") if args.files else args.seconds)
    compared = differences = 0

    def one(seed):
        if time.monotonic() > end: return None
        rng, model = random.Random(seed), args.model[seed % len(args.model)]
        source = HEAD + "".join(Program(rng, f"t{i}").source() for i in range(TESTS))
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / f"seed{seed}.cpp"
            file.write_text(source)
            n, differ = compare(file, model, pathlib.Path(tmp))
        if differ: (args.outdir / file.name).write_text(source)
        return n, [f"seed {seed} --model {model} {d}" for d in differ]

    seed = args.seed
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        while time.monotonic() < end:
            n = args.files or 4 * args.jobs
            for r in filter(None, pool.map(one, range(seed, seed + n))):
                compared += r[0]
                differences += len(r[1])
                for d in r[1]: print(d, flush=True)
            if args.files: break
            seed += n
    print(f"{compared} tests compared, {differences} differences")
    sys.exit(differences > 0 or not compared)


if __name__ == "__main__":
    main()
