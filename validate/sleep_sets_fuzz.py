#!/usr/bin/env python3
"""Differential tests of the search without a preemption bound.

Searches random small programs four times. The verdicts and the outcomes must
be the same:
  * --bound -1 with one process uses sleep sets (runtime/commute.cpp);
  * --bound -1 --jobs 2 does not;
  * --bound 30, more than the programs need, also makes a choice where a
    thread starts or joins (schedCommuting);
  * with ADBG_NO_MERGE the search also goes on from states that it has seen. If
    it finds more, stateHash in runtime/graph.cpp leaves something out.
The first, second and last must also find the same execution graphs, except for
the numbers of the threads, the idle passes of wait loops and the choice of
freed memory for allocations, which no search covers.

  validate/sleep_sets_fuzz.py OUTDIR [--seconds 60 | --files N] [--jobs N] [--seed S] [--model M...] [--flavour F...]

OUTDIR gets the programs that differed. Exits 1 if there are any.
"""
import argparse, collections, concurrent.futures, itertools, json, os, pathlib, random, sys, tempfile, time

import adbg_run

TESTS = 12  # in one file, as compiling takes longer than the searches
HEAD = """#include <atomicdbg.h>
#include <atomic>
#include <chrono>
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
  int d = 0, racy[2] = {}, slot = 0;
  alignas(8) long str = 0;
  using Clock = std::chrono::steady_clock;
  Clock::time_point start = Clock::now();
};
constexpr auto second = std::chrono::seconds(1);
"""


class Program:
    """Writes one random ADBG_TEST. A flavour adds operations of one kind, or of all, to the basic ones."""
    FLAVOURS = ["sizes", "heap", "reuse", "locks", "racy", "strings", "wait", "time", "nested"]

    def __init__(self, rng, name, flavours):
        self.rng, self.name, self.registers = rng, name, 0
        self.flavour = rng.choice(flavours)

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
            "reuse": [  # with a use that may come after the free
                lambda: f"{{ int *o = g.p.exchange(new int({k}), ar); delete o; if (o) delete new int({k}); }}",
                lambda: f"if (int *o = g.p.load({self.load()})) {r()} = *(volatile int *)o;",
                lambda: f"{{ int *o = g.p.exchange(nullptr, ar); g.{v}.store({k}, {self.store()}); delete o; delete new int({k}); }}",
                lambda: "ADBG_POOL_ALLOC(&g.slot, 4);",
                lambda: "ADBG_POOL_FREE(&g.slot, 4); ADBG_POOL_ALLOC(&g.slot, 4);",
                lambda: f"if (g.{v}.load({self.load()}) == {k}) {r()} = *(volatile int *)&g.slot;"],
            "locks": [
                lambda: f"{{ std::lock_guard l(g.m); {r()} = g.d++; }}",
                lambda: f"if (g.m.try_lock()) {{ g.d = {k}; g.m.unlock(); }}"],
            "racy": [
                lambda: f"{{ adbg::RacyScope s; g.racy[{i}] = {k}; }}",
                lambda: f"{{ adbg::RacyScope s; int t[2]; memcpy(t, g.racy, 8); {r()} = t[0] * 10 + t[1]; }}"],
            "strings": [
                lambda: f"{{ adbg::RacyScope s; memset(&g.str, {k}, 8); }}",
                lambda: f"{r()} = atomic_ref(g.str).exchange({k + 2}, {self.rmw()}) & 7;",
                lambda: f"{r()} = atomic_ref(g.str).load({self.load()}) & 7;",
                lambda: f"if (({r()} = atomic_ref(g.str).exchange(3, rlx) & 7)) {r()} = atomic_ref(g.str).exchange(4, rlx) & 7;"],
            "time": [
                lambda: "std::this_thread::sleep_for(second);",
                lambda: f"if (g.{v}.load({self.load()}) == {k}) std::this_thread::sleep_for(second);",
                lambda: f"{r()} = G::Clock::now() - g.start >= {k} * second;"],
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
        special = [c for f in extra for c in choices[f]]
        return rng.choice(special if special and rng.random() < 0.6 else choices["basic"])()

    def source(self):
        n = self.rng.choice([2, 2, 3])
        between = [self.operation(True) if self.rng.random() < 0.4 else "" for _ in range(n)]
        threads = [" ".join(self.operation() for _ in range(self.rng.randint(1, 3 if n == 2 else 2))) for _ in range(n)]
        lines = ["G g;", f"long r[{self.registers + 1}] = {{}};",
                 *[f"std::thread t{i}([&] {{ {c} }});" for i, c in enumerate(threads)],
                 *[f"t{i}.join(); {o}" for i, o in enumerate(between)],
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


NO_MERGE = {**os.environ, "ADBG_NO_MERGE": "1"}


def graphs(file, test, model, work, options, env):
    path = work / "graphs.jsonl"
    path.unlink(missing_ok=True)
    adbg_run.check(file, "--test", test, "--model", model, "--graphs", path, *options, env=env)
    with open(path) as f: return {canonical(json.loads(line)) for line in f}


def compare(file, model, work):
    """Returns (the number of tests compared, [what differed])."""
    searches = {"sleep sets": ("--bound", -1, "--jobs", 1), "no sleep sets": ("--bound", -1, "--jobs", 2), "--bound 30": ("--bound", 30),
                "no merged states": ("--bound", -1, "--jobs", 1)}
    results = {}
    for name, options in searches.items():
        results[name], output = adbg_run.check(file, "--model", model, "--max-execs", 3000, *options,
                                                 env=NO_MERGE if name == "no merged states" else None)
        if len(results[name]) != TESTS: return 0, [f"no results: {output[-500:]}"]
    compared, differ = set(), []
    x_of = results.pop("sleep sets")
    for (name, y_of), t in itertools.product(results.items(), x_of):
        x, y = x_of[t], y_of[t]
        if "ok" in (x.status, y.status) and x.status != y.status:
            if (x if x.status == "ok" else y).complete: differ.append(f"{t}: {x.status}, with {name} {y.status}")
        elif x.status != "ok": compared.add(t)  # a search ends at a failure, and not always at the same one
        elif x.complete and y.complete:
            compared.add(t)
            if x.states != y.states: differ.append(f"{t}: {len(x.states)} outcomes, with {name} {len(y.states)}")
            elif name != "--bound 30" and x.executions != y.executions and all(
                    graphs(file, t, model, work, [*searches["sleep sets"], *o], None) !=
                    graphs(file, t, model, work, [*searches[name], *o], NO_MERGE if name == "no merged states" else None)
                    for o in ([], ["--no-reuse"])):
                differ.append(f"{t}: other graphs; {x.executions} executions, with {name} {y.executions}")
    return len(compared), differ


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir", type=pathlib.Path)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--files", type=int, help=f"stop after this many files of {TESTS} programs, not by the time")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--model", nargs="+", default=["rc11", "c++", "aarch64", "x86"])
    flavours = ["basic", "all", *Program.FLAVOURS]
    ap.add_argument("--flavour", nargs="+", choices=flavours, default=flavours, metavar="F", help=f"kinds of programs: {', '.join(flavours)}")
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)
    end = time.monotonic() + (float("inf") if args.files else args.seconds)
    compared = differences = 0

    def one(seed):
        if time.monotonic() > end: return None
        rng, model = random.Random(seed), args.model[seed % len(args.model)]
        source = HEAD + "".join(Program(rng, f"t{i}", args.flavour).source() for i in range(TESTS))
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
