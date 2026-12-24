#!/usr/bin/env python3
"""Differential tests of the promise analysis (pass/PromiseAnalysis.cpp).

Runs each test under --model c++ twice. With the analysis, reads it clears get
no promised values. With --no-promise-analysis, all reads may. The verdict, the
outcomes and the number of distinct executions must be the same. Stops at the
first difference, at a failure of the analysis's run-time check, or when the
time is up.

  validate/analysis_fuzz.py OUTDIR [--hours 36] [--jobs N] [--seed S]

Phases:
  mutants  each planted analysis bug (ADBG_ANALYSIS_MUTANT) must be caught
           by generated tests within a budget: shows the tests can find bugs
  base     tests/litmus, examples/*_test.cpp and the herd7 litmus corpus, unchanged
  fuzz     generated programs until the time is up

OUTDIR gets the report (report.json, updated as it goes), the tests that
differed and a log. Generated programs use what the analysis must follow:
loops, branches, helper functions, function pointers, pthread argument
structs, lambdas capturing by reference, struct fields, heap objects, struct
copies, threads that do or do not pass results on, and dependencies through a
join.
"""
import argparse, concurrent.futures, dataclasses, json, os, pathlib, random, subprocess, sys, threading, time

import adbg_run, litmus, verdict

ROOT = adbg_run.ROOT
CORPUS = [ROOT / "build" / d for d in ("litmus/gen", "litmus/rmw", "herdtools7-src/gen/tests/C", "herdtools7-src/herd/tests/instructions/C")]
PROMISE_CAPS = {"offers", "certification", "promise-events"}  # limit kinds
RUN_TIMEOUT = 300
SEARCH = ["--bound", "-1", "--max-execs", "50000"]
PHASES = ("mutants", "base", "fuzz")


# ---------------------------------------------------------------- generator

class Gen:
    """A random test program. Locations are atomic<int>s reached in one of
    several ways; threads are sequences of statements rendered as lambdas,
    pthread entries, helper functions or calls through function pointers."""

    ORD_LOAD = ["memory_order_relaxed", "memory_order_acquire", "memory_order_seq_cst"]
    ORD_STORE = ["memory_order_relaxed", "memory_order_release", "memory_order_seq_cst"]
    ORD_RMW = ["memory_order_relaxed", "memory_order_acquire", "memory_order_release", "memory_order_acq_rel",
               "memory_order_seq_cst"]
    ORD_FENCE = ["memory_order_acquire", "memory_order_release", "memory_order_acq_rel", "memory_order_seq_cst"]

    def __init__(self, rng):
        self.r = rng
        self.features = set()
        self.nloc = rng.choice([2, 2, 3, 3, 4])
        self.storage = rng.choice(["global", "local", "struct", "heap"])
        self.features.add("storage_" + self.storage)
        self.racy = rng.random() < 0.3  # whether some accesses are to a plain variable in racy scopes
        self.nthreads = rng.choice([2, 2, 3, 3, 3])  # including main
        self.helpers = []   # helper function definitions
        self.nhelper = 0
        self.budget = 0     # atomic operations left in the current thread

    # Location i as seen from the test function's scope.
    def loc_main(self, i):
        return {"global": f"g{i}", "local": f"x{i}", "struct": f"sh.a{i}", "heap": f"sh->a{i}"}[self.storage]

    def order(self, kind):
        r = self.r
        return r.choice({"load": self.ORD_LOAD, "store": self.ORD_STORE, "rmw": self.ORD_RMW, "fence": self.ORD_FENCE}[kind]) \
            if r.random() < 0.6 else "memory_order_relaxed" if kind != "fence" else r.choice(self.ORD_FENCE)

    def block(self, ctx, depth, n):
        out = []
        for _ in range(n):
            if self.budget <= 0: break
            out += self.stmt(ctx, depth)
        return out

    def value(self, ctx):
        if ctx["regs"] and self.r.random() < 0.4:
            self.features.add("dependent_value")
            return f"{self.r.choice(ctx['regs'])} + 1"
        return str(self.r.choice([1, 2]))

    def stmt(self, ctx, depth):
        """A random statement of the function described by ctx, nested `depth` deep."""
        r, L = self.r, ctx["loc"]
        k = r.choices(["load", "store", "rmw", "cas", "fence", "if", "loop", "helper", "result"],
                      [5, 4, 2, 1, 1, 2 if depth < 2 else 0, 0 if ctx.get("inloop") else 2,
                       2 if depth < 2 else 0, 1])[0]
        if k in ("load", "store", "rmw", "cas"): self.budget -= 1
        if k in ("load", "store") and self.racy and r.random() < 0.4:
            self.features.add("racy_" + k)
            if k == "store": return [f"{{ long v = {self.value(ctx)}; ADBG_RACY_SCOPE(); racy = v; }}"]
            ctx["regs"].append(reg := f"r{ctx['nreg'][0]}")
            ctx["nreg"][0] += 1
            return [f"{{ long v; {{ ADBG_RACY_SCOPE(); v = racy; }} {reg} = v; }}"]
        i = r.randrange(self.nloc)
        if k == "load":
            reg = f"r{ctx['nreg'][0]}"
            ctx["nreg"][0] += 1
            ctx["regs"].append(reg)
            return [f"{reg} = {L(i)}.load({self.order('load')});"]
        if k == "store":
            return [f"{L(i)}.store({self.value(ctx)}, {self.order('store')});"]
        if k == "rmw":
            self.features.add("rmw")
            op = r.choice(["fetch_add(1", f"exchange({self.value(ctx)}"])
            return [f"{L(i)}.{op}, {self.order('rmw')});"]
        if k == "cas":
            self.features.add("cas")
            reg = f"r{ctx['nreg'][0]}"
            ctx["nreg"][0] += 1
            ctx["regs"].append(reg)
            return [f"{reg} = {r.choice([0, 1])}; {L(i)}.compare_exchange_strong({reg}, {self.value(ctx)}, {self.order('rmw')}, memory_order_relaxed);"]
        if k == "fence":
            return [f"atomic_thread_fence({self.order('fence')});"]
        if k == "result":
            if not ctx["regs"]: return []
            if ctx.get("obs"):  # observed in the thread itself: nothing is read after the join
                return [f'ADBG_OBSERVE("{ctx["obs"]}_{r.randrange(3)}", {r.choice(ctx["regs"])});']
            if not ctx["res"]: return []
            return [f"{ctx['res']}[{r.randrange(4)}] = {r.choice(ctx['regs'])};"]
        if k == "if":
            if not ctx["regs"]: return []
            self.features.add("branch")
            cond = f"{r.choice(ctx['regs'])} == {r.choice([0, 1, 2])}"
            body = self.block(ctx, depth + 1, r.randint(1, 3))
            els = self.block(ctx, depth + 1, r.randint(1, 2)) if r.random() < 0.4 else []
            return [f"if ({cond}) {{"] + body + (["} else {"] + els if els else []) + ["}"]
        if k == "loop":
            self.features.add("loop")
            v = f"i{depth}"
            ctx["inloop"] = True  # loops are not nested: the search grows with the iterations
            body = self.block(ctx, depth + 1, r.randint(1, 2))
            ctx["inloop"] = False
            brk = [f"if ({r.choice(ctx['regs'])} {r.choice(['==', '!='])} {r.choice([0, 1])}) break;"] if ctx["regs"] else []
            return [f"for (int {v} = 0; {v} < 2; ++{v}) {{"] + body + brk + ["}"]
        if k == "helper":
            return self.helper(ctx, depth)

    def helper(self, ctx, depth):
        """Moves a block into a helper taking the locations and results by pointer."""
        r = self.r
        n = self.nhelper
        self.nhelper += 1
        sub = {"loc": lambda i: f"(*p{i})", "regs": [], "nreg": [0], "res": "out" if ctx["res"] else None,
               "obs": ctx.get("obs") and f"h{n}",
               "inloop": ctx.get("inloop")}
        body = self.block(sub, depth + 1, r.randint(1, 3))
        regs = sorted(set(sub["regs"]), key=lambda s: int(s[1:]))
        params = ", ".join([f"atomic<int> *p{i}" for i in range(self.nloc)] + ["int *out"])
        decl = "".join(f" int {x} = 0;" for x in regs)
        self.helpers.append(f"static void h{n}({params}) {{{decl}\n  " + "\n  ".join(body) + f"\n  (void)out;\n}}")
        args = ", ".join([f"&{ctx['loc'](i)}" for i in range(self.nloc)] + [ctx["res"] or "nullptr"])
        if r.random() < 0.4:
            self.features.add("function_pointer")
            return [f"{{ void (*fp)({', '.join(['atomic<int>*'] * self.nloc + ['int*'])}) = h{n}; fp({args}); }}"]
        self.features.add("helper")
        return [f"h{n}({args});"]

    def thread_code(self, loc, res, obs=None):
        ctx = {"loc": loc, "regs": [], "nreg": [0], "res": res, "obs": obs}
        self.budget = self.r.randint(2, 4)
        body = self.block(ctx, 0, self.r.randint(2, 5))
        regs = sorted(set(ctx["regs"]), key=lambda s: int(s[1:]))
        return "".join(f"int {x} = 0; " for x in regs), body, regs

    def pthread(self, f):
        """pthread_create or pthread_join: the name, or a pointer to it."""
        if self.r.random() < 0.8: return "pthread_" + f
        self.features.add("called_by_pointer")
        return "p_" + f

    def join_chain(self):
        """Threads and main's code in which a read's value can leave its thread
        only through a join: R reads b and ends; once R is joined, main or a
        third thread stores a; W reads a, then stores b."""
        r = self.r
        self.features.add("join_chain")
        a, b = (self.loc_main(i) for i in r.sample(range(self.nloc), 2))
        weak = lambda kind: self.order(kind) if r.random() < 0.3 else "memory_order_relaxed"
        def read(x):
            return r.choice([f"{x}.load({weak('load')})"] * 3 + [f"{x}.fetch_add(0, {weak('rmw')})"])
        value = r.choice(["1", "1", "1", "x + 1"])
        extra = self.loc_main(r.randrange(self.nloc))
        noise = lambda: r.choice([""] * 4 + [f"{extra}.load(memory_order_relaxed); ", f"atomic_thread_fence({self.order('fence')}); "])
        pthread = r.random() < 0.5 and self.storage == "global"
        def spawn(t, body):
            if not pthread: return f"thread {t}([&] {{ {body} }});"
            self.entries.append(f"static void *run_{t}(void *) {{ {body} return nullptr; }}")
            return f"pthread_t {t}; {self.pthread('create')}(&{t}, nullptr, run_{t}, nullptr);"
        join = lambda t: f"{self.pthread('join')}({t}, nullptr);" if pthread else f"{t}.join();"
        reader = spawn("R", f'{noise()}int x = {read(b)}; ADBG_OBSERVE("b", x);')
        writer = spawn("W", f'int x = {read(a)}; ADBG_OBSERVE("a", x); {noise()}{b}.store({value}, {weak("store")});')
        joiner = f"{reader} {join('R')} {noise()}{a}.store(1, {weak('store')});"
        if r.random() < 0.5: return [writer, joiner, join("W")]
        return [spawn("J", joiner), writer, join("J"), join("W")]

    def program(self):
        """The text of a random test program."""
        r = self.r
        n = self.nloc
        chain = r.random() < 0.15
        out = ["#include <atomicdbg.h>", "#include <atomic>", "#include <thread>", "#include <pthread.h>",
               "#include <cstring>", "using namespace std;"]
        if self.racy: out.append("static long racy;")
        out += ["static auto *volatile p_create = pthread_create;", "static auto *volatile p_join = pthread_join;"]
        fields = " ".join(f"atomic<int> a{i}{{0}};" for i in range(n))
        out.append(f"struct Shared {{ {fields} }};")
        out.append(f"struct Args {{ atomic<int> *p[{n}]; int *res; }};")
        if self.storage == "global":
            out += [f"static atomic<int> g{i};" for i in range(n)]
        test = []
        if self.storage == "local": test += [f"atomic<int> {self.loc_main(i)}{{0}};" for i in range(n)]
        if self.storage == "struct": test.append("Shared sh;")
        if self.storage == "heap": test.append("Shared *sh = new Shared();")
        if self.storage == "global": test += [f"{self.loc_main(i)}.store(0, memory_order_relaxed);" for i in range(n)]
        entries, spawns, joins, observe = [], [], [], []
        self.entries = entries
        prev = None
        for t in range(1, 1 if chain else self.nthreads):
            # A thread may run the code of the one before it, at the same time.
            same = prev is not None and r.random() < 0.6
            if same:
                style, reports, obs = prev
                self.features.add("same_code")
            else:
                reports = r.random() < 0.3  # passes its results to main, which reads them after the join
                obs = None if reports or r.random() < 0.3 else f"t{t}"  # or observes them itself
                style = r.choice(["lambda", "lambda", "pthread", "pthread_copy"])
            prev = (style, reports, obs)
            self.features.add("thread_" + style)
            self.features.add("reports" if reports else "observes" if obs else "silent")
            test.append(f"int res{t}[4] = {{0, 0, 0, 0}};")
            res_name = f"res{t}" if reports else None
            code = t - 1 if same else t
            if style == "lambda":
                if not same:
                    decl, body, regs = self.thread_code(self.loc_main, "out" if reports else None, obs)
                    if not reports: body += [f"(void){x};" for x in regs]
                    spawns.append(f"auto f{t} = [&](int *out) {{ {decl}\n    " + "\n    ".join(body) + "\n    (void)out;\n  };")
                spawns.append(f"thread t{t}(f{code}, {res_name or 'nullptr'});")
                joins.append(f"t{t}.join();")
            elif same:
                ptrs = ", ".join(f"&{self.loc_main(i)}" for i in range(n))
                test.append(f"Args args{t} = {{{{{ptrs}}}, {res_name or 'nullptr'}}};")
                spawns.append(f"pthread_t t{t}; {self.pthread('create')}(&t{t}, nullptr, entry{code}, &args{t});")
                joins.append(f"{self.pthread('join')}(t{t}, nullptr);")
            else:
                loc = lambda i: f"(*a->p[{i}])"
                decl, body, regs = self.thread_code(loc, "a->res" if reports else None, obs)
                if not reports: body += [f"(void){x};" for x in regs]
                if r.random() < 0.2:  # a store by the destructor of a thread-specific value
                    self.features.add("key_destructor")
                    entries.append(f"static pthread_key_t key{t};\nstatic void end{t}(void *v) {{ ((Args *)v)->p[{r.randrange(n)}]->store(1, {self.order('store')}); }}")
                    test.append(f"pthread_key_create(&key{t}, end{t});")
                    body.insert(r.randrange(len(body) + 1), f"pthread_setspecific(key{t}, a);")
                entries.append(f"static void *entry{t}(void *v) {{\n  Args *a = (Args *)v; {decl}\n  " + "\n  ".join(body) + "\n  return nullptr;\n}")
                ptrs = ", ".join(f"&{self.loc_main(i)}" for i in range(n))
                test.append(f"Args args{t} = {{{{{ptrs}}}, {res_name or 'nullptr'}}};")
                arg = f"&args{t}"
                if style == "pthread_copy":  # passed through a struct copy (memcpy)
                    test.append(f"Args copy{t}; memcpy(&copy{t}, &args{t}, sizeof copy{t});")
                    arg = f"&copy{t}"
                spawns.append(f"pthread_t t{t}; {self.pthread('create')}(&t{t}, nullptr, entry{t}, {arg});")
                joins.append(f"{self.pthread('join')}(t{t}, nullptr);")
            if reports: observe += [f'ADBG_OBSERVE("t{t}_{k}", res{t}[{k}]);' for k in range(4)]
        decl, body, regs = self.thread_code(self.loc_main, "res0") if not chain and r.random() < 0.6 else ("", [], [])
        test.insert(0, "int res0[4] = {0, 0, 0, 0};")
        test += spawns
        test += [decl] + body
        if chain: test += self.join_chain()
        for j in joins:  # what follows a join may depend on the joined thread's reads
            test.append(j)
            if r.random() < 0.25:
                self.features.add("store_after_join")
                test.append(f"{self.loc_main(r.randrange(n))}.store({r.choice([1, 2])}, {self.order('store')});")
        observe += [f'ADBG_OBSERVE("t0_{k}", res0[{k}]);' for k in range(4)]
        if r.random() < 0.35:
            self.features.add("final_values")
            observe += [f'ADBG_OBSERVE("x{i}", {self.loc_main(i)}.load(memory_order_relaxed));' for i in range(n)]
        test += observe
        if self.storage == "heap": test.append("delete sh;")
        out += self.helpers + entries
        out.append("ADBG_TEST(fuzz) {\n  " + "\n  ".join(test) + "\n}")
        return "\n".join(out) + "\n"


# ---------------------------------------------------------------- running

@dataclasses.dataclass
class Comparison:
    """One test's Results with the promise analysis and without it. None: adbg gave no result."""
    fast: adbg_run.Result | None
    slow: adbg_run.Result | None
    difference: str = ""     # how they disagree
    inconclusive: str = ""   # why they cannot be compared
    subset: bool = False     # only checked that the run without the analysis found nothing new

    @property
    def caught(self):
        """Whether this shows a wrong analysis, rather than a crash of adbg."""
        return bool(self.difference and self.fast and self.slow)


def compare(fast, slow):
    """The Comparison of two Results of one test, with the analysis (fast) and without it (slow)."""
    c = Comparison(fast, slow)
    if not fast or not slow:
        c.difference = "missing result"
        return c
    new = lambda a, b: sorted(map(litmus.fmt, a.states - b.states))
    for r in fast, slow:
        if r.status == "error" and "promise analysis is wrong" in r.message: c.difference = "run-time check: " + r.message
    if c.difference: return c
    passed = fast.status == slow.status == "ok"
    capped = PROMISE_CAPS & set(slow.limits) - set(fast.limits)
    if any(r.status == "ok" and not r.complete for r in (fast, slow)): c.inconclusive = "--max-execs"
    # Which executions fit in a preemption bound depends on where values from
    # later writes are offered: they stand in for preemptions.
    elif "bound" in {*fast.limits, *slow.limits}: c.inconclusive = "preemption bound"
    # A cap on promises that only the search without the analysis hit can only
    # have hidden executions from it.
    elif capped and passed:
        c.subset = True
        if extra := new(slow, fast): c.difference = f"outcomes only without the analysis (which hit {sorted(capped)}): {extra}"
    # A hang is a wall-clock limit on one execution: load can trip it.
    elif "hang" in (fast.status, slow.status) and fast.status != slow.status: c.inconclusive = "hang"
    elif fast.status != slow.status: c.difference = f"verdict: with the analysis {fast.status}, without {slow.status}"
    elif passed and fast.states != slow.states:
        c.difference = f"outcomes: only with the analysis {new(fast, slow)}, only without {new(slow, fast)}"
    elif passed and fast.executions != slow.executions:
        c.difference = f"executions: {fast.executions} with the analysis, {slow.executions} without"
    return c


def differential(src, options, env=None, timeout=RUN_TIMEOUT):
    """Checks a file with the promise analysis and without it. Returns
    ({test: Comparison}, the two outputs). The first is None after a timeout,
    and empty if the file did not build."""
    try:
        (fast, out_fast), (slow, out_slow) = (
            adbg_run.check(src, "--std=c++23", "--model", "c++", *options, *off, timeout=timeout, env=env) for off in ((), ("--no-promise-analysis",)))
    except subprocess.TimeoutExpired:
        return None, ("timeout", "")
    return {t: compare(fast.get(t), slow.get(t)) for t in fast | slow}, (out_fast, out_slow)


# ---------------------------------------------------------------- driver

class Fuzz:
    """The phases of a run, and its report, log and saved differences in OUTDIR."""
    def __init__(self, a):
        self.a = a
        self.out = pathlib.Path(a.outdir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.work = self.out / "work"
        self.work.mkdir(exist_ok=True)
        # Built tests are not reused: keep few of them, away from the user's.
        os.environ.update(ADBG_CACHE=str(self.work / "cache"), ADBG_CACHE_MB="500")
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.start = time.time()
        self.deadline = self.start + a.hours * 3600
        self.rep = dict(started=time.strftime("%Y-%m-%d %H:%M:%S"), hours=a.hours, seed=a.seed, jobs=a.jobs,
                        mutants={}, phases={}, differences=[], features={}, verdicts=[0, 0, 0], tests_pruning=0,
                        executions_compared=0, inconclusive={}, errors=[])
        self.failed_builds = 0
        self.log = open(self.out / "log.txt", "a")
        threading.Thread(target=self.saver, daemon=True).start()

    def saver(self):
        while not self.stop.wait(60):
            try:
                self.save()
            except OSError as e:
                self.halt(f"cannot save the report: {e}")

    def halt(self, why):
        self.rep["stopped"] = why
        self.note("STOPPED: " + why)
        self.stop.set()

    def note(self, msg):
        with self.lock:
            self.log.write(time.strftime("%H:%M:%S ") + msg + "\n")
            self.log.flush()

    def save(self):
        with self.lock:
            self.rep["elapsed_hours"] = round((time.time() - self.start) / 3600, 3)
            tmp = self.out / "report.json.tmp"
            tmp.write_text(json.dumps(self.rep, indent=1, sort_keys=True))
            tmp.replace(self.out / "report.json")

    def phase(self, name):
        return self.rep["phases"].setdefault(name, dict(tests=0, compared=0, files=0))

    def record(self, phase, src, results, outs, extra, features=()):
        """Accounts one differential run; stops the search on a difference."""
        with self.lock:
            p = self.phase(phase)
            p["files"] += 1
            if results is None:
                self.rep["inconclusive"]["timeout"] = self.rep["inconclusive"].get("timeout", 0) + 1
                return
            if not results:
                self.rep["errors"].append(dict(file=src.name, output=outs[0][-600:]))
                self.failed_builds += 1
                if self.failed_builds >= 20:  # e.g. the disk is full: nothing is being tested
                    self.rep["stopped"] = "20 builds in a row failed: " + outs[0][-300:]
                    self.stop.set()
                return
            self.failed_builds = 0
            for f in features: self.rep["features"][f] = self.rep["features"].get(f, 0) + 1
            if features: p["programs"] = p.get("programs", 0) + 1
            for c in results.values():
                p["tests"] += 1
                if c.inconclusive:
                    self.rep["inconclusive"][c.inconclusive] = self.rep["inconclusive"].get(c.inconclusive, 0) + 1
                    continue
                if not c.fast or not c.slow: continue
                p["compared"] += 1
                if c.subset: p["subset_only"] = p.get("subset_only", 0) + 1
                if c.fast.status == "ok": self.rep["executions_compared"] += c.fast.executions + c.slow.executions
                if c.fast.analysis:
                    for i in range(3): self.rep["verdicts"][i] += c.fast.analysis[i]
                    self.rep["tests_pruning"] += c.fast.analysis[0] > 0
        if diffs := {t: c.difference for t, c in results.items() if c.difference}:
            d = self.out / f"difference-{len(self.rep['differences'])}"
            d.mkdir(exist_ok=True)
            (d / src.name).write_text(src.read_text())
            (d / "with-analysis.txt").write_text(outs[0])
            (d / "without-analysis.txt").write_text(outs[1])
            (d / "how.txt").write_text(f"adbg check {src.name} --std=c++23 --model c++ {' '.join(extra)}\n" +
                                       "\n".join(f"{t}: {why}" for t, why in diffs.items()) + "\n")
            with self.lock:
                self.rep["differences"].append(dict(phase=phase, dir=str(d), diffs=diffs))
            self.note(f"DIFFERENCE in {phase}: {diffs} -> {d}")
            self.stop.set()

    def gen(self, seed):
        g = Gen(random.Random(seed))
        src = g.program()
        f = self.work / f"fuzz_{seed}.cpp"
        f.write_text(src)
        return f, sorted(g.features)

    def configs(self, seed):
        """Search settings for a generated test: exhaustive, plus one variation."""
        r = random.Random(seed * 7 + 1)
        alt = r.choice([["--stale-repeat", "1"], ["--stale-repeat", "3"], ["--model", "power"]])
        return [SEARCH, SEARCH + alt]

    def run_generated(self, seed):
        """Checks the program for a seed."""
        f, feats = self.gen(seed)
        for i, extra in enumerate(self.configs(seed)):
            res, outs = differential(f, extra)
            self.record("fuzz", f, res, outs, extra, feats if i == 0 else ())
            if any(c.difference for c in (res or {}).values()): return
        f.unlink(missing_ok=True)

    def catches(self, mutant, seed):
        """Whether the program for a seed shows a planted analysis bug."""
        f, _ = self.gen(seed)
        env = {**os.environ, "ADBG_ANALYSIS_MUTANT": str(mutant)}
        return any(c.caught for extra in self.configs(seed) for c in (differential(f, extra, env)[0] or {}).values())

    # Each planted bug must make some generated test differ.
    def mutants(self):
        budget = self.a.mutant_tests
        for m in map(int, self.a.mutants.split(",")):
            t0, caught = time.time(), None
            with concurrent.futures.ThreadPoolExecutor(self.a.jobs) as ex:
                futs = {ex.submit(self.catches, m, 10_000_000 * m + i): i for i in range(budget)}
                for fu in concurrent.futures.as_completed(futs):
                    if fu.cancelled() or not fu.result(): continue
                    caught = futs[fu] if caught is None else min(caught, futs[fu])
                    for x in futs: x.cancel()
            self.rep["mutants"][str(m)] = dict(caught=caught is not None, test_index=caught, budget=budget,
                                                seconds=round(time.time() - t0))
            self.note(f"mutant {m}: {'caught' if caught is not None else 'NOT caught'} ({round(time.time() - t0)} s)")
            self.save()

    def base(self):
        """The phase that compares the repository's tests and the litmus corpus."""
        files = [ROOT / "examples" / f for f in os.listdir(ROOT / "examples") if f.endswith("_test.cpp")]
        files += sorted((ROOT / "tests" / "litmus").glob("*.cpp"))
        tests = [t.source for t in litmus.load(self.a.corpus)[0].values()]
        self.note(f"base: {len(files)} test files, {len(tests)} litmus tests")
        for i in range(0, len(tests), 20):
            files.append(f := self.work / f"corpus_{i}.cpp")
            f.write_text(litmus.PRELUDE + "\n".join(tests[i:i + 20]))

        def one(f):
            if self.stop.is_set() or time.time() > self.deadline: return
            res, outs = differential(f, SEARCH, timeout=1800)
            self.record("base", f, res, outs, SEARCH)
            if res is None: self.note(f"base: {f.name} timed out")

        with concurrent.futures.ThreadPoolExecutor(self.a.jobs) as ex:
            list(ex.map(one, files))
        self.save()

    def fuzz(self):
        seed = [self.a.seed]
        def worker():
            while not self.stop.is_set() and time.time() < self.deadline:
                with self.lock:
                    s = seed[0]
                    seed[0] += 1
                self.run_generated(s)
        ts = [threading.Thread(target=worker) for _ in range(self.a.jobs)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.save()


def summary(rep):
    """The thoroughness report, in Markdown, from report.json."""
    out = [f"# Promise analysis: differential testing", "",
           f"Started {rep['started']}, ran {rep.get('elapsed_hours', 0)} hours with {rep['jobs']} jobs "
           f"(seed {rep['seed']}).", ""]
    if rep.get("stopped"): out += [f"**Stopped early: {rep['stopped']}**", ""]
    d = rep["differences"]
    out += [f"**Differences: {len(d)}.**" + ("" if not d else " First: " + json.dumps(d[0]["diffs"]) + f" ({d[0]['dir']})"), ""]
    out += ["Each run pair builds a file and checks it twice, with and without the analysis.", "",
            "| phase | programs | run pairs | tests | compared |", "|---|---|---|---|---|"]
    for k, p in rep["phases"].items():
        out.append(f"| {k} | {p.get('programs', '')} | {p['files']} | {p['tests']} | {p['compared']} |")
    sub = sum(p.get("subset_only", 0) for p in rep["phases"].values())
    if sub: out += ["", f"Of the compared tests, {sub} were checked for inclusion only: the run without the analysis "
                        "hit a cap on promises that the run with it did not, so it may have missed executions."]
    v = rep["verdicts"]
    out += ["", f"Executions compared (both runs): {rep['executions_compared']}.",
            f"Reads cleared by the analysis: {v[0]}; kept promises: {v[1]}; not covered: {v[2]} "
            f"(summed over compared tests with the analysis on). Tests with at least one cleared read: {rep['tests_pruning']}.",
            "", "Inconclusive (not compared): " + (", ".join(f"{k} {n}" for k, n in sorted(rep["inconclusive"].items())) or "none") + "."]
    if rep["errors"]: out.append(f"Generated programs that did not build: {len(rep['errors'])}.")
    if rep["mutants"]:
        out += ["", "Planted analysis bugs (ADBG_ANALYSIS_MUTANT), each searched for with generated tests:", "",
                "| mutant | caught | after tests | seconds |", "|---|---|---|---|"]
        for m, r in sorted(rep["mutants"].items(), key=lambda x: int(x[0])):
            out.append(f"| {m} | {'yes' if r['caught'] else 'no'} | "
                       f"{r['test_index'] + 1 if r['caught'] else '>' + str(r['budget'])} | {r['seconds']} |")
    if rep["features"]:
        out += ["", "Generated programs by feature:", "",
                ", ".join(f"{k} {n}" for k, n in sorted(rep["features"].items()))]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir")
    ap.add_argument("--hours", type=float, default=36)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--phases", default=",".join(PHASES))
    ap.add_argument("--corpus", nargs="*", type=pathlib.Path, default=CORPUS, metavar="DIR", help="litmus tests for the base phase (default: those in build/)")
    ap.add_argument("--mutants", default="1,2,3,4,5,6,7,8,9", help="planted bugs to search for")
    ap.add_argument("--mutant-tests", type=int, default=300, help="generated tests per planted bug at most")
    ap.add_argument("--print", type=int, metavar="SEED", help="print the program generated for SEED and exit")
    ap.add_argument("--summary", action="store_true", help="print the report for OUTDIR's run and exit")
    a = ap.parse_args()
    if a.summary:
        print(summary(json.loads((pathlib.Path(a.outdir) / "report.json").read_text())), end="")
        return 0
    if a.print is not None:
        print(Gen(random.Random(a.print)).program())
        return 0
    phases = a.phases.split(",")
    if unknown := set(phases) - set(PHASES): ap.error(f"no such phase: {', '.join(sorted(unknown))}")
    if "base" in phases and (absent := [str(d) for d in a.corpus if not d.exists()]): ap.error(f"no corpus {', '.join(absent)}: see --corpus")
    z = Fuzz(a)
    subprocess.run([sys.executable, str(adbg_run.ADBG), "build"], check=True)
    for ph in phases:
        if z.stop.is_set() or time.time() > z.deadline: break
        z.note(f"phase {ph}")
        getattr(z, ph)()
    z.rep["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
    z.save()
    (z.out / "report.md").write_text(summary(z.rep))
    print(summary(z.rep), end="")
    planted = z.rep["mutants"]
    problems = [f"{d['phase']}: {why} in {t}: {d['dir']}" for d in z.rep["differences"] for t, why in d["diffs"].items()]
    problems += [f"planted bug {m} was not caught" for m, r in planted.items() if not r["caught"]]
    if "stopped" in z.rep: problems.append("stopped early: " + z.rep["stopped"])
    not_run = [ph for ph in phases if ph != "mutants" and not z.rep["phases"].get(ph, {}).get("compared")]
    if "mutants" in phases and len(planted) < len(a.mutants.split(",")): not_run.append("mutants")
    problems += [f"phase {ph} was not finished" if ph == "mutants" else f"phase {ph} compared nothing" for ph in not_run]
    return verdict.finish(sum(p["compared"] for p in z.rep["phases"].values()) + len(planted), problems)


if __name__ == "__main__":
    sys.exit(main())
