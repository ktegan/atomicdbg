#!/usr/bin/env python3
"""Compares pthread mutexes with a lock made of atomics, on random programs.

  validate/locks_diff.py OUTDIR [--seconds 60 | --files N] [--jobs N] [--seed S] [--model M...]

The runtime models mutexes itself, while herd7 checks its atomics. So the
outcomes with a lock made of atomics are known to be right. A mutex must not
allow more. It allows less: a try fails only if the mutex is taken at that
moment, while a failed try of the atomic lock may come from an older state.
So the outcomes must be the same
  * if every try succeeds;
  * with --model c++, in programs with one lock and one variable, loaded and stored relaxed.
    There a promise gives each execution where a try sees an older state.

OUTDIR gets the programs that differed. Exits 1 if there are any.
"""
import argparse, concurrent.futures, pathlib, random, sys, tempfile, time

import adbg_run, litmus

TESTS = 8  # programs in one file, as compiling takes longer than the searches
HEAD = """#include <atomicdbg.h>
#include <atomic>
#include <pthread.h>
#include <thread>
constexpr auto rlx = std::memory_order_relaxed, acq = std::memory_order_acquire, rel = std::memory_order_release,
               ar = std::memory_order_acq_rel, sc = std::memory_order_seq_cst;
enum Result { Failed, Locked, Stuck };
struct Mutex {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  Result lock() { return pthread_mutex_lock(&m), Locked; }
  Result tryLock() { return pthread_mutex_trylock(&m) ? Failed : Locked; }
  void unlock() { pthread_mutex_unlock(&m); }
};
struct Atomic {
  std::atomic<int> taken{0};
  Result lock() { return tryLock() == Locked ? Locked : Stuck; }
  Result tryLock() { // a failed one is an RMW too, and acquires nothing
    if (int e = 0; taken.compare_exchange_strong(e, 1, acq, rlx)) return Locked;
    if (int e = 1; taken.compare_exchange_strong(e, 1, rlx)) return Failed;
    return Stuck;
  }
  void unlock() { taken.store(0, rel); }
};
// A thread that would have to wait or try again stops. Such outcomes are not compared.
#define TRY(X) ({ Result r = X; if (r == Stuck) { stuck = 1; return; } r == Locked; })
"""


class Program:
    """A random program as a function template of the lock."""

    def __init__(self, rng, name):
        self.rng, self.name, self.registers, self.tries = rng, name, 0, set()
        self.simple = rng.random() < 0.5

    def register(self):
        self.registers += 1
        return f"r[{self.registers - 1}]"

    def tried(self):
        self.tries.add(f"r{self.registers}")
        return self.register()

    def access(self):
        rng = self.rng
        if self.simple: return rng.choice([lambda: f"{self.register()} = x.load(rlx);", lambda: "x.store(1, rlx);"])()
        v, other = rng.sample("xy", 2)
        k, load, store, rmw = rng.randint(1, 2), *(rng.choice(o) for o in (["rlx", "acq", "sc"], ["rlx", "rlx", "rel", "sc"], ["rlx", "ar", "sc"]))
        return rng.choice([
            lambda: f"{self.register()} = {v}.load({load});",
            lambda: f"{v}.store({k}, {store});",
            lambda: f"{v}.store({k}, {store});",
            lambda: f"{self.register()} = {v}.fetch_add({k}, {rmw});",
            lambda: f"{other}.store({v}.load({load}) + 1, {store});",
            lambda: f"std::atomic_thread_fence({rng.choice(['acq', 'rel', 'sc'])});"])()

    def operation(self):
        rng = self.rng
        lock = "l" if self.simple else rng.choice(["l", "l", "m"])
        inner = "" if self.simple else rng.choice(["", self.access(), "d++;" if lock == "l" else ""])
        return rng.choice([
            self.access,
            lambda: f"TRY({lock}.lock()); {inner} {lock}.unlock();",
            lambda: f"if (({self.tried()} = TRY({lock}.tryLock()))) {{ {inner} {lock}.unlock(); }}"])()

    def source(self):
        n = 2 if self.simple else self.rng.choice([2, 2, 3])
        threads = [" ".join(self.operation() for _ in range(self.rng.randint(2 if self.simple else 1, 3 if n == 2 else 2))) for _ in range(n)]
        lines = ["Lock l, m;", "std::atomic<int> x{0}, y{0}, stuck{0};", f"int d = 0, r[{self.registers + 1}] = {{}};",
                 *[f"std::thread t{i}([&] {{ {c} }});" for i, c in enumerate(threads)],
                 *[f"t{i}.join();" for i in range(n)],
                 *[f'ADBG_OBSERVE("r{i}", r[{i}]);' for i in range(self.registers)],
                 *[f'ADBG_OBSERVE("{v}", {v}.load());' for v in "xy"], 'ADBG_OBSERVE("d", d);', 'ADBG_OBSERVE("stuck", stuck.load());']
        return f"template <class Lock> static void {self.name}() {{\n  " + "\n  ".join(lines) + "\n}\n" + \
            f"ADBG_TEST({self.name}_mutex) {{ {self.name}<Mutex>(); }}\nADBG_TEST({self.name}_atomic) {{ {self.name}<Atomic>(); }}\n"


def compare(file, model, programs):
    """Returns (the number of programs compared, [what differed])."""
    results, output = adbg_run.check(file, "--model", model, "--bound", -1, "--max-execs", 3000)
    if len(results) != 2 * TESTS: return 0, [f"no results: {output[-500:]}"]
    compared, differ = 0, []
    for i in range(len(programs)):
        mutex, atomic = results[f"t{i}_mutex"], results[f"t{i}_atomic"]
        for r in (mutex, atomic):
            if r.status not in ("ok", "incomplete"): differ.append(f"t{i}: {r.status}: {r.message[:100]}")
        if not mutex.complete or not atomic.complete: continue
        compared += 1
        p = programs[i]
        done = {s for s in atomic.states if ("stuck", 0) in s}
        must = {s for s in done if (p.simple and model == "c++") or all(int(v) for r, v in s if r in p.tries)}
        for name, more in ("mutex", mutex.states - done), ("atomic", must - mutex.states):
            if more: differ.append(f"t{i}: only with {name}: {litmus.fmt(min(more, key=litmus.fmt))}")
    return compared, differ


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir", type=pathlib.Path)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--files", type=int, help=f"stop after this many files of {TESTS} programs, not by the time")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--model", nargs="+", default=["c++", "rc11"])
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)
    end = time.monotonic() + (float("inf") if args.files else args.seconds)
    compared = differences = 0

    def one(seed):
        if time.monotonic() > end: return 0, []
        rng, model = random.Random(seed), args.model[seed % len(args.model)]
        programs = [Program(rng, f"t{i}") for i in range(TESTS)]
        source = HEAD + "".join(p.source() for p in programs)
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / f"seed{seed}.cpp"
            file.write_text(source)
            n, differ = compare(file, model, programs)
        if differ: (args.outdir / file.name).write_text(source)
        return n, [f"seed {seed} --model {model} {d}" for d in differ]

    seed = args.seed
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        while time.monotonic() < end:
            n = args.files or 4 * args.jobs
            for count, differ in pool.map(one, range(seed, seed + n)):
                compared += count
                differences += len(differ)
                for d in differ: print(d, flush=True)
            if args.files: break
            seed += n
    print(f"{compared} programs compared, {differences} differences")
    sys.exit(differences > 0 or not compared)


if __name__ == "__main__":
    main()
