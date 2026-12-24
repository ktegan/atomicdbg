#!/usr/bin/env python3
"""Compares the exhaustive search with --random on random programs.

usage: sampled.py [--seed N] [--tests N] [--runs N] [--model M] [-j N]

The programs use what herd7 has no counterpart for: locks, semaphores, calls
that fail or time out, and clocks. A random run ignores what the search has
seen, so an outcome that only --random finds means the search wrongly skipped
a state. Exit status 1 if there is one, or if nothing was compared.
"""
import argparse, concurrent.futures, pathlib, random, sys, tempfile
import checker

PRELUDE = """#include <atomicdbg.h>
#include <atomic>
#include <mutex>
#include <semaphore.h>
#include <shared_mutex>
#include <thread>
#include <time.h>
using namespace std;
struct Q {
  atomic<int> v[2] = {0, 0};
  mutex m;
  timed_mutex tm;
  shared_mutex sm;
  sem_t s;
  int d = 0, r[3][8] = {};
  Q() { sem_init(&s, 0, 0); }
};
static timespec in1s() {
  timespec t;
  clock_gettime(CLOCK_REALTIME, &t);
  ++t.tv_sec;
  return t;
}
static int late(const timespec &start) {
  timespec t;
  clock_gettime(CLOCK_REALTIME, &t);
  return t.tv_sec > start.tv_sec;
}
"""
ORDERS = dict(load=["relaxed", "acquire", "seq_cst"], store=["relaxed", "release", "seq_cst"],
              rmw=["relaxed", "acquire", "release", "acq_rel", "seq_cst"], fence=["acquire", "release", "acq_rel", "seq_cst"])


class Thread:
    """A random thread body. Its registers q.r[tid][...] are observed at the end."""

    def __init__(self, rng, tid):
        self.rng, self.tid, self.nregs, self.nvals = rng, tid, 0, 0
        self.body = " ".join(self.op() for _ in range(rng.randint(2, 4)))

    def reg(self):
        self.nregs += 1
        return f"q.r[{self.tid}][{self.nregs - 1}]"

    def value(self):
        self.nvals += 1
        return (self.tid + 1) * 10 + self.nvals

    def atomic(self):
        kind = self.rng.choice(["load", "load", "store", "store", "rmw", "fence"])
        order = f"memory_order_{self.rng.choice(ORDERS[kind])}"
        v = f"q.v[{self.rng.randrange(2)}]"
        return {"load": lambda: f"{self.reg()} = {v}.load({order});", "store": lambda: f"{v}.store({self.value()}, {order});",
                "rmw": lambda: f"{self.reg()} = {v}.fetch_add(100, {order});", "fence": lambda: f"atomic_thread_fence({order});"}[kind]()

    def op(self):
        ops = [
            self.atomic, self.atomic,
            lambda: f"q.m.lock(); {self.reg()} = q.d; q.d = {self.value()}; q.m.unlock();",
            lambda: f"q.sm.lock_shared(); {self.atomic()} q.sm.unlock_shared();",
            lambda: f"q.sm.lock(); {self.atomic()} q.sm.unlock();",
            lambda: f"if (({self.reg()} = q.m.try_lock())) {{ {self.atomic()} q.m.unlock(); }}",
            lambda: f"{{ auto t = in1s(); if (({self.reg()} = !pthread_mutex_timedlock(q.tm.native_handle(), &t))) q.tm.unlock(); }}",
            lambda: f"if (({self.reg()} = q.sm.try_lock_shared())) q.sm.unlock_shared();",
            lambda: "sem_post(&q.s);",
            lambda: f"{self.reg()} = sem_trywait(&q.s);",
            lambda: f"sem_getvalue(&q.s, &{self.reg()});",
            lambda: f"{{ auto t = in1s(); {self.reg()} = sem_timedwait(&q.s, &t); }}",
            lambda: f"{self.reg()} = late(start); {self.atomic()}",
        ]
        return self.rng.choice(ops)()


def program(rng, name):
    threads = [Thread(rng, t) for t in range(rng.choice([2, 2, 3]))]
    lines = [f"ADBG_TEST({name}) {{", "  Q q;", "  auto start = in1s();", "  --start.tv_sec;"]
    lines += [f"  thread t{t.tid}([&] {{ {t.body} }});" for t in threads[1:]]
    lines += [f"  {threads[0].body}"] + [f"  t{t.tid}.join();" for t in threads[1:]]
    lines += [f'  ADBG_OBSERVE("{t.tid}:r{k}", q.r[{t.tid}][{k}]);' for t in threads for k in range(t.nregs)]
    lines += [f'  ADBG_OBSERVE("v{k}", q.v[{k}].load());' for k in range(2)]
    return "\n".join(lines + ["}\n"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--tests", type=int, default=20)
    ap.add_argument("--runs", type=int, default=1000, help="random runs of each program")
    ap.add_argument("--model", default="rc11")
    ap.add_argument("-j", type=int, default=4)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    names = [f"t{i}" for i in range(a.tests)]
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "sampled.cpp"
        f.write_text(PRELUDE + "".join(program(rng, n) for n in names))

        def run(name, *args):
            res, out, err = checker.check(f, "--test", name, "--model", a.model, "--stale-repeat", 10, *args)
            if name not in res: sys.exit(f"{name}: no result\n{out}{err}")
            return res[name]

        def compare(name):
            full = run(name, "--bound", -1, "--time", 40)
            if full["how"] != "exhaustive": return None, f"{name}  not compared: {full['how'] or full['status']}"
            missed = set(run(name, "--random", a.runs)["outcomes"]) - set(full["outcomes"])
            return len(missed), f"{name}  {len(full['outcomes'])} outcomes" + "".join(f"\n  MISSED {o}" for o in sorted(missed))

        run(names[0], "--max-execs", 1)  # compiles the file once
        with concurrent.futures.ThreadPoolExecutor(a.j) as pool:
            results = [r for r in pool.map(compare, names) if print(r[1], flush=True) is None]
        compared = [n for n, _ in results if n is not None]
        print(f"{len(compared)} of {len(names)} compared, {sum(map(bool, compared))} with missed outcomes")
        if any(compared): print(f.read_text())
    sys.exit(any(compared) or not compared)


if __name__ == "__main__":
    main()
