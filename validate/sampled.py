#!/usr/bin/env python3
"""Compares the exhaustive search with --random on random programs.

  validate/sampled.py [--seed N] [--tests N] [--runs N] [--model M] [--time SEC] [-j N]

The programs use what herd7 has no counterpart for: locks, semaphores,
condition variables, futexes, calls that fail or time out, clocks, loops,
accesses of two sizes and heap memory. A random run ignores what the search
has seen, so an outcome or a failure that only --random finds means the search
wrongly skipped a state. Exit status 1 if there is one, or if nothing was
compared.
"""
import argparse, concurrent.futures, pathlib, random, sys, tempfile

import adbg_run, litmus, verdict

PRELUDE = """#include <atomicdbg.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <linux/futex.h>
#include <mutex>
#include <semaphore.h>
#include <shared_mutex>
#include <sys/syscall.h>
#include <thread>
#include <time.h>
#include <unistd.h>
using namespace std;
struct Q {
  atomic<int> v[2] = {0, 0}, go = 0;
  union { long whole = 0; int half[2]; } w;
  atomic<atomic<int> *> heap = nullptr;
  mutex m;
  timed_mutex tm;
  shared_mutex sm;
  sem_t s;
  condition_variable cv;
  once_flag once;
  int d = 0, plain = 0, racy = 0, r[3][16] = {};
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
static int futexWait(atomic<int> &a, int v) {
  timespec t = {1, 0};
  return syscall(SYS_futex, &a, FUTEX_WAIT_PRIVATE, v, &t, nullptr, 0);
}
static int futexWake(atomic<int> &a) { return syscall(SYS_futex, &a, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0); }
"""
ORDERS = dict(load=["relaxed", "acquire", "seq_cst"], store=["relaxed", "release", "seq_cst"],
              rmw=["relaxed", "acquire", "release", "acq_rel", "seq_cst"], fence=["acquire", "release", "acq_rel", "seq_cst"])


class Thread:
    """A random thread body. Its registers q.r[tid][...] are observed at the end."""

    def __init__(self, rng, tid, wide):
        self.rng, self.tid, self.wide, self.nregs, self.nvals = rng, tid, wide, 0, 0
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
        if self.wide: ops += [
            lambda: f"{{ int e = {self.known()}; {self.reg()} = {self.loc()}.compare_exchange_{self.rng.choice(['strong', 'weak'])}(e, {self.value()}, {self.order('rmw')}, {self.order('load')}); {self.reg()} = e; }}",
            lambda: f"{self.reg()} = {self.loc()}.exchange({self.value()}, {self.order('rmw')});",
            lambda: f"{{ ADBG_RACY_SCOPE(); {self.rng.choice([f'{self.reg()} = q.racy', f'q.racy = {self.value()}'])}; }}",
            lambda: f"__atomic_store_n(&q.w.half[{self.rng.randrange(2)}], {self.value()}, {self.rng.choice(['__ATOMIC_RELAXED', '__ATOMIC_RELEASE'])});",
            lambda: f"{{ long x = __atomic_load_n(&q.w.whole, {self.rng.choice(['__ATOMIC_RELAXED', '__ATOMIC_ACQUIRE'])}); {self.reg()} = x; {self.reg()} = x >> 32; }}",
            lambda: f"{{ unique_lock l(q.m); q.d = {self.value()}; q.cv.notify_{self.rng.choice(['one', 'all'])}(); }}",
            lambda: f"{{ unique_lock l(q.m); {self.reg()} = q.cv.wait_for(l, 1s) == cv_status::timeout; {self.reg()} = q.d; }}",
            lambda: f"{self.reg()} = futexWait({self.loc()}, 0) ? errno : 0;",
            lambda: f"{self.reg()} = futexWake({self.loc()});",
            lambda: f"for (int i = 0; i < 2 && !({self.reg()} = {self.loc()}.load({self.order('load')})); i++);",
            lambda: f"while (!q.go.load({self.order('load')}));" if self.tid else self.atomic(),
            lambda: f"while (!q.go.load({self.order('load')})) {self.atomic()}" if self.tid else self.atomic(),
            lambda: f"thread([&] {{ {self.atomic()} {self.atomic()} }}).join();",
            lambda: f"call_once(q.once, [&] {{ {self.atomic()} }});",
            lambda: f"{{ auto p = new atomic<int>({self.value()}); if (auto o = q.heap.exchange(p, {self.order('rmw')})) {{ {self.reg()} = o->load(memory_order_relaxed); delete o; }} }}",
            lambda: f"if (auto o = q.heap.load({self.order('load')})) {self.reg()} = o->fetch_add(100, {self.order('rmw')});",
            lambda: f"this_thread::sleep_for(1s); {self.atomic()}",
            lambda: f"if ({self.loc()}.load({self.order('load')}) > 5) {self.rng.choice([f'{self.reg()} = q.plain', f'q.plain = {self.value()}'])};",
        ]
        return self.rng.choice(ops)()

    def order(self, kind):
        return f"memory_order_{self.rng.choice(ORDERS[kind])}"

    def loc(self):
        return f"q.v[{self.rng.randrange(2)}]"

    def known(self):
        """A value that a location may have."""
        return self.rng.choice([0, 0, 1, 11, 12, 21, 22])


def program(rng, name, wide):
    threads = [Thread(rng, t, wide) for t in range(rng.choice([2, 2, 3]))]
    lines = [f"ADBG_TEST({name}) {{", "  Q q;", "  auto start = in1s();", "  --start.tv_sec;"]
    lines += [f"  thread t{t.tid}([&] {{ {t.body} }});" for t in threads[1:]]
    lines += [f"  {threads[0].body}", f"  q.go.store(1, {threads[0].order('store')});"] + [f"  t{t.tid}.join();" for t in threads[1:]]
    lines += [f'  ADBG_OBSERVE("{t.tid}:r{k}", q.r[{t.tid}][{k}]);' for t in threads for k in range(t.nregs)]
    lines += [f'  ADBG_OBSERVE("v{k}", q.v[{k}].load());' for k in range(2)]
    return "\n".join(lines + ["}\n"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--tests", type=int, default=20)
    ap.add_argument("--runs", type=int, default=1000, help="random runs of each program")
    ap.add_argument("--model", default="rc11")
    ap.add_argument("--time", type=int, default=15, help="seconds for each search")
    ap.add_argument("--narrow", action="store_true", help="only atomics, locks, semaphores and clocks")
    ap.add_argument("-j", type=int, default=4)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    names = [f"t{i}" for i in range(a.tests)]
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "sampled.cpp"
        f.write_text(PRELUDE + "".join(program(rng, n, not a.narrow) for n in names))

        def run(name, *args):
            results, output = adbg_run.check(f, "--test", name, "--model", a.model, "--stale-repeat", 10, *args)
            if name not in results: sys.exit(f"{name}: no result\n{output}")
            return results[name]

        failed = set()  # tests that fail stop at the first failure

        def compare(name):
            """The outcomes that the search missed, or None if it was not exhaustive."""
            full = run(name, "--bound", -1, "--time", a.time)
            if full.status != "ok":
                print(f"{name}  {full.status}: {full.message[:100]}", flush=True)
                failed.add(name)
                return None
            if not full.exhaustive:
                print(f"{name}  not compared: {full.how or full.status}", flush=True)
                return None
            sample = run(name, "--random", a.runs)
            print(f"{name}  {len(full.states)} outcomes", flush=True)
            failure = [] if sample.status in ("ok", "incomplete") else [f"{sample.status}: {sample.message}"]
            return failure + sorted(map(litmus.fmt, sample.states - full.states))

        run(names[0], "--max-execs", 1)  # compiles the file once
        with concurrent.futures.ThreadPoolExecutor(a.j) as pool: missed = dict(zip(names, pool.map(compare, names)))
        compared = [m for m in missed.values() if m is not None]
        if any(compared): print(f.read_text())
        limited, fails = "the search was not exhaustive", "the program fails"
        return verdict.finish(len(compared), [f"{name}: the search missed {o}" for name, m in missed.items() for o in m or ()],
                              {limited: len(names) - len(compared) - len(failed), fails: len(failed)}, allowed=[limited, fails])


if __name__ == "__main__":
    sys.exit(main())
