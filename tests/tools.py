"""Checks of adbg's commands and options, and of the validation scripts, on the fixtures in tests/tools/.

Each case returns (ok, detail). Run through tests/run.py.
"""
import concurrent.futures, contextlib, json, os, pathlib, platform, re, shutil, signal, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "validate"), str(ROOT / "driver")]
import adbg_run, litmus
from toolchain import CC, CXX

ADBG = ROOT / "adbg"
FIX = ROOT / "tests" / "tools"


TMP = tempfile.TemporaryDirectory(prefix="adbg-tests-")  # what adbg leaves in the temporary directory goes at the end


def adbg(*args, cwd=None, env=None):
    r = subprocess.run([sys.executable, str(ADBG), *map(str, args)], capture_output=True, text=True, errors="replace", cwd=cwd, timeout=600,
                       env={**os.environ, "TMPDIR": TMP.name, **(env or {})})
    return r.returncode, r.stdout + r.stderr


def mark(path, name):
    """Line number of the `// @name` marker in path."""
    for i, l in enumerate(path.read_text().splitlines(), 1):
        if f"@{name}" in l: return i
    raise KeyError(name)


def weakened(out):
    m = re.search(r"(\d+) of \d+ executed orders can be weakened", out)
    return int(m[1]) if m else None


def hb_suffix():
    # after() at b.h:6 runs after the release, so it does not happen before B; ab.h:6 must not match.
    f = FIX / "hb" / "hb.cpp"
    rc, out = adbg("check", f, "--test", "suffix", "--hb", "b.h:6", mark(f, "hb_b"))
    return rc == 1 and "FAIL" in out, out


def hb_irreflexive():
    # A single event does not happen before itself.
    f = FIX / "hb" / "hb.cpp"
    line = mark(f, "hb_once")
    rc, out = adbg("check", f, "--test", "once", "--hb", line, line)
    return rc == 1 and "FAIL" in out, out


def weaken_include_path():
    d = FIX / "weaken_include"
    rc, out = adbg("weaken", d / "test.cpp", "--target", d / "lib" / "mp.h", "-I", d)
    return rc == 0 and weakened(out) == 0, out


def weaken_shared_line():
    # fb's store and load share lines with fa's but never run: they must not be weakened.
    d = FIX / "weaken_line"
    rc, out = adbg("weaken", d / "test.cpp", "--target", d / "mp.h")
    return rc == 0 and weakened(out) == 0 and out.count("not executed") == 2, out


def weaken_non_exhaustive():
    # the search of the original does not finish, so nothing can be compared with it
    d = FIX / "weaken_line"
    rc, out = adbg("weaken", d / "test.cpp", "--target", d / "mp.h", "--max-execs", 1)
    return rc == 1 and weakened(out) is None and "their search did not finish" in out, out


def weaken_cost():
    # the orders with a barrier come first; each change shows its effect on this machine's code, or that it has none
    rc, out = adbg("weaken", FIX / "weaken_cost" / "mp.cpp")
    tried = re.findall(r"^  mp.cpp:\d+ +(\w+) .*->", out.split("Compiled code")[0], re.M)
    ok = rc == 0 and weakened(out) == 5
    if platform.machine() == "x86_64":
        ok &= (sorted(tried[:2]) == ["fence", "store"] and len(re.findall(r"^  mp.cpp:9 .*-> release: .*xchg", out, re.M)) == 1
               and len(re.findall(r"^  mp.cpp:13 .*the fence can go", out, re.M)) == 1
               and len(re.findall(r"mp.cpp:(?:10|12|15) .*it makes no difference", out)) == 3)
    return ok, out


def weaken_crlf_utf8():
    # A header with CRLF line endings and non-ASCII text keeps both, and gets valid orders.
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="adbg-test-"))
    try:
        hdr = ("// Café: message passing\n#pragma once\n#include <atomic>\n"
               "struct Chan {\n  std::atomic<int> f{0};\n  int data = 0;\n"
               "  void send(int v) { data = v; f.store(1, std::memory_order_seq_cst); }\n"
               "  bool ready() { return f.load(std::memory_order_seq_cst); }\n};\n").replace("\n", "\r\n")
        (tmp / "mp.h").write_bytes(hdr.encode())
        (tmp / "test.cpp").write_text('#include "mp.h"\n#include <atomicdbg.h>\n#include <thread>\n'
                                      "ADBG_TEST(mp) {\n  Chan c;\n  std::thread t([&] { c.send(42); });\n"
                                      '  if (c.ready()) ADBG_ASSERT(c.data == 42, "stale");\n  t.join();\n}\n')
        rc, out = adbg("weaken", tmp / "test.cpp", "--target", tmp / "mp.h", "--write")
        text = (tmp / "mp.h").read_bytes().decode()
        orders = re.findall(r"[\w:]*memory_order\w*", text)
        good = (rc == 0 and weakened(out) == 2 and "Café" in text and text.count("\r\n") == hdr.count("\r\n")
                and orders[0] == "std::memory_order_release"
                # acquire would do for the load, but makes no difference on these machines
                and (orders[1] == "std::memory_order_seq_cst" or platform.machine() not in ("x86_64", "aarch64")))
        return good, out + "\n" + text
    finally:
        shutil.rmtree(tmp)


def weaken_leaves_only_sources():
    # the printed copy has every change, and nothing else stays in the temporary directory
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="adbg-test-"))
    try:
        (tmp / "t").mkdir()
        (tmp / "mp.cpp").write_text("#include <atomicdbg.h>\n#include <atomic>\n#include <thread>\n"
                                    "ADBG_TEST(mp) {\n  std::atomic<int> f{0};\n  int d = 0;\n"
                                    "  std::thread t([&] { d = 1; f.store(1, std::memory_order_seq_cst); });\n"
                                    '  if (f.load(std::memory_order_acquire)) ADBG_ASSERT(d == 1, "stale");\n  t.join();\n}\n')
        rc, out = adbg("weaken", tmp / "mp.cpp", env={"TMPDIR": str(tmp / "t")})
        left = [p for p in (tmp / "t").rglob("*") if p.is_file()]
        return (rc == 0 and [p.name for p in left] == ["mp.cpp"] and str(left[0].parent) in out
                and "f.store(1, std::memory_order_release)" in left[0].read_text()), out + "\n" + "\n".join(map(str, left))
    finally:
        shutil.rmtree(tmp)


@contextlib.contextmanager
def sources(**files):
    """A temporary directory with these sources. In a name, __ stands for a dot and "_in_" for a directory."""
    with tempfile.TemporaryDirectory(prefix="adbg test ") as d:
        for name, text in files.items():
            path, _, sub = name.partition("_in_")
            f = pathlib.Path(d, sub, path.replace("__", "."))
            f.parent.mkdir(exist_ok=True)
            f.write_text(text)
        yield pathlib.Path(d)


MP = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(mp) {
  std::atomic<int> f{0};
  int d = 0;
  std::thread t([&] { d = 1; f.store(1, REL); });
  if (f.load(ACQ)) ADBG_ASSERT(d == 1);
  t.join();
}
"""


def weaken_other_headers():
    # a header that is no target, found from the test's directory, itself includes the target: the test sees the weaker orders
    test = '#include "helper.h"\n' + MP.replace("f.store(1, REL)", "publish(f)").replace("ACQ", "std::memory_order_acquire")
    target = "#include <atomic>\ninline void publish(std::atomic<int> &f) { f.store(1, std::memory_order_release); }\n"
    with sources(test__cpp=test, helper__h='#include "publish.h"\n', publish__h=target) as d:
        rc, out = adbg("weaken", d / "test.cpp", "--target", d / "publish.h")
        (d / "link").symlink_to(d)
        (d / "helper.h").write_text('#include "link/publish.h"\n')
        rc2, out2 = adbg("weaken", d / "test.cpp", "--target", d / "publish.h")
        return rc == rc2 == 0 and weakened(out) == weakened(out2) == 0 and "1 memory_order arguments" in out, out + out2


def weaken_macro_orders():
    # orders written as a macro or a constant are listed; one in a macro's argument is weakened
    test = ("#define REL std::memory_order_seq_cst\n" + MP).replace("ADBG_TEST", "constexpr auto ACQ = std::memory_order_seq_cst;\nADBG_TEST")
    with sources(test__cpp=test, arg__cpp=MP.replace("REL", "std::memory_order_release").replace(
            "if (f.load(ACQ)) ADBG_ASSERT(d == 1);", "ADBG_ASSERT(f.load(std::memory_order_seq_cst) >= 0);")) as d:
        rc, out = adbg("weaken", d / "test.cpp")
        rc2, out2 = adbg("weaken", d / "arg.cpp")
        return (rc == rc2 == 0 and "2 operations take their order from a macro" in out and "test.cpp:9  f.store(1, REL)" in out
                and weakened(out2) == 2 and re.search(r"arg.cpp:8 .*f.load\(std::memory_order_seq_cst\)$", out2, re.M)), out + out2


def weaken_c_and_names():
    # C sources keep C names; a test's name does not matter
    c = """#include <atomicdbg.h>
#include <pthread.h>
#include <stdatomic.h>
static atomic_int f; static int d;
static void *w(void *a) { d = 1; atomic_store_explicit(&f, 1, memory_order_seq_cst); return a; }
ADBG_TEST(pruned) {
  pthread_t t;
  atomic_store_explicit(&f, 0, memory_order_relaxed), d = 0;
  pthread_create(&t, 0, w, 0);
  if (atomic_load_explicit(&f, memory_order_acquire)) ADBG_ASSERT(d == 1);
  pthread_join(t, 0);
}
"""
    with sources(mp__c=c) as d:
        rc, out = adbg("weaken", d / "mp.c", "--write")
        text = (d / "mp.c").read_text()
        return rc == 0 and weakened(out) == 1 and "atomic_store_explicit(&f, 1, memory_order_release)" in text, out + text


def compiler_flags_everywhere():
    # --cxxflags reach C files, are part of the cached binary's identity, and reach weaken's and reorder's parse
    c = "#include <atomicdbg.h>\nADBG_TEST(t) { ADBG_ASSERT(V == 1); }\n"
    test = MP.replace("REL", "std::memory_order_release").replace("ACQ", "std::memory_order_acquire").replace(
        "  t.join();", "#ifdef FAST\n  f.load(std::memory_order_relaxed);\n#endif\n  t.join();")
    with sources(v__c=c, mp__cpp=test) as d:
        one, two = (adbg("check", d / "v.c", "--cxxflags", f"-DV={v}") for v in (1, 2))
        two_again = adbg("check", d / "v.c", "-D", "V=2")
        weak = adbg("weaken", d / "mp.cpp", "--cxxflags", "-DFAST")[1]
        order = adbg("reorder", d / "mp.cpp", "--cxxflags", "-DFAST")[1]
        return (one[0], two[0], two_again[0]) == (0, 1, 1) and "3 memory_order" in weak and "load relaxed" in order, one[1] + two[1] + weak + order


def cache_tracks_headers():
    # a changed header rebuilds the test, also in a directory with a space
    test = '#include "publish.h"\n' + MP.replace("f.store(1, REL)", "publish(f)").replace("ACQ", "std::memory_order_acquire")
    header = "#include <atomic>\ninline void publish(std::atomic<int> &f) { f.store(1, std::memory_order_%s); }\n"
    with sources(test__cpp=test, publish__h_in_sub=header % "release") as d:
        ok = adbg("check", d / "test.cpp", "-I", d / "sub")
        (d / "sub" / "publish.h").write_text(header % "relaxed")
        bad = adbg("check", d / "test.cpp", "-I", d / "sub")
        return ok[0] == 0 and bad[0] == 1, ok[1] + bad[1]


def cache_tracks_libraries():
    # a changed library that --cxxflags names rebuilds the test
    test = "#include <atomicdbg.h>\nint value();\nADBG_TEST(t) { ADBG_ASSERT(value() == 1); }\n"
    with sources(test__cpp=test) as d:
        def result(value):
            (d / "v.cpp").write_text(f"int value() {{ return {value}; }}\n")
            subprocess.run([CXX, "-c", d / "v.cpp", "-o", d / "v.o"], check=True)
            (d / "libv.a").unlink(missing_ok=True)
            subprocess.run(["ar", "rc", d / "libv.a", d / "v.o"], check=True)
            return adbg("check", d / "test.cpp", "--cxxflags", f"-L{d}", "-lv")
        ok, bad = result(1), result(2)
        return ok[0] == 0 and bad[0] == 1, ok[1] + bad[1]


def cache_keeps_builds_in_progress():
    # a full cache deletes an old binary, but not the output of a compiler that has run for two minutes
    sys.path.insert(0, str(ROOT))
    from driver.toolchain import evict
    with tempfile.TemporaryDirectory() as d:
        names = "test-0123456789ab", "test-0123456789ab.77.0.o.tmp"
        for n in names:
            f = pathlib.Path(d) / n
            f.touch()
            os.truncate(f, 1 << 40)  # takes no space
            os.utime(f, (time.time() - 120,) * 2)
        evict(pathlib.Path(d))
        left = os.listdir(d)
    return left == [names[1]], str(left)


def unwritable_output():
    # a run whose results are lost does not pass
    f = ROOT / "tests" / "litmus" / "mp.cpp"
    out = [adbg("check", f, "--test", "mp_release_acquire", opt, file) for file in ("/nonexistent/x", "/dev/full")
           for opt in ("--json", "--results", "--graphs")]
    out.append(adbg("check", f, "--test", "mp_release_acquire", "--checkpoint", "/nonexistent/x"))
    out.append(adbg("check", f, "--test", "mp_release_acquire", "--jobs", 3, "--graphs", "/dev/full"))
    return all(rc == 2 and "cannot write" in o for rc, o in out), "".join(o for _, o in out)


def options_that_do_nothing():
    # a command refuses the options that it would ignore
    f = ROOT / "tests" / "litmus" / "mp.cpp"
    calls = [("weaken", f, "--json", "x"), ("weaken", f, "--graphs", "x"), ("weaken", f, "--random", 5),
             ("explain", f, "--checkpoint", "x"), ("reorder", f, "--query", "foo"), ("reorder", f, "--query", "1,2x"),
             ("explain", "report.json", "--model", "c++")]
    out = [adbg(*c) for c in calls]
    return all(rc == 2 for rc, _ in out), "".join(o for _, o in out)


def options_reach_the_runtime():
    # adbg passes every option of check on, or acts on it itself
    sys.path[:0] = [str(ROOT)]
    from driver import runner
    own = {"help", "hb", "results", "opt", "ignore", "ignore-file", "include", "define", "std", "cxxflags"}
    out = adbg("check", "--help")[1]
    offered = set(re.findall(r"^  (?:-\w, )?--([\w-]+)", out, re.M))
    passed = {n.replace("_", "-") for n in runner.VALUES + runner.SWITCHES}
    return offered == own | passed, f"only offered: {offered - own - passed}, only passed on: {passed - offered}"


def json_keeps_the_failure():
    # with several tests, --json has the first one that fails, and explain explains it
    t = '''#include <atomicdbg.h>
ADBG_TEST(good) {}
ADBG_TEST(bad) { ADBG_ASSERT(false, "one"); }
ADBG_TEST(worse) { ADBG_ASSERT(false, "two"); }
ADBG_TEST(fine) {}
'''
    with sources(t__cpp=t) as d:
        rc, out = adbg("check", d / "t.cpp", "--json", d / "r.json")
        said = adbg("explain", d / "r.json")[1]
        return rc == 1 and json.loads((d / "r.json").read_text())["test"] == "bad" and "Execution: bad" in said, out + said


def explain_json():
    with tempfile.TemporaryDirectory() as d:
        rc, out = adbg("explain", ROOT / "tests" / "litmus" / "mp.cpp", "--test", "mp_release_acquire", "--json", f"{d}/r.json")
        return rc == 0 and json.loads(pathlib.Path(d, "r.json").read_text())["test"] == "mp_release_acquire", out


def results_per_test():
    # --results has a line for each test
    with tempfile.TemporaryDirectory() as d:
        rc, out = adbg("check", ROOT / "tests" / "litmus" / "mp.cpp", "--results", f"{d}/r", "--bound", 1)
        res = [json.loads(l) for l in pathlib.Path(d, "r").read_text().splitlines()]
        return (len(res) == res[0]["tests"] == len(re.findall("^(?:PASS|FAIL)", out, re.M)) and
                all((r["result"] == "pass") == (f"PASS  {r['test']}  " in out) for r in res)
                and any("bound" in r.get("limit_kinds", []) for r in res)), out


def reorder_input():
    # C files and generic lambdas are analysed; a file that does not compile is an error
    c = "#include <stdatomic.h>\natomic_int f; int d;\nvoid w(void) { d = 1; atomic_store_explicit(&f, 1, memory_order_release); f = 2; }\n"
    generic = "#include <atomic>\nstd::atomic<int> x;\nvoid f() { [](auto &a) { a.store(1, std::memory_order_release); }(x); }\n"
    with sources(w__c=c, g__cpp=generic, bad__cpp='#include "missing.h"\nint x;\n') as d:
        rc, out = adbg("reorder", d / "w.c")
        lam = adbg("reorder", d / "g.cpp")[1]
        bad, why = adbg("reorder", d / "bad.cpp")
        return ("lambda at line 3" in lam and rc == 0 and "store release  f" in out and "store seq_cst (operator=)  f" in out
                and bad == 1 and "'missing.h' file not found" in why), out + lam + why


def reorder_query_all_operations():
    # a query is about every operation on its lines, and names a line that has only a fence
    c = """#include <atomic>
std::atomic<int> x, y, z;
void f() {
  z.store(1, std::memory_order_relaxed);
  y.store(x.load(std::memory_order_relaxed), std::memory_order_release);
  std::atomic_thread_fence(std::memory_order_seq_cst);
}
"""
    with sources(t__cpp=c) as d:
        out = adbg("reorder", d / "t.cpp", "--query", "4,5")[1]
        same = adbg("reorder", d / "t.cpp", "--query", "5,5")[1]
        fence = adbg("reorder", d / "t.cpp", "--query", "4,6")[1]
        return (out.count("  query: ") == 2 and "CAN be reordered" in out and "always in program order" in out
                and same.count("  query: ") == 1 and "only a fence" in fence), out + same + fence


def stress_counts_per_test():
    # each test counts its own outcomes, also when an earlier test had the same ones
    c = """#include <atomicdbg.h>
ADBG_TEST(first) { ADBG_OBSERVE("x", 1); }
ADBG_TEST(second) { ADBG_OBSERVE("x", 1); }
"""
    with sources(t__c=c) as d:
        rc, out = adbg("stress", d / "t.c", "--iterations", 50)
        return rc == 0 and re.findall(r"(\d+)  x=1;", out) == ["50", "50"], out


def atomics_named_after_variables():
    # not after the fields of std::atomic
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
struct S { int pad; std::atomic<int> member{0}; };
ADBG_TEST(names) {
  std::atomic<int> local{0}, array[2];
  S s;
  std::thread t([&] { local.store(1); array[1].store(2); s.member.store(3); });
  t.join();
  ADBG_ASSERT(false);
}
"""
    with sources(t__cpp=cpp) as d:
        out = adbg("check", d / "t.cpp")[1]
        return re.findall(r"store seq_cst  (\S+) = ", out) == ["local", "array+4", "member"], out


def refused_thread():
    # pthread_create fails: the test goes on without the thread
    c = """#include <atomicdbg.h>
#include <pthread.h>
static void *f(void *a) { return a; }
ADBG_TEST(refused) {
  pthread_t t; pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setstacksize(&a, 1ull << 46);
  ADBG_ASSERT(pthread_create(&t, &a, f, 0) != 0);
}
"""
    with sources(t__c=c) as d:
        rc, out = adbg("check", d / "t.c")
        return rc == 0 and "PASS  refused  1 executions (exhaustive" in out, out


def names_of_adjacent_objects():
    # a 32-byte object and the byte at its second address keep their own names
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(names) {
  struct { char a; std::atomic<char> second; char pad[30]; } object;
  std::thread t([&] { object.second.store(1); });
  t.join();
  ADBG_ASSERT(false);
}
"""
    with sources(t__cpp=cpp) as d:
        out = adbg("check", d / "t.cpp")[1]
        return "store seq_cst  second = 1" in out, out


def deadlock_names_the_object():
    c = """#include <atomicdbg.h>
#include <pthread.h>
#include <semaphore.h>
ADBG_TEST(sem) { sem_t s; sem_init(&s, 0, 0); sem_wait(&s); }
ADBG_TEST(rw) { pthread_rwlock_t l; pthread_rwlock_init(&l, 0); pthread_rwlock_rdlock(&l); pthread_rwlock_wrlock(&l); }
"""
    with sources(t__c=c) as d:
        out = adbg("check", d / "t.c")[1]
        return "waiting for semaphore s" in out and "waiting for reader-writer lock l" in out, out


def other_limits_than_max_steps():
    # the result names the limit that ended an execution: here the room for events
    c = """#include <atomicdbg.h>
#include <pthread.h>
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
ADBG_TEST(many) { for (int i = 0; i < 35000; ++i) pthread_mutex_lock(&m), pthread_mutex_unlock(&m); }
"""
    with sources(t__c=c) as d:
        out = adbg("check", d / "t.c", "--max-steps", 1000000, "--timeout", 100)[1]
        return "event log full" in out and "--max-steps" not in out, out


def failure_before_main():
    # an operation in a global constructor that is not supported is an error with a message
    cpp = """#include <atomicdbg.h>
_Atomic(__int128) wide;
struct Init { Init() { __c11_atomic_fetch_add(&wide, 1, __ATOMIC_SEQ_CST); } } init;
ADBG_TEST(t) {}
"""
    with sources(t__cpp=cpp) as d:
        rc, out = adbg("check", d / "t.cpp")
        return rc == 2 and "unsupported 16-byte atomic read-modify-write, at t.cpp:3" in out, out


def analysis_returned_to_unseen_code():
    # uninstrumented code changes an object that it gets from a function's result
    lib = """#include <atomic>
struct H { std::atomic<int> *p; };
extern "C" void lib(H *(*get)(), std::atomic<int> *a) { get()->p = a; }
"""
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
struct H { std::atomic<int> *p; };
H h;
std::atomic<int> a, x;
H *give() { return &h; }
extern "C" void lib(H *(*)(), std::atomic<int> *);
ADBG_TEST(t) {
  lib(give, &x);
  std::thread t1([&] { a.load(std::memory_order_relaxed); h.p->store(1, std::memory_order_relaxed); });
  std::thread t2([&] { if (x.load(std::memory_order_relaxed)) a.store(1, std::memory_order_relaxed); });
  t1.join(); t2.join();
}
"""
    with sources(t__cpp=cpp, lib__cpp=lib) as d:
        subprocess.run([CXX, "-c", str(d / "lib.cpp"), "-o", str(d / "lib.o")], check=True)
        rc, out = adbg("check", d / "t.cpp", d / "lib.o", "--model", "c++")
        return rc == 0 and "PASS  t" in out, out


def stress_threads_start_together():
    # two threads that start one each at the same time get different workers
    c = """#include <atomicdbg.h>
#include <pthread.h>
#include <stdatomic.h>
static atomic_int n;
static void *adds(void *a) { atomic_fetch_add(&n, 1); return a; }
static void *starts(void *a) {
  for (int i = 0; i < 20; ++i) {
    pthread_t t;
    pthread_create(&t, 0, adds, 0);
    pthread_join(t, 0);
  }
  return a;
}
ADBG_TEST(both) {
  pthread_t t, u;
  atomic_store(&n, 0);
  pthread_create(&t, 0, starts, 0);
  pthread_create(&u, 0, starts, 0);
  pthread_join(t, 0);
  pthread_join(u, 0);
  ADBG_ASSERT(atomic_load(&n) == 40);
}
"""
    with sources(t__c=c) as d:
        r = subprocess.run(["timeout", "60", sys.executable, ADBG, "stress", d / "t.c", "--iterations", "3000"], capture_output=True, text=True)
        return r.returncode == 0 and "PASS  both  3000 runs" in r.stdout, r.stdout + r.stderr  # 124: it hangs


def stress_thread_exit():
    # threads that end in pthread_exit give their result to join, over many runs; detached ones free their slot
    c = """#include <atomicdbg.h>
#include <pthread.h>
#include <stdatomic.h>
static atomic_int n;
static void *ends(void *a) { pthread_exit(a); }
static void *adds(void *a) { atomic_fetch_add(&n, 1); return a; }
ADBG_TEST(exits) {
  int x; void *r = 0; pthread_t t, u;
  pthread_create(&t, 0, ends, &x);
  pthread_create(&u, 0, adds, 0);
  pthread_detach(u);
  pthread_join(t, &r);
  ADBG_ASSERT(r == &x);
}
"""
    with sources(t__c=c) as d:
        rc, out = adbg("stress", d / "t.c", "--iterations", 2000)
        return rc == 0 and "PASS  exits  2000 runs" in out, out


def binary_works():
    """Whether adbg binary can run here: "", or the reason why not."""
    if platform.machine() != "x86_64": return "adbg binary needs x86-64"
    r = subprocess.run([sys.executable, "-c", "import capstone, unicorn"], capture_output=True)
    return "the Python packages unicorn and capstone are not installed" if r.returncode else ""


def run_binary(source, *args, env=None):
    """({test: result}, output) of adbg binary."""
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        rc, out = adbg("binary", source, "--results", f"{tmp}/r", *args, env=env)
        found = pathlib.Path(tmp, "r")
        return {r["test"]: r for r in map(json.loads, found.read_text().splitlines())} if found.exists() else {}, out


def expected(text, word, processor):
    """{test: what a comment with this word says of it on the processor}, for the tests of a file in tests/binary."""
    found = re.findall(rf"^// {word} ((?:(?:ARM64|RISC-V) )*)(\w+): (.*)$", text, re.M)
    return {test: what for special in (False, True) for where, test, what in found if (processor in where.split() if special else not where)}


def binary_results(processor, *args):
    """Each test in basic.cpp and races.cpp passes, over every execution, unless a comment expects otherwise."""
    def problem(case):
        source, test, fails, no_verdict, outcomes, unfinished = case
        found, out = run_binary(source, "--test", test, "--time", "5" if test in unfinished else "240", *args)
        r = found.get(test, {"result": "missing", "message": "", "complete": False, "outcomes": []})
        if test in unfinished: return "" if r["result"] != "fail" and not r["complete"] else f"{test}: {r}"
        want = "fail" if test in fails else "incomplete" if test in no_verdict else "pass"
        ok = r["result"] == want and {**fails, **no_verdict}.get(test, "") in r["message"] and r["complete"] == (want == "pass")
        if test in outcomes: ok &= sorted(o["r"] for o in r["outcomes"]) == sorted(map(int, outcomes[test].split()))
        if test == "wakes_without_a_reason": ok &= "wakes up spuriously" in out  # in the trace
        if want == "fail": ok &= test == "freed_twice" or "is here" in out
        ok &= "never on" not in out  # ADBG_REACHABLE
        return "" if ok else f"{test}: {r}\n{out}"

    cases = []
    for source in (ROOT / "tests" / "binary" / f"{name}.cpp" for name in ("basic", "races")):
        text = source.read_text()
        own = {"x86": "x86_64", "ARM64": "aarch64", "RISC-V": "riscv"}[processor]
        text = re.sub(r"^#ifdef __(\w+)__\n.*?^#endif", lambda m: m[0] if m[1] == own else "", text, flags=re.S | re.M)
        comments = [expected(text, word, processor) for word in ("expect", "no verdict", "outcomes", "not finished")]
        cases += [(source, test, *comments) for test in re.findall(r"ADBG_TEST\((\w+)\)", text)]
    with concurrent.futures.ThreadPoolExecutor(4) as pool: bad = [p for p in pool.map(problem, cases) if p]
    return not bad, "\n".join(bad)


def binary_tests():
    if why := binary_works(): return True, f"  not checked: {why}"
    return binary_results("x86")


def binary_arm64_tests():
    if why := binary_works(): return True, f"  not checked: {why}"
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        pathlib.Path(tmp, "a.cpp").write_text("#include <atomicdbg.h>\nADBG_TEST(nothing) {}\n")
        found, out = run_binary(f"{tmp}/a.cpp", "--arch", "aarch64")
    if not found: return True, f"  not checked: no ARM64 compiler, libraries or QEMU: {out[-200:]}"
    # LDAPR, which Clang uses for acquire loads on newer processors, may go before an earlier STLR.
    basic, bad = ROOT / "tests" / "binary" / "basic.cpp", ""
    found, out = run_binary(basic, "--arch", "aarch64", "--test", "store_buffering", "--cxxflags=-march=armv8.4-a")
    if [o["r"] for o in found.get("store_buffering", {}).get("outcomes", [])] != [0, 1, 10, 11]: bad += out
    # At -O0 the C library's memset clears the mutex.
    found, out = run_binary(basic, "--arch", "aarch64", "--test", "mutexes", "--opt=-O0")
    if not found.get("mutexes", {}).get("complete"): bad += out
    ok, detail = binary_results("ARM64", "--arch", "aarch64")
    return ok and not bad, bad + detail


def binary_riscv64_tests():
    if why := binary_works(): return True, f"  not checked: {why}"
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        pathlib.Path(tmp, "a.cpp").write_text("#include <atomicdbg.h>\nADBG_TEST(nothing) {}\n")
        found, out = run_binary(f"{tmp}/a.cpp", "--arch", "riscv")
    if not found: return True, f"  not checked: no RISC-V compiler, libraries or QEMU: {out[-200:]}"
    return binary_results("RISC-V", "--arch", "riscv", "--cxxflags=-march=rv64gc_zba_zbb_zbs_zcb_zicond")


def binary_checks_the_compiled_order():
    # GCC moves the plain store past the flag at -O2, and not at -O0. The source is the same.
    if (why := binary_works()) or not shutil.which("g++"): return True, f"  not checked: {why or 'no g++'}"
    source = ROOT / "tests" / "binary" / "compiled.cpp"
    results = [run_binary(source, f"--opt={opt}", env={"ADBG_CXX": "g++"}) for opt in ("-O0", "-O2")]
    return [r.get("plain_flag", {}).get("result") for r, _ in results] == ["pass", "fail"], "\n".join(out for _, out in results)


def binary_takes_a_program():
    # A program that the user built, also a static one. Without its symbols it gets no verdict.
    if why := binary_works(): return True, f"  not checked: {why}"
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        program, stripped = f"{tmp}/program", f"{tmp}/stripped"
        subprocess.run([CC, "-c", ROOT / "runtime" / "binary.c", "-o", f"{tmp}/main.o"], check=True)
        subprocess.run([CXX, "-std=c++20", "-O2", "-static", "-DADBG_STRESS", "-I", ROOT / "include", ROOT / "tests" / "binary" / "basic.cpp",
                        f"{tmp}/main.o", "-o", program], check=True)
        subprocess.run(["strip", program, "-o", stripped], check=True)
        good, out = run_binary(program, "--test", "store_buffering")
        none, out2 = run_binary(stripped, "--test", "store_buffering")
    ok = good.get("store_buffering", {}).get("complete") and none.get("store_buffering", {}).get("result") != "pass"
    return ok, out + out2


def strengthen_cases():
    # {test: the changed lines}, None if there is nothing to change. adbg check then confirms the changed file.
    f = FIX / "strengthen" / "cases.cpp"
    fence = "std::atomic_thread_fence(std::memory_order_%s)"
    want = {"publish": ["flag.store(1, memory_order_release);", "if (flag.load(memory_order_acquire)) ADBG_ASSERT(data.load(RLX) == 1);"],
            "seqlock": [fence % "release" + ";", f"}} while (({fence % 'acquire'}, seq.load(memory_order_relaxed)) != s);"],
            "one_statement": [fence % "release" + ";", f"int x = a.load(RLX), s = ({fence % 'acquire'}, seq.load(memory_order_relaxed));"],
            "macro_orders": [fence % "release" + ";", fence % "acquire" + ";"],
            "exchanges": ["both([&] { x.exchange(1, memory_order_seq_cst); r = y.load(memory_order_seq_cst); },",
                          "[&] { y.exchange(1, memory_order_seq_cst); s = x.load(memory_order_seq_cst); });"],
            "store_buffering": ["both([&] { x.store(1, memory_order_seq_cst); r = y.load(memory_order_seq_cst); },",
                                "[&] { y.store(1, memory_order_seq_cst); s = x.load(memory_order_seq_cst); });"],
            "store_buffering_macros": [f"both([&] {{ x.store(1, REL); {fence % 'seq_cst'}; r = y.load(ACQ); }},",
                                       f"[&] {{ y.store(1, REL); {fence % 'seq_cst'}; s = x.load(ACQ); }});"],
            "correct": None, "in_a_macro": None, "lost_update": None}
    says = {"in_a_macro": "stronger orders can help, but in places that", "lost_update": "no memory order can fix this"}
    costly = "store_buffering", "store_buffering_macros"
    old = f.read_text().splitlines()

    def wrong(test):
        """What is wrong with the result for a test, or ""."""
        rc, out = adbg("strengthen", f, "--test", test)
        m = re.search(r"^strengthened sources: (.*)$", out, re.M)
        changed = [l.strip() for l in pathlib.Path(m[1], f.name).read_text().splitlines() if l not in old] if m else None
        if changed != want[test] or rc != (test in says) or says.get(test, "") not in out or ("costs a barrier on x86" in out) != (test in costly): return f"{test}: {changed}\n{out}"
        if m and adbg("check", pathlib.Path(m[1], f.name), "--test", test, "--model", "aarch64")[0]: return f"{test}: the result fails"
        return ""
    with concurrent.futures.ThreadPoolExecutor(4) as pool: bad = list(filter(None, pool.map(wrong, want)))
    return not bad, "\n".join(bad)


def uninstrumented_warning():
    # The relaxed publish runs in code built without the pass: adbg must say so.
    d = FIX / "extlib"
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="adbg-test-"))
    try:
        obj = tmp / "lib.o"
        subprocess.run(["clang++", "-std=c++20", "-c", str(d / "lib.cpp"), "-o", str(obj)], check=True)
        rc, out = adbg("check", d / "test.cpp", obj)
        return "uninstrumented" in out.lower() and re.search(r"^(PASS|FAIL)", out, re.M) is not None, out
    finally:
        shutil.rmtree(tmp)


def freed_with_own_operators():
    # An allocator that the runtime does not see into: it may use a deleted block, but not one that was passed to free.
    d = FIX / "freed"
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        subprocess.run([CXX, "-std=c++20", "-c", d / "pool_lib.cpp", "-o", f"{tmp}/lib.o"], check=True)
        rc, out = adbg("check", d / "pool.cpp", f"{tmp}/lib.o", "--quiet")
    return all(s in out for s in ("PASS  pool_reused ", "PASS  pool_reused_by_library ", "FAIL  malloc_still_checked  (use_after_free")), out


def freed_by_own_operator():
    # Compiled by adbg, the operators show their calls of free. Otherwise --no-reuse finds the use.
    d, want = FIX / "freed", ("PASS  deleted_once ", "FAIL  deleted_and_used  (use_after_free")
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        lib = f"{tmp}/lib.o"
        subprocess.run([CXX, "-std=c++20", "-c", d / "delete_calls_free.cpp", "-o", lib], check=True)
        outs = [adbg("check", d / "deleted.cpp", *more, "--quiet")[1]
                for more in ([d / "delete_calls_free.cpp"], [d / "delete_calls_free.cpp", "--no-reuse"], [lib, "--no-reuse"])]
    return all(s in o for o in outs for s in want), "\n".join(outs)


def own_malloc():
    # The runtime frees what the C++ library allocated for it, here a demangled name, with the program's free.
    d = FIX / "freed"
    with tempfile.TemporaryDirectory(dir=TMP.name) as tmp:
        subprocess.run([CXX, "-std=c++20", "-c", d / "own_malloc.cpp", "-o", f"{tmp}/lib.o"], check=True)
        outs = [adbg("check", d / "own_malloc_test.cpp", f"{tmp}/lib.o", "--quiet", *more)[1] for more in ([], ["--no-reuse"])]
    return all("PASS  allocates " in o and "data race on names::Shared<long>::value" in o for o in outs), "\n".join(outs)


def stuck_child_killed():
    # the child blocks SIGALRM, so the parent must end it
    rc, out = adbg("check", FIX / "timeout" / "stuck.cpp", "--timeout", "1", "--quiet")
    return rc == 1 and "(hang" in out, out


def c_global_name():
    rc, out = adbg("check", FIX / "names" / "c_global.c")
    return rc == 1 and "store relaxed  v = 1" in out, out


def opt_flag():
    rc, out = adbg("check", ROOT / "tests" / "litmus" / "mp.cpp", "--test", "mp_release_acquire", "--opt", "-O1", "--quiet")
    return rc == 0 and "PASS" in out, out


def py(*args):
    r = subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True, timeout=1800)
    return r.returncode, r.stdout + r.stderr


def axioms_selftest():
    rc, out = py(ROOT / "validate" / "test_axioms.py")
    return rc == 0, out[-500:]


def checks_selftest():
    rc, out = py(ROOT / "validate" / "test_checks.py")
    return rc == 0, out[-1500:]


def json_output():
    # quotes in names, a look at a lock, and what the message says for a pass and for a test that never finished
    with tempfile.TemporaryDirectory() as d:
        graphs, results = pathlib.Path(d) / "g.jsonl", pathlib.Path(d) / "r.jsonl"
        _, out = adbg("check", FIX / "graphs" / "json.cpp", "--max-steps", 20, "--graphs", graphs, "--results", results)
        gs = [json.loads(l) for l in graphs.read_text().splitlines()]
        rs = {r["test"]: r for r in map(json.loads, results.read_text().splitlines())}
        kinds = {e["kind"] for g in gs for e in g["events"]}
        counted = all(sum(g["test"] == t for g in gs) == r["executions"] - r["cut_off"] for t, r in rs.items())
        ok = (counted and "poll" in kinds and "?" not in kinds and {'a "b"': 0} in rs["quoted"]["outcomes"] and rs["quoted"]["message"] == ""
              and rs["steps"]["result"] == "incomplete" and "20 steps" in rs["steps"]["message"] and all(g["base_model"] == "rc11" for g in gs))
        return ok, out


def racy_scopes_as_atomics():
    # plain variables in racy scopes in place of relaxed atomics change nothing
    models = [ROOT / "validate" / "models"]
    plain, racy = ({t.name: (tag, t.source) for tag, t in litmus.load(models, *f)[0].items()} for f in ((), (litmus.racy,)))
    diffs = []
    with tempfile.TemporaryDirectory() as d:
        for model in "c++", "aarch64":
            a, b = (adbg_run.run_tests(dict(tests[n] for n in racy), model, pathlib.Path(d)) for tests in (plain, racy))
            for n in racy:
                x, y = ((r.status, r.states, r.executions, r.exhaustive) for r in (a[plain[n][0]], b[racy[n][0]]))
                if x != y: diffs.append(f"{model} {n}: {x} with atomics, {y} in racy scopes")
    return len(racy) > 40 and not diffs, "\n".join(diffs)


def explain_data_race():
    # the order that is missing between the conflicting accesses
    rc, out = adbg("explain", FIX / "graphs" / "race.cpp")
    return re.search(r"store relaxed .* as release\n +then the conflicting accesses are ordered", out) is not None, out[-1500:]


def seqlock_cases():
    # atomicdbg against the file's expectations, and against GenMC if it is built
    rc, out = py(ROOT / "validate" / "genmc_diff.py", ROOT / "examples" / "seqlock_cases.c")
    return rc == 0, out[-800:]


def explain_claim_limits():
    rc, out = adbg("explain", ROOT / "examples" / "seqlock_cases.c", "--test", "fences_atomic_data", "--bound", "1")
    return "Claim:" in out and "within these limits: 1 preemptions" in out, out[-800:]


def graphs_consistent_cxx():
    # load buffering through an exchange: every logged execution satisfies the axioms
    with tempfile.TemporaryDirectory() as d:
        g = pathlib.Path(d) / "g.jsonl"
        adbg("check", FIX / "graphs" / "lb_xchg.cpp", "--model", "c++", "--bound", "-1", "--graphs", g)
        if not g.exists(): return False, "no graphs written"
        rc, out = py(ROOT / "validate" / "check_graphs.py", g)
        return rc == 0 and " 0 inconsistent" in out, out[-500:]


def graphs_consistent_locks():
    # the checker follows a writer's lock to every reader's unlock, and a wait to every post
    with tempfile.TemporaryDirectory() as d:
        g = pathlib.Path(d) / "g.jsonl"
        _, run = adbg("check", FIX / "graphs" / "locks.cpp", "--graphs", g)
        rc, out = py(ROOT / "validate" / "check_graphs.py", g)
        return run.count("PASS") == 2 and rc == 0 and " 0 inconsistent" in out, run + out[-500:]


def promise_events_limit():
    # the cap is off by default and reported when it cut a search
    lb = ROOT / "tests" / "litmus" / "lb.cpp"
    a = ["check", lb, "--test", "lb_one_acq_cxx", "--model", "c++", "--bound", "-1"]
    _, off = adbg(*a)
    _, on = adbg(*a, "--promise-events", "3")
    return "(exhaustive)" in off and "exhaustive up to 3 events" in on and "(--promise-events)" in on, off + on


def analysis(test, *extra, env=None):
    return adbg("check", FIX / "analysis" / "analysis.cpp", "--test", test, "--model", "c++", "--bound", -1, *extra, env=env)[1]


def observed(out, b):
    """Whether the outcome a=1, b=B is in the output, in either order."""
    return f"a=1; b={b};" in out or f"b={b}; a=1;" in out


def analysis_seqlock():
    # the reader's loops need no promises, so the search is exhaustive without --promise-events
    out = analysis("seqlock_reader")
    return "(exhaustive" in out and "4 reads need no later writes' values, 1 may, 0 not covered" in out, out


def analysis_load_buffering():
    out = analysis("load_buffering")
    return "(exhaustive)" in out and "0 reads need no later writes' values, 2 may" in out, out


def analysis_fail_if_not_safe():
    out = analysis("unknown_call") + analysis("unknown_call", "--fail-if-not-safe")
    return ("PASS  unknown_call" in out and "1 not covered" in out and "FAIL  unknown_call  (error" in out
            and "does not cover this read (call to snprintf" in out), out


def analysis_checked_at_run_time():
    # a planted analysis bug (every read cleared) is caught by the run-time check
    out = analysis("load_buffering", env={"ADBG_ANALYSIS_MUTANT": "8"})
    return "the promise analysis is wrong" in out, out


def analysis_several_units():
    d = ROOT / "tests" / "tools" / "analysis"
    rc, out = adbg("check", d / "unit_a.c", d / "unit_b.c", "--model", "c++", "--fail-if-not-safe")
    return rc == 1 and "several instrumented translation units" in out, out


def analysis_thread_exit():
    # pointers from pthread_join and thread_local destructors are followed
    a, b = analysis("join_result"), analysis("thread_local_dtor")
    return ("PASS  join_result" in a and "0 reads need no later writes' values" in a and "PASS  thread_local_dtor" in b
            and observed(b, 2)), a + b


def analysis_unmodelled_code():
    # three things reach gy: an exception's destructor (run by the catch or the last
    # exception_ptr), std::call_once's body, and a pointer from the C library
    out = ""
    for test, opt in (("exception_dtor", "-O1"), ("exception_dtor", "-O0"), ("external_pointer", "-O0"),
                      ("exception_ptr_made", "-O1"), ("exception_ptr_made", "-O0"), ("exception_ptr_caught", "-O1"),
                      ("exception_ptr_caught", "-O0"), ("call_once_body", "-O1")):
        r = analysis(test, "--opt=" + opt)
        out += r
        if f"PASS  {test}" not in r or not observed(r, 2): return False, out
    return True, out


def analysis_library_effects():
    # an exception's destructor in libstdc++, thrd_join and free write nothing that another thread reads
    out = [analysis(t) for t in ("library_exception", "c11_join_result", "free_after_read")]
    return all("PASS  " in r and "1 reads need no later writes' values, 0 may, 0 not covered" in r for r in out), "".join(out)


def analysis_caught_pointer():
    # a handler for a pointer type gets the thrown pointer, through which it writes gy
    f = ROOT / "tests" / "tools" / "analysis" / "caught_pointer.cpp"
    out = ""
    for opt in ("-O0", "-O2"):
        _, r = adbg("check", f, "--model", "c++", "--bound", -1, "--opt=" + opt, "--fail-if-not-safe")
        out += r
        if "PASS  caught_pointer" not in r or not observed(r, 2): return False, out
    return True, out


def analysis_struct_by_value():
    # the callee's copy of a struct is shared although the caller's never is
    out = analysis("struct_by_value")
    return "PASS  struct_by_value" in out and "wrong" not in out, out


def analysis_keep_before_unknown_code():
    # a read with a known write that another thread reads is covered, whatever runs after it
    out = analysis("keep_before_unknown_code", "--fail-if-not-safe")
    return "PASS  keep_before_unknown_code" in out and observed(out, 2), out


def analysis_pointers_from_outside():
    # pointers that an uninstrumented function returns in a struct, or as integers, may point to anything
    d, tmp = FIX / "analysis", pathlib.Path(tempfile.mkdtemp(prefix="adbg-test-"))
    try:
        subprocess.run(["clang", "-c", str(d / "outside.c"), "-o", str(tmp / "outside.o")], check=True)
        _, out = adbg("check", d / "from_outside.cpp", tmp / "outside.o", "--model", "c++", "--bound", -1)
        return "PASS  returned_struct" in out and "PASS  returned_integers" in out and "2 not covered" in out, out
    finally:
        shutil.rmtree(tmp)


def analysis_join_and_asm():
    # a dependency through a join, or a pointer through an empty asm, keeps the reads: a=1; b=1 is found
    out = ""
    for t in ("store_after_join", "both_store_after_join", "pointer_through_asm"):
        out += (r := analysis(t, "--opt=-O2"))
        if f"PASS  {t}" not in r or not observed(r, 1): return False, out
    return True, out


def random_mode():
    # a sample without a valid seq_cst order is replaced by a new one; certified promises do not fix later samples
    f, outs, ok = ROOT / "tests" / "litmus" / "sb.cpp", "", True
    name = re.search(r"ADBG_TEST\((\w*(?:sc|seq_cst)\w*)\)", f.read_text())[1]
    for m in ("rc11", "c++"):
        _, out = adbg("check", f, "--test", name, "--model", m, "--random", 100, "--quiet")
        ok, outs = ok and "100 executions (random sample)" in out, outs + out
    t0 = time.time()
    _, out = adbg("check", f, "--test", name, "--random", 10**8, "--time", 1, "--quiet")
    ok, outs = ok and time.time() - t0 < 60 and "(random sample, stopped by --time)" in out, outs + out
    return ok, outs


def random_finds_nothing_new():
    # Outcomes that only --random finds were wrongly skipped by the search.
    rc, out = py("validate/sampled.py", "--seed", 1, "--tests", 8, "--runs", 500)
    return rc == 0, out


def sleep_sets_on_random_programs():
    with tempfile.TemporaryDirectory() as d:
        rc, out = py("validate/sleep_sets_fuzz.py", d, "--files", 4)  # one for each model
    return rc == 0, out


def locks_on_random_programs():
    with tempfile.TemporaryDirectory() as d:
        rc, out = py("validate/locks_diff.py", d, "--files", 4)
    return rc == 0, out


def generated(source, *args):
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "t.cpp"
        f.write_text("#include <atomicdbg.h>\nADBG_TEST(t) {\n" + source + "}\n")
        return adbg("check", f, *args)


def too_many_names():
    # A condition or value that does not fit is an error, not ignored.
    rc1, out1 = generated("".join(f'  ADBG_REACHABLE({i} < 256, "r{i}");\n' for i in range(257)))
    rc2, out2 = generated("".join(f'  ADBG_OBSERVE("o{i}", {i});\n' for i in range(33)))
    return rc1 == rc2 == 1 and "more than 256 ADBG_REACHABLE" in out1 and "more than 32 ADBG_OBSERVE" in out2, out1 + out2


def random_all_cut_off():
    rc, out = generated("  volatile int v;\n  for (int i = 0; i < 100; ++i) __atomic_store_n(&v, i, 0);\n", "--random", 5, "--max-steps", 50)
    return rc == 1 and "INCOMPLETE" in out and "exceeded 50 steps" in out, out


def explain_names_limits():
    # executions cut off by --max-steps are a limit of the claim; a file with several tests that pass needs --test
    f = ROOT / "tests" / "litmus" / "coherence.cpp"
    _, many = adbg("explain", f)
    _, cut = adbg("explain", FIX / "steps" / "steps.cpp", "--max-steps", 12)
    return "choose one of the" in many and "within these limits" in cut and "(--max-steps)" in cut, many + cut


def cutoff_warning():
    # a search cut off by --max-execs says how little of it it covered; an exhaustive one does not
    f = ROOT / "examples" / "seqlock_test.cpp"
    _, cut = adbg("check", f, "--test", "seqlock_with_fences", "--max-execs", 20, "--quiet")
    _, full = adbg("check", f, "--test", "seqlock_with_fences", "--quiet")
    return "WARNING: the search was cut off" in cut and "(exhaustive" in full and "WARNING" not in full, cut + full


def stats_counts():
    # --stats splits the runs the same way the summary counts them, and does not change the search
    a, b = analysis("heap_in_threads"), analysis("heap_in_threads", "--stats")
    return ("heap_in_threads  2 executions" in a and "runs: 2 executions, " in b
            and "discarded: reached an already explored state" in b), a + b


def rounds_only_if_useful():
    # no load of this reader can take a later write's value, so --model c++ searches once, as rc11 does
    f = ROOT / "examples" / "seqlock_test.cpp"
    a, b = (adbg("check", f, "--test", "seqlock_with_fences", "--model", m, "--bound", 1, "--stats")[1] for m in ("c++", "rc11"))
    runs = re.findall(r"runs: .*", a + b)
    return len(runs) == 2 and runs[0] == runs[1], a + b


def kernel_threads_same_search():
    # the search is the same with a kernel thread for each test thread, as on machines other than x86-64
    out = ""
    for f, t, *args in (("tests/litmus/sync.cpp", "thread_results"), ("tests/litmus/sync.cpp", "condvar_handoff"),
                        ("examples/seqlock_test.cpp", "seqlock_with_fences", "--model", "c++", "--bound", 1)):
        runs = [adbg("check", ROOT / f, "--test", t, "--stats", *args, env=e)[1] for e in ({}, {"ADBG_KERNEL_THREADS": "1"})]
        out += "".join(runs)
        if "runs: " not in runs[0] or runs[0] != runs[1]: return False, out
    return True, out


def hang_names_the_running_thread():
    for env in ({}, {"ADBG_KERNEL_THREADS": "1"}):
        out = adbg("check", FIX / "hang.cpp", "--timeout", 1, env=env)[1]
        if "(hang," not in out or "at hang.cpp:8" not in out: return False, out
    return True, out


def analysis_library_and_integer_pointers():
    # error categories' virtual calls, and integers converted to pointers before
    # the stores that give them pointees, are followed (pruned at -O0 and -O2)
    out = ""
    for opt in ("-O0", "-O2"):
        a, b = analysis("library_and_integer_pointers", "--opt=" + opt), analysis("integer_pointer_flow", "--opt=" + opt)
        out += a + b
        if ("1 reads need no later writes' values, 0 may, 0 not covered" not in a or "PASS  integer_pointer_flow" not in b
                or not observed(b, 2)): return False, out
    return True, out


def analysis_containers_and_exit():
    # terminates on pointer arithmetic in loops; global destructors do not crash the exit
    a, b = analysis("vector_of_pointers"), analysis("observe_order")
    return "PASS  vector_of_pointers" in a and "2 outcomes" in a and "PASS  observe_order" in b and "1 outcome:" in b, a + b


def heap_identity():
    # executions are counted alike whichever thread allocated the atomics
    a, b = analysis("heap_in_threads"), analysis("heap_in_main")
    return "heap_in_threads  2 executions" in a and "heap_in_main  2 executions" in b, a + b


def mixed_size_counted_once():
    # reads of two sizes, no writes: one execution graph
    _, out = adbg("check", FIX / "jobs" / "mixed_size.cpp", "--model", "rc11")
    return "PASS  mixed_size_reads  1 executions" in out, out

def model_bounds():
    # validate/models: one litmus test per point where the models differ. Checks atomicdbg's verdicts, and
    # those of herd7 and GenMC if they are installed
    rc, out = py(ROOT / "validate" / "bounds.py")
    return rc == 0, out[-2000:]


def jobs_same_result():
    # --jobs: the same verdicts and counts as one process
    f, outs = FIX / "jobs" / "lb_rmw.cpp", ""
    ok = True
    for j in ("1", "3"):
        _, dep = adbg("check", f, "--test", "lb_rmw_dep", "--model", "c++", "--jobs", j)
        _, unused = adbg("check", f, "--test", "lb_rmw_unused", "--model", "c++", "--jobs", j)
        _, seq = adbg("check", ROOT / "examples" / "seqlock_test.cpp", "--model", "c++", "--jobs", j)
        ok &= ("FAIL  lb_rmw_dep  (assertion" in dep and "lb_rmw_unused  4 executions" in unused and
               "seqlock_with_fences  431 executions" in seq and "FAIL  seqlock_without_fences  (assertion" in seq)
        outs += dep + unused + seq
    return ok, outs[-2000:]

def racy_units_same_with_jobs():
    # each worker may be the first to find where a racy unit ends: the counts stay the same
    f = ROOT / "tests" / "litmus" / "racy.cpp"
    counts = [re.findall(r"^PASS .*", adbg("check", f, "--jobs", j)[1], re.M) for j in (1, 3)]
    return counts[0] == counts[1] and len(counts[0]) > 10, f"{counts}"

def full_certification_table():
    # results dropped from a full table are found again: replays stay as recorded, and nothing is lost
    outs, counts = "", set()
    for certs, jobs in ((None, 1), (16, 1), (16, 3)):
        out = adbg("check", ROOT / "tests" / "litmus" / "lb.cpp", "--test", "lb_cas_loop_cxx", "--model", "c++", "--bound", 3, "--jobs", jobs,
                   env={"ADBG_CERTS": str(certs)} if certs else None)[1]
        outs += out
        counts.add(re.search(r"PASS .*? executions \(.*", out)[0] if "PASS" in out else None)
    return len(counts) == 1 and None not in counts and "not deterministic" not in outs, outs


def children(pid):
    return [int(c) for c in pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]


def start_search(args, jobs):
    """Starts adbg in its own session and waits for its --jobs workers. Returns (process, explorer pid, worker pids)."""
    p = subprocess.Popen([sys.executable, str(ADBG), *map(str, args)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, start_new_session=True)
    for _ in range(600):
        time.sleep(0.05)
        for e in children(p.pid):
            if len(w := children(e)) == jobs: return p, e, w
    os.killpg(p.pid, signal.SIGKILL)
    raise AssertionError("no --jobs workers started")


def stop_after_save(args, checkpoint):
    """Runs adbg, and stops it with SIGINT once it has saved a checkpoint. Returns the process and its output."""
    p = subprocess.Popen([sys.executable, str(ADBG), *map(str, args), "--checkpoint-every", "1"], stdout=subprocess.PIPE, text=True)
    while not checkpoint.exists() and p.poll() is None: time.sleep(0.05)
    p.send_signal(signal.SIGINT)
    return p, p.communicate()[0]


def checkpoint_resume():
    # a run stopped by SIGTERM resumes from its checkpoint, with other --jobs, to the full count, but not with other options
    with tempfile.TemporaryDirectory() as d:
        ck = pathlib.Path(d) / "ck"
        args = ["check", ROOT / "examples" / "seqlock_test.cpp", "--test", "seqlock_with_fences", "--model", "c++",
                "--bound", "3", "--checkpoint", ck]
        adbg(*args[:6], "--bound", "0")  # compiles the test, so the signal reaches the search
        p, _, _ = start_search([*args, "--jobs", "2"], 2)
        p.send_signal(signal.SIGTERM)
        first = p.communicate(timeout=600)[0]
        saved = ck.exists()
        other, why = adbg(*args, "--spurious", "2")
        rc, out = adbg(*args, "--jobs", "3")
        return (other == 2 and "the options differ" in why and p.returncode == 3 and "STOPPED  seqlock_with_fences" in first and saved and rc == 0 and
                "seqlock_with_fences  845 executions" in out and not ck.exists()), first + out


THREE_ADDERS = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(adders) {
  std::atomic<int> x{0};
  auto add = [&](int n) { std::atomic<int> own{0}; for (int i = 0; i < n; ++i) x.fetch_add(1), own.store(i); };
  std::thread a(add, 3), b(add, 3), c(add, 2);
  a.join(), b.join(), c.join();
  ADBG_OBSERVE("x", x.load());
}
"""


def checkpoint_with_sleep_sets():
    # a resumed search goes on where it stopped: it needs exactly as many runs, and --jobs changes nothing
    with sources(t__cpp=THREE_ADDERS) as d:
        args = ["check", d / "t.cpp", "--test", "adders", "--model", "rc11", "--bound", -1, "--stats"]
        whole = adbg(*args)[1]
        args += ["--checkpoint", d / "ck"]
        p, stopped = stop_after_save(args, d / "ck")
        resumed = adbg(*args, "--jobs", 2)[1]
        return p.returncode == 3 and "each step would repeat" in whole and resumed == whole, stopped + whole + resumed


def merged_states_keep_executions():
    # a state also holds the non-temporal stores and repeated string stores that may still come
    counts = [[re.search(r"PASS .*? (\d+) executions", adbg("check", ROOT / "tests" / "litmus" / f, "--test", t, "--bound", -1, env=env)[1])
               for f, t in (("nontemporal.cpp", "seqlock_sfence"), ("racy.cpp", "repeat_then_join"))] for env in (None, {"ADBG_NO_MERGE": "1"})]
    counts = [[m and int(m[1]) for m in c] for c in counts]
    return counts[0] == counts[1] == [80, 6], f"{counts}"

def sleep_sets_keep_executions():
    # without a bound, steps that commute run in one order only. That saves runs, but no execution or outcome.
    # Several workers do not do this, so they are the reference.
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
#define TEST(name, ...) ADBG_TEST(name) { \\
  std::atomic<int> x{0}, y{0}, z{0}; int r[4] = {}; __VA_ARGS__; a.join(), b.join(), c.join(); \\
  ADBG_OBSERVE("r", r[0] * 1000 + r[1] * 100 + r[2] * 10 + r[3]); ADBG_OBSERVE("x", x.load()); }
constexpr auto rlx = std::memory_order_relaxed;
TEST(separate, std::thread a([&] { x.store(1, rlx); r[0] = x.load(rlx); }), b([&] { y.store(1, rlx); r[1] = y.load(rlx); }),
     c([&] { z.store(1, rlx); r[2] = z.load(rlx); }))
TEST(reads_and_writes, std::thread a([&] { x.store(1); r[0] = y.load(rlx); }), b([&] { y.store(1); r[1] = x.load(rlx); }),
     c([&] { r[2] = y.load(rlx); r[3] = x.load(rlx); }))
TEST(writes_only, std::thread a([&] { x.store(1, rlx); y.store(1, rlx); }), b([&] { x.store(2, rlx); y.store(2, rlx); }),
     c([&] { r[0] = y.load(rlx); r[1] = x.load(rlx); }))
TEST(rmws, std::thread a([&] { r[0] = x.fetch_add(1); y.store(1, rlx); }), b([&] { r[1] = x.fetch_add(1); r[2] = y.load(rlx); }),
     c([&] { r[3] = x.exchange(5); }))
TEST(two_sizes, alignas(8) int w[2] = {}; std::thread a([&] { r[0] = std::atomic_ref(*(long *)w).load(rlx) >> 32; }),
     b([&] { std::atomic_ref(w[1]).store(1, rlx); }), c([&] { std::atomic_ref(w[0]).store(1, rlx); }))
TEST(memory, std::thread a([&] { int *p = new int(1); r[0] = *p; x.store(1); delete p; }), b([&] { int *p = new int(2); r[1] = *p; r[2] = x.load(); delete p; }),
     c([&] { y.store(1, rlx); }))
"""
    with sources(t__cpp=cpp) as d:
        out, ok, runs = "", True, [0, 0]
        for model in ("rc11", "c++", "aarch64"):
            seen = []
            for k, jobs in enumerate((1, 2)):
                r = d / f"{model}-{jobs}"
                one = adbg("check", d / "t.cpp", "--model", model, "--bound", -1, "--stats", "--jobs", jobs, "--results", r)[1]
                out += one
                results = [json.loads(l) for l in r.read_text().splitlines()]
                runs[k] += sum(int(a) + int(b) for a, b in re.findall(r"runs: (\d+) executions, (\d+) discarded", one))
                seen.append({x["test"]: (x["status"], x["executions"], sorted(map(str, x["outcomes"]))) for x in results})
            ok &= len(seen[0]) == 6 and seen[0] == seen[1]
        return ok and runs[0] * 2 < runs[1], out + str(runs)


def checkpoint_of_changed_program():
    # a checkpoint does not resume with a changed program, although no address differs
    with tempfile.TemporaryDirectory() as d:
        f, ck = pathlib.Path(d) / "t.cpp", pathlib.Path(d) / "ck"
        text = '''#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(three_adders) {
  std::atomic<int> x{0};
  auto add = [&] { for (int i = 0; i < 4; ++i) x.fetch_add(1); };
  std::thread a(add), b(add), c(add);
  a.join(), b.join(), c.join();
  ADBG_ASSERT(x != 77);
}
'''
        f.write_text(text)
        args = ["check", f, "--test", "three_adders", "--bound", "-1", "--checkpoint", ck]
        adbg("check", f, "--bound", "0")  # compiles the test, so the signal reaches the search
        p, _, _ = start_search([*args, "--jobs", "2"], 2)
        p.send_signal(signal.SIGTERM)
        first = p.communicate(timeout=600)[0]
        f.write_text(text.replace("77", "12"))
        rc, out = adbg(*args)
        return "STOPPED" in first and rc == 2 and "has changed" in out, first + out


def hb_racy_scope():
    # accesses in a racy scope count for --hb
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "t.cpp"
        f.write_text('''#include <atomicdbg.h>
#include <thread>
ADBG_TEST(racy) {
  int d = 0;
  std::thread t([&] {
    { ADBG_RACY_SCOPE(); d = 1; }
  });
  int r; { ADBG_RACY_SCOPE();
    r = d;
  }
  t.join();
  if (d) ++r;
}
''')
        (joined, a), (raced, b) = adbg("check", f, "--hb", "6", "12"), adbg("check", f, "--hb", "6", "9")
        return joined == 0 and "WARNING" not in a and raced == 1 and "happens_before" in b, a + b


def jobs_workers_end():
    # the search ends when adbg is killed, --jobs workers end with their explorer, and the search ends when a worker dies
    f = ROOT / "examples" / "seqlock_test.cpp"
    args = ["check", f, "--test", "seqlock_with_fences", "--model", "c++", "--granule", "1", "--jobs", "3"]
    adbg(*args[:6], "--bound", "0")  # compiles the test

    ok, out = True, ""
    for victim in ("adbg", "explorer", "worker"):
        p, explorer, workers = start_search(args, 3)
        try:
            if victim == "adbg": os.kill(p.pid, signal.SIGKILL)
            elif victim == "explorer": os.kill(p.pid, signal.SIGTERM)
            else: os.kill(workers[1], signal.SIGKILL)
            try: got = p.communicate(timeout=30)[0]  # a live worker keeps the pipe open
            except subprocess.TimeoutExpired: ok, got = False, f"still running after the {victim} died\n"
        finally:
            try: os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        if victim == "worker": ok &= "a --jobs worker process died" in got
        out += got
    return ok, out


def nothing_left_running():
    # no process of a search outlives it, whether it passes or stops at a failure
    left = []
    for f, t in (("sync.cpp", "thread_results"), ("sync.cpp", "unprotected_counter"), ("coherence.cpp", "lb_relaxed")) * 4:
        p = subprocess.Popen([sys.executable, str(ADBG), "check", str(ROOT / "tests" / "litmus" / f), "--test", t, "--model", "c++"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        rc = p.wait(timeout=600)
        if rc != (t != "thread_results"): left.append(f"{t}: exit status {rc}")
        time.sleep(0.3)
        for q in filter(str.isdigit, os.listdir("/proc")):
            try: stat = pathlib.Path(f"/proc/{q}/stat").read_text().rsplit(")", 1)[1].split()
            except OSError: continue
            if int(stat[3]) == p.pid and stat[0] != "Z": left.append(f"{t}: {q}"); os.kill(int(q), signal.SIGKILL)
    return not left, "\n".join(left)

MP_TESTS = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(same) {
  std::atomic<int> f{0}, n{0};
  int data = 0;
  std::thread t([&] { for (int i = 0; i < 4; ++i) n.fetch_add(1); data = 1; f.store(1, std::memory_order_release); });
  for (int i = 0; i < 4; ++i) n.fetch_add(1);
  if (f.load(std::memory_order_acquire)) ADBG_ASSERT(data == 1);
  t.join();
}
"""


def weaken_same_test_name():
    # two files have a test of this name, and the search of the first is cut off
    other = "#include <atomicdbg.h>\nADBG_TEST(same) { ADBG_ASSERT(true); }\n"
    with sources(a__cpp=MP_TESTS, b__cpp=other) as d:
        rc, out = adbg("weaken", d / "a.cpp", d / "b.cpp", "--max-execs", 3)
        return rc == 1 and "their search did not finish" in out, out


def weaken_keeps_edits():
    # a source that changes during the run is not overwritten
    with sources(a__cpp=MP_TESTS.replace("release", "seq_cst")) as d:
        p = subprocess.Popen([sys.executable, str(ADBG), "weaken", str(d / "a.cpp"), "--write"], stdout=subprocess.PIPE, text=True,
                             env={**os.environ, "PYTHONUNBUFFERED": "1"})
        out = ""
        while line := p.stdout.readline():
            if "memory_order arguments" in line: (d / "a.cpp").write_text(MP_TESTS + "// edited\n")
            out += line
        return p.wait() == 1 and "a.cpp changed during the run" in out and (d / "a.cpp").read_text().endswith("// edited\n"), out


ALTERNATE = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(alternate) {
  std::atomic<int> x{0};
  int a = 0, b = 0;
  std::thread t([&] { for (int i = 0; i < 3; ++i) a = a * 10 + x.fetch_add(1); });
  for (int i = 0; i < 3; ++i) b = b * 10 + x.fetch_add(1);
  t.join();
  ADBG_ASSERT(!(a == 24 && b == 135), "strict alternation");
}
"""


def random_has_no_bound():
    # the failure needs more than 2 preemptions; a bound or limit that applies is named
    with sources(t__cpp=ALTERNATE) as d:
        free, out = adbg("check", d / "t.cpp", "--quiet", "--random", 2000)
        bounded, out2 = adbg("check", d / "t.cpp", "--quiet", "--random", 200, "--bound", 2)
        short, out3 = adbg("check", d / "t.cpp", "--quiet", "--random", 200, "--max-execs", 5, "--bound", 0)
        jobs, out4 = adbg("check", d / "t.cpp", "--random", 200, "--jobs", 2)
        return (free == 1 and bounded == short == 0 and "random sample up to 2 preemptions" in out2
                and "stopped by --max-execs" in out3 and jobs == 2), out + out2 + out3 + out4


def max_execs_with_time():
    with sources(t__cpp=ALTERNATE) as d:
        out = adbg("check", d / "t.cpp", "--quiet", "--time", 60, "--max-execs", 3)[1]
        return "stopped by --max-execs at" in out and "ran out" not in out, out


def time_left_over():
    # The search ends long before --time, at a bound that cuts nothing off. Only the limit on spurious failures remains.
    out = adbg("check", ROOT / "tests" / "litmus" / "rmw.cpp", "--test", "cas_weak_loop", "--quiet", "--time", 60)[1]
    return "(--spurious))" in out and "ran out" not in out, out


def time_without_bound():
    # Bounds 0 to 2 cut off much. The search without a bound then ends long before the higher bounds would, also after a stop.
    with sources(t__cpp=THREE_ADDERS) as d:
        args = ["check", d / "t.cpp", "--model", "rc11", "--time", 100]
        r = d / "r"
        out = adbg(*args, "--results", r)[1]
        result = json.loads(r.read_text())
        args += ["--test", "adders", "--checkpoint", d / "ck"]
        p, stopped = stop_after_save(args, d / "ck")
        resumed = adbg(*args)[1]
        return result["exhaustive"] and result["preemption_bound"] == -1 and p.returncode == 3 and resumed == out, out + stopped + resumed


def observe_same_name():
    # by two threads at once: the search does not vary which is last
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <thread>
ADBG_TEST(both) {
  std::thread t([] { ADBG_OBSERVE("who", 1); });
  ADBG_OBSERVE("who", 0);
  t.join();
}
ADBG_TEST(in_turn) {
  std::atomic<int> x{0};
  std::thread t([&] { ADBG_OBSERVE("x", x.exchange(1)); });
  t.join();
  ADBG_OBSERVE("x", x.load());
}
ADBG_TEST(some) {
  std::atomic<int> x{0};
  std::thread t([&] { x = 1; });
  if (x) ADBG_OBSERVE("x", 1);
  t.join();
}
"""
    with sources(t__cpp=cpp) as d:
        out = adbg("check", d / "t.cpp")[1]
        return ("FAIL  both" in out and 'record ADBG_OBSERVE "who" at the same time' in out and "PASS  in_turn" in out
                and out.count("(nothing observed)") == 1), out


def checkpoint_keeps_the_clock():
    # a resumed search sees the time that it started with
    cpp = """#include <atomicdbg.h>
#include <atomic>
#include <chrono>
#include <thread>
ADBG_TEST(clk) {
  std::atomic<long> x{0}, y{0};
  long now = std::chrono::steady_clock::now().time_since_epoch().count();
  auto f = [&] { for (int i = 0; i < 6; ++i) x.fetch_add(1), y.store(now + i); };
  std::thread t(f);
  f();
  t.join();
  ADBG_OBSERVE("bits", now & 0xffffff);
}
"""
    with sources(t__cpp=cpp) as d:
        cmd = ["check", d / "t.cpp", "--test", "clk", "--bound", -1, "--checkpoint", d / "ck", "--max-execs", 20000]
        adbg(*cmd[:-1], 1)  # compiles it
        p, stopped = stop_after_save(cmd, d / "ck")
        out = adbg(*cmd)[1]
        return p.returncode == 3 and "1 outcome:" in out, stopped + out


def json_is_utf8():
    cpp = """#include <atomicdbg.h>
#include <atomic>
struct { std::atomic<int> \u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9; } a_;
ADBG_TEST(bytes) { a_.\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9 = 1; ADBG_ASSERT(false, "\\xff caf\u00e9"); }
"""
    with sources(t__cpp=cpp) as d:
        out = adbg("check", d / "t.cpp", "--quiet", "--json", d / "r.json")[1]
        text = (d / "r.json").read_bytes().decode()  # raises if it is not UTF-8
        return "\ufffd caf\u00e9" in json.loads(text)["message"], out + text


def wrong_arguments():
    # each is refused with status 2
    with sources(t__cpp=ALTERNATE) as d:
        t = d / "t.cpp"
        runs = [adbg(*a) for a in (("check", t, "--bound", 1 << 32), ("check", t, "--test", ""), ("check", t, "--ignore-file", d / "none"),
                                   ("weaken", t, "--target", d / "none.h"), ("reorder", t, "--func", "none"),
                                   ("stress", t, "--iterations", 0), ("stress", t, "--time", "nan"), ("stress", t, "--delay", -1))]
        twice = adbg("check", t, "--opt", "-O1", "--opt", "-O0", "--max-execs", 1)[1]
        return all(rc == 2 and "Traceback" not in out for rc, out in runs) and "alternate" in twice, str(runs) + twice


def stress_unusual_ends():
    # what earlier tests printed stays; a crash or exit is a failure; every test runs, and every run counts
    c = "#include <atomicdbg.h>\n#include <stdlib.h>\n#include <signal.h>\nstatic int n;\n"
    c += "ADBG_TEST(half) { if (n++ % 2) ADBG_OBSERVE(\"x\", 1); }\n" + "".join(f"ADBG_TEST(t{i}) {{}}\n" for i in range(300))
    with sources(crash__c=c + "ADBG_TEST(crash) { raise(SIGSEGV); }\n", exit__c=c + "ADBG_TEST(exits) { exit(0); }\n") as d:
        rc, out = adbg("stress", d / "crash.c", "--iterations", 10)
        rc2, out2 = adbg("stress", d / "exit.c", "--iterations", 10)
        return (rc == rc2 == 1 and out.count("PASS") == out2.count("PASS") == 301 and "FAIL  crash  Segmentation fault in run 1" in out
                and "FAIL  exits  exit called in run 1" in out2 and re.search(r" 5  x=1;", out) and re.search(r" 5  \(nothing observed\)", out)), out + out2


def stress_ends_with_adbg():
    # SIGTERM ends the native program too, and removes the temporary directory
    with sources(t__c="#include <atomicdbg.h>\nADBG_TEST(t) {}\n") as d, tempfile.TemporaryDirectory() as tmp:
        p = subprocess.Popen([sys.executable, str(ADBG), "stress", str(d / "t.c"), "--time", "100"], env={**os.environ, "TMPDIR": tmp})
        started = lambda: [c for c in children(p.pid) if "/stress" in pathlib.Path(f"/proc/{c}/cmdline").read_text()]
        for _ in range(200):
            if pids := started(): break
            time.sleep(0.05)
        p.terminate()
        p.wait()
        time.sleep(0.5)
        left = [c for c in pids if os.path.exists(f"/proc/{c}")]
        return bool(pids) and not left and not os.listdir(tmp), f"{pids} {left} {os.listdir(tmp)}"


def analysis_hidden_flow():
    # callbacks that start or join threads, and pointers from assembly, uninstrumented code, vector loads,
    # constant arithmetic and the new handler: each test needs the load buffering outcome a=1, b=1
    head = """#include <atomicdbg.h>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <pthread.h>
using A = std::atomic<int>;
constexpr auto rlx = std::memory_order_relaxed;
static A x;
extern "C" { A gy, *shared; void set_shared(); }
static pthread_t t, u;
static void start(pthread_t &t, void *(*f)(void *)) { pthread_create(&t, nullptr, f, nullptr); }
template <A &Y> void *other(void *) { ADBG_OBSERVE("b", Y.load(rlx)); x.store(1, rlx); return nullptr; }
static A y;
"""
    tests = {
        "callback_starts": """static int cmp(const void *, const void *) { if (!u) start(u, other<y>); return 0; }
ADBG_TEST(t1) { int a[2] = {1, 2}; qsort(a, 2, sizeof *a, cmp); ADBG_OBSERVE("a", x.load(rlx)); y.store(1, rlx); pthread_join(u, nullptr); }""",
        "callback_joins": """static int cmp(const void *, const void *) { pthread_join(t, nullptr); y.store(1, rlx); return 0; }
ADBG_TEST(t1) {
  start(t, [](void *) -> void * { ADBG_OBSERVE("a", x.load(rlx)); return nullptr; });
  start(u, other<y>);
  int k = 1; (void)!bsearch(&k, &k, 1, sizeof k, cmp); pthread_join(u, nullptr);
}""",
        "outside_variable": """ADBG_TEST(t1) { set_shared(); start(u, other<gy>); ADBG_OBSERVE("a", x.load(rlx)); shared->store(1, rlx); pthread_join(u, nullptr); }""",
        "vector_load": """#include <immintrin.h>
static uint64_t ptrs[2];
__attribute__((target("avx2"))) static A *pick() { return (A *)_mm_cvtsi128_si64(_mm_maskload_epi64((const long long *)ptrs, _mm_set1_epi64x(-1))); }
ADBG_TEST(t1) { ptrs[0] = (uint64_t)&y; A *p = pick(); start(u, other<y>); ADBG_OBSERVE("a", x.load(rlx)); p->store(1, rlx); pthread_join(u, nullptr); }""",
        "assembly": """static A *addr() { A *p; asm("lea gy(%%rip), %0" : "=r"(p)); return p; }
ADBG_TEST(t1) { start(u, other<gy>); ADBG_OBSERVE("a", x.load(rlx)); addr()->store(1, rlx); pthread_join(u, nullptr); }""",
        "new_handler": """static void handler() { y.store(1, rlx); std::set_new_handler(nullptr); }
ADBG_TEST(t1) {
  std::set_new_handler(handler); start(u, other<y>); ADBG_OBSERVE("a", x.load(rlx));
  volatile size_t n = 1ull << 62;
  try { operator delete(operator new(n)); } catch (std::bad_alloc &) {}
  pthread_join(u, nullptr);
}""",
    }
    if platform.machine() != "x86_64":
        for k in ("vector_load", "assembly"): del tests[k]
    files = {f"{k}__cpp": head + v for k, v in tests.items()}
    lib = 'typedef struct A A; extern A gy, *shared; void set_shared(void) { shared = &gy; }\n'
    with sources(lib__c=lib, **files) as d:
        subprocess.run([CC, "-c", str(d / "lib.c"), "-o", str(d / "lib.o")], check=True)
        outs = {k: adbg("check", d / f"{k}.cpp", d / "lib.o", "--model", "c++", "--bound", -1)[1] for k in tests}
        return all("PASS  t1" in o and observed(o, 1) for o in outs.values()), "\n".join(f"{k}: {o}" for k, o in outs.items())


def unusual_calls():
    # naked functions, tail calls that must stay, and calls to unknown builtins that may throw
    cpp = """#include <atomicdbg.h>
#include <cstdlib>
#include <thread>
extern "C" char *strchr(const char *, int);
extern "C" void *memchr(const void *, int, unsigned long);
struct G { ~G() {} };
static char buf[8] = "abc";
ADBG_TEST(may_throw) {
  std::thread t([] { G g; ADBG_ASSERT(strchr(buf, 'b') == buf + 1); G h; ADBG_ASSERT(memchr(buf, 'c', 4) == buf + 2); });
  t.join();
}
[[gnu::noinline]] static void *get(size_t n) { [[clang::musttail]] return malloc(n); }
ADBG_TEST(tail_call) { int *p = (int *)get(4); std::thread t([&] { *p = 1; }); t.join(); ADBG_ASSERT(*p == 1); free(p); }
#ifdef __x86_64__
extern "C" [[gnu::naked, gnu::noinline]] int plus(int a, int b) { asm("leal (%rdi,%rsi), %eax; ret"); }
ADBG_TEST(naked) { int r = 0; std::thread t([&] { r = plus(2, 3); }); t.join(); ADBG_ASSERT(r == 5); }
#endif
"""
    with sources(t__cpp=cpp) as d:
        runs = [adbg("check", d / "t.cpp", *o) for o in ((), ("--opt=-fno-builtin",), ("--opt=-O2",))]
        return all(rc == 0 for rc, _ in runs), "\n".join(o for _, o in runs)


def source_names():
    # of variables and fields that share a name within a function, and of parameters
    cpp = """#include <atomicdbg.h>
#include <thread>
struct P { int pad, data; };
static P g;
static void put(P *p, int k) { int data = k + 1; p->data = data; }
ADBG_TEST(field) { std::thread t([] { put(&g, 1); }); put(&g, 2); t.join(); }
static void run(int value) { std::thread t([&] { value = 1; }); value = 2; t.join(); }
ADBG_TEST(parameter) { run(1); }
ADBG_TEST(second_block) { { int n = 1; std::thread t([&] { n = 2; }); t.join(); } int n = 0; std::thread t([&] { n = 1; }); n = 2; t.join(); }
"""
    with sources(t__cpp=cpp) as d:
        out = adbg("check", d / "t.cpp")[1]
        return re.findall(r"data race on (\S+):", out) == ["data", "value", "n"], out


CASES = [strengthen_cases, binary_tests, binary_arm64_tests, binary_riscv64_tests, binary_checks_the_compiled_order, binary_takes_a_program, analysis_hidden_flow, unusual_calls, source_names,
         weaken_same_test_name, weaken_keeps_edits, random_has_no_bound, max_execs_with_time, time_left_over, time_without_bound, observe_same_name,
         checkpoint_keeps_the_clock, json_is_utf8, wrong_arguments, stress_unusual_ends, stress_ends_with_adbg,
         analysis_struct_by_value, c_global_name, hb_suffix, hb_irreflexive, weaken_include_path, weaken_shared_line, weaken_non_exhaustive,
         weaken_cost, weaken_crlf_utf8, weaken_leaves_only_sources, uninstrumented_warning, opt_flag, axioms_selftest, checks_selftest, json_output, racy_scopes_as_atomics, explain_data_race, seqlock_cases,
         explain_claim_limits, graphs_consistent_cxx, graphs_consistent_locks, promise_events_limit, analysis_seqlock,
         analysis_load_buffering, analysis_fail_if_not_safe, analysis_checked_at_run_time, analysis_several_units,
         analysis_thread_exit, analysis_unmodelled_code, analysis_caught_pointer, analysis_keep_before_unknown_code,
         analysis_containers_and_exit, analysis_library_and_integer_pointers, analysis_library_effects, cutoff_warning,
         stats_counts, rounds_only_if_useful, kernel_threads_same_search, hang_names_the_running_thread, heap_identity, freed_with_own_operators, freed_by_own_operator, own_malloc, stuck_child_killed,
         jobs_same_result, racy_units_same_with_jobs, full_certification_table, checkpoint_resume, checkpoint_with_sleep_sets, merged_states_keep_executions, sleep_sets_keep_executions, checkpoint_of_changed_program, hb_racy_scope, jobs_workers_end, nothing_left_running, mixed_size_counted_once, model_bounds,
         analysis_pointers_from_outside, analysis_join_and_asm, random_mode, random_finds_nothing_new, sleep_sets_on_random_programs, locks_on_random_programs, random_all_cut_off, too_many_names,
         explain_names_limits, weaken_other_headers, weaken_macro_orders, weaken_c_and_names, compiler_flags_everywhere,
         cache_tracks_headers, cache_tracks_libraries, cache_keeps_builds_in_progress, unwritable_output, options_that_do_nothing, options_reach_the_runtime, json_keeps_the_failure, explain_json,
         reorder_query_all_operations, results_per_test, reorder_input, stress_threads_start_together, stress_thread_exit,
         stress_counts_per_test, atomics_named_after_variables, refused_thread, names_of_adjacent_objects,
         deadlock_names_the_object, other_limits_than_max_steps, failure_before_main, analysis_returned_to_unseen_code]
