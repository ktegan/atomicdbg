#!/usr/bin/env python3
"""Hard cases for the promise analysis (pass/PromiseAnalysis.cpp).

Every generated test is a probe with a real flow. Thread R reads X (the target
read) and then writes Y = a + 1 by some route. Thread W reads Y by some route
and writes X = 1. So W reads what R wrote after the target read. The analysis
must see this, and must never clear the target. A "prune" verdict for it is a
bug, and compiling is enough to find it. "unknown" is safe: the analysis saw
something it cannot follow, and keeps the read.

A probe combines:
- a pointer route, which is how the code gets at Y: struct fields, heap,
  memcpy, integers, atomics, containers, unions, byte copies, pthread_join...
- up to two control routes around it: helpers, function pointers, virtual and
  member calls, std::function, std::bind, lambdas made before the read,
  branches, exceptions, destructors, recursion, coroutines, std::sort
  callbacks, spawned threads, thread_local destructors, locks
- a placement of R and W: main, std::thread, pthread, jthread, std::async,
  nested threads, both in the same function, the read in a callee with the
  write after it returns, the write in the next loop iteration

  analysis_probes.py static OUTDIR [--plan PLAN] [--jobs N] [--opt -O0,-O1,-O2] [--mutant N]
      compile every probe of the plan with the analysis log. Fails if a target
      was pruned or has no verdict. --mutant plants an analysis bug (a number
      of pass/Mutant.h) and fails if no target was pruned: it shows that the
      probes can see the bug.
  analysis_probes.py dynamic OUTDIR [--plan PLAN] [--limit N] [--only I,J] [--with VALUES]
      run probes with and without the analysis (analysis_fuzz.py's
      differential, unbounded). The flow must happen (some outcome has b > 0)
      and the runs must agree. OUTDIR/done.jsonl records finished probes; a
      rerun with the same plan skips them.
  analysis_probes.py print PLAN INDEX    print one probe
  analysis_probes.py count PLAN          number of probes in a plan

Plans:
  write      every write route x R placement (W plain)
  read       every read route x W placement (R plain)
  ops        every combination of atomic operations x placements
  pairs      a covering array of all two-way combinations of all factors
  cover      the same for three-way combinations
  weird      like pairs, with the rarer routes too (PTR_EXTRA, CONTROL_EXTRA)
  neighbors  variations of the probes in --seeds FILE, which found bugs
"""
import argparse, concurrent.futures, itertools, json, os, pathlib, random, re, shutil, subprocess, sys, tempfile, time

import analysis_fuzz, litmus, verdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
CXX = os.environ.get("ADBG_CXX", "clang++-21")

RLX = "memory_order_relaxed"

# ---------------------------------------------------------------- routes

# Pointer routes: (declarations, setup run in the test body before any
# thread starts, expression). {B} is Y's address, a global expression; {K}
# makes names unique.
PTR = {
    "direct": ("", "", "{B}"),
    "field": ("struct HF{K} {{ int pad; atomic<int> *q; }}; static HF{K} hf{K};",
              "hf{K}.q = {B};", "hf{K}.q"),
    "heap_field": ("struct HH{K} {{ long pad[3]; atomic<int> *q; }}; static HH{K} *hh{K};",
                   "hh{K} = new HH{K}{{}}; hh{K}->q = {B};", "hh{K}->q"),
    "memcpy": ("struct HM{K} {{ int pad; atomic<int> *q; }}; static HM{K} hm{K};",
               "{{ HM{K} t{{0, {B}}}; memcpy(&hm{K}, &t, sizeof t); }}", "hm{K}.q"),
    "int_xor": ("static uintptr_t ux{K};", "ux{K} = reinterpret_cast<uintptr_t>({B}) ^ 0x5a5a;",
                "reinterpret_cast<atomic<int> *>(ux{K} ^ 0x5a5a)"),
    "atomic_ptr": ("static atomic<atomic<int> *> ap{K};", f"ap{{K}}.store({{B}}, {RLX});", f"ap{{K}}.load({RLX})"),
    "array_index": ("static atomic<int> *arr{K}[4]; static int idx{K};", "idx{K} = 2; arr{K}[idx{K}] = {B};",
                    "arr{K}[idx{K}]"),
    "getter": ("static atomic<int> *gp{K}; static atomic<int> *get{K}() {{ return gp{K}; }}", "gp{K} = {B};",
               "get{K}()"),
    "join_retval": ("static void *give{K}(void *) {{ return (void *)({B}); }} static atomic<int> *jr{K};",
                    "{{ pthread_t t; pthread_create(&t, nullptr, give{K}, nullptr); void *rv; pthread_join(t, &rv); "
                    "jr{K} = static_cast<atomic<int> *>(rv); }}", "jr{K}"),
    "realloc": ("static atomic<int> **ra{K};",
                "ra{K} = (atomic<int> **)malloc(sizeof(void *)); ra{K}[0] = {B}; "
                "ra{K} = (atomic<int> **)realloc(ra{K}, 8 * sizeof(void *));", "ra{K}[0]"),
    "vector": ("static std::vector<atomic<int> *> vec{K};",
               "vec{K}.clear(); vec{K}.push_back(nullptr); vec{K}.push_back({B});", "vec{K}[1]"),
    "union": ("union UN{K} {{ atomic<int> *q; uintptr_t i; }}; static UN{K} un{K};",
              "un{K}.i = reinterpret_cast<uintptr_t>({B});", "un{K}.q"),
    "bytecopy": ("static atomic<int> *bs{K}, *bd{K};",
                 "bs{K} = {B}; for (unsigned i = 0; i < sizeof(void *); ++i) "
                 "reinterpret_cast<unsigned char *>(&bd{K})[i] = reinterpret_cast<unsigned char *>(&bs{K})[i];",
                 "bd{K}"),
    "byval": ("struct PV{K} {{ int pad; atomic<int> *q; long more[4]; }}; static PV{K} pv{K}; "
              "static PV{K} pass{K}(PV{K} v) {{ return v; }}",
              "pv{K} = pass{K}(PV{K}{{1, {B}, {{}}}});", "pv{K}.q"),
}

# Routes through memory that library code owns or recycles; only the
# neighbors and weird plans use them.
PTR_EXTRA = {
    "shared_ptr": ("static std::shared_ptr<atomic<int> *> sh{K};", "sh{K} = std::make_shared<atomic<int> *>({B});",
                   "(*sh{K})"),
    "exception_ptr": ("static std::exception_ptr ep{K}; static atomic<int> *fromep{K}() {{ "
                      "try {{ std::rethrow_exception(ep{K}); }} catch (atomic<int> *p) {{ return p; }} return nullptr; }}",
                      "ep{K} = std::make_exception_ptr({B});", "fromep{K}()"),
    "function_heap": ("static std::function<atomic<int> *()> fq{K};",
                      "{{ long pad[8] = {{}}; atomic<int> *q = {B}; fq{K} = [pad, q] {{ (void)pad; return q; }}; }}",
                      "fq{K}()"),
    "string_bytes": ("static std::string str{K}; static atomic<int> *fromstr{K}() {{ "
                     "atomic<int> *q; memcpy(&q, str{K}.data() + 16, sizeof q); return q; }}",
                     "{{ atomic<int> *q = {B}; str{K}.assign(40, 'x'); memcpy(str{K}.data() + 16, &q, sizeof q); }}",
                     "fromstr{K}()"),
}

# Control routes wrap statement S, which uses the variables in params:
# R's (int a) or W's (int &b). Each gives (declarations, statements before
# the target read or at the start of W, statements in place of S).
# "thread" marks routes valid only in a thread that is not main (thread
# exit runs them).
def control(kind, S, side, K):
    """Statement S reached by control route `kind`: (declarations, setup,
    the statement to put in its place). side is "w" for the thread that writes
    Y, and "r" for the one that reads it. K makes names unique."""
    P = "int a" if side == "w" else "int &b"   # parameter
    PT = "int" if side == "w" else "int &"     # parameter type
    A = "a" if side == "w" else "b"            # argument
    R = "a" if side == "w" else "std::ref(b)"  # argument for std::bind
    F = "int a;" if side == "w" else "int &b;"  # field
    if kind == "direct":
        return "", "", S
    if kind == "helper":
        return f"static void hp{K}({P}) {{ {S} }}", "", f"hp{K}({A});"
    if kind == "fnptr":
        return (f"static void fh{K}({P}) {{ {S} }} static void fn{K}({P}) {{}} "
                f"static void (*ft{K}[2])({PT}) = {{fn{K}, fh{K}}}; static int fs{K} = 1;", "", f"ft{K}[fs{K}]({A});")
    if kind == "virtual":
        return (f"struct VB{K} {{ virtual void f({P}) = 0; virtual ~VB{K}() {{}} }}; "
                f"struct VD{K} : VB{K} {{ void f({P}) override {{ {S} }} }}; "
                f"struct VE{K} : VB{K} {{ void f({P}) override {{}} }};",
                f"VB{K} *vo{K} = new VD{K};", f"vo{K}->f({A}); delete vo{K};")
    if kind == "member_ptr":
        return (f"struct MF{K} {{ void f({P}) {{ {S} }} }}; static void (MF{K}::*mp{K})({PT}) = &MF{K}::f;", "",
                f"{{ MF{K} o; (o.*mp{K})({A}); }}")
    if kind == "std_function":
        return "", f"std::function<void({PT})> sf{K} = []({P}) {{ {S} }};", f"sf{K}({A});"
    if kind == "std_bind":
        return "", "", f"std::bind([]({P}) {{ {S} }}, {R})();"
    if kind == "lambda_before":
        return "", f"auto lb{K} = [&] {{ {S} }};", f"lb{K}();"
    if kind == "branch":
        return f"static int one{K} = 1;", "", f"if (one{K}) {{ {S} }}"
    if kind == "else_branch":
        return f"static int one{K} = 1;", "", f"if (!one{K}) {{}} else {{ {S} }}"
    if kind == "switch":
        return f"static int one{K} = 1;", "", f"switch (one{K}) {{ case 0: break; case 1: {{ {S} }} break; }}"
    if kind == "loop":
        return f"static int one{K} = 1;", "", f"for (int i{K} = 0; i{K} < 2; ++i{K}) if (i{K} == one{K}) {{ {S} }}"
    if kind == "exception":
        return f"static int one{K} = 1;", "", f"try {{ if (one{K}) throw one{K}; }} catch (int) {{ {S} }}"
    if kind == "throw_callee":
        return f"static void th{K}() {{ throw 1; }}", "", f"try {{ th{K}(); }} catch (...) {{ {S} }}"
    if kind == "raii":
        return f"struct RG{K} {{ {F} ~RG{K}() {{ {S} }} }};", "", f"{{ RG{K} g{K}{{{A}}}; }}"
    if kind == "recursion":
        return (f"static void rc{K}(int n, {P}) {{ if (n == 0) {{ {S} }} else rc{K}(n - 1, {A}); }}", "",
                f"rc{K}(2, {A});")
    if kind == "sort_callback":
        return "", "", (f"{{ int v{K}[2] = {{2, 1}}; bool d{K} = false; std::sort(v{K}, v{K} + 2, [&](int x, int y) "
                        f"{{ if (!d{K}) {{ d{K} = true; {S} }} return x < y; }}); }}")
    if kind == "coroutine":
        PR = "int &a" if side == "w" else "int &b"
        return (f"struct CO{K} {{ struct promise_type {{ CO{K} get_return_object() {{ return "
                f"{{std::coroutine_handle<promise_type>::from_promise(*this)}}; }} "
                f"std::suspend_always initial_suspend() noexcept {{ return {{}}; }} "
                f"std::suspend_always final_suspend() noexcept {{ return {{}}; }} "
                f"void return_void() {{}} void unhandled_exception() {{}} }}; "
                f"std::coroutine_handle<promise_type> h; }}; "
                f"static CO{K} co{K}({PR}) {{ {S} co_return; }}",
                f"CO{K} c{K} = co{K}({A});", f"c{K}.h.resume(); c{K}.h.destroy();")
    if kind == "spawn_std":
        return "", "", f"{{ std::thread t{K}([&] {{ {S} }}); t{K}.join(); }}"
    if kind == "spawn_pthread":
        bind = "int a = s.a;" if side == "w" else "int &b = s.b;"
        return (f"struct SA{K} {{ {F} }}; static void *sp{K}(void *v) {{ SA{K} &s = *static_cast<SA{K} *>(v); "
                f"{bind} {S} return nullptr; }}", "",
                f"{{ SA{K} s{K}{{{A}}}; pthread_t t{K}; pthread_create(&t{K}, nullptr, sp{K}, &s{K}); "
                f"pthread_join(t{K}, nullptr); }}")
    if kind == "mutex":
        return f"static std::mutex mx{K};", "", f"{{ std::lock_guard<std::mutex> g{K}(mx{K}); {S} }}"
    if kind == "tls_dtor":
        if side == "w":
            return (f"struct TD{K} {{ int on = 0, a = 0; ~TD{K}() {{ if (on) {{ int a = this->a; {S} }} }} }}; "
                    f"static thread_local TD{K} td{K};", f"td{K}.on = 0;", f"td{K}.a = a; td{K}.on = 1;")
        return (f"struct TD{K} {{ int on = 0; ~TD{K}() {{ if (on) {{ int b0 = 0; int &b = b0; {S} "
                f"ADBG_OBSERVE(\"bt\", b0); }} }} }}; static thread_local TD{K} td{K};", "", f"td{K}.on = 1;")
    if kind == "pthread_exit":
        bind = "int a = s.a;" if side == "w" else "int &b = s.b;"
        return (f"struct SX{K} {{ {F} }}; static void ex{K}() {{ pthread_exit(nullptr); }} "
                f"static void *sx{K}(void *v) {{ SX{K} &s = *static_cast<SX{K} *>(v); {bind} {S} ex{K}(); "
                f"return nullptr; }}", "",
                f"{{ SX{K} s{K}{{{A}}}; pthread_t t{K}; pthread_create(&t{K}, nullptr, sx{K}, &s{K}); "
                f"pthread_join(t{K}, nullptr); }}")
    if kind == "detached":
        return "", "", (f"{{ atomic<int> dn{K}{{0}}; std::thread([&] {{ {S} dn{K}.store(1, memory_order_release); }})"
                        f".detach(); while (!dn{K}.load(memory_order_acquire)) {{}} }}")
    if kind == "tls_ctor":
        bind = f"int a = *tp{K};" if side == "w" else f"int &b = *tp{K};"
        # Function-local: a file's namespace-scope thread_locals are all
        # constructed at the first use of any of them, before tp is set.
        return (f"static thread_local int *tp{K}; struct TC{K} {{ TC{K}() {{ {bind} {S} }} }}; "
                f"static void tf{K}() {{ static thread_local TC{K} tc{K}; (void)&tc{K}; }}", "",
                f"tp{K} = &{A}; tf{K}();")
    if kind == "exc_rethrow":
        return "", "", (f"{{ std::exception_ptr e{K}; std::thread([&] {{ try {{ throw 1; }} catch (...) "
                        f"{{ e{K} = std::current_exception(); }} }}).join(); "
                        f"try {{ std::rethrow_exception(e{K}); }} catch (int) {{ {S} }} }}")
    raise KeyError(kind)


CONTROL = ["direct", "helper", "fnptr", "virtual", "member_ptr", "std_function", "std_bind", "lambda_before", "branch",
           "else_branch", "switch", "loop", "exception", "throw_callee", "raii", "recursion", "sort_callback",
           "coroutine", "spawn_std", "spawn_pthread", "mutex", "tls_dtor"]
CONTROL_EXTRA = ["pthread_exit", "detached", "tls_ctor", "exc_rethrow"]
# Run once per thread (at its exit or first use): not in main, whose
# thread lives through all executions.
THREAD_ONLY = {"tls_dtor", "tls_ctor"}
R_PLACES = ["main", "lambda", "pthread", "fn_args", "jthread", "async", "nested", "same_code", "callee", "fnptr_callee",
            "loop_back"]
W_PLACES = ["main", "lambda", "pthread", "jthread", "async", "nested"]
STORAGE = ["global", "heap", "stack"]
# The target read, R's write of Y and W's read of Y.
TOP = {"load": "{x}load({o})", "fetch_add": "{x}fetch_add(0, {o})", "exchange": "{x}exchange(0, {o})",
       "cas": "({{ int e = 0; {x}compare_exchange_strong(e, 0, {o}, {o}); e; }})"}
WOP = {"store": "{p}->store(a + 1, {o});", "fetch_add": "{p}->fetch_add(a + 1, {o});",
       "exchange": "{p}->exchange(a + 1, {o});",
       "cas": "{{ int e = 0; {p}->compare_exchange_strong(e, a + 1, {o}, {o}); }}"}
ROP = {"load": "b = {p}->load({o});", "fetch_add": "b = {p}->fetch_add(0, {o});",
       "exchange": "b = {p}->exchange(0, {o});",
       "cas": "{{ int e = -1; {p}->compare_exchange_strong(e, -1, {o}, {o}); b = e; }}"}


# ---------------------------------------------------------------- probes

class Probe:
    """One test. f: dict of factor -> level."""

    def __init__(self, f, K):
        self.f, self.K = f, K

    def valid(self):
        f = self.f
        if f["rplace"] == "main" and f["wplace"] == "main": return False
        if (f["rplace"] == "same_code") != (f["wplace"] == "same_code"): return False
        for side, place in (("w", "rplace"), ("r", "wplace")):
            if f[place] == "main" and (f[side + "ctl1"] in THREAD_ONLY or f[side + "ctl2"] in THREAD_ONLY): return False
        return True

    def render(self):
        """(declarations, test body, line of the target read relative to the test start or None)."""
        f, K = self.f, self.K
        decls, setup = [], []
        base = {"global": f"&Y{K}", "heap": f"YH{K}", "stack": f"YS{K}"}[f["storage"]]
        decls.append(f"static atomic<int> X{K}, Y{K}; static atomic<int> *YH{K}, *YS{K};")
        if f["storage"] == "heap": setup.append(f"YH{K} = new atomic<int>(0);")
        if f["storage"] == "stack": setup.append(f"atomic<int> ys{K}{{0}}; YS{K} = &ys{K};")

        def route(side):
            d, s, e = {**PTR, **PTR_EXTRA}[f[side + "ptr"]]
            sub = lambda t: t.format(B=base, K=f"{K}{side}")
            decls.append(sub(d))
            setup.append(sub(s))
            ex = sub(e)
            S = (WOP[f.get("wop", "store")] if side == "w" else ROP[f.get("rop", "load")]).format(p=f"({ex})", o=RLX)
            # ctl1 is outermost; what ctl2 makes beforehand is made inside ctl1.
            dd, pp, S = control(f[side + "ctl2"], S, side, f"{K}{side}1")
            decls.append(dd)
            dd, pre, S = control(f[side + "ctl1"], f"{pp} {S}", side, f"{K}{side}0")
            decls.append(dd)
            return pre, S

        wpre, wpost = route("w")
        rpre, rpost = route("r")
        X = f"X{K}"
        rp = f["rplace"]
        target = TOP[f.get("top", "load")].format(x="x->" if rp == "fn_args" else f"{X}.", o=RLX) + "; // target"
        if rp in ("callee", "fnptr_callee"):
            decls.append(f"static int rh{K}() {{\n  return {target}\n}}")
            decls.append(f"static int (*rhp{K})() = rh{K};")
            read = f"a = {'rh' if rp == 'callee' else 'rhp'}{K}();"
            rbody = [f"int a = 0; {wpre}", read, wpost, 'ADBG_OBSERVE("a", a);']
        elif rp == "loop_back":
            rbody = [f"int a = 0; {wpre}", f"for (int i = 0; i < 2; ++i) {{ if (i == 1) {{ {wpost} }} if (i == 0) a =",
                     f"  {target}", "}", 'ADBG_OBSERVE("a", a);']
        else:
            rbody = [f"int a = 0; {wpre}", f"a = {target}", wpost, 'ADBG_OBSERVE("a", a);']
        wbody = [f"int b = 0; {rpre}", rpost, f"{X}.store(1, {RLX});", 'ADBG_OBSERVE("b", b);']

        def thread(place, body, name):
            """(declarations, start statements, join statements)."""
            b = "\n".join(body)
            if place == "lambda": return "", [f"std::thread {name}([&] {{\n{b}\n}});"], [f"{name}.join();"]
            if place == "jthread": return "", [f"{{ std::jthread {name}([&] {{\n{b}\n}});"], ["}"]
            if place == "async":
                return "", [f"auto {name} = std::async(std::launch::async, [&] {{\n{b}\n}});"], [f"{name}.get();"]
            if place == "nested":
                return "", [f"std::thread {name}([&] {{ std::thread in([&] {{\n{b}\n}}); in.join(); }});"], [f"{name}.join();"]
            if place == "pthread":
                return (f"static void *{name}f{K}(void *) {{\n{b}\nreturn nullptr; }}",
                        [f"pthread_t {name}; pthread_create(&{name}, nullptr, {name}f{K}, nullptr);"],
                        [f"pthread_join({name}, nullptr);"])
            if place == "fn_args":
                return (f"static void {name}f{K}(atomic<int> *x, int) {{\n{b}\n}}",
                        [f"std::thread {name}({name}f{K}, &{X}, 0);"], [f"{name}.join();"])
            if place in ("callee", "fnptr_callee", "loop_back"):
                return "", [f"std::thread {name}([&] {{\n{b}\n}});"], [f"{name}.join();"]
            raise KeyError(place)

        start, joins, mainbody = [], [], []
        if rp == "same_code":
            rb, wb = "\n".join(rbody), "\n".join(wbody)
            decls.append(f"static void rw{K}(int role) {{\nif (role == 0) {{\n{rb}\n}} else {{\n{wb}\n}}\n}}")
            start += [f"std::thread tr(rw{K}, 0);", f"std::thread tw(rw{K}, 1);"]
            joins += ["tr.join();", "tw.join();"]
        else:
            # Main's own part runs after the other thread starts.
            if rp == "main":
                d, s, j = thread(f["wplace"], wbody, "tw")
                decls.append(d); start += s; joins += j; mainbody = rbody
            elif f["wplace"] == "main":
                d, s, j = thread(rp, rbody, "tr")
                decls.append(d); start += s; joins += j; mainbody = wbody
            else:
                for place, body, name in ((rp, rbody, "tr"), (f["wplace"], wbody, "tw")):
                    d, s, j = thread(place, body, name)
                    decls.append(d); start += s; joins = j + joins
        body = [f"{X}.store(0, {RLX}); Y{K}.store(0, {RLX});", *setup, *start, *mainbody, *joins]
        return [d for d in decls if d], body


HEADER = """#include <atomicdbg.h>
#include <algorithm>
#include <atomic>
#include <coroutine>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <thread>
#include <vector>
using namespace std;
"""


def render_file(probes):
    """(source, {line of target: probe index})."""
    lines = HEADER.splitlines()
    targets = {}
    for p in probes:
        decls, body = p.render()
        lines.append(f"// probe {p.K}: {json.dumps(p.f, sort_keys=True)}")
        lines.append(f"namespace p{p.K} {{")
        for d in decls: lines += d.split("\n")
        lines.append(f"ADBG_TEST(probe{p.K}) {{")
        for b in body: lines += b.split("\n")
        lines.append("}")
        lines.append("}")
    for n, l in enumerate(lines, 1):
        if "// target" in l: targets[n] = int(re.search(r"probe (\d+)", next(x for x in reversed(lines[:n]) if x.startswith("// probe"))).group(1))
    return "\n".join(lines) + "\n", targets


# ---------------------------------------------------------------- plans

def factors(extra=False):
    C, P = CONTROL + CONTROL_EXTRA * extra, list(PTR) + list(PTR_EXTRA) * extra
    return {"rplace": R_PLACES, "wplace": W_PLACES + ["same_code"], "storage": STORAGE,
            "wctl1": C, "wctl2": C, "wptr": P, "rctl1": C, "rctl2": C, "rptr": P,
            "top": list(TOP), "wop": list(WOP), "rop": list(ROP)}


PLANS = ("write", "read", "ops", "pairs", "cover", "weird", "neighbors")


def neighbors(seeds, seed, pairs_per_seed=60):
    """Every probe one factor away from a seed, and a sample two factors away."""
    rng, F, out, seen = random.Random(seed), factors(extra=True), [], set()
    def add(f):
        k = json.dumps(f, sort_keys=True)
        if k not in seen and Probe(f, 0).valid(): seen.add(k); out.append(f)
    for s0 in seeds:
        s0 = {**{"top": "load", "wop": "store", "rop": "load"}, **s0}
        add(s0)
        for n, levels in F.items():
            for v in levels: add({**s0, n: v})
        for _ in range(pairs_per_seed):
            n1, n2 = rng.sample(list(F), 2)
            add({**s0, n1: rng.choice(F[n1]), n2: rng.choice(F[n2])})
    return out


def plan(name, seed=1, seeds=()):
    """The factors of each probe of a plan. seeds are those of probes that found bugs, for "neighbors"."""
    plain = {"rplace": "lambda", "wplace": "lambda", "storage": "global", "wctl1": "direct", "wctl2": "direct",
             "wptr": "direct", "rctl1": "direct", "rctl2": "direct", "rptr": "direct"}
    out = []
    if name == "write":
        for rp, c1, c2, ptr in itertools.product(R_PLACES, CONTROL, CONTROL, PTR):
            f = dict(plain, rplace=rp, wctl1=c1, wctl2=c2, wptr=ptr,
                     wplace="same_code" if rp == "same_code" else "lambda")
            out.append(f)
    elif name == "read":
        for wp, c1, c2, ptr in itertools.product(W_PLACES + ["same_code"], CONTROL, CONTROL, PTR):
            f = dict(plain, wplace=wp, rctl1=c1, rctl2=c2, rptr=ptr, rplace="same_code" if wp == "same_code" else "lambda")
            out.append(f)
    elif name == "cover":
        out = covering(factors(), 3, seed)
    elif name == "ops":
        for top, wop, rop, rp, wp in itertools.product(TOP, WOP, ROP, R_PLACES, W_PLACES + ["same_code"]):
            out.append(dict(plain, top=top, wop=wop, rop=rop, rplace=rp, wplace=wp))
    elif name == "pairs":
        out = covering(factors(), 2, seed)
    elif name == "neighbors":
        out = neighbors(seeds, seed)
    elif name == "weird":
        out = covering(factors(extra=True), 2, seed)
    return [f for i, f in enumerate(out) if Probe(f, i).valid()]


def covering(F, t, seed):
    """A greedy covering array of strength t over factors F, all valid."""
    rng = random.Random(seed)
    names = list(F)
    combos = list(itertools.combinations(range(len(names)), t))
    uncovered = set()
    for c in combos:
        for vals in itertools.product(*(range(len(F[names[i]])) for i in c)):
            uncovered.add((c, vals))
    # Drop tuples no valid test can cover.
    def ok(assign):
        f = {names[i]: F[names[i]][v] for i, v in assign.items()}
        full = {n: f.get(n, F[n][0]) for n in names}
        for n in names:
            if n not in f:
                for v in F[n]:
                    full[n] = v
                    if Probe(full, 0).valid(): break
        return Probe(full, 0).valid()
    uncovered = {u for u in uncovered if ok(dict(zip(u[0], u[1])))}
    tests = []
    while uncovered:
        seedtuple = next(iter(uncovered))
        best, bestn = None, -1
        for _ in range(40):
            a = {i: rng.randrange(len(F[names[i]])) for i in range(len(names))}
            a.update(dict(zip(seedtuple[0], seedtuple[1])))
            f = {names[i]: F[names[i]][v] for i, v in a.items()}
            if not Probe(f, 0).valid(): continue
            n = sum((c, tuple(a[i] for i in c)) in uncovered for c in combos)
            if n > bestn: best, bestn = a, n
        if best is None:
            uncovered.discard(seedtuple)
            continue
        for c in combos: uncovered.discard((c, tuple(best[i] for i in c)))
        tests.append({names[i]: F[names[i]][v] for i, v in best.items()})
    return tests


# ---------------------------------------------------------------- static

def compile_static(src, opt, env, plugin):
    """Analysis verdicts for each source line: {line: set of verdict strings}, or the error."""
    with tempfile.TemporaryDirectory() as d:
        path, log = pathlib.Path(d) / "t.cpp", pathlib.Path(d) / "log"
        path.write_text(src)
        cmd = [CXX, "-std=c++23", "-g", opt, "-fno-discard-value-names", "-DATOMICDBG", "-I", str(ROOT / "include"),
               f"-fpass-plugin={plugin}", "-c", str(path), "-o", str(pathlib.Path(d) / "t.o")]
        r = subprocess.run(cmd, capture_output=True, text=True, env=dict(env, ADBG_ANALYSIS_LOG=str(log)))
        if r.returncode != 0: return None, r.stderr[-4000:]
        v = {}
        for l in (log.read_text().splitlines() if log.exists() else []):
            m = re.match(r"\S+?:(\d+):\d+ (\w+) ?(.*)", l)
            if m: v.setdefault(int(m[1]), set()).add((m[2], m[3]))
        return v, ""


def run_static(a, fs):
    """Compiles the probes with factors fs and checks the analysis log. Returns the exit status."""
    out = pathlib.Path(a.outdir); out.mkdir(parents=True, exist_ok=True)
    # A copy, so that a rebuild during the run does not change or break it.
    plugin = pathlib.Path(shutil.copy(BUILD / "libAtomicDbgPass.so", out / "plugin.so"))
    opts = a.opt.split(",")
    env = os.environ.copy()
    if a.mutant: env["ADBG_ANALYSIS_MUTANT"] = str(a.mutant)
    # std::async and std::jthread bring in enough library code that several
    # in one file exceed the analysis's size limit: one per file.
    heavy = lambda f: {f["rplace"], f["wplace"]} & {"async", "jthread"}
    batches = []
    for o in opts:
        for i in range(0, len(fs), a.batch):
            light = [j for j in range(i, min(i + a.batch, len(fs))) if not heavy(fs[j])]
            for j in range(i, min(i + a.batch, len(fs))):
                if heavy(fs[j]): batches.append((o, j, [fs[j]]))
            # Light probes keep their indices: a batch is a contiguous run of them.
            run = []
            for j in light:
                if run and j != run[-1] + 1:
                    batches.append((o, run[0], [fs[x] for x in run])); run = []
                run.append(j)
            if run: batches.append((o, run[0], [fs[x] for x in run]))
    stats = {"probes": 0, "prune": 0, "keep": 0, "unknown": 0, "missing": 0, "build_errors": 0}
    reasons, bugs = {}, []
    t0 = time.time()

    def one(b):
        opt, start, group = b
        probes = [Probe(f, start + j) for j, f in enumerate(group)]
        src, targets = render_file(probes)
        v, err = compile_static(src, opt, env, plugin)
        return opt, start, group, probes, src, targets, v, err

    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        for opt, start, group, probes, src, targets, v, err in ex.map(one, batches):
            if v is None:
                stats["build_errors"] += 1
                (out / f"build_error_{opt}_{start}.cpp").write_text(src)
                (out / f"build_error_{opt}_{start}.txt").write_text(err)
                continue
            seen = set()
            for line, k in targets.items():
                seen.add(k)
                verdicts = v.get(line)
                stats["probes"] += 1
                if not verdicts:
                    stats["missing"] += 1
                    continue
                kinds = {x[0] for x in verdicts}
                if "prune" in kinds:
                    stats["prune"] += 1
                    bugs.append({"opt": opt, "factors": probes[k - start].f, "index": k})
                    (out / f"bug_{opt}_{k}.cpp").write_text(src)
                elif "unknown" in kinds:
                    stats["unknown"] += 1
                    for x in verdicts:
                        if x[0] == "unknown":
                            why = re.sub(r" at \S+", "", x[1])
                            why = re.sub(r"\d+[a-z]\d*", "K", why)
                            reasons[why] = reasons.get(why, 0) + 1
                else:
                    stats["keep"] += 1
            rep = {"plan": a.plan, "opts": opts, "mutant": a.mutant, "stats": stats, "elapsed_s": round(time.time() - t0),
                   "unknown_reasons": dict(sorted(reasons.items(), key=lambda x: -x[1])), "bugs": bugs[:200]}
            (out / "static.json").write_text(json.dumps(rep, indent=1))
            print(f"{time.time() - t0:7.0f}s {stats}", flush=True)
    problems = [] if a.mutant else [f"pruned: probe {b['index']} at {b['opt']}: {out}/bug_{b['opt']}_{b['index']}.cpp" for b in bugs]
    if a.mutant and not bugs: problems.append(f"no probe shows planted bug {a.mutant}")
    if stats["build_errors"]: problems.append(f"{stats['build_errors']} files did not build: {out}/build_error_*")
    if stats["missing"]: problems.append(f"{stats['missing']} targets have no verdict")
    return verdict.finish(stats["probes"] - stats["missing"], problems)


# ---------------------------------------------------------------- dynamic

def run_dynamic(a, fs):
    """Runs the probes with factors fs with and without the analysis. Returns the exit status."""
    out = pathlib.Path(a.outdir); out.mkdir(parents=True, exist_ok=True)
    stats = {"probes": 0, "same": 0, "flow_seen": 0, "no_flow": [], "diffs": [], "inconclusive": 0, "fail": {}, "errors": 0}
    t0 = time.time()
    todo = [int(x) for x in a.only.split(",")] if a.only else range(len(fs))
    if a.with_values:
        want = set(a.with_values.split(","))
        todo = [i for i in todo if want & set(fs[i].values())]

    # done.jsonl: one record per finished probe, replayed on a rerun into the same OUTDIR.
    def account(r):
        i = r["index"]
        stats["probes"] += 1
        if r["error"]: stats["errors"] += 1; return
        if r["diffs"]: stats["diffs"].append({"index": i, "factors": fs[i], "diff": r["diffs"]})
        for t in r["tests"]:
            if t["inconclusive"]: stats["inconclusive"] += 1; continue
            if t["status"] != "ok": stats["fail"].setdefault(t["status"], []).append(i); continue
            if not r["diffs"]: stats["same"] += 1
            if t["flow"]: stats["flow_seen"] += 1
            else: stats["no_flow"].append({"index": i, "factors": fs[i], "outcomes": t["outcomes"]})
    journal = out / "done.jsonl"
    done, plan_id = set(), {"plan": a.plan, "seed": a.seed}
    if not journal.exists(): journal.write_text(json.dumps(plan_id) + "\n")
    else:
        first, *records = journal.read_text().splitlines()
        if json.loads(first) != plan_id: sys.exit(f"{journal} is from another plan: {first}")
        for l in records:
            try: r = json.loads(l)
            except ValueError: continue  # a line cut off by a restart
            if r["index"] not in done: done.add(r["index"]); account(r)
    todo = [i for i in todo if i not in done]

    def one(i):
        p = Probe(fs[i], i)
        src, _ = render_file([p])
        path = out / "work" / f"p{i}.cpp"
        path.parent.mkdir(exist_ok=True)
        path.write_text(src)
        return i, path, *analysis_fuzz.differential(path, ["--bound", "-1", "--max-execs", "200000", "--timeout", "120"], timeout=a.timeout)

    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex, journal.open("a") as jf:
        for i, path, res, outs in ex.map(one, todo):
            diffs = {t: c.difference for t, c in (res or {}).items() if c.difference}
            rec = {"index": i, "error": not res, "diffs": diffs, "tests": []}
            if rec["error"]:
                (out / f"error_{i}.txt").write_text(str(outs[0])[-4000:] + "\n----\n" + str(outs[1])[-4000:])
            else:
                if diffs: (out / f"diff_{i}.txt").write_text(str(outs[0])[-6000:] + "\n----\n" + str(outs[1])[-6000:])
                for c in res.values():
                    states = c.slow.states if c.slow else ()
                    rec["tests"].append({"inconclusive": bool(c.inconclusive), "status": c.slow and c.slow.status,
                                         "flow": any(name in ("b", "bt") and value > 0 for s in states for name, value in s),
                                         "outcomes": sorted(map(litmus.fmt, states))})
            keep = bool(diffs) or any(t["status"] != "ok" and not t["inconclusive"] for t in rec["tests"])
            if path.exists() and not keep and not rec["error"]: path.unlink()
            jf.write(json.dumps(rec) + "\n"); jf.flush()
            account(rec)
            (out / "dynamic.json").write_text(json.dumps(dict(stats, elapsed_s=round(time.time() - t0)), indent=1))
            print(f"{time.time() - t0:7.0f}s probes {stats['probes']} same {stats['same']} flow {stats['flow_seen']} "
                  f"diffs {len(stats['diffs'])} noflow {len(stats['no_flow'])} errors {stats['errors']}", flush=True)
    (out / "dynamic.json").write_text(json.dumps(dict(stats, elapsed_s=round(time.time() - t0)), indent=1))
    problems = [f"probe {d['index']}: {why}" for d in stats["diffs"] for why in d["diff"].values()]
    problems += [f"probe {d['index']}: W never reads what R wrote" for d in stats["no_flow"]]
    problems += [f"probe {i}: {status}" for status, probes in stats["fail"].items() for i in probes]
    if stats["errors"]: problems.append(f"{stats['errors']} probes did not build or finish: {out}/error_*.txt")
    inconclusive = "the search was cut off"
    return verdict.finish(stats["same"], problems, {inconclusive: stats["inconclusive"]}, allowed=[inconclusive])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    modes = {name: sub.add_parser(name) for name in ("static", "dynamic", "print", "count")}
    for name in ("static", "dynamic"):
        p = modes[name]
        p.add_argument("outdir")
        p.add_argument("--plan", choices=PLANS, default="write")
        p.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
        p.add_argument("--limit", type=int, help="only the first N probes")
    for name in ("print", "count"): modes[name].add_argument("plan", choices=PLANS)
    modes["print"].add_argument("index", type=int)
    for p in modes.values():
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--seeds", metavar="FILE", help="JSON list of factor dicts, for the plan neighbors")
    p = modes["static"]
    p.add_argument("--opt", default="-O0")
    p.add_argument("--batch", type=int, default=60, help="probes per file")
    p.add_argument("--mutant", type=int, default=0)
    p = modes["dynamic"]
    p.add_argument("--only", help="comma-separated probe indices")
    p.add_argument("--with", dest="with_values", metavar="VALUES", help="only probes with one of these comma-separated factor values")
    p.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    if a.plan == "neighbors" and not a.seeds: ap.error("the plan neighbors needs --seeds")
    probes = plan(a.plan, a.seed, json.loads(pathlib.Path(a.seeds).read_text()) if a.seeds else ())
    if a.mode == "count":
        print(len(probes))
    elif a.mode == "print":
        print(render_file([Probe(probes[a.index], a.index)])[0])
    else:
        return (run_static if a.mode == "static" else run_dynamic)(a, probes[:a.limit])


if __name__ == "__main__":
    sys.exit(main())
