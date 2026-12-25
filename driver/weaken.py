"""adbg weaken: finds the weakest memory orders for which the tests still pass."""
import collections, dataclasses, json, os, pathlib, platform, re, shutil, subprocess, tempfile

from driver import runner
from driver.toolchain import (Compiler, Overlay, build_tool, compile_test, dependencies, is_c, is_source, parallel,
                              reorder_command, run, usage)

# Weaker alternatives per operation kind, weakest first.
WEAKER = {
    "load": ["relaxed", "acquire"],
    "store": ["relaxed", "release"],
    "rmw": ["relaxed", "acquire", "release", "acq_rel"],
    "fence": ["relaxed", "acquire", "release", "acq_rel"],  # a relaxed fence is a no-op
}
STRENGTH = {"relaxed": 0, "consume": 1, "acquire": 1, "release": 1, "acq_rel": 2, "seq_cst": 3}

# Limits on the depth of the search. Options raise them, and a result holds within them.
DEPTH = {"bound", "stale-repeat", "spurious", "spin", "promise-events"}

# Instructions that order memory, on x86-64, AArch64, RISC-V and POWER.
BARRIER = re.compile(r"\t(lock|mfence|xchg\w*|dmb|ldap?r[bh]?|stlr[bh]?|ldaxr[bh]?|stlxr[bh]?|fence\S*|\S+\.(aq|rl|aqrl)|l?w?sync|isync)\s")


@dataclasses.dataclass(frozen=True)
class Site:
    """A place in a source where an operation gets its memory order."""
    file: pathlib.Path
    line: int
    kind: str       # load, store, rmw or fence
    order: str      # "unknown" if it is not a constant
    text: str       # the operation
    call: tuple     # its line and column, as in --coverage
    implicit: bool  # no order is written
    editable: bool  # the order's name is written at offset, with length and prefix:
    offset: int
    length: int
    prefix: str     # such as "std::memory_order_"

    @property
    def place(self): return f"{self.file.name}:{self.line}"

    def weaker(self):
        """The weaker orders to try, weakest first."""
        return [o for o in WEAKER[self.kind] if STRENGTH[o] < STRENGTH[self.order]
                and (o == "relaxed" or self.order not in ("acquire", "release"))]


def find_sites(files, targets, compiler):
    """The sites in `targets`. Parses the test files: templates in the targets are only instantiated there."""
    sites = {}
    for out in parallel(lambda f: run(reorder_command(f, compiler, "--sites")), [f for f in files if is_source(f)]):
        for s in json.loads(out)["sites"]:
            file = pathlib.Path(s["file"]).resolve()
            site = Site(file, s["line"], s["kind"], s["order"], s["text"].strip(), (s["call_line"], s["call_col"]),
                        s["implicit"], s["editable"], s["offset"], s["length"], s["prefix"])
            if file in targets: sites.setdefault((file, site.offset, *site.call) if site.editable else site, site)
    return list(sites.values())


class Sources:
    """The target files with chosen orders in place of the written ones."""

    def __init__(self, files, targets, compiler, work):
        self.files, self.compiler, self.work = files, compiler, work
        self.texts = {t: t.read_bytes() for t in targets}
        # A target may be included by several names, for example through a symbolic link.
        self.names = {str(t): t for t in targets}
        for deps in parallel(lambda f: dependencies(compiler.command(f, "-DATOMICDBG")), filter(is_source, files)):
            for d in map(os.path.abspath, deps):
                if (t := pathlib.Path(d).resolve()) in self.texts: self.names[d] = t
        self.written = 0

    def edited(self):
        """Whether a target changed during the run. Says so."""
        names = [t.name for t, text in self.texts.items() if t.read_bytes() != text]
        if names: print(f"{', '.join(names)} changed during the run; nothing is written")
        return bool(names)

    def text(self, target, orders):
        """A target's text with orders {site: order}."""
        data = self.texts[target]
        for s in sorted((s for s in orders if s.file == target), key=lambda s: -s.offset):  # byte offsets
            data = data[:s.offset] + (s.prefix + orders[s]).encode() + data[s.offset + s.length:]
        return data

    def with_orders(self, orders):
        """A compiler that sees the targets with these orders."""
        changed = {s.file for s in orders}
        contents = {name: self.text(t, orders) for name, t in self.names.items() if t in changed}
        if not contents: return self.compiler
        self.written += 1
        return dataclasses.replace(self.compiler, overlay=Overlay(contents, self.work / f"overlay{self.written}"))

    def machine_code(self, orders):
        """This machine's assembly lines for the test sources at -O2."""
        compiler = self.with_orders(orders)
        def compile(f):
            # Racy scopes are marks for the checker: here they do nothing.
            unit = self.work / f"cost{self.files.index(f)}{f.suffix}"
            unit.write_text(f'#include "{f}"\n' + ("" if is_c(f) else 'extern "C" ') + "void __adbg_racy(int enter) { (void)enter; }\n")
            run([*compiler.command(unit, "-DATOMICDBG"), "-w", "-O2", "-S", "-o", f"{unit}.s"])
            return pathlib.Path(f"{unit}.s").read_text().splitlines()
        return sum(parallel(compile, [f for f in self.files if is_source(f)]), [])


class Tests:
    """Runs the tests with chosen orders."""

    def __init__(self, sources, args):
        self.sources, self.args = sources, args
        self.allowed = None  # the kinds of limits a run may hit; None: any but max-steps
        self.limits = {}  # {kind: text} of the limits that passing runs hit
        self.results = sources.work / "results.jsonl"

    def run(self, orders, *extra):
        """Whether the tests pass and finish their search, and what they print."""
        exe = compile_test(self.sources.files, self.sources.with_orders(orders), self.args.opt, self.sources.work)
        self.results.unlink(missing_ok=True)
        p = runner.spawn([str(exe), *runner.runtime_args(self.args), "--quiet", "--results", str(self.results), *extra],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out = p.communicate()[0]
        results = runner.read_results(self.results)
        if p.returncode != 0 or not results or not all(r["result"] == "pass" and r["complete"] for r in results): return False, out
        limits = {k: text for r in results for k, text in zip(r["limit_kinds"], r["limits"])}
        if "max-steps" in limits or (self.allowed is not None and not limits.keys() <= self.allowed): return False, out
        self.limits |= limits
        return True, out

    def passes(self, orders): return self.run(orders)[0]

    def run_original(self):
        """Runs the unchanged sources. Returns whether they pass, the output and the places of the operations that ran.
        Later runs may hit the limits that this one hits, and those in DEPTH."""
        cov = self.sources.work / "coverage.txt"
        ok, out = self.run({}, "--coverage", str(cov))
        self.allowed = DEPTH | self.limits.keys()
        places = [c.rsplit(":", 2) for c in cov.read_text().splitlines()] if cov.exists() else []
        return ok, out, {(pathlib.Path(f).resolve(), (int(line), int(col))) for f, line, col in places}


def by_cost(sites, code):
    """The sites, first those whose weakest order saves the most barriers. The search is greedy."""
    barriers = lambda orders: sum(bool(BARRIER.match(l)) for l in code(orders))
    base = barriers({})
    gain = {s: base - barriers({s: s.weaker()[0]}) if s.weaker() else 0 for s in sites}
    return sorted(sites, key=lambda s: -gain[s])


def search(sites, passes, report):
    """Weakens one site at a time, to the weakest order that passes with the orders found so far.
    Returns {site: order} for those that changed, and calls report(site, order) for each site."""
    orders = {}
    for s in sites:
        found = next((o for o in s.weaker() if passes({**orders, s: o})), None)
        if found: orders[s] = found
        report(s, found or s.order)
    return orders


def code_change(a, b):
    """How the instructions of b differ from those of a; "" if the code is the same."""
    if a == b: return ""
    count = lambda code: collections.Counter(w[0] for l in code if l[:1] == "\t" and (w := l.split()) and w[0][0] not in ".#/@")
    x, y = count(a), count(b)
    parts = [f"{n:+} {op}" for op in sorted(x | y) if (n := y[op] - x[op])]
    return ", ".join(parts[:6]) + (", ..." if len(parts) > 6 else "") if parts else "same instructions in another order"


def drop_useless(orders, code, report):
    """The orders without those that change nothing in the code on this machine.
    Calls report(site, order, change) for each; the change is "" for a dropped one."""
    kept, now = dict(orders), code(orders)
    for s in sorted(orders, key=lambda s: (str(s.file), s.offset)):
        without = {k: v for k, v in kept.items() if k != s}
        diff = code_change(code(without), now)
        if not diff: kept = without
        report(s, orders[s], diff)
    return kept


def weaken(args):
    build_tool()
    with tempfile.TemporaryDirectory(prefix="adbg-weaken-") as work:
        return weaken_in(pathlib.Path(work), args)


def weaken_in(work, args):
    files = [pathlib.Path(f).resolve() for f in args.files]
    targets = [pathlib.Path(f).resolve() for f in args.target or files if args.target or is_source(f)]
    for t in targets:
        if not t.is_file(): usage(f"{t}: no such file")
    compiler = Compiler.of(args)
    all_sites = find_sites(files, targets, compiler)
    sites = [s for s in all_sites if s.editable]
    listing(all_sites, lambda s: s.implicit, "use the implicit seq_cst default; pass an explicit order to weaken them")
    listing(all_sites, lambda s: not s.implicit and not s.editable, "take their order from a macro, constant or parameter; these stay as they are")
    if not sites:
        print("no explicit memory_order arguments found")
        return 0
    sources = Sources(files, targets, compiler, work)
    tests = Tests(sources, args)
    ok, out, covered = tests.run_original()
    if not ok:
        print("tests fail with the original memory orders, or their search did not finish "
              "(raise --max-execs/--max-steps); fix that first:\n" + out)
        return 1
    print(f"{len(sites)} memory_order arguments; tests pass with the original orders\n")

    row = lambda s, mark, order, note: print(f"  {s.place:<22} {s.kind:<6} {s.order:<8} {mark:<2} {order:<8}  {note}")
    ran = [s for s in sites if (s.file, s.call) in covered]
    for s in sites:
        if s not in ran: row(s, "", "", "not executed by the tests")
    orders = search(by_cost(ran, sources.machine_code), tests.passes,
                    lambda s, order: row(s, "->" if order != s.order else "", order, s.text[:60]))
    print(f"\n{len(orders)} of {len(ran)} executed orders can be weakened under --model {args.model}"
          + (". The tests still pass within these limits: " + "; ".join(tests.limits.values()) if tests.limits else "") + ".")
    if orders:
        if sources.edited(): return 1  # the compiler would see the new text
        here = platform.machine()
        print(f"\nCompiled code on this machine ({here}, clang -O2):")

        def report(s, order, diff):
            if diff: print(f"  {s.place:<22} {s.order} -> {order}"
                           f"{' (does nothing: the fence can go)' if (s.kind, order) == ('fence', 'relaxed') else ''}: {diff}")
            else: print(f"  {s.place:<22} {s.order} could be {order}, but on {here} it makes no difference; left as it is")
        kept = drop_useless(orders, sources.machine_code, report)
        if kept != orders and not tests.passes(kept):
            print("the tests do not pass with the stricter orders left in place; nothing is written")
            return 1
        orders = kept

    if orders:
        print("\nNote: only behaviour exercised by the tests is checked. Re-run with a larger --bound to gain confidence.\n"
              "The search changes one order at a time, so other combinations may be cheaper.")
        return write(sources, orders, targets, args.write)
    return 0


def listing(sites, wanted, what):
    found = sorted((s for s in sites if wanted(s)), key=lambda s: (str(s.file), s.line))
    if found: print(f"{len(found)} operations {what}:")
    for s in found: print(f"  {s.place}  {s.text[:70]}")
    if found: print()


def write(sources, orders, targets, in_place):
    """Writes the changed targets, to the sources or to a new directory with the same layout. Returns the exit status."""
    changed = {s.file for s in orders}
    if sources.edited(): return 1
    root = os.path.commonpath([t.parent for t in targets])
    out = pathlib.Path(root if in_place else tempfile.mkdtemp(prefix="adbg-weakened-"))
    for t in changed:
        to = out / t.relative_to(root)
        to.parent.mkdir(parents=True, exist_ok=True)
        new = to.with_name(to.name + ".adbg-new")  # a full disk leaves the source as it is
        new.write_bytes(sources.text(t, orders))
        shutil.copymode(t, new)
        new.replace(to)
    print("sources updated in place" if in_place else f"weakened sources: {out}")
    return 0
