"""Finds the memory orders in the user's sources, and runs the tests with changes to them."""
import collections, dataclasses, json, os, pathlib, re, shutil, subprocess, tempfile

from driver import runner
from driver.toolchain import Compiler, Overlay, compile_test, dependencies, is_c, is_source, parallel, reorder_command, run, usage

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
    begin: int      # the operation, or -1
    end: int
    before: int     # where a statement can go that runs right before or after the operation's statement, or -1
    after: int
    has_value: bool # the operation is no void expression

    @property
    def place(self): return f"{self.file.name}:{self.line}"

    def edits(self, order):
        """The changes of the file that give it another order: [(offset, length, text)]."""
        return [(self.offset, self.length, self.prefix + order)]


def test_files(args):
    """The test files and the --target files: those whose orders may change, by default the test files."""
    files = [pathlib.Path(f).resolve() for f in args.files]
    targets = [pathlib.Path(f).resolve() for f in args.target] if args.target else list(filter(is_source, files))
    for t in targets:
        if not t.is_file(): usage(f"{t}: no such file")
    return files, targets


def find_sites(files, targets, compiler):
    """The sites in `targets`. Parses the test files: templates in the targets are only instantiated there."""
    sites = {}
    for out in parallel(lambda f: run(reorder_command(f, compiler, "--sites")), [f for f in files if is_source(f)]):
        for s in json.loads(out)["sites"]:
            file = pathlib.Path(s["file"]).resolve()
            site = Site(file, s["line"], s["kind"], s["order"], s["text"].strip(), (s["call_line"], s["call_col"]),
                        s["implicit"], s["editable"], s["offset"], s["length"], s["prefix"],
                        s["begin"], s["end"], s["before"], s["after"], s["has_value"])
            if file in targets: sites.setdefault((file, site.offset, *site.call) if site.editable else site, site)
    return list(sites.values())


class Sources:
    """The target files with changes. Changes are a dict {what: how}: `what` has a `file`, and `what.edits(how)` are the
    changes of its text. A Site is one, with its new order."""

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

    def text(self, target, changes):
        """A target's text with the changes."""
        data = self.texts[target]
        edits = [e for what, how in changes.items() if what.file == target for e in what.edits(how)]
        for offset, length, text in sorted(edits, key=lambda e: -e[0]):  # byte offsets
            data = data[:offset] + text.encode() + data[offset + length:]
        return data

    def with_changes(self, changes):
        """A compiler that sees the targets with the changes."""
        changed = {what.file for what in changes}
        contents = {name: self.text(t, changes) for name, t in self.names.items() if t in changed}
        if not contents: return self.compiler
        self.written += 1
        return dataclasses.replace(self.compiler, overlay=Overlay(contents, self.work / f"overlay{self.written}"))

    def machine_code(self, changes, *flags):
        """The assembly lines for the test sources at -O2, on this machine unless the flags name another."""
        compiler = self.with_changes(changes)
        def compile(f):
            # Marks for the checker: here they do nothing.
            marks = ["racy(int)", "pool_free(const void *, unsigned long, const char *)", "pool_alloc(const void *, unsigned long, const char *)"]
            unit = self.work / f"cost{self.files.index(f)}{f.suffix}"
            unit.write_text(f'#include "{f}"\n' + "".join(("" if is_c(f) else 'extern "C" ') + f"void __adbg_{m} {{}}\n" for m in marks))
            run([*compiler.command(unit, "-DATOMICDBG", *flags), "-w", "-O2", "-S", "-o", f"{unit}.s"])
            return [l for l in pathlib.Path(f"{unit}.s").read_text().splitlines() if not l.startswith(("\t#", "\t//"))]
        return sum(parallel(compile, [f for f in self.files if is_source(f)]), [])


class Tests:
    """Runs the tests with changes to the sources.

    A change counts as good only if the tests pass and their search is as complete as that of the original. Otherwise a change
    that makes the search hit a new limit, and so miss the failure, would look good."""

    def __init__(self, sources, args):
        self.sources, self.args = sources, args
        self.allowed = None  # the kinds of limits a run may hit; None: any but max-steps
        self.limits = {}  # {kind: text} of the limits that passing runs hit
        self.results = sources.work / "results.jsonl"

    def run(self, changes, *extra):
        """Whether the tests pass and finish their search, and what they print."""
        exe = compile_test(self.sources.files, self.sources.with_changes(changes), self.args.opt, self.sources.work)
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

    def passes(self, changes): return self.run(changes)[0]

    def run_original(self):
        """Runs the unchanged sources. Returns whether they pass, the output and the places of the operations that ran.
        Later runs may hit the limits that this one hits, and those in DEPTH."""
        cov = self.sources.work / "coverage.txt"
        ok, out = self.run({}, "--coverage", str(cov))
        self.allowed = DEPTH | self.limits.keys()
        places = [c.rsplit(":", 2) for c in cov.read_text().splitlines()] if cov.exists() else []
        return ok, out, {(pathlib.Path(f).resolve(), (int(line), int(col))) for f, line, col in places}


def code_change(a, b):
    """How the instructions of b differ from those of a; "" if the code is the same."""
    if a == b: return ""

    def name(words):
        """The instruction, with what makes a barrier or a call of an atomic function stronger."""
        return " ".join(words[:3]) if words[0] in ("dmb", "fence") or words[1:] and words[1].startswith("__aarch64_") else words[0]
    count = lambda code: collections.Counter(name(w) for l in code if l[:1] == "\t" and (w := l.split()) and w[0][0] not in ".#/@")
    x, y = count(a), count(b)
    parts = [f"{n:+} {op}" for op in sorted(x | y) if (n := y[op] - x[op])]
    return ", ".join(parts[:6]) + (", ..." if len(parts) > 6 else "") if parts else "same instructions in another order"


def listing(sites, wanted, what):
    found = sorted((s for s in sites if wanted(s)), key=lambda s: (str(s.file), s.line))
    if found: print(f"{len(found)} operations {what}:")
    for s in found: print(f"  {s.place}  {s.text[:70]}")
    if found: print()


def write(sources, changes, targets, in_place, what):
    """Writes the changed targets, to the sources or to a new directory with the same layout. what: "weakened". Returns the exit status."""
    changed = {c.file for c in changes}
    if sources.edited(): return 1
    root = os.path.commonpath([t.parent for t in targets])
    out = pathlib.Path(root if in_place else tempfile.mkdtemp(prefix=f"adbg-{what}-"))
    for t in changed:
        to = out / t.relative_to(root)
        to.parent.mkdir(parents=True, exist_ok=True)
        new = to.with_name(to.name + ".adbg-new")  # a full disk leaves the source as it is
        new.write_bytes(sources.text(t, changes))
        shutil.copymode(t, new)
        new.replace(to)
    print("sources updated in place" if in_place else f"{what} sources: {out}")
    return 0
