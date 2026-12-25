"""adbg strengthen: finds changes that cost nothing on x86 and make the tests pass on weaker hardware."""
import contextlib, dataclasses, io, pathlib, platform, re, tempfile

from driver import binary
from driver.toolchain import Compiler, build_tool, is_c, is_source, usage
from driver.variants import BARRIER, STRENGTH, Site, Sources, Tests, code_change, find_sites, listing, write

# The orders that need no other instruction on x86 than relaxed does, weakest first.
FREE = {"load": ["acquire", "seq_cst"], "store": ["release"], "rmw": ["acq_rel", "seq_cst"], "fence": ["acq_rel"]}

# The fences to try around an operation.
PLACES = {"load": [("acquire", "before")], "store": [("release", "after")], "fence": [],
          "rmw": [("acquire", "before"), ("release", "after")]}


@dataclasses.dataclass(frozen=True)
class Fence:
    """A new acquire or release fence before or after an operation. x86 needs no instruction for it."""
    site: Site
    order: str
    place: str      # before or after
    changes: tuple  # of the text: ((offset, length, text), ...)

    @property
    def file(self): return self.site.file

    def edits(self, _): return self.changes


def fence(site, order, place, text):
    """A Fence, or None if there is no place for it. text: that of the file."""
    if site.begin < 0: return None
    if site.text.startswith("__atomic_"): call = f"__atomic_thread_fence(__ATOMIC_{order.upper()})"
    elif is_c(site.file): call = f"atomic_thread_fence(memory_order_{order})"
    else: call = f"std::atomic_thread_fence(std::memory_order_{order})"
    first = place == "before"
    at = site.before if first else site.after
    if at < 0:  # not in a statement of its own, such as the condition of a loop
        if first: around = f"({call}, ", ")"
        elif site.has_value: return None
        else: around = "(", f", {call})"
        return Fence(site, order, place, ((site.begin, 0, around[0]), (site.end, 0, around[1])))
    line = text.rfind(b"\n", 0, at) + 1
    end = text.find(b"\n", at)
    indent = re.match(rb"\s*", text[line:at])[0].decode()
    if first: new = f"{call};\n{indent}" if not text[line:at].strip() else f"{call}; "
    elif re.fullmatch(rb"\s*(//.*)?", text[at:end]): at, new = end, f"\n{indent}{call};"
    else: new = f" {call};"
    return Fence(site, order, place, ((at, 0, new),))


def candidates(sites, sources):
    """The changes to try, as (Site or Fence, order): first those to avoid."""
    raises = [(s, o) for s in sites if s.editable for o in FREE[s.kind] if STRENGTH[o] > STRENGTH[s.order]]
    fences = {}
    for s in sites:
        # What a stronger order of the operation cannot do, and also what it can if its order cannot be changed.
        places = PLACES[s.kind]
        if not s.editable and not s.implicit: places = places + [(order, "before" if at == "after" else "after") for order, at in places]
        for order, place in places:
            if f := fence(s, order, place, sources.texts[s.file]): fences.setdefault((f.file, f.changes), (f, order))
    return [r for r in raises if r[1] == "seq_cst"] + list(fences.values()) + [r for r in raises if r[1] != "seq_cst"]


def combined(changes):
    """{Site or Fence: its strongest order}"""
    return {what: order for what, order in sorted(changes, key=lambda c: STRENGTH[c[1]])}


def needed(changes, others, passes):
    """The changes that must stay for the tests to pass, given that all of them together with `others` pass."""
    if not changes or passes(others): return []
    if len(changes) == 1: return changes
    first, second = changes[:len(changes) // 2], changes[len(changes) // 2:]
    first = needed(first, others + second, passes)
    return first + needed(second, others + first, passes)


def one_sided(changes, passes):
    """Lowers the orders acq_rel to acquire or release where that is enough."""
    for i, (what, order) in enumerate(changes):
        for lower in ("acquire", "release") if order == "acq_rel" and what.order == "relaxed" else ():
            tried = changes[:i] + [(what, lower)] + changes[i + 1:]
            if passes(tried):
                changes = tried
                break
    return changes


def on_x86(sources, compiler, args):
    """Checks the compiled tests with adbg binary. Returns ("pass", "fail" or why they are not checked, the output)."""
    if why := binary.unavailable(): return why, ""
    with tempfile.TemporaryDirectory(dir=sources.work) as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
        try:
            program = binary.build(sources.files, compiler, "-O2", tmp)
        except SystemExit:
            return "it does not build without atomicdbg; see the messages above", ""
        results = binary.run_tests(program, args.test, 60)
    if any(r["result"] == "fail" for r in results): return "fail", out.getvalue()
    missing = [f"{r['test']}: {r['message'] or 'not exhaustive'}" for r in results if not r["complete"]]
    return "; ".join(missing) or "pass", out.getvalue()


def strengthen(args):
    if platform.machine() != "x86_64": usage("adbg strengthen needs x86-64")
    build_tool()
    with tempfile.TemporaryDirectory(prefix="adbg-strengthen-") as work:
        return strengthen_in(pathlib.Path(work), args)


def strengthen_in(work, args):
    files = [pathlib.Path(f).resolve() for f in args.files]
    targets = [pathlib.Path(f).resolve() for f in args.target or files if args.target or is_source(f)]
    for t in targets:
        if not t.is_file(): usage(f"{t}: no such file")
    compiler = Compiler.of(args)
    sites = find_sites(files, targets, compiler)
    listing(sites, lambda s: not s.implicit and not s.editable, "take their order from a macro, constant or parameter; these orders stay as they are")
    sources = Sources(files, targets, compiler, work)
    tests = Tests(sources, args)
    x86, out = on_x86(sources, compiler, args)
    if x86 == "fail":
        print("the compiled tests fail on x86; fix that first:\n" + out)
        return 1
    print("x86: " + ("the compiled tests pass, over every execution" if x86 == "pass" else f"not checked ({x86})"))
    ok, out = tests.run({})
    if ok:
        print(f"--model {args.model}: the tests pass already")
        return 0
    if not re.search(r"^FAIL", out, re.M):
        print(f"--model {args.model}: the tests do not fail, but the search did not finish:\n" + out)
        return 1
    print(f"--model {args.model}: the tests fail")

    all_changes = candidates(sites, sources)
    if not all_changes:
        print("There is nothing to change in " + ", ".join(t.name for t in targets) + ". --target FILE names the file with the algorithm.")
        return 1
    runs = 0

    def passes(changes):
        nonlocal runs
        runs += 1
        return tests.passes(combined(changes))
    tests.allowed = None
    ok, out = tests.run(combined(all_changes))
    if not ok:
        print(f"With all {len(all_changes)} changes that are free on x86 they do not pass either:\n{out}\n"
              "So the algorithm needs a seq_cst store or fence, a change in another file, or a stronger order in one of the operations "
              "listed above, or it is wrong.")
        return 1
    changes = one_sided(needed(all_changes, [], passes), passes)
    chosen = combined(changes)
    if not tests.passes(chosen):  # a stronger order made a test fail
        print("no set of changes was found")
        return 1

    print(f"\nThe tests pass with {'this change' if len(chosen) == 1 else f'these {len(chosen)} changes'} (found in {runs + 2} runs):")
    for what, order in sorted(chosen.items(), key=lambda c: (str(c[0].file), position(c[0]))):
        site = what.site if isinstance(what, Fence) else what
        how = (f"new {order} fence {what.place} the {site.kind}" if isinstance(what, Fence)
               else f"{site.kind} {site.order} -> {order}")
        print(f"  {site.place:<22} {how:<38}  {site.text[:60]}")
    if tests.limits: print("They pass within these limits: " + "; ".join(tests.limits.values()) + ".")

    before, after = sources.machine_code({}), sources.machine_code(chosen)
    cost = sum(bool(BARRIER.match(l)) for l in after) - sum(bool(BARRIER.match(l)) for l in before)
    print(f"\nCompiled code on this machine (x86_64, clang -O2): {code_change(before, after) or 'no change'}"
          + (f"; {cost} more instructions that order memory" if cost > 0 else ""))
    x86, out = on_x86(sources, sources.with_changes(chosen), args)
    if x86 == "fail":
        print("the changed tests fail on x86; nothing is written:\n" + out)
        return 1
    print("x86: " + ("the changed tests pass, over every execution" if x86 == "pass" else f"the changed tests are not checked ({x86})"))
    print("\nNote: only behaviour exercised by the tests is checked. Other sets of changes may work too.")
    return write(sources, chosen, targets, args.write, "strengthened")


def position(what):
    return what.changes[0][0] if isinstance(what, Fence) else what.offset
