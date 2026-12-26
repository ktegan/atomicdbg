"""adbg strengthen: finds stronger orders and fences with which the tests pass, first those that are free on x86."""
import contextlib, dataclasses, io, pathlib, platform, re, tempfile

from driver import binary
from driver.toolchain import Compiler, build_tool, is_c, usage
from driver.variants import STRENGTH, Site, Sources, Tests, code_change, find_sites, listing, test_files, write

# The orders that need no other instruction on x86 than relaxed does, weakest first.
FREE = {"load": ["acquire", "seq_cst"], "store": ["release"], "rmw": ["acq_rel", "seq_cst"], "fence": ["acq_rel"]}

# The fences to try around an operation.
PLACES = {"load": [("acquire", "before")], "store": [("release", "after")], "fence": [],
          "rmw": [("acquire", "before"), ("release", "after")]}

# The same for the changes that cost a barrier on x86: a seq_cst store or fence.
COSTLY = {"store": ["seq_cst"], "fence": ["seq_cst"]}
COSTLY_PLACES = {"load": [("seq_cst", "before")], "store": [("seq_cst", "after")]}


@dataclasses.dataclass(frozen=True)
class Fence:
    """A new fence before or after an operation."""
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


def raises(sites, orders):
    """The stronger orders to try, as (Site, order)."""
    return [(s, o) for s in sites if s.editable for o in orders.get(s.kind, ()) if STRENGTH[o] > STRENGTH[s.order]]


def fences(sites, sources, places):
    """The new fences to try, as (Fence, order)."""
    found = {}
    for s in sites:
        around = places.get(s.kind, [])
        # What a stronger order of the operation cannot do, and also what it can if its order cannot be changed.
        if not s.editable and not s.implicit: around = around + [(order, "before" if at == "after" else "after") for order, at in around]
        for order, place in around:
            if f := fence(s, order, place, sources.texts[s.file]): found.setdefault((f.file, f.changes), (f, order))
    return list(found.values())


def free_changes(sites, sources):
    """The changes that are free on x86: first those to avoid."""
    stronger = raises(sites, FREE)
    return [r for r in stronger if r[1] == "seq_cst"] + fences(sites, sources, PLACES) + [r for r in stronger if r[1] != "seq_cst"]


def costly_changes(sites, sources):
    """The changes that cost a barrier on x86: first those to avoid."""
    return fences(sites, sources, COSTLY_PLACES) + raises(sites, COSTLY)


def combined(changes):
    """{Site or Fence: its strongest order}"""
    return {what: order for what, order in sorted(changes, key=lambda c: STRENGTH[c[1]])}


def needed(changes, others, passes):
    """The changes that must stay for the tests to pass, given that all of them together with `others` pass.
    This is delta debugging. It drops early changes first, so `changes` begins with those to avoid. The tests fail without any one
    of the result, but there may be a smaller set."""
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


def check_compiled(sources, compiler, args, target=None):
    """Checks the compiled tests with adbg binary, for x86 or another processor.
    Returns ("pass", "fail" or why they are not checked, the output)."""
    if why := binary.unavailable(): return why, ""
    with tempfile.TemporaryDirectory(dir=sources.work) as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
        try:
            results = binary.run_tests(binary.build(sources.files, compiler, "-O2", tmp, target), args.test, 60)
        except binary.CannotCheck as e:
            return str(e), ""
    if any(r["result"] == "fail" for r in results): return "fail", out.getvalue()
    missing = [f"{r['test']}: {r['message'] or 'not exhaustive'}" for r in results if not r["complete"]]
    return "; ".join(missing) or "pass", out.getvalue()


def cost(sources, changes, target):
    """How the changes alter the code for a processor, or None if it cannot be compiled for that one here."""
    try:
        flags = binary.cross(target)[0]
        with contextlib.redirect_stderr(io.StringIO()): before, after = (sources.machine_code(c, *flags) for c in ({}, changes))
    except (SystemExit, binary.CannotCheck):
        return None
    return code_change(before, after) or "no change"


def strengthen(args):
    """Runs adbg strengthen. Checks that the tests fail and that memory orders can fix them, looks for changes, and reports them."""
    if platform.machine() != "x86_64": usage("adbg strengthen needs x86-64")
    build_tool()
    with tempfile.TemporaryDirectory(prefix="adbg-strengthen-") as work:
        files, targets = test_files(args)
        compiler = Compiler.of(args)
        sites = find_sites(files, targets, compiler)
        listing(sites, lambda s: not s.implicit and not s.editable, "take their order from a macro, constant or parameter; these orders stay as they are")
        sources = Sources(files, targets, compiler, pathlib.Path(work))
        tests = Tests(sources, args)
        if (status := nothing_to_fix(sources, tests, args)) is not None: return status
        costly = costly_changes(sites, sources)
        changes = find_changes(free_changes(sites, sources), costly, targets, tests)
        if not changes: return 1
        report(changes, costly, tests.limits)
        if not check_result(sources, changes, args): return 1
        print("\nNote: only behaviour exercised by the tests is checked. Other sets of changes may work too.")
        return write(sources, changes, targets, args.write, "strengthened")


def nothing_to_fix(sources, tests, args):
    """Runs the unchanged tests. Returns the exit status if they pass or no memory order can fix them, or None. Prints why."""
    x86, x86_out = check_compiled(sources, sources.compiler, args)
    print("x86: " + {"pass": "the compiled tests pass, over every execution", "fail": "the compiled tests fail"}.get(x86, f"not checked ({x86})"))
    ok, out = tests.run({})
    if ok:
        print(f"--model {args.model}: the tests pass already" + (f". Only the compiled tests fail:\n{x86_out}" if x86 == "fail" else ""))
        return int(x86 == "fail")
    if not re.search(r"^FAIL", out, re.M):
        print(f"--model {args.model}: the tests do not fail, but the search did not finish:\n" + out)
        return 1
    print(f"--model {args.model}: the tests fail")
    ok, out = tests.run({}, "--all-seq-cst")
    if not ok and re.search(r"^FAIL", out, re.M):
        print("They also fail when every atomic operation is seq_cst. So no memory order can fix this:\n" + out)
        return 1
    return None


def find_changes(free, costly, targets, tests):
    """The changes with which the tests pass, as {Site or Fence: order}, or None. Tries those that are free on x86 first.
    Prints how many there are, or why there are none."""
    if not free + costly:
        print("There is nothing to change in " + ", ".join(t.name for t in targets) + ". --target FILE names the file with the algorithm.")
        return None
    runs = 0

    def passes(changes):
        nonlocal runs
        runs += 1
        return tests.passes(combined(changes))
    tests.allowed = None
    all_changes = free
    if not passes(free):
        print("The changes that are free on x86 are not enough")
        all_changes = costly + free
        ok, out = tests.run(combined(all_changes))
        if not ok:
            print(f"With all {len(all_changes)} stronger orders and fences that are possible here the tests do not pass either:\n{out}\n"
                  "They do not fail when every atomic operation is seq_cst. So stronger orders can help, but in places that this command "
                  "cannot change: another file (--target), a macro, or an order that a constant or parameter chooses. Change those by hand.")
            return None
    chosen = combined(one_sided(needed(all_changes, [], passes), passes))
    tests.limits.clear()
    if not tests.passes(chosen):  # a stronger order made a test fail
        print("no set of changes was found")
        return None
    print(f"\nThe tests pass with {'this change' if len(chosen) == 1 else f'these {len(chosen)} changes'} (found in {runs} runs):")
    return chosen


def report(changes, costly, limits):
    """Prints the changes, and the limits within which the tests pass with them."""
    for what, order in sorted(changes.items(), key=lambda c: (str(c[0].file), position(c[0]))):
        site = what.site if isinstance(what, Fence) else what
        how = (f"new {order} fence {what.place} the {site.kind}" if isinstance(what, Fence)
               else f"{site.kind} {site.order} -> {order}")
        print(f"  {site.place:<22} {how:<38}  {site.text[:60]}" + ("  (costs a barrier on x86)" if (what, order) in costly else ""))
    if limits: print("They pass within these limits: " + "; ".join(limits.values()) + ".")


def check_result(sources, changes, args):
    """Prints what the changes cost on each processor. Checks the compiled tests with them, on x86 and on the processor of --model.
    Returns whether none of these fails."""
    print("\nWhat they change in the compiled code (clang -O2):")
    compiled = {None: "x86", "aarch64": "ARM64", "riscv64": "RISC-V"}
    for target, name in list(compiled.items()):
        if not (change := cost(sources, changes, target)): del compiled[target]
        print(f"  {name:<7} {change or 'not compiled: its C++ library is missing here, or the code is for another processor'}")
    for target, name in compiled.items():
        if target not in (None, binary.PROCESSOR.get(args.model)): continue
        result, out = check_compiled(sources, sources.with_changes(changes), args, target)
        if result == "fail":
            print(f"the changed tests fail on {name}; nothing is written:\n{out}")
            return False
        print(f"{name}: the changed tests " + ("pass, over every execution" if result == "pass" else f"are not checked ({result})"))
    return True


def position(what):
    return what.changes[0][0] if isinstance(what, Fence) else what.offset
