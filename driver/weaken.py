"""adbg weaken: finds the weakest memory orders for which the tests still pass."""
import pathlib, platform, tempfile

from driver.toolchain import Compiler, build_tool
from driver.variants import BARRIER, STRENGTH, Sources, Tests, code_change, find_sites, listing, test_files, write

# Weaker alternatives per operation kind, weakest first.
WEAKER = {
    "load": ["relaxed", "acquire"],
    "store": ["relaxed", "release"],
    "rmw": ["relaxed", "acquire", "release", "acq_rel"],
    "fence": ["relaxed", "acquire", "release", "acq_rel"],  # a relaxed fence is a no-op
}


def weaker(site):
    """The weaker orders to try, weakest first."""
    return [o for o in WEAKER[site.kind] if STRENGTH[o] < STRENGTH[site.order]
            and (o == "relaxed" or site.order not in ("acquire", "release"))]


def by_cost(sites, code):
    """The sites, first those whose weakest order saves the most barriers. The search is greedy."""
    barriers = lambda orders: sum(bool(BARRIER.match(l)) for l in code(orders))
    base = barriers({})
    gain = {s: base - barriers({s: weaker(s)[0]}) if weaker(s) else 0 for s in sites}
    return sorted(sites, key=lambda s: -gain[s])


def search(sites, passes, report):
    """Weakens one site at a time, to the weakest order that passes with the orders found so far.
    Returns {site: order} for those that changed, and calls report(site, order) for each site."""
    orders = {}
    for s in sites:
        found = next((o for o in weaker(s) if passes({**orders, s: o})), None)
        if found: orders[s] = found
        report(s, found or s.order)
    return orders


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
    """Runs adbg weaken. Checks that the tests pass, weakens one order after the other, and keeps the changes that save instructions."""
    build_tool()
    with tempfile.TemporaryDirectory(prefix="adbg-weaken-") as work:
        return weaken_in(pathlib.Path(work), args)


def weaken_in(work, args):
    files, targets = test_files(args)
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
              "The search changes one order at a time, so other combinations may be cheaper."
              + ("\n--model rc11 leaves out load buffering, which C++ allows. For portable code, re-run with --model c++."
                 if args.model == "rc11" else ""))
        return write(sources, orders, targets, args.write, "weakened")
    return 0
