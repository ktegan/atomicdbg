#!/usr/bin/env python3
"""Unit tests for axioms.py on hand-built graphs: each axiom accepts a valid
execution and rejects a broken one."""
import sys

import axioms

ADDR = {0: 100, 1: 108, 2: 116}


def graph(threads, rf=None, mo=None):
    """threads: lists of (kind, order, loc, value[, old]). rf: {(t, i): (t, i) or None}
    for reads (None: initial value; an int is stored as it is). mo: {loc: [(t, i), ...]} (default: execution order).
    Events run thread by thread; spawns and joins are added around them."""
    ev, idx = [], {}

    def add(tid, kind, order="relaxed", loc=-1, value=0, old=0, other=-1):
        ev.append(dict(id=len(ev), tid=tid, kind=kind, order=order, loc=loc, addr=ADDR.get(loc, 0), size=4 if loc >= 0 else 0,
                       value=value, old=old, rf=-2, stale=False, racy=False, shared=False, sync=-1, mo_next=-1, other=other, label=kind))
        return len(ev) - 1
    add(0, "start")
    for t in range(1, len(threads) + 1): add(0, "spawn", "release", other=t)
    for t, ops in enumerate(threads, 1):
        add(t, "start")
        for i, op in enumerate(ops): idx[(t, i)] = add(t, *op[:3], *op[3:])
        add(t, "end")
    for t in range(1, len(threads) + 1): add(0, "join", "acquire", other=t)
    for e in ev:
        if e["kind"] in ("load", "rmw", "cas_fail"):
            src = (rf or {}).get(next(k for k, v in idx.items() if v == e["id"]))
            e["rf"] = -1 if src is None else src if isinstance(src, int) else idx[src]
    writes = {}
    for e in ev:
        if e["kind"] in ("store", "rmw"): writes.setdefault(e["loc"], []).append(e["id"])
    for loc, ws in writes.items():
        if mo and loc in mo: ws = [idx[k] for k in mo[loc]]
        for a, b in zip(ws, ws[1:]): ev[a]["mo_next"] = b
    return dict(status="ok", events=ev, locations=[dict(id=l, name="xyz"[l]) for l in ADDR])


def axioms_of(g, model="c++", status="ok"):
    G = axioms.Graph(g)
    first = G.check(model, status)
    assert first == G.check(model, status), "a second check gives another answer"
    return sorted({p["axiom"] for p in first})


def test():
    W = lambda o, l, v: ("store", o, l, v)
    R = lambda o, l, v: ("load", o, l, v)
    cases = []
    # Message passing: acquire reading the release forbids the stale read of x.
    mp = [[W("relaxed", 0, 1), W("release", 1, 1)], [R("acquire", 1, 1), R("relaxed", 0, 0)]]
    cases.append(("MP rel/acq stale", graph(mp, rf={(2, 0): (1, 1), (2, 1): None}), ["coherence"]))
    mp1 = [[W("relaxed", 0, 1), W("release", 1, 1)], [R("acquire", 1, 1), R("relaxed", 0, 1)]]
    cases.append(("MP rel/acq fresh", graph(mp1, rf={(2, 0): (1, 1), (2, 1): (1, 0)}), []))
    mp_rlx = [[W("relaxed", 0, 1), W("relaxed", 1, 1)], [R("acquire", 1, 1), R("relaxed", 0, 0)]]
    cases.append(("MP relaxed stale", graph(mp_rlx, rf={(2, 0): (1, 1), (2, 1): None}), []))
    # Release fence + acquire fence.
    mpf = [[W("relaxed", 0, 1), ("fence", "release", -1, 0), W("relaxed", 1, 1)],
           [R("relaxed", 1, 1), ("fence", "acquire", -1, 0), R("relaxed", 0, 0)]]
    cases.append(("MP fences stale", graph(mpf, rf={(2, 0): (1, 2), (2, 2): None}), ["coherence"]))
    # Store buffering.
    sb = lambda o: [[W(o, 0, 1), R(o, 1, 0)], [W(o, 1, 1), R(o, 0, 0)]]
    cases.append(("SB seq_cst both 0", graph(sb("seq_cst"), rf={(1, 1): None, (2, 1): None}), ["sc"]))
    cases.append(("SB release/acquire both 0", graph([[W("release", 0, 1), R("acquire", 1, 0)], [W("release", 1, 1), R("acquire", 0, 0)]],
                                                     rf={(1, 1): None, (2, 1): None}), []))
    sbf = [[W("relaxed", 0, 1), ("fence", "seq_cst", -1, 0), R("relaxed", 1, 0)],
           [W("relaxed", 1, 1), ("fence", "seq_cst", -1, 0), R("relaxed", 0, 0)]]
    cases.append(("SB sc fences both 0", graph(sbf, rf={(1, 2): None, (2, 2): None}), ["sc"]))
    # Coherence within one thread: read own write, then the initial value.
    cases.append(("CoWR", graph([[W("relaxed", 0, 1), R("relaxed", 0, 0)]], rf={(1, 1): None}), ["coherence"]))
    cases.append(("CoRR", graph([[W("relaxed", 0, 1)], [R("relaxed", 0, 1), R("relaxed", 0, 0)]],
                                rf={(2, 0): (1, 0), (2, 1): None}), ["coherence"]))
    # Atomicity: two increments both read the initial value.
    inc = [[("rmw", "relaxed", 0, 1, 0)], [("rmw", "relaxed", 0, 1, 0)]]
    cases.append(("RMW lost update", graph(inc, rf={(1, 0): None, (2, 0): None}), ["atomicity", "coherence"]))
    inc_ok = [[("rmw", "relaxed", 0, 1, 0)], [("rmw", "relaxed", 0, 2, 1)]]
    cases.append(("RMW chain", graph(inc_ok, rf={(1, 0): None, (2, 0): (1, 0)}), []))
    # Release sequence through an RMW of another thread.
    rs = [[W("relaxed", 0, 1), W("release", 1, 1)], [("rmw", "relaxed", 1, 2, 1)], [R("acquire", 1, 2), R("relaxed", 0, 0)]]
    cases.append(("release sequence via RMW", graph(rs, rf={(2, 0): (1, 1), (3, 0): (2, 0), (3, 1): None}), ["coherence"]))
    # C++20: a later relaxed store by the releasing thread does not continue the release sequence.
    rs2 = [[W("relaxed", 0, 1), W("release", 1, 1), W("relaxed", 1, 2)], [R("acquire", 1, 2), R("relaxed", 0, 0)]]
    cases.append(("no same-thread release sequence", graph(rs2, rf={(2, 0): (1, 2), (2, 1): None}), []))
    # Wrong value.
    cases.append(("value", graph([[W("relaxed", 0, 1)], [R("relaxed", 0, 2)]], rf={(2, 0): (1, 0)}), ["value"]))
    # Data race on a plain location.
    race = [[("write", "relaxed", 2, 1), W("relaxed", 1, 1)], [R("acquire", 1, 1), ("read", "relaxed", 2, 1)]]
    cases.append(("race", graph(race, rf={(2, 0): (1, 1)}), ["race"]))
    norace = [[("write", "relaxed", 2, 1), W("release", 1, 1)], [R("acquire", 1, 1), ("read", "relaxed", 2, 1)]]
    cases.append(("no race", graph(norace, rf={(2, 0): (1, 1)}), []))
    # Load buffering: allowed by C++ and on multi-copy-atomic Arm, not by RC11.
    lb = [[R("relaxed", 0, 1), W("relaxed", 1, 1)], [R("relaxed", 1, 1), W("relaxed", 0, 1)]]
    g = graph(lb, rf={(1, 0): (2, 1), (2, 0): (1, 1)})
    cases.append(("LB c++", g, []))
    cases.append(("LB mca", g, [], "mca"))
    cases.append(("LB rc11", g, ["porf"], "rc11"))
    # IRIW with acquire loads: allowed by C++, forbidden by multi-copy atomicity.
    iriw = [[W("relaxed", 0, 1)], [W("relaxed", 1, 1)], [R("acquire", 0, 1), R("acquire", 1, 0)], [R("acquire", 1, 1), R("acquire", 0, 0)]]
    g = graph(iriw, rf={(3, 0): (1, 0), (3, 1): None, (4, 0): (2, 0), (4, 1): None})
    cases.append(("IRIW acq c++", g, []))
    cases.append(("IRIW acq mca", g, ["mca"], "mca"))
    # IRIW with seq_cst loads and relaxed stores. RC11 allows it: its scb has
    # fr, but not fr;rf. The wording of C++20 forbids it (LWG 3941).
    iriw_sc = [[W("relaxed", 0, 1)], [W("relaxed", 1, 1)], [R("seq_cst", 0, 1), R("seq_cst", 1, 0)], [R("seq_cst", 1, 1), R("seq_cst", 0, 0)]]
    g = graph(iriw_sc, rf={(3, 0): (1, 0), (3, 1): None, (4, 0): (2, 0), (4, 1): None})
    cases.append(("IRIW sc loads, relaxed stores", g, []))
    # A seq_cst load that reads its own thread's relaxed store (LWG 3941).
    own = [[W("seq_cst", 0, 1), W("seq_cst", 1, 1)], [W("relaxed", 1, 2), R("seq_cst", 1, 2), R("seq_cst", 0, 0)]]
    g = graph(own, rf={(2, 1): (2, 0), (2, 2): None})
    cases.append(("a seq_cst load of an own store", g, []))
    cases.append(("a seq_cst load of an own store mca", g, [], "mca"))
    # SB with release/acquire is allowed on multi-copy-atomic hardware (store buffers).
    g = graph([[W("release", 0, 1), R("acquire", 1, 0)], [W("release", 1, 1), R("acquire", 0, 0)]], rf={(1, 1): None, (2, 1): None})
    cases.append(("SB mca", g, [], "mca"))
    # An acq_rel fence does not order a store before a later load; a seq_cst fence does.
    F = lambda o: ("fence", o, -1, 0)
    sbf = lambda o: [[W("relaxed", 0, 1), F(o), R("relaxed", 1, 0)], [W("relaxed", 1, 1), F(o), R("relaxed", 0, 0)]]
    g = graph(sbf("acq_rel"), rf={(1, 2): None, (2, 2): None})
    cases.append(("SB acq_rel fences mca", g, [], "mca"))
    g = graph(sbf("seq_cst"), rf={(1, 2): None, (2, 2): None})
    cases.append(("SB seq_cst fences mca", g, ["mca", "sc"], "mca"))
    # An acq_rel RMW then a store. Another thread reads them in the other order,
    # with an acquire fence between. A single-instruction RMW orders the store
    # after its write. A load/store-exclusive pair does not.
    rs = [[("rmw", "acq_rel", 0, 1, 0), W("relaxed", 1, 1)], [R("relaxed", 1, 1), F("acquire"), R("relaxed", 0, 0)]]
    g = graph(rs, rf={(1, 0): None, (2, 0): (1, 1), (2, 2): None})
    cases.append(("RMW then store mca", g, ["mca"], "mca"))
    g = graph(rs, rf={(1, 0): None, (2, 0): (1, 1), (2, 2): None})
    next(e for e in g["events"] if e["kind"] == "rmw")["pair"] = True
    cases.append(("RMW pair then store mca", g, [], "mca"))
    # Threads 1 and 2 hold a rwlock around a plain read and write; thread 1's section comes first.
    def rwlock(first, shared):
        hold = lambda x: [("lock", "acquire", 1, 0), x, ("unlock", "release", 1, 0)]
        g = graph([hold(first), hold(("write", "relaxed", 0, 1))])
        for e in g["events"]:
            if e["kind"] in ("lock", "unlock"): e["shared"] = e["tid"] in shared
        return g
    read = ("read", "relaxed", 0, 0)
    cases.append(("rwlock: reader then writer", rwlock(read, {1}), []))
    cases.append(("rwlock: two readers do not exclude", rwlock(read, {1, 2}), ["race"]))
    # Reads that take their value from something other than a write to their location.
    cases.append(("reads from another location", graph([[W("relaxed", 0, 1)], [R("relaxed", 1, 1)]], rf={(2, 0): (1, 0)}), ["rf"]))
    cases.append(("reads from a load", graph([[R("relaxed", 0, 0)], [R("relaxed", 0, 0)]], rf={(2, 0): (1, 0)}), ["rf"]))
    cases.append(("promise never kept", graph([[R("relaxed", 0, 0)]], rf={(1, 0): -2}), ["rf"]))
    # An RMW reads a write that comes after its own in modification order.
    late = [[("rmw", "relaxed", 0, 2, 1)], [W("relaxed", 0, 1)]]
    cases.append(("RMW reads a later write", graph(late, rf={(1, 0): (2, 0)}, mo={0: [(1, 0), (2, 0)]}), ["coherence"]))
    # Each thread's release happens before the acquire that precedes the other's.
    lb_ra = [[R("acquire", 0, 1), W("release", 1, 1)], [R("acquire", 1, 1), W("release", 0, 1)]]
    cases.append(("LB release/acquire", graph(lb_ra, rf={(1, 0): (2, 1), (2, 0): (1, 1)}), ["hb"]))
    g = graph([[W("relaxed", 0, 1)], [W("relaxed", 0, 2)]])
    for e in g["events"]: e["mo_next"] = -1
    cases.append(("modification order in two parts", g, ["mo"]))
    missing = set(axioms.CITE) - {a for c in cases for a in c[2]}
    if missing: print(f"no test breaks: {sorted(missing)}")
    bad = len(missing)
    for c in cases:
        name, g, want = c[:3]
        model = c[3] if len(c) > 3 else "c++"
        got = axioms_of(g, model)
        if got != sorted(want):
            bad += 1
            print(f"FAIL {name} ({model}): expected {want}, got {got}")
            for p in axioms.Graph(g).check(model): print("   ", p["message"])
    try:
        axioms.Graph(g).check("x86")
        bad += 1
        print("FAIL a hardware name is not refused: its axioms would be skipped")
    except ValueError:
        pass
    print(f"{len(cases)} axiom tests, {bad} problems")
    return bad == 0


if __name__ == "__main__":
    sys.exit(0 if test() else 1)
