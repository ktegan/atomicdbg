#!/usr/bin/env python3
"""Explains one execution in terms of the C++ memory model:
- which operations synchronize, and why
- which reads see an older value, and why C++ allows it
- which accesses race
The relations come from axioms.py, which shares no code with the runtime.

  validate/explain.py REPORT.json            (adbg check --json)
  validate/explain.py GRAPHS.jsonl --line N  (adbg check --graphs)
"""
import argparse, copy, itertools, json, pathlib, sys

import axioms


def frontier(G, thread, target):
    """Last event of `thread` that happens before (or is) `target`, or None."""
    best = None
    for i, e in enumerate(G.ev):
        if e["tid"] == thread and (i == target or G.hb[i] >> target & 1): best = i
    return best


def why_not_hb(G, a, b):
    """Why event a does not happen before event b."""
    f = frontier(G, G.ev[a]["tid"], b)
    if f is None:
        return f"nothing T{G.ev[a]['tid']} does happens before {G.label(b)}"
    return f"the last operation of T{G.ev[a]['tid']} that happens before #{b} is {G.label(f)}, and #{a} comes after it"


def sync_reason(G, s, d):
    """How s synchronizes with d (both derived in axioms.synchronizes_with)."""
    ev = G.ev
    ks, kd = ev[s]["kind"], ev[d]["kind"]
    if ks == "spawn": return "thread creation ([thread.thread.constr])"
    if kd == "join": return "thread completion and join ([thread.thread.member])"
    if ks in ("unlock",) or kd in ("lock", "wait"): return "library synchronization ([thread.mutex.requirements], [thread.condition])"
    parts = []
    if ks == "fence": parts.append(f"release fence #{s} before the write ([atomics.fences] p2)")
    else: parts.append(f"release write #{s}")
    if kd == "fence": parts.append(f"acquire fence #{d} after the read ([atomics.fences] p4)")
    else: parts.append(f"acquire read #{d}")
    return " and ".join(parts) + ", the read taking its value from the release sequence ([atomics.order] p2, [intro.races] p5)"


def with_fence(g, after, order):
    """g with a fence of `order` inserted right after event `after` in its thread."""
    h = copy.deepcopy(g)
    ev = h["events"]
    k = after + 1
    remap = lambda x: x + 1 if x >= k else x
    for e in ev:
        for f in ("rf", "sync", "mo_next"):
            if e[f] >= 0: e[f] = remap(e[f])
    fence = dict(ev[after], kind="fence", order=order, loc=-1, addr=0, size=0, value=0, old=0, rf=-2, stale=False,
                 racy=False, sync=-1, mo_next=-1, other=-1, label=f"fence {order}")
    ev.insert(k, fence)
    for i, e in enumerate(ev): e["id"] = i
    return h


def strengthenings(g, limit=6):
    """Changes that rule out the failing execution g, or that remove its data
    race: one memory order made stronger or one fence added, or else two such
    changes in different threads."""
    model, racy = g["base_model"], g["status"] == "data_race"
    up = {"load": ["acquire", "seq_cst"], "store": ["release", "seq_cst"], "rmw": ["acq_rel", "seq_cst"],
          "fence": ["acq_rel", "seq_cst"]}
    rank = {"relaxed": 0, "consume": 1, "acquire": 1, "release": 1, "acq_rel": 2, "seq_cst": 3}
    ev = g["events"]
    mem = [i for i, e in enumerate(ev) if e["kind"] in ("load", "store", "rmw")]
    opts = [("order", i, o) for i, e in enumerate(ev) for o in up.get(e["kind"], []) if rank[o] > rank[e["order"]]]
    opts += [("fence", i, o) for i in mem for o in ("release", "acquire")]
    opts.sort(key=lambda x: (rank[x[2]], x[0] == "fence"))

    def apply(changes):
        h = g
        for kind, i, o in sorted(changes, key=lambda c: -c[1]):  # fences from the end keep indexes valid
            if kind == "order":
                h = copy.deepcopy(h)
                h["events"][i]["order"] = o
        for kind, i, o in sorted(changes, key=lambda c: -c[1]):
            if kind == "fence": h = with_fence(h, i, o)
        return h

    def breaks(changes):
        G = axioms.Graph(apply(changes))
        problems = [p for p in G.check(model) if p["axiom"] != "race"]
        if problems: return problems[0]["message"]
        return "the conflicting accesses are ordered by happens-before" if racy and not G.races() else None

    def name(c):
        kind, i, o = c
        what = ev[i]["label"].split("  (")[0].strip()
        return f"#{i} {what} as {o}" if kind == "order" else f"{'an' if o[0] in 'aeiou' else 'a'} {o} fence after #{i} {what}"
    out, used = [], set()
    for c in opts:
        if c[1] in used: continue
        if (m := breaks([c])):
            out.append(f"{name(c)}\n      then {m}")
            used.add(c[1])
    if out: return out[:limit]
    for a, b in itertools.combinations(opts, 2):
        if ev[a[1]]["tid"] == ev[b[1]]["tid"] or frozenset((a[1], b[1])) in used: continue
        if (m := breaks([a, b])):
            out.append(f"{name(a)}, and {name(b)}\n      then {m}")
            used.add(frozenset((a[1], b[1])))
            if len(out) >= limit: break
    return out


MODEL_TEXT = {
    "rc11": "the C++20 memory model without load buffering (RC11: no cycle of program order and reads-from)",
    "c++": "the C++20 memory model, including load buffering",
    "mca": "C++20 as compiled for multi-copy-atomic hardware (x86, AArch64, RISC-V): only reorderings the "
           "memory orders allow the compiler, and each write reaches all other threads at once",
}


def claim(g, out=print):
    """What a passing run establishes, and what it does not cover."""
    model = g["base_model"]
    out(f"{g.get('test', '')}: PASS, {g.get('executions', '?')} executions")
    if not g.get("complete"):
        out("  Not exhaustive: the search was stopped, so this shows only that the executions explored pass.")
    else:
        lim = g["limits"]
        out(f"  Claim: in every execution allowed by {MODEL_TEXT.get(model, model)}"
            + (", within these limits: " + "; ".join(lim) if lim else "") + ",")
        out("  no assertion fails, no data race on non-atomic data occurs, no freed memory is used, no thread deadlocks or livelocks.")
    out("  Not covered:")
    if model == "rc11": out("    load buffering (a read seeing a later write of a thread it depends on): --model c++")
    if model == "mca": out("    Power and Armv7, which are not multi-copy atomic: --model c++")
    for ig in g.get("ignored", []): out(f"    executions matching --ignore {ig['spec']} ({ig['executions']} skipped)")
    out("    code outside the instrumented sources (libraries linked as they are)")
    out("    inputs and thread counts other than those the test uses")
    if g["outcomes"]:
        out(f"  {len(g['outcomes'])} outcome(s){'' if g['outcomes_complete'] else ' (table full)'}:")
        for o in g["outcomes"]: out("    " + (" ".join(f"{k}={v};" for k, v in o.items()) or "(nothing observed)"))


def explain(g, out=print):
    """What happened in execution g, of a report or a --graphs file."""
    G = axioms.Graph(g)
    ev = G.ev
    out(f"Execution: {g.get('test', '')} ({g.get('status', '?')}, model {g.get('model', '?')})")
    for t, evs in sorted(G.threads.items()):
        out(f"  T{t}:")
        for i in evs:
            if ev[i]["kind"] not in ("start", "end"): out(f"    {G.label(i)}")
    syncs = [(s, d) for s in range(len(ev)) for d in axioms.members(G.sw[s])
             if ev[s]["tid"] != ev[d]["tid"] and d < len(ev)]
    if syncs:
        out("\nSynchronization (each makes everything before the first happen before everything after the second):")
        for s, d in syncs:
            out(f"  {G.label(s)}  ->  {G.label(d)}\n      {sync_reason(G, s, d)}")
    stale = []
    for r, w in G.rf.items():  # newer writes of other threads that had already run
        later = [x for x in axioms.members(G.mo[w]) if x != r and x < r and ev[x]["tid"] != ev[r]["tid"]]
        if later: stale.append((r, w, later))
    if stale:
        out("\nReads that see an older value although a newer one was already written. Coherence"
            "\n([intro.races] p13-16) forbids this only if the newer write happens before the read:")
        for r, w, later in stale:
            src = "the initial value" if w >= len(ev) else f"#{w}"
            out(f"  {G.label(r)}\n    reads {src}; newer: " + ", ".join(f"#{x}" for x in later))
            out(f"    {why_not_hb(G, later[-1], r)}")
    races = G.races()
    if races:
        out("\nData races ([intro.races] p21: undefined behaviour):")
        for a, b in races[:10]:
            out(f"  {G.label(a)}  and  {G.label(b)}\n      neither happens before the other: {why_not_hb(G, a, b)}")
    if g.get("status") != "ok":
        fixes = strengthenings(g)
        if fixes:
            out("\nChanges that " + ("remove the data race or " if races else "") + "make this execution impossible, each on its own"
                "\n(event numbers after 'then' count an added fence):")
            for f in fixes: out(f"  {f}")
    probs = G.check(g["base_model"], g["status"])
    if probs:
        out("\nThis execution breaks the model (a bug in atomicdbg):")
        for p in probs: out(f"  {p['axiom']}: {p['message']}\n      {p['cite']}")


def explain_report(g):
    """Explains a report of `adbg check --json`. Exits if there is nothing to explain."""
    if g.get("kind") != "check": sys.exit("this is not a report of adbg check --json")
    if g["tests"] > 1 and g["result"] != "fail": sys.exit(f"explain needs one test: choose one of the {g['tests']} with --test")
    if g["result"] == "incomplete": sys.exit(f"nothing to explain: every execution was cut off ({g['message']})")
    if g["result"] == "pass": claim(g)
    else: explain(g)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--line", type=int, default=1, help="execution in a --graphs file (1-based)")
    a = ap.parse_args()
    text = pathlib.Path(a.file).read_text()
    if a.file.endswith(".jsonl"): explain(json.loads(text.splitlines()[a.line - 1]))
    else: explain_report(json.loads(text))


if __name__ == "__main__":
    main()
