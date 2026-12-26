"""Checks an atomicdbg execution graph against the C++20 memory model,
independently of the runtime. It derives happens-before, release sequences and
synchronizes-with itself, from the events, reads-from and modification order.

The axioms start from RC11 (Lahav et al., "Repairing Sequential Consistency in
C/C++11", PLDI 2017). C++20 based its seq_cst rules on RC11 (P0668). The
release sequence is the C++20 one (P0982). --model rc11 adds RC11's ban on po|rf
cycles. --model mca adds the single global order of multi-copy-atomic hardware
described in docs/how-it-works.md.

Synchronization of condition variables and futex waits comes from the trace's
`sync` field. That of locks, semaphores, spawn and join is derived. Futex wait
and wake count as seq_cst fences, as in the runtime.
"""

READS = {"load", "rmw", "cas_fail"}
WRITES = {"store", "rmw"}
PLAIN = {"read", "write"}
FUTEX = {"wait", "notify"}
ACQ = {"acquire", "consume", "acq_rel", "seq_cst"}
REL = {"release", "acq_rel", "seq_cst"}

CITE = {
    "rf": "a read takes the value of one write to its location, or the location's initial value",
    "hb": "[intro.races]: happens-before is a strict order (irreflexive and transitive)",
    "coherence": "[intro.races] coherence (write-write, read-read, read-write, write-read): "
                 "hb must not contradict modification order and reads-from",
    "atomicity": "[atomics.order]: a read-modify-write reads the last value before its write in modification order",
    "sc": "[atomics.order]: a single total order S of seq_cst operations consistent with "
          "strongly-happens-before and coherence-ordered-before (as RC11 has it: LWG 3941)",
    "porf": "RC11 (atomicdbg --model rc11): no cycle of program order and reads-from",
    "race": "[intro.races]: a data race between non-atomic accesses not ordered by happens-before is undefined behaviour",
    "value": "a read returns the value of the write it reads from",
    "mca": "--model mca: one order of all operations fits program order as memory orders constrain it, "
           "reads-from between threads, modification order and from-reads",
    "mo": "modification order is a total order of the writes to each location",
}


def renumber_freed(ev):
    """Events with locations renumbered, so that storage reused after a free is
    a new location. A deallocation happens before the next allocation of the
    same storage ([new.delete.dataraces]). So accesses before the free never
    race with accesses after it. Events are in execution order."""
    frees = [(e["id"], e["addr"], e["addr"] + e["size"]) for e in ev if e["kind"] == "free"]
    ids, out = {}, []
    for e in ev:
        gen = sum(1 for i, a, b in frees if i < e["id"] and a < e["addr"] + max(e["size"], 1) and e["addr"] < b)
        if e["loc"] >= 0 and e["kind"] != "free":
            e = dict(e, loc=ids.setdefault((e["loc"], gen), len(ids)))
        out.append(dict(e, gen=gen))
    return out


def bits(it):
    r = 0
    for i in it: r |= 1 << i
    return r


def members(b):
    while b:
        low = b & -b
        yield low.bit_length() - 1
        b ^= low


def closure(succ):
    """Transitive closure of rows of bitsets; None if cyclic."""
    n = len(succ)
    indeg = [0] * n
    for i in range(n):
        for j in members(succ[i]): indeg[j] += 1
    order, stack = [], [i for i in range(n) if not indeg[i]]
    while stack:
        i = stack.pop()
        order.append(i)
        for j in members(succ[i]):
            indeg[j] -= 1
            if not indeg[j]: stack.append(j)
    if len(order) < n: return None
    reach = list(succ)
    for i in reversed(order):
        r = succ[i]
        for j in members(succ[i]): r |= reach[j]
        reach[i] = r
    return reach


def find_cycle(succ, nodes=None):
    """A cycle as a list of nodes, or None."""
    n = len(succ)
    color = [0] * n
    nodes = range(n) if nodes is None else nodes
    for s in nodes:
        if color[s]: continue
        stack, path = [(s, members(succ[s]))], [s]
        color[s] = 1
        while stack:
            v, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                color[v] = 2
                stack.pop()
                path.pop()
            elif color[nxt] == 1:
                return path[path.index(nxt):]
            elif not color[nxt]:
                color[nxt] = 1
                stack.append((nxt, members(succ[nxt])))
                path.append(nxt)
    return None


MODELS = ("rc11", "c++", "mca")


class Graph:
    """One execution: a line of a --graphs file or a --json report.

    Events keep their index. The initial write of each location comes after
    them. A relation is a list of bitsets: bit j of row i means i -> j.
      po, po_imm  program order; between neighbours only
      rf          {read: the write it reads from}; rfr has it as a relation
      mo          modification order
      fr          from-reads: a read, then each write after the one it read
      eco         extended coherence order: the closure of rf, mo and fr
      sw, hb      synchronizes-with and happens-before

    With racy_atomic false, accesses in racy scopes count as plain."""

    def __init__(self, g, racy_atomic=True):
        self.g = g
        self.problems = []
        self.set_events(racy_atomic)
        self.set_program_order()
        self.set_reads_from()
        self.set_modification_order()
        self.set_coherence_order()
        self.synchronizes_with()
        self.set_happens_before()
        self.malformed = self.problems  # what breaks an axiom under every model

    def set_events(self, racy_atomic):
        ev = self.ev = renumber_freed(self.g["events"])
        n0 = len(ev)
        kind = [e["kind"] for e in ev]
        self.atomic = lambda i: i >= n0 or kind[i] in READS | WRITES and (racy_atomic or not ev[i]["racy"])
        self.locs = locs = sorted({e["loc"] for e in ev if e["kind"] in READS | WRITES})
        self.init = {l: n0 + k for k, l in enumerate(locs)}  # the initial write of each atomic location
        self.n = n0 + len(locs)
        self.loc = [e["loc"] for e in ev] + locs
        self.isR = [k in READS for k in kind] + [False] * len(locs)
        self.isW = [k in WRITES for k in kind] + [True] * len(locs)
        self.isF = [k in {"fence"} | FUTEX for k in kind] + [False] * len(locs)
        self.order = [("seq_cst" if k in FUTEX else e["order"]) for k, e in zip(kind, ev)] + ["relaxed"] * len(locs)
        self.tid = [e["tid"] for e in ev] + [-1] * len(locs)

    def set_program_order(self):
        self.threads = {}  # {tid: its events}
        for i, e in enumerate(self.ev): self.threads.setdefault(e["tid"], []).append(i)
        self.po, self.po_imm = [0] * self.n, [0] * self.n
        for evs in self.threads.values():
            later = 0
            for i in reversed(evs):
                self.po[i] = later
                later |= 1 << i
            for a, b in zip(evs, evs[1:]): self.po_imm[a] |= 1 << b

    def set_reads_from(self):
        self.rf = {}
        for i, e in enumerate(self.ev):
            if not self.isR[i]: continue
            w = e["rf"]
            if w != -1 and not (0 <= w < len(self.ev) and self.isW[w] and self.loc[w] == self.loc[i]):
                self.problem("rf", f"{self.label(i)} reads from no write to its location (rf {w})", [i])
                w = -1
            self.rf[i] = self.init[e["loc"]] if w < 0 else w
        self.rfr = [0] * self.n
        for r, w in self.rf.items(): self.rfr[w] |= 1 << r

    def set_modification_order(self):
        """mo: the writes to each location, from its initial value, in modification order."""
        self.mo = [0] * self.n
        next_write = {i: e["mo_next"] for i, e in enumerate(self.ev) if self.isW[i] and e["mo_next"] >= 0}
        for l in self.locs:
            ws = [i for i in range(len(self.ev)) if self.isW[i] and self.loc[i] == l]
            heads = [w for w in ws if w not in next_write.values()]
            chain = []
            if ws:
                if len(heads) != 1: self.problem("mo", f"{len(heads)} first writes to {self.locname(l)}", [])
                w = heads[0] if heads else ws[0]
                while w is not None and w not in chain:
                    chain.append(w)
                    w = next_write.get(w)
                if sorted(chain) != ws: self.problem("mo", f"modification order of {self.locname(l)} is not one chain", [])
            chain.insert(0, self.init[l])
            for k, w in enumerate(chain): self.mo[w] = bits(chain[k + 1:])

    def set_coherence_order(self):
        self.fr = [0] * self.n
        for r, w in self.rf.items(): self.fr[r] = self.mo[w] & ~(1 << r)
        eco = [self.rfr[i] | self.mo[i] | self.fr[i] for i in range(self.n)]
        self.eco = closure(eco)
        if self.eco is None:  # an RMW reads its own write or a later one
            self.problem("coherence", "reads-from, modification order and from-reads form a cycle", find_cycle(eco))
            self.eco = eco

    def set_happens_before(self):
        base = [self.po[i] | self.sw[i] for i in range(self.n)]
        for w in self.init.values(): base[w] |= bits(range(len(self.ev)))
        self.hb = closure(base)
        if self.hb is None:
            self.problem("hb", "happens-before has a cycle", find_cycle(base))
            self.hb = [0] * self.n

    # ---------------------------------------------------------------- helpers
    def problem(self, axiom, msg, events):
        self.problems.append(dict(axiom=axiom, cite=CITE[axiom], message=msg, events=events or []))

    def locname(self, l):
        for x in self.g.get("locations", []):
            if x["id"] == l: return x["name"]
        return f"loc{l}"

    def label(self, i):
        if i >= len(self.ev): return f"initial write of {self.locname(self.loc[i])}"
        e = self.ev[i]
        return f"#{i} T{e['tid']} {e['label']}"

    def synchronizes_with(self):
        """Sets sw, release by release, as [atomics.order] and [thread] say."""
        n, ev = self.n, self.ev
        sw = [0] * n
        # Release sequences (C++20): a write, then RMWs reading from the sequence.
        rmw_readers = {}
        for r, w in self.rf.items():
            if ev[r]["kind"] == "rmw": rmw_readers.setdefault(w, []).append(r)
        rs = {}

        def seq(w):
            if w not in rs:
                rs[w] = 1 << w
                for r in rmw_readers.get(w, []): rs[w] |= seq(r)
            return rs[w]
        heads_of = {}  # write -> heads whose release sequence contains it
        for w in range(n):
            if self.isW[w] and w < len(ev) and self.atomic(w):
                for x in members(seq(w)): heads_of.setdefault(x, []).append(w)
        for r, w in self.rf.items():
            if w >= len(ev) or not self.atomic(r): continue
            srcs = 0
            for h in heads_of.get(w, []):
                if self.order[h] in REL: srcs |= 1 << h
                for f in range(len(ev)):  # release fences before the head
                    if self.isF[f] and self.order[f] in REL and self.po[f] >> h & 1: srcs |= 1 << f
            dsts = (1 << r) if self.order[r] in ACQ else 0
            for f in members(self.po[r]):
                if self.isF[f] and self.order[f] in ACQ: dsts |= 1 << f
            for s in members(srcs): sw[s] |= dsts
        # Threads: spawn -> start of the child, end of a thread -> join.
        first = {t: evs[0] for t, evs in self.threads.items()}
        last = {t: evs[-1] for t, evs in self.threads.items()}
        for i, e in enumerate(ev):
            if e["kind"] == "spawn" and e["other"] in first: sw[i] |= 1 << first[e["other"]]
            if e["kind"] == "join" and e["other"] in last and ev[last[e["other"]]]["kind"] == "end":
                sw[last[e["other"]]] |= 1 << i
            if e["kind"] == "lock":  # after every earlier unlock, but readers of a rwlock do not order each other
                for u in range(i):
                    if ev[u]["kind"] == "unlock" and ev[u]["addr"] == e["addr"] and not (e["shared"] and ev[u]["shared"]): sw[u] |= 1 << i
            elif e["kind"] not in READS | {"start", "join"} and e["sync"] >= 0: sw[e["sync"]] |= 1 << i
        self.sw = sw

    # ---------------------------------------------------------------- axioms
    def check(self, model, status="ok"):
        """The broken axioms, each {axiom, cite, message, events}. model is
        one of MODELS: the base_model of a report. status is how the runtime
        says the execution ended."""
        if model not in MODELS: raise ValueError(f"no axioms for model {model!r}: use the base model")
        self.problems = list(self.malformed)
        self.check_coherence()
        self.check_reads()
        self.check_sc()
        if model == "rc11": self.check_porf()
        if model == "mca": self.check_mca()
        self.check_races(status)
        return self.problems

    def check_coherence(self):
        hb, eco = self.hb, self.eco
        for i in range(self.n):  # hb; eco? irreflexive
            if hb[i] >> i & 1: continue  # reported as an hb cycle
            for j in members(hb[i]):
                if j == i or eco[j] >> i & 1:
                    self.problem("coherence", f"{self.label(i)} happens before {self.label(j)}, which is coherence-ordered before it",
                                 [i, j])
                    break

    def check_reads(self):
        """Values, and the atomicity of RMWs."""
        ev = self.ev
        for r, w in self.rf.items():
            if ev[r]["kind"] == "rmw" and (between := self.mo[w] & ~self.mo[r] & ~(1 << r)):
                x = next(members(between))
                self.problem("atomicity", f"{self.label(x)} comes between {self.label(w)} and the RMW {self.label(r)}", [w, x, r])
            if w < len(ev):
                want = ev[w]["value"]
                got = ev[r]["old"] if ev[r]["kind"] == "rmw" else ev[r]["value"]
                if want != got: self.problem("value", f"{self.label(r)} reads {got} from {self.label(w)}, which wrote {want}", [r, w])

    def check_porf(self):
        if (c := find_cycle([self.po_imm[i] | self.rfr[i] for i in range(self.n)])):
            self.problem("porf", "program order and reads-from form a cycle", c)

    def check_races(self, status):
        races = self.races()
        if status == "data_race" and not races:
            self.problem("race", "reported as a data race, but every conflicting pair is ordered by happens-before", [])
        if status != "data_race" and races:
            a, b = races[0]
            self.problem("race", f"{self.label(a)} and {self.label(b)} conflict and neither happens before the other", [a, b])

    def check_sc(self):
        """C++20 [atomics.order] p4, with strongly happens before from
        [intro.races] p12 and coherence-ordered-before from [atomics.order] p3.
        x86 breaks p4 for operations that are not both fences (LWG 3941). There
        RC11's rule holds: modification order, from-reads, or happens-before on
        one location."""
        n, hb, po = self.n, self.hb, self.po
        sc = [i for i in range(n) if self.order[i] == "seq_cst" and (self.isF[i] or self.isR[i] or self.isW[i])]
        if len(sc) < 2: return
        scb_ = bits(sc)
        fsc = bits(i for i in sc if self.isF[i])

        def compose(a_row, b):
            r = 0
            for j in members(a_row): r |= b[j]
            return r
        # p12: A sb D; A sw D, both seq_cst; A sb B, B hb C, C sb D; and transitively.
        shb = [po[i] | (self.sw[i] & scb_ if i in sc else 0) | compose(compose(po[i], hb), po) for i in range(n)]
        shb = closure(shb) or shb  # a cycle is reported by the hb check
        atomic = bits(i for i in range(n) if self.atomic(i) and (self.isR[i] or self.isW[i]))
        same = {l: bits(i for i in range(n) if self.loc[i] == l) for l in self.locs}
        eco = [self.eco[i] & atomic if atomic >> i & 1 else 0 for i in range(n)]
        direct = [(self.mo[i] | self.fr[i] | hb[i] & same[self.loc[i]]) & atomic if atomic >> i & 1 else 0 for i in range(n)]
        hb_into_fence = [hb[i] & fsc for i in range(n)]  # B hb Y, Y a seq_cst fence
        hb_from_fence = [bits(x for x in members(fsc) if hb[x] >> i & 1) for i in range(n)]  # X hb A
        S = [0] * n
        for a in sc: S[a] |= shb[a] & scb_
        for a in range(n):
            for b in members(eco[a]):
                for x in members(hb_from_fence[a]): S[x] |= hb_into_fence[b]
            srcs = ((1 << a) if a in sc else 0) | hb_from_fence[a]
            for b in members(direct[a]):
                for x in members(srcs): S[x] |= ((1 << b) if b in sc else 0) | hb_into_fence[b]
        if (c := find_cycle(S, sc)):
            self.problem("sc", "no total order S of the seq_cst operations exists: " +
                         " -> ".join(self.label(i) for i in c + c[:1]), c)

    def check_mca(self):
        """One order of all operations (not fences) must fit:
        - program order where the compiler must keep it: after an acquire,
          before a release, between seq_cst operations, and on one location,
          except from a write to a later read, or across such a write;
        - program order across a fence: a seq_cst fence orders everything, an
          acquire fence the reads before it, a release fence the writes after
          it;
        - happens-before, reads-from between threads, modification order and
          from-reads.
        An RMW marked "pair" (a load/store-exclusive pair) is two points. Its
        acquire orders what follows the read. Its release orders what precedes
        the write. Nothing orders later operations after the write."""
        n, ev = self.n, self.ev
        kind = lambda i: ev[i]["kind"] if i < len(ev) else "init"  # initial writes come after the events
        kinds = PLAIN | {"lock", "unlock", "spawn", "join", "start", "end"}
        ops = [i for i in range(n) if not self.isF[i] and (self.isR[i] or self.isW[i] or kind(i) in kinds)]
        fences = [i for i in range(n) if self.isF[i]]
        acq_like = lambda i: (self.isR[i] and self.order[i] in ACQ) or kind(i) in ("lock", "join", "start")
        rel_like = lambda i: (self.isW[i] and self.order[i] in REL) or kind(i) in ("unlock", "spawn", "end")
        reads = lambda i: self.isR[i] or kind(i) == "read"
        writes = lambda i: self.isW[i] or kind(i) == "write"
        sc = lambda i: self.order[i] == "seq_cst"
        # w(i): the node of i's write; i itself unless i is a pair
        w = {i: i for i in ops}
        nodes = n
        for i in ops:
            if i < len(ev) and ev[i].get("pair"): w[i], nodes = nodes, nodes + 1
        succ = [0] * nodes
        for i in ops:
            if w[i] != i: succ[i] |= 1 << w[i]
        between = lambda a, b, ok: any(self.po[a] >> f & 1 and self.po[f] >> b & 1 and ok(f) for f in fences)
        opset = bits(ops)
        for a in ops:
            for b in members(self.po[a] & opset):
                same = self.loc[a] == self.loc[b] and self.loc[a] >= 0
                # b may read its thread's write (a, or one between them) before other threads see it
                early = same and self.isR[b] and (self.isW[a] or any(
                    self.isW[c] and self.loc[c] == self.loc[a] and self.po[c] >> b & 1 for c in members(self.po[a] & opset)))
                if early and self.isW[b]: succ[w[a]] |= 1 << w[b]
                # the whole of a before the whole of b
                if same and not early or (sc(a) and sc(b)) or between(a, b, lambda f: sc(f)):
                    succ[w[a]] |= 1 << b
                # a's read (or a) before the whole of b
                if acq_like(a) or (reads(a) and between(a, b, lambda f: self.order[f] in ACQ)):
                    succ[a] |= 1 << b
                # the whole of a before b's write (or b)
                if rel_like(b) or (writes(b) and between(a, b, lambda f: self.order[f] in REL)):
                    succ[w[a]] |= 1 << w[b]
        for r, x in self.rf.items():
            if self.tid[x] != self.tid[r] and x in w: succ[w[x]] |= 1 << r
        for i in ops:
            for j in members(self.mo[i]): succ[w[i]] |= 1 << w.get(j, j)
            for j in members(self.fr[i]): succ[i] |= 1 << w.get(j, j)
            for j in members(self.hb[i] & opset):
                if self.tid[j] != self.tid[i]: succ[w[i]] |= 1 << j
        if (c := find_cycle(succ)):
            name = lambda i: self.label(i) if i < n else "the write of " + self.label(next(k for k, v in w.items() if v == i))
            self.problem("mca", "no single order of all operations fits: " + " -> ".join(name(i) for i in c + c[:1]), c)

    def races(self):
        """The pairs of accesses that race."""
        ev, out = self.ev, []
        acc = [i for i, e in enumerate(ev) if e["kind"] in PLAIN | READS | WRITES and e["addr"]]
        for x, a in enumerate(acc):
            for b in acc[x + 1:]:
                ea, eb = ev[a], ev[b]
                if ea["tid"] == eb["tid"]: continue
                if self.atomic(a) and self.atomic(b): continue
                if not (ea["kind"] in {"write"} | WRITES or eb["kind"] in {"write"} | WRITES): continue
                if ea["addr"] + ea["size"] <= eb["addr"] or eb["addr"] + eb["size"] <= ea["addr"]: continue
                if ea["gen"] != eb["gen"]: continue  # storage freed in between
                if self.hb[a] >> b & 1 or self.hb[b] >> a & 1: continue
                out.append((a, b))
        return out
