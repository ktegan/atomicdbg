"""Runs a thread on ARM64 or RISC-V for a given order of the shared writes, by the rules of Promising-ARM/RISC-V. promising.py explains
the model and does the search."""
import collections, itertools, time

from . import weak_models
from .clocks import at, bits, merged, passed, union
from .layout import Failure, NoVerdict, OutOfTime, Step
from .stepper import STRONG
from .weak_state import ORDERED, PRIVATE, RACY, VIEWS, Write, combined, each, known, merge, same

# A step for the trace of a failure. moment: when it takes effect: (t, 0) if it is the write of time t, (t, 1) if later. kid: the thread that it starts or joins. end: how that ended.
Event = collections.namedtuple("Event", "step moment kid end", defaults=(None, None))
MAX_AHEAD = 40            # writes that a thread makes, on its own, to show that it can keep a promise
PRIVATE_STEPS = 2000      # after so many, a thread stops at each load: it may spin on memory not yet known as shared
MAX_PRIVATE = 20_000_000  # instructions without a stop


class UsesOrder(Exception):
    """The next step of a segment() uses the order of writes."""


class Runner:
    """Runs the steps of one thread. The shared writes are `order`. Private memory is in the Thread.
    proceed() goes to the next choice, and steps() gives the states after each choice. A step may write ahead of the order. Such writes are
    a tuple `ahead`: they show that the thread can keep a promise.
    accesses, loads, limited: as in promising.Alone."""

    def __init__(self, search, order):
        self.arch = search.arch
        self.search, self.emulator, self.order, self.count = search, search.emulator, order, len(order)
        self.times_of, self.tidied, self.loads, self.seen = {}, {}, set(), set()
        self.accesses, self.trace, self.limited = collections.defaultdict(set), None, False

    def settle(self, th):
        """The last other thread has ended. What it and th wrote is now in th's own memory."""
        view = th.everything()
        now = view.bit_length()
        th.mem.update((w, (d, 0)) for w, (d, _, _) in th.notes.items())
        th.notes, th.hb = {}, (th.created << 32,) * len(th.hb)  # later than all before
        th.sent = th.heard = None
        for t in range(th.start + 1, now + 1):
            w = self.order[t - 1]
            if w.address >= weak_models.QUEUES: continue
            if w.data is None: th.mem.update(dict.fromkeys(range(w.address, w.address + w.size, 8), (b"", 0)))
            else: self.put(th, w.address, w.data, 0, PRIVATE)
        th.see(view)
        th.start, th.single, th.mixed, th.silent, th.monitor = now, True, False, frozenset(), None

    def note(self, th, what, pc, reads=(), writes=(), moment=None, kid=None, end=None):
        """Adds a step to the trace of th, if the search looks for one. moment: when it takes effect, if not after all before."""
        if not self.search.tracing: return
        shared = lambda parts: tuple((a, d) for a, d in parts if a in self.search.shared)
        shown = shared(reads), shared(writes)
        if (reads or writes) and not any(shown): return
        if moment is None: moment = th.everything().bit_length(), 1
        th.trace = th.trace, Event(Step(th.id, what, pc, *shown), moment, kid, end)

    # ------------------------------------------------------------ running
    def proceed(self, th, ahead):
        """Runs th up to its next choice. Sets th.stop if there is none: "end" or a Failure or NoVerdict. It may change th."""
        count, search, loaded = 0, self.search, set()
        try:
            while True:
                th, steps, paused, trace = self.segment(th)
                if not ahead:
                    for unit, access in trace: self.accesses[unit].add(access)
                count += steps + 1
                if th.stop or paused: break
                i = None if th.pc in search.models else self.emulator.instruction(th.pc)
                if i is None or i.kind == "syscall":
                    new = (weak_models.SYSCALL if i else search.models[th.pc]).run(self, th, ahead)
                    if new is None: break
                    th = new
                elif i.kind == "load":
                    place = th.pc, i.base(th.regs)
                    if place in loaded: break  # it may spin
                    loaded.add(place)
                    choices = [self.choices(th, ahead, i, a, n) for a, n in self.reads(i, th.regs)]
                    if any(len(c) != 1 for c in choices): break
                    self.load(th, ahead, i, [c[0] for c in choices])
                else: break
        except (Failure, NoVerdict) as failure: th.stop = failure
        (lo, hi), _ = weak_models.ranges(th.id)
        for items in th.mem, th.notes:
            for w in [w for w in items if lo <= w < (hi if th.stop == "end" else th.regs[self.arch.SP] & ~7)]: del items[w]
        return th.simplify(self)

    def segment(self, th):
        """Runs th up to its next step that uses the order of writes. Returns (th, instructions, whether it paused in what may be a
        loop, its accesses to ORDERED memory). The result does not depend on the order, except that the times in views have other
        numbers. So it is kept with the times numbered from 1."""
        if self.search.tracing:
            self.trace, self.search.apart = [], True
            try: return *self.run(th), self.trace
            finally: self.trace, self.search.apart = None, False
        instruction = self.emulator.decoded.get(th.pc)
        if instruction and (instruction.exclusive or instruction.kind == "atomic") and th.pc not in self.search.models: return th, 0, False, ()
        used = union(th.views, union(getattr(th, name) for name in VIEWS))
        for items in th.mem, th.notes:
            for x in items.values():
                if x[1]: used |= x[1] if type(x[1]) is int else union(x[1])
        times = list(bits(used))
        same_numbers = used == (1 << len(times)) - 1
        start = th if same_numbers else self.renamed(th.copy(), {t: n for n, t in enumerate(times, 1)})
        key = (th.id, th.pc, tuple(th.regs), th.hb, th.sent, th.heard, th.unsent, th.fenced, th.clock, th.heap, th.log, th.single, tuple(start.views),
               *[getattr(start, name) for name in VIEWS], frozenset(start.mem.items()), frozenset(start.notes.items()))
        found = self.search.segments.get(key)
        if not found:
            self.trace, self.search.apart = [], True
            try: found = self.search.segments[key] = *self.run(start.copy() if same_numbers else start), self.trace
            finally: self.trace, self.search.apart = None, False
        end, steps, paused, trace = found
        if not same_numbers: end = self.renamed(end.copy(), dict(enumerate(times, 1)))
        th.stop = found[0].stop
        for name in ("pc", "heap", "log", "hb", "sent", "heard", "unsent", "fenced", *VIEWS): setattr(th, name, getattr(end, name))
        th.regs, th.views, th.mem, th.notes = list(end.regs), list(end.views), dict(end.mem), dict(end.notes)
        return th, steps, paused, trace

    def renamed(self, th, names):
        """Changes the times in the views of th. names: {old: new}."""
        cache = {}

        def change(v):
            if type(v) is tuple: return tuple(change(x) for x in v)
            if v not in cache: cache[v] = union(at(names[t]) for t in bits(v))
            return cache[v]

        th.views = [v and change(v) for v in th.views]
        for name in VIEWS: setattr(th, name, change(getattr(th, name)))
        for items in th.mem, th.notes:
            for w, (data, view, *stamp) in items.items():
                if view: items[w] = data, change(view), *stamp
        return th

    def run(self, th):
        """The work of segment(). Returns (th, instructions, whether it paused)."""
        e, search, count = self.emulator, self.search, 0
        try:
            while True:
                pc = th.pc
                if pc in search.ended:
                    th.stop = "end"
                    break
                i = None if pc in search.models else e.instruction(pc)
                if i is None or i.kind == "syscall":
                    model = weak_models.SYSCALL if i else search.models[pc]
                    new = None if model.uses_order else model.run(self, th, ())
                    if new is None: break
                    th = new
                    continue
                kind, regs, views = i.kind, th.regs, th.views
                if kind == "local" or kind == "branch":
                    out, _, th.pc = e.run(i, regs)
                    v = 0
                    for r in i.sources: v |= views[r]
                    for r, x in out: regs[r], views[r] = x, v
                    if kind == "branch": th.control |= v
                elif kind == "load":
                    if i.exclusive: break  # the store-exclusive needs `monitor`, which is not kept
                    if count > PRIVATE_STEPS and not th.single: return th, count, True
                    parts = self.reads(i, regs)
                    for a, n in parts: search.share(th, a, n, False)  # raises UsesOrder before the load changes th
                    self.load(th, (), i, [self.choices(th, (), i, a, n)[0] for a, n in parts])
                elif kind == "store":
                    for a, n in e.places(i, regs)[1]: search.share(th, a, n, True)
                    th.pc = i.next
                    (th, _, _), = self.store(th, (), i)
                elif kind == "fence":
                    self.fence(th, i.fences)
                    self.note(th, "fence", pc)
                    th.pc = i.next
                elif kind == "nothing": th.pc = i.next
                elif kind == "isb": th.new_reads, th.pc = th.new_reads | th.control, i.next
                elif kind in ("exclusive", "atomic"): break
                elif kind == "trap": raise Failure("trap instruction")
                else: raise NoVerdict(f"the test runs {i.text}, which is not modelled")
                count += 1
                if count % 4096 == 0 and time.time() > search.deadline: raise OutOfTime
                if count > MAX_PRIVATE: raise NoVerdict(f"a thread runs {MAX_PRIVATE} instructions without a step that others can see")
        except UsesOrder: pass
        except (Failure, NoVerdict) as failure: th.stop = failure
        return th, count, False

    def fence(self, th, pairs):
        """pairs: the accesses before and after the fence that it orders."""
        for before, after in pairs:
            v = ("R" in before and th.old_reads) | ("W" in before and th.old_writes)
            if "R" in after: th.new_reads |= v
            if "W" in after: th.new_writes |= v
        if any("R" in before and after == "RW" for before, after in pairs) and th.heard:
            self.take(th, th.heard)
            th.heard, th.unsent = None, 0
        if {(b, "W") for before, after in pairs for b in before if "W" in after} == {("R", "W"), ("W", "W")}:
            th.fenced, count = True, th.sent[0][th.id] if th.sent else 0
            if th.hb[th.id] >= count:  # it has used ORDERED memory since the last release fence
                if th.unsent == 2: return  # a loop that waits: with more counts it would have no end of states
                th.unsent += 1
                hb = passed(th.id, th.hb)
            else: hb = th.hb[:th.id] + (count,) + th.hb[th.id + 1:]
            th.sent = hb, known(th)

    def steps(self, th, ahead):
        """The choices of a thread that has stopped: (its next state, its new writes, those that can be promised now, whether
        it is a spurious wakeup)."""
        model, i = self.search.models.get(th.pc), None
        if not model:
            i = self.emulator.instruction(th.pc)
            if i.kind == "syscall": model = weak_models.SYSCALL
        if model:
            return [(self.fail(c.th, c.failure) if c.failure else c.th.simplify(self) if c.waits else self.proceed(c.th, ahead + c.new), c.new, c.promises, c.spurious)
                    for c in model.runs(self, th, ahead)]
        try:
            if i.kind == "load":
                found = []
                for chosen in itertools.product(*[self.choices(th, ahead, i, a, n) for a, n in self.reads(i, th.regs)]):
                    new = th.copy()
                    try: self.load(new, ahead, i, chosen)
                    except (Failure, NoVerdict) as failure: new = self.fail(new, failure)
                    found.append((new, (), ()))
            else: found = {"store": self.store, "exclusive": self.store_exclusive, "atomic": self.atomic}[i.kind](th.copy(), ahead, i)
        except (Failure, NoVerdict) as failure: found = [(self.fail(th.copy(), failure), (), ())]
        return [(new if new.stop else self.proceed(new, ahead + more), more, promises, False) for new, more, promises in found]

    def fail(self, th, failure):
        th.simplify(self)
        th.stop, th.key = failure, (th.key, str(failure))
        return th

    # ------------------------------------------------------------ memory
    def tidy(self, view):
        """The view without the writes that a later one in it replaced."""
        if not view & view - 1: return view
        found = self.tidied.get(view)
        if found is None:
            found, places = view, set()
            for t in reversed(list(bits(view & (1 << self.count) - 1))):
                w = self.order[t - 1]
                if w[:2] in places: found &= ~at(t)
                places.add(w[:2])
            self.tidied[view] = found
        return found

    def times(self, address, n, ahead):
        """The times of the writes that touch these bytes."""
        found = self.times_of.get((address, n))
        if found is None:
            found = self.times_of[address, n] = tuple(i for i, w in enumerate(self.order, 1) if w.address < address + n and address < w.address + w.size)
        if ahead:
            more = tuple(i for i, w in enumerate(ahead, self.count + 1) if w.address < address + n and address < w.address + w.size)
            if more: return found + more
        return found

    def write_at(self, time, ahead):
        return self.order[time - 1] if time <= self.count else ahead[time - self.count - 1]

    def private(self, th, address, n):
        """(bytes, the view of each) that `notes`, `mem` or the start of the test has."""
        data, views = b"", []
        for w in range(address & ~7, address + n, 8):
            d, v = th.notes[w][:2] if w in th.notes else th.mem.get(w) or (self.emulator.word(w), 0)
            if not d: raise Failure("use of freed memory")
            data += d
            views += [v] * 8 if type(v) is int else v
        skip = address & 7
        return data[skip:skip + n], views[skip:skip + n]

    def put(self, th, address, data, view, kind):
        """Writes to `mem`, or to `notes` for ORDERED memory."""
        stamp = th.id, th.hb[th.id]
        for w in range(address & ~7, address + len(data), 8):
            lo, hi = max(address, w), min(address + len(data), w + 8)
            old, views = self.private(th, w, 8)
            views[lo - w:hi - w] = [view] * (hi - lo)
            new = old[:lo - w] + data[lo - address:hi - address] + old[hi - w:], same(views)
            if kind == ORDERED or w in th.notes:
                stamps = each(th.notes[w][2] if w in th.notes else None)
                stamps[lo - w:hi - w] = [stamp] * (hi - lo)
                th.notes[w] = *new, same(stamps)
            else: th.mem[w] = new

    def drop(self, th, address, size, kind):
        """Frees memory in `mem` or `notes`."""
        for w in range(address, address + size, 8):
            if kind == ORDERED or w in th.notes: th.notes[w] = b"", 0, (th.id, th.hb[th.id])
            else: th.mem[w] = b"", 0

    def record(self, th, ahead, i, address, n, write):
        sync = bool(i.acquire or i.release or i.kind in ("atomic", "exclusive") or th.fenced)
        if write: th.fenced = False
        if th.sent and th.sent[0][th.id] > th.hb[th.id]: th.hb = passed(th.id, th.hb)  # `sent` does not cover this access
        access = th.id, th.hb, write, address, n, sync
        for unit in range(address & ~3, address + n, 4):
            if self.trace is not None: self.trace.append((unit, access))
            elif not ahead: self.accesses[unit].add(access)

    def learn(self, th, times, ahead, acquire):
        """th has seen the writes of these times: a time, a tuple of them, or None. acquire: with a load-acquire, else it learns from them
        at its next acquire fence."""
        for t in {times} if type(times) is int else set(times or ()):
            if not t or not (note := self.write_at(t, ahead).note) or merged(note[0], th.hb) == th.hb: continue
            if acquire: self.take(th, note)
            elif th.heard != note: th.heard = combined(th.heard, note) if th.heard else note

    def take(self, th, note):
        hb, notes = note
        merge(th.notes, th.hb, notes, lambda w: th.mem.get(w) or (self.emulator.word(w), 0))
        th.hb = merged(th.hb, hb)

    def reads(self, i, regs):
        """The parts of memory that instruction i loads. Each part is loaded at once."""
        if i.size: return ((regs[i.address[0]], i.size),)
        return self.emulator.places(i, regs)[0]

    def behind(self, th, address, n):
        """The view that accesses to these bytes must not go behind."""
        return union(v for (a, m), v in th.coherence.items() if a < address + n and address < a + m) if th.coherence else 0

    def loading(self, before, address, n, ahead):
        """Notes that the thread loads from `address` with the view `before`."""
        for unit in range(address & ~3, address + n, 4):
            if (before, unit) in self.seen: continue
            if not before >> self.count: self.seen.add((before, unit))
            self.loads.add(unit)
            for t in bits(before): self.search.notice(self.write_at(t, ahead), unit)

    def low_of_load(self, th, i):
        """What a load must have seen, without its address."""
        return th.new_reads | (th.release if i.acquire == STRONG else 0) | (th.old_reads | th.old_writes if i.release and i.kind == "load" else 0)

    def choices(self, th, ahead, i, address, n):
        """What a load of these bytes can see: [(address, bytes, view, the times of the writes it sees or None if private)]."""
        before = union((th.views[r] for r in i.address), self.low_of_load(th, i))
        if (kind := self.search.share(th, address, n, False)) != RACY:
            if kind == ORDERED: self.record(th, ahead, i, address, n, False)
            data, views = self.private(th, address, n)
            return [(address, data, union(views, before), None)]
        times = [t for t in self.times(address, n, ahead) if t > th.start]
        # Its own promise comes later in the thread, so the load cannot see that write or one after it.
        if own := [t for t in times if t in th.promises]: times = [t for t in times if t < own[0]]
        self.loading(before, address, n, ahead)
        writes = {t: self.write_at(t, ahead) for t in times}
        for t, w in writes.items():
            if w.address > address or address + n > w.address + w.size:  # it can see this write and not one to its other bytes
                self.loading(at(t), address, n, ahead)

        def view(t):
            """The view of a load that sees the write of time t."""
            w = writes[t]
            own = th.forward.get((w.address, w.size))
            return own[1] if own and own[0] == t and not (own[2] and (i.acquire or self.arch.ONE_STEP)) else at(t)

        out = []
        if all(w.address <= address and address + n <= w.address + w.size for w in writes.values()):
            low = (before | self.behind(th, address, n)).bit_length()
            for t in [max((t for t in times if t <= low), default=0)] + [t for t in times if t > low]:
                if t:
                    w = writes[t]
                    out.append((address, w.data and w.data[address - w.address:address - w.address + n], before | view(t), t))
                else:
                    data, views = self.private(th, address, n)
                    out.append((address, data, union(views, before), 0))
            return out
        # Writes of other sizes. The load happens at one time. It sees the last write to each byte before that.
        lows, first = [self.behind(th, b, 1).bit_length() for b in range(address, address + n)], before.bit_length()
        last = lambda b, limit: max((t for t in times if t <= limit and writes[t].address <= b < writes[t].address + writes[t].size), default=0)
        for moment in [first] + [t for t in times if t > first]:
            seen = tuple(last(address + k, max(moment, lows[k])) for k in range(n))
            old, views = self.private(th, address, n) if 0 in seen else (bytes(n), [0] * n)
            after = union((view(t) if t else views[k] for k, t in enumerate(seen)), before)
            if seen != tuple(last(address + k, max(after.bit_length(), lows[k])) for k in range(n)): continue
            freed = any(t and writes[t].data is None for t in seen)
            data = None if freed else bytes(writes[t].data[address + k - writes[t].address] if t else old[k] for k, t in enumerate(seen))
            choice = address, data, after, seen
            if choice not in out: out.append(choice)
        return out

    def moment(self, th, address, n, view, times):
        """When a load takes effect. view, times: as in choices(). It sees the last write before that."""
        if times is None: return view.bit_length(), 1
        return max(view.bit_length(), self.behind(th, address, n).bit_length(), times if type(times) is int else max(times)), 1

    def saw(self, th, i, address, n, view, times):
        """Updates th's views after a load."""
        if times is not None: th.coherence[address, n] = self.behind(th, address, n) | view
        if not i.noresult: th.old_reads |= view
        for r in i.address: th.control |= th.views[r]

    def load(self, th, ahead, i, chosen):
        """Runs a load. chosen: one of the choices for each part."""
        if any(data is None for _, data, _, _ in chosen): raise Failure("use of freed memory")
        out, _, th.pc = self.emulator.run(i, th.regs, tuple((a, d) for a, d, _, _ in chosen))
        address_view = union(th.views[r] for r in i.address)
        for a, d, view, times in chosen:
            self.note(th, "run", i.pc, ((a, d),), moment=self.moment(th, a, len(d), view, times))
            self.saw(th, i, a, len(d), view, times)
        if i.exclusive: th.monitor = chosen[0][0], sum(len(c[1]) for c in chosen), chosen[0][3]
        whole = union(c[2] for c in chosen)
        if i.acquire: th.see(whole)
        if i.release: th.release |= whole
        for c in chosen: self.learn(th, c[3], ahead, i.acquire)
        parts = len(chosen) // len(i.results) if i.results and i.one_by_one else 0
        views = dict(th_view for th_view in ((r, whole) for r, _ in out))
        for k, r in enumerate(i.results if parts else ()):
            if r is not None: views[r] = union(c[2] for c in chosen[k * parts:(k + 1) * parts])
        for r in i.moves_base: views[r] = address_view
        for r, _ in out:
            if r in i.data_reads: views[r] |= th.views[r]  # keeps a part of the old value
        for r, x in out: th.regs[r], th.views[r] = x, views[r]

    def store(self, th, ahead, i):
        """The ways to run a store: (state, new writes, promise)."""
        out, writes, _ = self.emulator.run(i, th.regs, ())
        writes = [(a, d) for a, d in split(writes)]
        address_view = union(th.views[r] for r in i.address)
        parts = len(writes) // len(i.results) if i.one_by_one else 0
        whole, data_views = union(th.views[r] for r in i.data_reads), []
        for k in range(len(writes)):
            r = i.results[k // parts] if parts else None
            data_views.append((0 if r is None else th.views[r]) if parts else whole)
        for r, x in out: th.regs[r], th.views[r] = x, address_view
        th.pc = i.next
        found = [(th, (), ())]
        for (a, d), v in zip(writes, data_views):
            found = [(new, more + extra, promises + p) for old, more, promises in found
                     for new, extra, p in (self.write(old, ahead + more, i, a, d, address_view, v) if not old.stop else [(old, (), ())])]
        return found

    def store_exclusive(self, th, ahead, i):
        address, monitor = th.regs[i.address[0]], th.monitor
        failed = th.copy()
        failed.monitor, failed.pc = None, i.next
        if i.status is not None: failed.regs[i.status], failed.views[i.status] = 1, 0
        if not monitor or monitor[:2] != (address, i.size): return [(failed, (), ())]
        data = b"".join(((0 if r is None else th.regs[r]) & (1 << 8 * i.each) - 1).to_bytes(i.each, "little") for r in i.data)
        view = union(th.views[r] for r in i.data if r is not None)
        if i.acquire: view |= th.release
        self.note(failed, "fail", i.pc, writes=((address, data),))
        done = []
        for new, more, promises in self.write(th, ahead, i, address, data, union(th.views[r] for r in i.address), view, monitor[2], True):
            new.monitor, new.pc = None, i.next
            if i.status is not None: new.regs[i.status], new.views[i.status] = 0, new.last if self.arch.ONE_STEP else 0
            if i.acquire: new.see(new.last)
            done.append((new, more, promises))
        return [(failed, (), ())] + done

    def atomic(self, th, ahead, i):
        (address, n), = self.reads(i, th.regs)
        address_view, data_view = union(th.views[r] for r in i.address), union(th.views[r] for r in i.data_reads)
        self.search.share(th, address, n, True)
        found = []
        for _, old, view, times in self.choices(th, ahead, i, address, n):
            if old is None: raise Failure("use of freed memory")
            out, writes, next_pc = self.emulator.run(i, th.regs, ((address, old),))
            new, moment = th.copy(), self.moment(th, address, n, view, times)
            self.saw(new, i, address, n, view, times)
            for r, x in out: new.regs[r], new.views[r] = x, view
            new.pc = next_pc
            if i.compare:
                wanted = b"".join(((0 if r is None else th.regs[r]) & (1 << 8 * i.each) - 1).to_bytes(i.each, "little") for r in i.compare)
                if wanted != old:
                    if i.acquire: new.see(view)
                    self.learn(new, times, ahead, i.acquire)
                    self.note(new, "run", i.pc, ((address, old),), moment=moment)
                    found.append((new, (), ()))
                    continue
            if self.arch.ONE_STEP: data_view |= self.low_of_load(th, i)
            data = bytearray(old)
            for a, d in writes: data[a - address:a - address + len(d)] = d
            for after, more, promises in self.write(new, ahead, i, address, bytes(data), address_view, data_view, times, False, th.old_reads, read=((address, old),)):
                if self.arch.ONE_STEP:  # what sees its result, or comes after its load, comes after its write too
                    for r in i.writes: after.views[r] |= after.last
                    after.old_reads |= after.last
                    if i.acquire: after.see(after.last)
                elif i.acquire: after.see(view | (after.old_writes if i.release else 0))
                self.learn(after, times, ahead, i.acquire)
                found.append((after, more, promises))
        return found

    def write(self, th, ahead, i, address, data, address_view, data_view, seen=None, exclusive=False, old_reads=None, size=None, read=()):
        """The ways to write: (state, new writes, promises). It may change th. data: None frees `size` bytes. seen: the times of the writes that the load of an atomic operation saw.
        exclusive: the thread's own writes may come between. old_reads: the loads before an atomic operation. read: what it loaded."""
        n, last = size or len(data), (th.old_reads if old_reads is None else old_reads) | th.old_writes
        view = address_view | data_view
        low = view | th.control | th.new_writes | (last if i.release else 0)
        if (kind := self.search.share(th, address, n, True)) != RACY:
            if kind == ORDERED: self.record(th, ahead, i, address, n, True)
            self.put(th, address, data, view, kind)
            th.old_writes, th.control = th.old_writes | low, th.control | address_view
            if i.release == STRONG: th.release |= low
            th.last = low
            self.note(th, "run", i.pc, read, ((address, data),), (low.bit_length(), 1))
            return [(th, (), ())]
        low |= self.behind(th, address, n)
        first = low.bit_length()
        between = self.times(address, n, ahead)

        def allowed(t):
            if seen is None: return True
            for x in between:
                if x >= t: break
                w = self.write_at(x, ahead)
                if exclusive and w.thread == th.id: continue
                if any((seen if type(seen) is int else seen[b - address]) < x for b in range(max(address, w.address), min(address + n, w.address + w.size))): return False
            return True

        core, note = None, None
        if i.release: note = passed(th.id, th.hb), known(th)
        elif th.sent and address < weak_models.QUEUES: note = th.sent
        for t in {seen} if type(seen) is int else set(seen or ()):  # an atomic operation passes on what it saw
            if t and (old := self.write_at(t, ahead).note): note = combined(old, note) if note else old
        write, out, now = Write(address, n, data, th.id, note), [], self.count + len(ahead) + 1
        for t in sorted(th.promises) + [now]:
            if t <= first or t != now and self.order[t - 1] != write or not allowed(t): continue
            if any(th.start < x < t and self.write_at(x, ahead).data is None for x in between):
                out.append((self.fail(th.copy(), Failure("double free" if data is None else "use of freed memory")), (), ()))
                continue
            # Writing what is there already, twice in the same state, does nothing new. So loops that do it are finite.
            earlier = max((x for x in between if x < t), default=0)
            if earlier: silent = self.write_at(earlier, ahead)[:3] == write[:3]
            else: silent = data is not None and address < weak_models.QUEUES and self.private(th, address, n)[0] == data
            if silent and core is None:
                core = hash((address, th.pc, tuple(th.regs), frozenset((w, d) for w, (d, _) in th.mem.items()), th.heap, th.log, th.created,
                             frozenset((w, d) for w, (d, _, _) in th.notes.items())))
            if silent and core in th.silent: continue
            if t == now and len(ahead) >= MAX_AHEAD:
                self.limited = True
                continue
            new = th.copy()
            new.silent = th.silent | {core} if silent else frozenset()
            new.coherence[address, n], new.old_writes, new.control = at(t), th.old_writes | at(t), th.control | address_view
            if i.release == STRONG: new.release |= at(t)
            new.forward[address, n] = t, view, exclusive or i.kind == "atomic"
            new.promises, new.last = th.promises - {t}, at(t)
            if note: new.unsent = 0
            if address < weak_models.QUEUES: new.fenced = False
            if i.release: new.hb = passed(th.id, th.hb)
            if data is not None: self.note(new, "run", i.pc, read, ((address, data),), (t, 0))
            out.append((new, (write,) if t == now else (), ((write, low),) if t == now and first <= self.count else ()))
        return out


def split(writes):
    """Cuts writes at 8-byte boundaries."""
    for a, d in writes:
        while d:
            n = min(len(d), 8 - a % 8)
            yield a, d[:n]
            a, d = a + n, d[n:]
