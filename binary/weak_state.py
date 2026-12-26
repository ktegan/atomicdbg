"""The state of a thread on ARM64 or RISC-V, and what a release store carries. promising.py explains the model."""
import collections

from .clocks import at, merged, union

# data: bytes, or None if the memory is freed. thread: who writes. note: what a load-acquire that sees it learns: (hb, notes), or None.
Write = collections.namedtuple("Write", "address size data thread note", defaults=(None,))
PRIVATE, ORDERED, RACY = 0, 1, 2  # memory that other threads: do not use at the same time; use, but never race on; race on
VIEWS = "old_reads", "old_writes", "new_reads", "new_writes", "control", "release"  # those of a Thread


class Thread:
    """The state of one thread. Memory in `mem` is {word address: (8 bytes, view)}; a view is a tuple of 8 if the bytes differ.
    No bytes means freed.
    notes: {word address: (8 bytes, view, stamp)}, the same for memory that others use without a race. A stamp says who wrote it: (thread,
    its count in `hb`). It is a tuple of 8 if the bytes differ, and None for what was there before.
    clock: a vector clock of starts and joins only. hb: one that also counts release stores that a load-acquire sees.
    coherence: {(address, size): the view that later accesses to it must not go behind}.
    forward: {(address, size): (time, view, exclusive)} of the thread's own last write: reading that gives the smaller view.
    old_reads, old_writes: the views of all loads and stores. new_reads, new_writes: what later ones must have seen.
    control: the view of branches and addresses. release: the view of the STLRs. monitor: what the last load-exclusive saw.
    sent: what its writes carry since its last release fence, as Write.note. heard: the same of the writes that its loads saw since its last
    acquire fence. unsent: how often `sent` counted up without a write that carries it. fenced: no store came after the last release fence.
    promises: the times of its writes that it has not made yet. kids: {thread: the state in which it started}.
    wait: the time since when it sleeps in a futex call. mixed: it has joined a thread, and others still run.
    silent: the states in which it wrote what was already there, since its last other write.
    single: no other thread runs. start: the time from which the order of writes counts; `mem` has what was before.
    key: equal for states that behave in the same way. content: the part of it that tells the starts of two threads apart, for one
    order of writes and one time of the start. stop: why it cannot go on: "end", a Failure or a NoVerdict.
    trace: its Events so far, while the search looks for the trace of a failure: (the earlier ones, the last)."""

    def __init__(self, id, pc, regs, mem, clock):
        self.id, self.pc, self.regs, self.views, self.mem, self.clock = id, pc, list(regs), [0] * len(regs), mem, clock
        self.notes, self.hb = {}, clock
        self.coherence, self.forward, self.kids, self.monitor, self.promises, self.log = {}, {}, {}, None, frozenset(), ()
        self.old_reads = self.old_writes = self.new_reads = self.new_writes = self.control = self.release = 0
        self.single, self.start, self.created, self.heap = False, 0, 0, 0
        self.key = self.content = self.stop = None
        self.last = 0  # the view of its last write, for the instruction that made it
        self.wait, self.mixed, self.silent, self.trace = None, False, frozenset(), None
        self.sent, self.heard, self.unsent, self.fenced = None, None, 0, False

    def copy(self):
        new = Thread.__new__(Thread)
        new.__dict__.update(self.__dict__)
        new.regs, new.views, new.mem = list(self.regs), list(self.views), dict(self.mem)
        new.notes = dict(self.notes)
        new.coherence, new.forward, new.kids = dict(self.coherence), dict(self.forward), dict(self.kids)
        new.key = new.content = new.stop = None
        return new

    def everything(self):
        """The view of all that the thread did."""
        return self.old_reads | self.old_writes | self.new_reads | self.new_writes | self.control | self.release | union(self.views)

    def see(self, view):
        """All that comes later has seen `view`."""
        self.new_reads |= view
        self.new_writes |= view

    def simplify(self, runner=None):
        """Drops what makes no difference from views, so that more states are equal. Sets the key. runner: gives the order of writes."""
        if runner:
            self.new_reads, self.new_writes = runner.tidy(self.new_reads), runner.tidy(self.new_writes)
            low = self.new_reads & self.new_writes
            rest = lambda v: v and runner.tidy(v | low) & ~low
            self.views = [v and rest(v) for v in self.views]
            for name in VIEWS[:2] + VIEWS[4:]: setattr(self, name, rest(getattr(self, name)))
            self.coherence = {k: v for k, v in ((k, rest(v)) for k, v in self.coherence.items()) if v}
            self.forward = {k: (t, rest(v), x) for k, (t, v, x) in self.forward.items() if rest(at(t))}
            for w, (data, view) in self.mem.items():
                if view: self.mem[w] = data, rest(view) if type(view) is int else same([rest(v) for v in view])
            for w, (data, view, stamp) in self.notes.items():
                if view: self.notes[w] = data, rest(view) if type(view) is int else same([rest(v) for v in view]), stamp
        self.content = (self.id, self.pc, tuple(self.regs), tuple(self.views), frozenset(self.mem.items()), frozenset(self.coherence.items()),
                        frozenset(self.forward.items()), self.created, self.heap, self.log, self.clock, self.wait, self.mixed, self.silent,
                        frozenset(self.notes.items()), self.hb, self.sent, self.heard, self.unsent, self.fenced)
        self.key = (self.content, self.old_reads, self.old_writes, self.new_reads, self.new_writes, self.control, self.release,
                    self.monitor, self.promises, tuple((t, k.key) for t, k in self.kids.items()), self.single, self.start)
        return self


def same(values):
    """One value if all bytes of a word have the same, else a tuple."""
    return values[0] if len(set(values)) == 1 else tuple(values)


def known(th):
    """What a release passes on of `notes`."""
    return frozenset((w, (d, 0, stamp)) for w, (d, _, stamp) in th.notes.items())


def each(stamp):
    """The stamp of each byte."""
    return list(stamp) if stamp and type(stamp[0]) is not int else [stamp] * 8


def merge(mine, hb, notes, start):
    """Adds to the dict `mine`, known at the vector clock hb, what `notes` has that is newer. start: gives (bytes, view) of a word that `mine` does
    not have."""
    new = lambda s: s and not (len(hb) > s[0] and hb[s[0]] > s[1])
    for w, (data, _, stamp) in notes:
        old = mine.get(w)
        if old and old[2] == stamp: continue
        stamps = each(stamp)
        if not old and all(stamps) or not data or old and not old[0]:
            if new(stamps[0]) or not old: mine[w] = data, 0, stamp
            continue
        bytes_, view, before = old or (*start(w), None)
        if not bytes_: continue
        views, before = [view] * 8 if type(view) is int else list(view), each(before)
        taken = [k for k in range(8) if stamps[k] != before[k] and new(stamps[k])]
        if not taken: continue
        out = bytearray(bytes_)
        for k in taken: out[k], views[k], before[k] = data[k], 0, stamps[k]
        mine[w] = bytes(out), same(views), same(before)


def combined(a, b):
    """What a load learns from two notes: one with all that both know."""
    notes = dict(a[1])
    merge(notes, a[0], b[1], lambda w: (bytes(8), 0))
    return merged(a[0], b[0]), frozenset(notes.items())
