"""Explores every execution of a compiled test on ARM64.

The model is Promising-ARM (Pulte, Pichon-Pharabod, Kang, Lee, Hur, "Promising-ARM/RISC-V", PLDI 2019). Memory is the order of
the writes that threads share. The n-th has time n. A thread's view is a time: what it must have seen. Registers have views too,
which carry dependencies. A thread may promise a write early, if it can keep the promise whatever the other threads do.

The paper shows that all promises can come first. So the search has two parts:
- It extends the order of writes by one write at a time, in every way that a thread can promise.
- For one order, each thread runs alone (`Alone`). It chooses which writes its loads see.

A thread's states form a graph, so loops need no limit. Results go backwards through the graph.
A thread that starts gets the memory and the view of its creator. A join chooses one of the ways in which the thread can end.
Writes that no other thread can see at the same time stay out of the order (`mem`)."""
import collections, itertools, time

from . import arm64, weak_models
from .arm64 import RESULT, SP, STRONG
from .clocks import before, passed
from .layout import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS, STUB, Failure
from .process import NoVerdict

# data: bytes, or None if the memory is freed. thread: who writes.
Write = collections.namedtuple("Write", "address size data thread")
# How a thread can end. mem: what it changed. view: the time of all that it did. kids: threads that it did not join.
End = collections.namedtuple("End", "result mem view clock kids log")

MAX_WRITES = 200          # in the order of writes
MAX_AHEAD = 40            # writes that a thread makes, on its own, to show that it can keep a promise
PRIVATE_STEPS = 2000      # after so many, a thread stops at each load: it may spin on memory not yet known as shared
MAX_PRIVATE = 20_000_000  # instructions without a stop


class Restart(Exception):
    """The search learned something that changes earlier results."""


class OutOfTime(Exception):
    pass


class Thread:
    """The state of one thread. Memory in `mem` is {word address: (8 bytes, view)}; a view is a tuple of 8 if the bytes differ.
    No bytes means freed.
    coherence: {(address, size): the time that later accesses to it must not go behind}.
    forward: {(address, size): (time, view, exclusive)} of the thread's own last write: reading that gives the smaller view.
    old_reads, old_writes: the latest views of loads and stores. new_reads, new_writes: what later ones must have seen.
    control: the view of branches and addresses. release: the time of the last STLR. monitor: what the last load-exclusive saw.
    promises: the times of its writes that it has not made yet. kids: {thread: the state in which it started}.
    wait: the time since when it sleeps in a futex call. mixed: it has joined a thread, and others still run.
    silent: the states in which it wrote what was already there, since its last other write.
    alone: no other thread runs. start: the time from which the order of writes counts; `mem` has what was before."""
    __slots__ = ("id", "pc", "regs", "views", "mem", "coherence", "forward", "old_reads", "old_writes", "new_reads", "new_writes",
                 "control", "release", "monitor", "promises", "kids", "alone", "start", "created", "heap", "log", "clock", "wait", "mixed", "silent", "key", "stop")

    def __init__(self, id, pc, regs, mem, clock):
        self.id, self.pc, self.regs, self.views, self.mem, self.clock = id, pc, list(regs), [0] * len(regs), mem, clock
        self.coherence, self.forward, self.kids, self.monitor, self.promises, self.log = {}, {}, {}, None, frozenset(), ()
        self.old_reads = self.old_writes = self.new_reads = self.new_writes = self.control = self.release = 0
        self.alone, self.start, self.created, self.heap, self.key, self.stop = False, 0, 0, 0, None, None
        self.wait, self.mixed, self.silent = None, False, frozenset()

    def copy(self):
        new = Thread.__new__(Thread)
        for name in Thread.__slots__: setattr(new, name, getattr(self, name))
        new.regs, new.views, new.mem = list(self.regs), list(self.views), dict(self.mem)
        new.coherence, new.forward, new.kids = dict(self.coherence), dict(self.forward), dict(self.kids)
        new.key = new.stop = None
        return new

    def everything(self):
        """The time of all that the thread did."""
        return max(self.old_reads, self.old_writes, self.new_reads, self.new_writes, self.control, self.release, *self.views)

    def see(self, view):
        """All that comes later has seen `view`."""
        self.new_reads, self.new_writes = max(self.new_reads, view), max(self.new_writes, view)

    def simplify(self):
        """Drops views that make no difference, so that more states are equal. Sets the key."""
        low = min(self.new_reads, self.new_writes)
        if low:
            self.views = [v if v > low else 0 for v in self.views]
            for name in "old_reads", "old_writes", "control", "release":
                if getattr(self, name) <= low: setattr(self, name, 0)
            self.coherence = {k: v for k, v in self.coherence.items() if v > low}
            self.forward = {k: v for k, v in self.forward.items() if v[0] > low}
            for w, (data, view) in self.mem.items():
                if view and (view if type(view) is int else max(view)) <= low: self.mem[w] = data, 0
        self.key = (self.id, self.pc, tuple(self.regs), tuple(self.views), frozenset(self.mem.items()), frozenset(self.coherence.items()),
                    frozenset(self.forward.items()), self.old_reads, self.old_writes, self.new_reads, self.new_writes, self.control,
                    self.release, self.monitor, self.promises, tuple((t, k.key) for t, k in self.kids.items()), self.alone, self.start,
                    self.created, self.heap, self.log, self.clock, self.wait, self.mixed, self.silent)
        return self


def of(process, start_time, limit):
    """The Search for a copied program."""
    destructors = process.symbols.get("__call_tls_dtors", [0])[0]
    code, end = arm64.stub(destructors)
    memory = {**process.memory, STACKS: range(STACK * MAX_THREADS), BLOCKS: range(BLOCK * MAX_THREADS), HEAPS: range(HEAP * MAX_THREADS),
              STUB: code.ljust(4096, b"\0")}
    emulator, handles, first = arm64.Emulator(memory), [], None
    for t in range(MAX_THREADS):
        copy, thread_pointer, handle = process.thread_copy(t)
        for address, data in copy: emulator.uc.mem_write(address, data)
        handles.append((handle, thread_pointer))
    first = Thread(0, process.test, arm64.start(0, STACKS + STACK - 4096, STUB + end, process.tp), {}, (0,))
    first.alone = True
    models = {a: m for n, m in weak_models.FUNCTIONS.items() for a in process.symbols.get(n, [])}
    return Search(emulator, models, [STUB + end], first.simplify(), start_time + limit, handles)


class Search:
    """emulator: arm64.Emulator. models: {address: what replaces the function there} (weak_models.py).
    ended: the addresses where a thread has ended. first: the first thread's state. handles: (pthread_t, thread pointer) of each thread.
    sizes: of the allocated blocks."""

    arch = arm64

    def __init__(self, emulator, models, ended, first, deadline, handles=()):
        self.emulator, self.models, self.ended, self.first, self.deadline = emulator, models, frozenset(ended), first, deadline
        self.handles, self.sizes, self.starting = handles, {}, False
        self.shared = set()                               # addresses of bytes
        self.accesses = collections.defaultdict(set)      # {byte: {(thread, its clock, whether it writes)}}
        self.uses = collections.defaultdict(set)          # {thread: the words of the order of writes that it uses}
        self.whole = set()                                # threads for which the full order counts, not only their own words
        self.ids, self.parent = {}, {0: None}             # {(creator, how many it created before): thread}
        self.reached, self.orders, self.restarts = {}, 0, 0
        self.outcomes, self.complete, self.why = collections.Counter(), True, ""

    # ------------------------------------------------------------ what is shared
    def share(self, th, address, n, write):
        """Records an access. Tells whether other threads may access the memory at the same time."""
        if address >= weak_models.QUEUES: return self.use(th, address, n)
        access = th.id, th.clock, write, address, n
        shared = self.known.get(access)
        if shared is None:
            clock, new = th.clock, False
            for b in range(address, address + n):
                known = self.accesses[b]
                if b not in self.shared and any((write or wrote) and u != th.id and not before(u, other, clock) and not before(th.id, clock, other)
                                                for u, other, wrote in known):
                    self.shared.add(b)
                    new = True
                known.add((th.id, clock, write))
            if new: raise Restart
            shared = self.known[access] = any(b in self.shared for b in range(address, address + n))
        return shared and not th.alone and self.use(th, address, n)

    def use(self, th, address, n):
        """Notes that thread th uses this part of the order of writes."""
        if th.mixed: self.note_whole(th.id)
        uses = self.uses[th.id]
        first = address & ~7
        if first not in uses or address + n > first + 8:
            words = set(range(first, address + n, 8))
            if not words <= uses:
                uses |= words
                raise Restart
        return True

    def note_whole(self, t):
        if t not in self.whole:
            self.whole.add(t)
            raise Restart

    def thread_id(self, creator, index):
        """The number of the thread that `creator` starts after `index` others."""
        if (creator, index) not in self.ids:
            self.ids[creator, index] = t = len(self.parent)
            self.parent[t] = creator
        return self.ids[creator, index]

    def size(self):
        return f"{self.orders} orders of writes, {sum(r.size for r in self.results.values())} states"

    def path(self):
        return []

    here = ()

    # ------------------------------------------------------------ the order of writes
    def run(self):
        """Searches. Returns how many orders of writes end in each outcome, or raises Failure."""
        self.known, self.results, self.after = {}, {}, {}
        if self.first.alone: self.first = self.prologue()
        while True:
            self.known, self.results, self.after = {}, {}, {}
            self.outcomes, self.orders, self.complete = collections.Counter(), 0, True
            try:
                self.search()
                return self.outcomes
            except Restart: self.restarts += 1
            except OutOfTime:
                self.complete, self.why = False, "stopped at --time"
                return self.outcomes

    def prologue(self):
        """The first thread's state when it is about to start the second one. What it wrote before goes to the emulator's memory."""
        self.starting = True  # makes pthread_create wait
        while True:
            try: th = Alone(self, self.first, (), run=False).proceed(self.first.copy(), ())
            except Restart: continue
            break
        self.starting = False
        if isinstance(th.stop, NoVerdict): raise th.stop
        if th.stop: return self.first
        for w, (data, _) in th.mem.items(): self.emulator.words[w] = data
        th.mem = {}
        return th.simplify()

    def search(self):
        todo, done = [()], set()
        while todo:
            writes = todo.pop()
            key = self.identity(writes)
            if key in done: continue
            done.add(key)
            self.orders += 1
            r = self.alone(self.first, writes)
            if r.failure: raise r.failure
            if r.stuck: raise Failure(r.stuck)
            for end in r.ends:
                for logs in itertools.product(*({e.log for e in self.alone(k, writes).ends} for k in end.kids)):
                    log = sum(logs, end.log)
                    self.outcomes[tuple(sorted(x[1:] for x in log if x[0] == "saw"))] += 1
                    for what, key, *hit in log:
                        if what == "reached": self.reached[key] = self.reached.get(key, False) or hit[0]
            if len(writes) >= MAX_WRITES: self.complete, self.why = False, f"more than {MAX_WRITES} writes to shared memory"
            else: todo += [writes + (w,) for w in r.promises]

    def identity(self, writes):
        """Two orders that differ only where no thread can tell have the same identity."""
        if self.first.id in self.whole or len(self.parent) == 1: return writes
        return tuple(tuple(w for w in writes if self.used(t, w)) for t in self.parent)

    def used(self, t, w):
        return t in self.whole or any(a in self.uses[t] for a in range(w.address & ~7, w.address + w.size, 8))

    def alone(self, start, writes):
        """What thread `start.id` can do, from its start, if the shared writes are `writes`. Returns an Alone."""
        t = start.id
        if time.time() > self.deadline: raise OutOfTime
        if t in self.whole or t == self.first.id:
            key = start.key, writes
            if key not in self.results: self.results[key] = Alone(self, start.copy(), writes)
            return self.results[key]
        # Only the writes that it uses count, so many orders are the same for it.
        kept = [i for i, w in enumerate(writes) if i >= start.start and self.used(t, w)]
        view, order = sum(i < start.new_reads for i in kept), tuple(writes[i] for i in kept)
        key = start.key[:7], start.key[18:], view, order
        if key not in self.results:
            th = start.copy()
            th.start, th.new_reads, th.new_writes = 0, view, view
            self.results[key] = Alone(self, th.simplify(), order)
        return self.results[key].moved(lambda v: kept[v - 1] + 1 if v > view else start.new_reads)


class Alone:
    """All that one thread can do, on its own, for one order of the shared writes.
    ok: it can keep all promises. promises: the writes that can come next in the order. ends: a list of End.
    failure: a Failure or NoVerdict that it can reach, or None. stuck: a description, if it can wait for ever once no thread writes."""

    def __init__(self, search, first, order, run=True):
        self.search, self.emulator, self.order, self.count, self.t = search, search.emulator, order, len(order), first.id
        self.times_of, self.size = {}, 0
        first.promises = frozenset(i for i, w in enumerate(order, 1) if w.thread == self.t and i > first.start)
        if run: self.explore(first)

    def moved(self, time):
        new = Alone.__new__(Alone)
        new.ok, new.promises, new.failure, new.stuck, new.size = self.ok, self.promises, self.failure, self.stuck, self.size
        new.ends = [e._replace(view=time(e.view)) for e in self.ends]
        return new

    # ------------------------------------------------------------ the graph
    def explore(self, first):
        search = self.search
        nodes, index, self.next = [], {}, []  # nodes: (thread, writes that it made ahead of the order)

        def add(th, ahead):
            key = th.key, ahead
            if key not in index:
                index[key] = len(nodes)
                nodes.append((th, ahead))
                self.next.append([])
            return index[key]

        add(self.proceed(first.copy(), ()), ())
        at = 0
        while at < len(nodes):
            if at % 256 == 255 and time.time() > search.deadline: raise OutOfTime
            th, ahead = nodes[at]
            if th.stop is None and self.useful(th, ahead):
                for new, more, promises, spurious in self.steps(th, ahead):
                    self.next[at].append((add(new, ahead + more), promises, spurious))
            at += 1
        self.size, self.nodes = len(nodes), nodes
        previous, real = [[] for _ in nodes], [[] for _ in nodes]  # real: without spurious wakeups
        for i, out in enumerate(self.next):
            for j, _, spurious in out:
                previous[j].append(i)
                if not spurious: real[j].append(i)

        def leading_to(found, previous):
            found, todo = set(found), list(found)
            while todo:
                for i in previous[todo.pop()]:
                    if i not in found:
                        found.add(i)
                        todo.append(i)
            return found

        needed = set()  # its own threads that have promises, or whose threads have
        for w in self.order[first.start:]:
            t = w.thread
            while t is not None and search.parent[t] != self.t: t = search.parent[t]
            if t is not None: needed.add(t)
        kids = lambda th: [search.alone(k, self.order) for k in th.kids.values() if k.new_reads <= self.count]
        settled = {i for i, (th, _) in enumerate(nodes) if not th.promises and needed <= {*th.kids, *self.joined(th)} and all(k.ok for k in kids(th))}
        good = leading_to(settled, previous)
        self.ok = 0 in good
        self.promises, self.ends, self.failure, self.stuck = set(), {}, None, None
        if not self.ok: return
        writing = set()
        for i in good:
            for j, promises, spurious in self.next[i]:
                if promises and j in good:
                    self.promises.update(promises)
                    if not spurious: writing.add(i)
            for k in kids(nodes[i][0]):
                self.promises |= k.promises
                self.failure = worse(self.failure, k.failure)
        waits = {}  # {node: the thread that it wants to join}
        for i in sorted(settled):
            th, ahead = nodes[i]
            if ahead: continue
            if th.stop == "end": self.ends[self.end(th, first)] = None
            elif th.stop: self.failure = worse(self.failure, th.stop)
            elif (model := search.models.get(th.pc)) and model.name == "pthread_join":
                waits[i] = search.alone(th.kids[weak_models.joined(search, th, th.regs[0])], self.order)
        self.ends = list(self.ends)
        moving = leading_to(writing | {i for i in settled if nodes[i][0].stop} | {i for i, k in waits.items() if not k.stuck}, real)
        for i in sorted(settled):
            th, ahead = nodes[i]
            if ahead or self.stuck: continue
            others = kids(th)
            if any(not k.ends and not k.stuck for k in others): continue
            if i in waits: self.stuck = waits[i].stuck
            elif th.stop == "end": self.stuck = next((k.stuck for k in others if k.stuck), None)
            elif i not in moving:
                asleep = not any(not spurious for _, _, spurious in self.next[i]) and self.emulator.instruction(th.pc).kind == "syscall"
                self.stuck = f"deadlock: T{self.t} waits in a futex call on {{{th.regs[0]:#x}}}" if asleep else f"livelock: T{self.t} never ends"

    def useful(self, th, ahead):
        """Whether th can still keep its promises, and add to them if it has made writes ahead of the order."""
        low = max(th.control, th.new_writes)
        if ahead and low > self.count: return False
        for t in th.promises:
            w = self.order[t - 1]
            if t <= low or th.coherence and self.behind(th, w.address, w.size) >= t: return False
        return True

    def joined(self, th):
        """Threads that th.id created and that have ended."""
        return {k for (creator, n), k in self.search.ids.items() if creator == th.id and n < th.created and k not in th.kids}

    def end(self, th, first):
        gone = weak_models.ranges(th.id)
        mem = frozenset((w, d) for w, (d, _) in th.mem.items() if first.mem.get(w, (None,))[0] != d and not any(lo <= w < hi for lo, hi in gone))
        return End(th.regs[RESULT], mem, th.everything(), passed(th.id, th.clock), tuple(th.kids.values()), th.log)

    def settle(self, th):
        """The last other thread has ended. What it and th wrote is now in th's own memory."""
        now = th.everything()
        for t in range(th.start + 1, now + 1):
            w = self.order[t - 1]
            if w.address >= weak_models.QUEUES: continue
            if w.data is None: th.mem.update(dict.fromkeys(range(w.address, w.address + w.size, 8), (b"", 0)))
            else: self.put(th, w.address, w.data, 0)
        th.see(now)
        th.start, th.alone, th.mixed, th.silent, th.monitor = now, True, False, frozenset(), None

    # ------------------------------------------------------------ running
    def proceed(self, th, ahead):
        """Runs th up to its next choice. Sets th.stop if there is none: "end" or a Failure."""
        e, models, ended, count, memo = self.emulator, self.search.models, self.search.ended, 0, None
        if th.alone and th.start == self.count and not th.promises and not ahead:  # what comes now does not depend on the order
            memo = th.pc, tuple(th.regs), frozenset(th.mem.items()), th.heap, th.log, th.clock
            if known := self.search.after.get(memo):
                new = known.copy()
                new.start = new.new_reads = new.new_writes = th.start
                new.simplify().stop = known.stop
                return new
        try:
            while True:
                pc = th.pc
                if pc in ended:
                    th.stop = "end"
                    break
                if pc in models:
                    new = models[pc].run(self, th, ahead)
                    if new is None: break
                    th = new
                    continue
                i = e.instruction(pc)
                kind, regs, views = i.kind, th.regs, th.views
                count += 1
                if kind == "local" or kind == "branch":
                    out, _, th.pc = e.run(i, regs)
                    v = 0
                    for r in i.reads:
                        if views[r] > v: v = views[r]
                    for r, x in out: regs[r], views[r] = x, v
                    if v > th.control and kind == "branch": th.control = v
                elif kind == "load":
                    if count > PRIVATE_STEPS and count != 1 and not th.alone: break
                    choices = [self.choices(th, ahead, i, a, n) for a, n in self.reads(i, regs)]
                    if any(len(c) != 1 for c in choices): break
                    self.load(th, i, [c[0] for c in choices])
                elif kind == "store":
                    if any([self.search.share(th, a, n, True) for a, n in e.places(i, regs)[1]]): break
                    th.pc = i.next
                    (th, _, _), = self.store(th, ahead, i)
                elif kind == "fence":
                    v = max("R" in i.before and th.old_reads, "W" in i.before and th.old_writes)
                    if "R" in i.after: th.new_reads = max(th.new_reads, v)
                    th.new_writes, th.pc = max(th.new_writes, v), i.next
                elif kind == "nothing": th.pc = i.next
                elif kind == "isb": th.new_reads, th.pc = max(th.new_reads, th.control), i.next
                elif kind in ("exclusive", "atomic"): break
                elif kind == "trap": raise Failure("trap instruction")
                elif kind == "syscall":
                    new = weak_models.SYSCALL.run(self, th, ahead)
                    if new is None: break
                    th = new
                else: raise NoVerdict(f"the test runs {i.text}, which is not modelled")
                if count % 4096 == 0 and time.time() > self.search.deadline: raise OutOfTime
                if count > MAX_PRIVATE: raise NoVerdict(f"a thread runs {MAX_PRIVATE} instructions without a step that others can see")
        except (Failure, NoVerdict) as failure: th.stop = failure
        (lo, hi), _ = weak_models.ranges(th.id)
        for w in [w for w in th.mem if lo <= w < (hi if th.stop == "end" else th.regs[SP] & ~7)]: del th.mem[w]
        th.simplify()
        if memo and th.stop: self.search.after[memo] = th
        return th

    def steps(self, th, ahead):
        """The choices of a thread that has stopped: (its next state, its new writes, those that can be promised now, whether
        it is a spurious wakeup)."""
        model, i = self.search.models.get(th.pc), None
        if not model:
            i = self.emulator.instruction(th.pc)
            if i.kind == "syscall": model = weak_models.SYSCALL
        if model:
            return [(self.fail(c.th, c.failure) if c.failure else c.th.simplify() if c.waits else self.proceed(c.th, ahead + c.new), c.new, c.promises, c.spurious)
                    for c in model.runs(self, th, ahead)]
        try:
            if i.kind == "load":
                found = []
                for chosen in itertools.product(*[self.choices(th, ahead, i, a, n) for a, n in self.reads(i, th.regs)]):
                    new = th.copy()
                    try: self.load(new, i, chosen)
                    except (Failure, NoVerdict) as failure: new = self.fail(new, failure)
                    found.append((new, (), ()))
            else: found = {"store": self.store, "exclusive": self.store_exclusive, "atomic": self.atomic}[i.kind](th.copy(), ahead, i)
        except (Failure, NoVerdict) as failure: found = [(self.fail(th.copy(), failure), (), ())]
        return [(new if new.stop else self.proceed(new, ahead + more), more, promises, False) for new, more, promises in found]

    def fail(self, th, failure):
        th.simplify()
        th.stop, th.key = failure, (th.key, str(failure))
        return th

    # ------------------------------------------------------------ memory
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
        """(bytes, the view of each) that `mem` or the start of the test has."""
        data, views = b"", []
        for w in range(address & ~7, address + n, 8):
            d, v = th.mem.get(w) or (self.emulator.word(w), 0)
            if not d: raise Failure("use of freed memory")
            data += d
            views += [v] * 8 if type(v) is int else v
        skip = address & 7
        return data[skip:skip + n], views[skip:skip + n]

    def put(self, th, address, data, view):
        """Writes to `mem`."""
        for w in range(address & ~7, address + len(data), 8):
            lo, hi = max(address, w), min(address + len(data), w + 8)
            if hi - lo == 8 and th.mem.get(w, "x")[0]:
                th.mem[w] = data[lo - address:hi - address], view
                continue
            old, views = self.private(th, w, 8)
            views[lo - w:hi - w] = [view] * (hi - lo)
            th.mem[w] = old[:lo - w] + data[lo - address:hi - address] + old[hi - w:], views[0] if len(set(views)) == 1 else tuple(views)

    def reads(self, i, regs):
        """The parts of memory that instruction i loads. Each part is loaded at once."""
        if i.size: return ((regs[i.address[0]], i.size),)
        return self.emulator.places(i, regs)[0]

    def behind(self, th, address, n):
        """The time that accesses to these bytes must not go behind."""
        return max((v for (a, m), v in th.coherence.items() if a < address + n and address < a + m), default=0)

    def choices(self, th, ahead, i, address, n):
        """What a load of these bytes can see: [(address, bytes, view, the times of the writes it sees or None if private)]."""
        before = max([th.views[r] for r in i.address], default=0)
        before = max(before, th.new_reads, th.release if i.acquire == STRONG else 0)
        if not self.search.share(th, address, n, False):
            data, views = self.private(th, address, n)
            return [(address, data, max(before, *views), None)]
        times = [t for t in self.times(address, n, ahead) if t > th.start]
        writes = {t: self.write_at(t, ahead) for t in times}

        def view(t):
            """The view of a load that sees the write of time t."""
            w = writes[t]
            own = th.forward.get((w.address, w.size))
            return own[1] if own and own[0] == t and not (own[2] and i.acquire) else t

        out = []
        if all(w.address <= address and address + n <= w.address + w.size for w in writes.values()):
            low = max(before, self.behind(th, address, n))
            for t in [max((t for t in times if t <= low), default=0)] + [t for t in times if t > low]:
                if t:
                    w = writes[t]
                    out.append((address, w.data and w.data[address - w.address:address - w.address + n], max(before, view(t)), t))
                else:
                    data, views = self.private(th, address, n)
                    out.append((address, data, max(before, *views), 0))
            return out
        # Writes of other sizes. The load happens at one time. It sees the last write to each byte before that.
        lows = [self.behind(th, b, 1) for b in range(address, address + n)]
        last = lambda b, limit: max((t for t in times if t <= limit and writes[t].address <= b < writes[t].address + writes[t].size), default=0)
        for moment in [before] + [t for t in times if t > before]:
            seen = tuple(last(address + k, max(moment, lows[k])) for k in range(n))
            old, views = self.private(th, address, n) if 0 in seen else (bytes(n), [0] * n)
            after = max(before, *(view(t) if t else views[k] for k, t in enumerate(seen)))
            if seen != tuple(last(address + k, max(after, lows[k])) for k in range(n)): continue
            freed = any(t and writes[t].data is None for t in seen)
            data = None if freed else bytes(writes[t].data[address + k - writes[t].address] if t else old[k] for k, t in enumerate(seen))
            choice = address, data, after, seen
            if choice not in out: out.append(choice)
        return out

    def saw(self, th, i, address, n, view, times):
        """Updates th's views after a load."""
        if times is not None: th.coherence[address, n] = max(self.behind(th, address, n), view)
        if not i.noresult: th.old_reads = max(th.old_reads, view)
        th.control = max([th.control, *(th.views[r] for r in i.address)])

    def load(self, th, i, chosen):
        """Runs a load. chosen: one of the choices for each part."""
        if any(data is None for _, data, _, _ in chosen): raise Failure("use of freed memory")
        out, _, th.pc = self.emulator.run(i, th.regs, tuple((a, d) for a, d, _, _ in chosen))
        address_view = max([th.views[r] for r in i.address], default=0)
        for a, d, view, times in chosen: self.saw(th, i, a, len(d), view, times)
        if i.exclusive: th.monitor = chosen[0][0], sum(len(c[1]) for c in chosen), chosen[0][3]
        whole = max(c[2] for c in chosen)
        if i.acquire: th.see(whole)
        parts = len(chosen) // len(i.results) if i.results and i.one_by_one else 0
        views = dict(th_view for th_view in ((r, whole) for r, _ in out))
        for k, r in enumerate(i.results if parts else ()):
            if r is not None: views[r] = max(c[2] for c in chosen[k * parts:(k + 1) * parts])
        for r in i.moves_base: views[r] = address_view
        for r, _ in out:
            if r in i.data_reads: views[r] = max(views[r], th.views[r])  # keeps a part of the old value
        for r, x in out: th.regs[r], th.views[r] = x, views[r]

    def store(self, th, ahead, i):
        """The ways to run a store: (state, new writes, promise)."""
        out, writes, _ = self.emulator.run(i, th.regs, ())
        writes = [(a, d) for a, d in split(writes)]
        address_view = max([th.views[r] for r in i.address], default=0)
        parts = len(writes) // len(i.results) if i.one_by_one else 0
        whole, data_views = max([th.views[r] for r in i.data_reads], default=0), []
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
        view = max([th.views[r] for r in i.data if r is not None], default=0)
        done = []
        for new, more, promises in self.write(th, ahead, i, address, data, max(th.views[r] for r in i.address), view, monitor[2], True):
            new.monitor, new.pc = None, i.next
            if i.status is not None: new.regs[i.status], new.views[i.status] = 0, 0
            done.append((new, more, promises))
        return [(failed, (), ())] + done

    def atomic(self, th, ahead, i):
        (address, n), = self.reads(i, th.regs)
        address_view = max([th.views[r] for r in i.address], default=0)
        data_view = max([th.views[r] for r in i.data_reads], default=0)
        self.search.share(th, address, n, True)
        found = []
        for _, old, view, times in self.choices(th, ahead, i, address, n):
            if old is None: raise Failure("use of freed memory")
            out, writes, next_pc = self.emulator.run(i, th.regs, ((address, old),))
            new = th.copy()
            self.saw(new, i, address, n, view, times)
            for r, x in out: new.regs[r], new.views[r] = x, view
            new.pc = next_pc
            if i.compare:
                wanted = b"".join(((0 if r is None else th.regs[r]) & (1 << 8 * i.each) - 1).to_bytes(i.each, "little") for r in i.compare)
                if wanted != old:
                    if i.acquire: new.see(view)
                    found.append((new, (), ()))
                    continue
            data = bytearray(old)
            for a, d in writes: data[a - address:a - address + len(d)] = d
            for after, more, promises in self.write(new, ahead, i, address, bytes(data), address_view, data_view, times, False, th.old_reads):
                if i.acquire: after.see(max(view, after.old_writes if i.release else 0))
                found.append((after, more, promises))
        return found

    def write(self, th, ahead, i, address, data, address_view, data_view, seen=None, exclusive=False, old_reads=None, size=None):
        """The ways to write: (state, new writes, promises). data: None frees `size` bytes. seen: the times of the writes that the load of an atomic operation saw.
        exclusive: the thread's own writes may come between. old_reads: the loads before an atomic operation."""
        n, last = size or len(data), max(th.old_reads if old_reads is None else old_reads, th.old_writes)
        low = max(address_view, data_view, th.control, th.new_writes, last if i.release else 0)
        view = max(address_view, data_view)
        if not self.search.share(th, address, n, True):
            new = th.copy()
            self.put(new, address, data, view)
            new.old_writes, new.control = max(new.old_writes, low), max(new.control, address_view)
            if i.release == STRONG: new.release = max(new.release, low)
            return [(new, (), ())]
        low = max(low, self.behind(th, address, n))
        between = self.times(address, n, ahead)

        def allowed(t):
            if seen is None: return True
            for x in between:
                if x >= t: break
                w = self.write_at(x, ahead)
                if exclusive and w.thread == th.id: continue
                if any((seen if type(seen) is int else seen[b - address]) < x for b in range(max(address, w.address), min(address + n, w.address + w.size))): return False
            return True

        core = None
        write, out, now = Write(address, n, data, th.id), [], self.count + len(ahead) + 1
        for t in sorted(th.promises) + [now]:
            if t <= low or t != now and self.order[t - 1] != write or not allowed(t): continue
            if any(th.start < x < t and self.write_at(x, ahead).data is None for x in between):
                out.append((self.fail(th.copy(), Failure("double free" if data is None else "use of freed memory")), (), ()))
                continue
            # Writing what is there already, twice in the same state, does nothing new. So loops that do it are finite.
            earlier = max((x for x in between if x < t), default=0)
            if earlier: silent = self.write_at(earlier, ahead)[:3] == write[:3]
            else: silent = data is not None and address < weak_models.QUEUES and self.private(th, address, n)[0] == data
            if silent and core is None:
                core = hash((th.pc, tuple(th.regs), frozenset((w, d) for w, (d, _) in th.mem.items()), th.heap, th.log, th.created))
            if silent and core in th.silent: continue
            if t == now and len(ahead) >= MAX_AHEAD:
                self.search.complete, self.search.why = False, f"a thread can write more than {MAX_AHEAD} times without waiting"
                continue
            new = th.copy()
            new.silent = th.silent | {core} if silent else frozenset()
            new.coherence[address, n], new.old_writes, new.control = t, max(th.old_writes, t), max(th.control, address_view)
            if i.release == STRONG: new.release = max(new.release, t)
            new.forward[address, n] = t, view, exclusive or i.kind == "atomic"
            new.promises = th.promises - {t}
            out.append((new, (write,) if t == now else (), (write,) if t == now and low <= self.count else ()))
        return out


def worse(a, b):
    """The one to report: a failure of the test, else a step that is not modelled."""
    return a if isinstance(a, Failure) or b is None else b


def split(writes):
    """Cuts writes at 8-byte boundaries."""
    for a, d in writes:
        while d:
            n = min(len(d), 8 - a % 8)
            yield a, d[:n]
            a, d = a + n, d[n:]
