"""Explores every execution of a compiled test on ARM64 or RISC-V.

The model is Promising-ARM/RISC-V (Pulte, Pichon-Pharabod, Kang, Lee, Hur, "Promising-ARM/RISC-V", PLDI 2019). Memory is the order of
the writes that threads share. The n-th has time n. A thread's view says what it must have seen. Registers have views too, which
carry dependencies. A thread may promise a write early, if it can keep the promise whatever the other threads do.

In the paper a view is a time. Here it is the set of writes that led to it, as a number: bit n - 1 is the write of time n. The time
of a view is that of its last write (`int.bit_length`).

The paper shows that all promises can come first. So the search has two parts:
- It extends the order of writes by one write at a time, in every way that a thread can promise.
- For one order, each thread runs alone (`Alone`). It chooses which writes its loads see.

Often two writes that follow each other could also swap places, and nothing would notice. Then the search takes only the order with
the lower address first (`Search.needed`).

A thread's states form a graph, so loops need no limit. Results go backwards through the graph.
A thread that starts gets the memory and the view of its creator. A join chooses one of the ways in which the thread can end.
Writes that no other thread can see at the same time stay out of the order (`mem`).

Neither do writes that never race, such as those inside a lock (`notes`). A release store carries what its thread knows of them and an
acquire load picks it up. This is correct while no execution has a race on them (as in Dolan, Sivaramakrishnan, Madhavapeddy,
"Bounding data races in space and time", PLDI 2018). The search checks that for each order of writes. If there is a race, it
starts again with that memory in the order (`Search.check_races`)."""
import collections, itertools, time

from . import arm64, riscv64, weak_models
from .clocks import at, before, bits, merged, passed, union
from .layout import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS, STUB, Failure, Step
from .process import NoVerdict
from .stepper import STRONG

# data: bytes, or None if the memory is freed. thread: who writes. note: what a load-acquire that sees it learns: (hb, notes), or None.
Write = collections.namedtuple("Write", "address size data thread note", defaults=(None,))
# How a thread can end. mem: what it changed. view: that of all that it did. kids: threads that it did not join.
End = collections.namedtuple("End", "result mem view clock kids log hb notes")
# A step for the trace of a failure. moment: when it takes effect: (t, 0) if it is the write of time t, (t, 1) if later. kid: the thread that it starts or joins. end: how that ended.
Event = collections.namedtuple("Event", "step moment kid end", defaults=(None, None))
PRIVATE, ORDERED, RACY = 0, 1, 2  # memory that other threads: do not use at the same time; use, but never race on; race on

ARCHES = {"aarch64": arm64, "riscv64": riscv64}
MAX_WRITES = 200          # in the order of writes
MAX_AHEAD = 40            # writes that a thread makes, on its own, to show that it can keep a promise
VIEWS = "old_reads", "old_writes", "new_reads", "new_writes", "control", "release"  # those of a Thread
PRIVATE_STEPS = 2000      # after so many, a thread stops at each load: it may spin on memory not yet known as shared
MAX_PRIVATE = 20_000_000  # instructions without a stop
TRACE_TIME = 60           # seconds to find the trace of a failure


class Restart(Exception):
    """The search learned something that changes earlier results."""


class OutOfTime(Exception):
    pass


class UsesOrder(Exception):
    """The next step of a segment() uses the order of writes."""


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
    alone: no other thread runs. start: the time from which the order of writes counts; `mem` has what was before.
    trace: its Events so far, while the search looks for the trace of a failure: (the earlier ones, the last)."""

    def __init__(self, id, pc, regs, mem, clock):
        self.id, self.pc, self.regs, self.views, self.mem, self.clock = id, pc, list(regs), [0] * len(regs), mem, clock
        self.notes, self.hb = {}, clock
        self.coherence, self.forward, self.kids, self.monitor, self.promises, self.log = {}, {}, {}, None, frozenset(), ()
        self.old_reads = self.old_writes = self.new_reads = self.new_writes = self.control = self.release = 0
        self.alone, self.start, self.created, self.heap, self.key, self.stop = False, 0, 0, 0, None, None
        self.last = 0  # the view of its last write, for the instruction that made it
        self.wait, self.mixed, self.silent, self.trace = None, False, frozenset(), None
        self.sent, self.heard, self.unsent, self.fenced = None, None, 0, False

    def copy(self):
        new = Thread.__new__(Thread)
        new.__dict__.update(self.__dict__)
        new.regs, new.views, new.mem = list(self.regs), list(self.views), dict(self.mem)
        new.notes = dict(self.notes)
        new.coherence, new.forward, new.kids = dict(self.coherence), dict(self.forward), dict(self.kids)
        new.key = new.stop = None
        return new

    def everything(self):
        """The view of all that the thread did."""
        return self.old_reads | self.old_writes | self.new_reads | self.new_writes | self.control | self.release | union(self.views)

    def see(self, view):
        """All that comes later has seen `view`."""
        self.new_reads |= view
        self.new_writes |= view

    def simplify(self, alone=None):
        """Drops what makes no difference from views, so that more states are equal. Sets the key. alone: gives the order of writes."""
        if alone:
            self.new_reads, self.new_writes = alone.tidy(self.new_reads), alone.tidy(self.new_writes)
            low = self.new_reads & self.new_writes
            rest = lambda v: v and alone.tidy(v | low) & ~low
            self.views = [v and rest(v) for v in self.views]
            for name in VIEWS[:2] + VIEWS[4:]: setattr(self, name, rest(getattr(self, name)))
            self.coherence = {k: v for k, v in ((k, rest(v)) for k, v in self.coherence.items()) if v}
            self.forward = {k: (t, rest(v), x) for k, (t, v, x) in self.forward.items() if rest(at(t))}
            for w, (data, view) in self.mem.items():
                if view: self.mem[w] = data, rest(view) if type(view) is int else same([rest(v) for v in view])
            for w, (data, view, stamp) in self.notes.items():
                if view: self.notes[w] = data, rest(view) if type(view) is int else same([rest(v) for v in view]), stamp
        self.key = (self.id, self.pc, tuple(self.regs), tuple(self.views), frozenset(self.mem.items()), frozenset(self.coherence.items()),
                    frozenset(self.forward.items()), self.old_reads, self.old_writes, self.new_reads, self.new_writes, self.control,
                    self.release, self.monitor, self.promises, tuple((t, k.key) for t, k in self.kids.items()), self.alone, self.start,
                    self.created, self.heap, self.log, self.clock, self.wait, self.mixed, self.silent, frozenset(self.notes.items()), self.hb,
                    self.sent, self.heard, self.unsent, self.fenced)
        return self


def of(process, start_time, limit):
    """The Search for a copied program."""
    arch, destructors = ARCHES[process.machine], process.symbols.get("__call_tls_dtors", [0])[0]
    code, end = arch.stub(destructors)
    memory = {**process.memory, STACKS: range(STACK * MAX_THREADS), BLOCKS: range(BLOCK * MAX_THREADS), HEAPS: range(HEAP * MAX_THREADS),
              STUB: code.ljust(4096, b"\0")}
    emulator, handles = arch.Emulator(memory), []
    for t in range(MAX_THREADS):
        copy, thread_pointer, handle = process.thread_copy(t)
        for address, data in copy: emulator.uc.mem_write(address, data)
        handles.append((handle, thread_pointer))
    first = Thread(0, process.test, arch.start(0, STACKS + STACK - 4096, STUB + end, process.tp), {}, (0,))
    for r, name in arch.CONSTANTS.items(): first.regs[r] = process.symbols.get(name, [0])[0]
    first.alone = True
    models = {a: m for n, m in weak_models.FUNCTIONS.items() for a in process.symbols.get(n, [])}
    return Search(emulator, models, [STUB + end], first.simplify(), start_time + limit, handles, process, arch)


class Search:
    """arch: arm64 or riscv64. emulator: arch.Emulator. models: {address: what replaces the function there} (weak_models.py).
    ended: the addresses where a thread has ended. first: the first thread's state. handles: (pthread_t, thread pointer) of each thread.
    sizes: of the allocated blocks. process: gives names to addresses. here: (thread, address of its next instruction, its state) for the
    threads that a failure is about."""

    def __init__(self, emulator, models, ended, first, deadline, handles=(), process=None, arch=arm64):
        self.arch = arch
        self.emulator, self.models, self.ended, self.first, self.deadline = emulator, models, frozenset(ended), first, deadline
        self.handles, self.sizes, self.starting, self.process = handles, {}, False, process
        self.tracing, self.events, self.here, self.initial = False, [], [], first
        self.apart = False                                # in a segment()
        self.shared, self.racy = set(), set()             # addresses of bytes that are not PRIVATE, and that are RACY
        self.accesses = collections.defaultdict(set)      # {byte: {(thread, its clock, whether it writes)}}
        self.uses = collections.defaultdict(set)          # {thread: the words of the order of writes that it uses}
        self.whole = set()                                # threads for which the full order counts, not only their own words
        self.ids, self.parent = {}, {0: None}             # {(creator, how many it created before): thread}
        self.reached, self.orders, self.restarts = {}, 0, 0
        self.outcomes, self.complete, self.why = collections.Counter(), True, ""
        self.todo = []            # orders of writes to look at
        self.noticed = set()      # {(address, thread, 4 bytes)}: a load of them came after seeing that thread's write to the address
        self.waiting = collections.defaultdict(list)  # {the same: orders of writes that are needed only then}

    # ------------------------------------------------------------ what is shared
    def share(self, th, address, n, write):
        """Records an access. Returns what the memory is: PRIVATE, ORDERED or RACY."""
        if address >= weak_models.QUEUES: return self.use(th, address, n)
        access = th.id, th.clock, write, address, n
        kind = self.known.get(access)
        if kind is None:
            clock, new = th.clock, False
            for b in range(address, address + n):
                known = self.accesses[b]
                if b not in self.shared and any((write or wrote) and u != th.id and not before(u, other, clock) and not before(th.id, clock, other)
                                                for u, other, wrote in known):
                    self.shared.add(b)
                    new = True
                known.add((th.id, clock, write))
            for found in self.shared, self.racy:  # all bytes of an access are of one kind
                part = found.intersection(range(address, address + n))
                if part and len(part) < n:
                    found.update(range(address, address + n))
                    new = True
            if new: raise Restart
            kind = self.known[access] = RACY if address in self.racy else ORDERED if address in self.shared else PRIVATE
        if th.alone: return PRIVATE
        return self.use(th, address, n) if kind == RACY else kind

    def use(self, th, address, n):
        """Notes that thread th uses this part of the order of writes."""
        if self.apart: raise UsesOrder
        if th.mixed: self.note_whole(th.id)
        uses = self.uses[th.id]
        first = address & ~7
        if first not in uses or address + n > first + 8:
            words = set(range(first, address + n, 8))
            if not words <= uses:
                uses |= words
                raise Restart
        return RACY

    def check_races(self, r):
        """Looks for two accesses to ORDERED memory that nothing orders. That memory becomes RACY. A race on a lock causes others on
        what it protects. So if there are races with synchronizing accesses, only those count: the search starts again anyway."""
        found = [], []
        for accesses in r.accesses.values():
            if len({a[0] for a in accesses}) < 2: continue
            for (t, hb, write, address, n, sync), (u, other, wrote, start, size, synced) in itertools.combinations(accesses, 2):
                if t != u and (write or wrote) and address < start + size and start < address + n and not before(t, hb, other) and not before(u, other, hb):
                    found[not (sync or synced)].extend((range(address, address + n), range(start, start + size)))
        if races := found[0] or found[1]:
            self.racy.update(*races)
            raise Restart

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

    # ------------------------------------------------------------ the trace of a failure
    def explain(self, writes):
        """Runs the threads again for one order of writes and notes their steps. Sets `events` and `here` for the execution that fails.
        Returns the failure, or None if it finds none."""
        self.tracing, self.deadline = True, time.time() + TRACE_TIME
        self.whole.update(self.parent)  # so that all threads count time in the same way
        root = None
        while not root:
            self.known, self.results = {}, {}
            try: root = self.alone(self.initial, writes)
            except Restart: pass  # what the first thread did before it had company also tells which memory is shared
            except OutOfTime: return None
        if not root.failure and not root.stuck: return None
        failure, self.executed, self.waits = root.failure, {}, []
        self.follow(root, root.failed if failure else root.stuck_at, "failure" if failure else "stuck")
        self.events = in_order(self.executed)
        return failure or Failure(self.waiting_text())

    def follow(self, r, i, want, joined=False):
        """Adds the steps of a thread up to node i of its graph, and those of the threads that it creates. want: "failure" or "stuck" if this
        thread or one of those must get there. joined: its creator deals with the threads that it leaves behind."""
        th = r.nodes[i][0]
        events, trace = [], th.trace
        while trace:
            trace, event = trace
            events.append(event)
        self.executed[th.id] = events = events[::-1]
        for e in events:
            if e.end:
                kid = self.alone(e.kid, r.order)
                self.follow(kid, kid.ended[e.end], None, True)
        if joined: return
        if want == "failure" and th.stop is r.failure:
            self.here.append((th.id, th.pc, th))
            want = None
        elif want == "stuck" and th.stop != "end":
            self.here.append((th.id, th.pc, th))
            self.waits.append(th)
        for kid in th.kids.values():
            if kid.new_reads >> r.count: continue
            k = self.alone(kid, r.order)
            if want == "failure" and k.failure is r.failure:
                self.follow(k, k.failed, want)
                want = None
            elif want == "stuck" and k.stuck: self.follow(k, k.stuck_at, want)
            else: self.follow(k, k.settled, None)

    def waiting_text(self):
        joining = lambda th: th.pc in self.models
        if spinning := [f"T{th.id}" for th in self.waits if not joining(th) and not th.wait]: return f"livelock: {', '.join(spinning)} never ends"
        where = lambda th: self.models[th.pc].name if joining(th) else f"a futex call on {self.name(th.regs[self.arch.ARGUMENTS[0]])}"
        return "deadlock: " + ", ".join(f"T{th.id} waits in {where(th)}" for th in self.waits)

    def name(self, address):
        return self.process.describe(address) if self.process else hex(address)

    def path(self):
        """The Steps up to the failure, in the order in which they take effect."""
        return self.events

    def callers(self, th):
        """Addresses in the functions that called the code which th runs. They are what looks like a return address, so some may be wrong."""
        words, sp = [th.regs[self.arch.LR]], th.regs[self.arch.SP] & ~7
        for w in range(sp, min(sp + 1024, STACKS + (th.id + 1) * STACK), 8):
            data = (th.notes.get(w) or th.mem.get(w) or (self.emulator.word(w),))[0]
            words.append(int.from_bytes(data, "little"))
        return [a - 1 for a in words if self.process.is_code(a)]

    # ------------------------------------------------------------ the order of writes
    def run(self):
        """Searches. Returns how many orders of writes end in each outcome, or raises Failure."""
        while True:
            self.known, self.results, self.segments = {}, {}, {}
            self.outcomes, self.orders, self.complete = collections.Counter(), 0, True
            try:
                if self.first.alone and self.initial is self.first: self.first = self.prologue()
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
        self.initial = self.first.copy()
        self.initial.mem.update((w, (self.emulator.word(w), 0)) for w in th.mem)
        self.initial.simplify()
        for w, (data, _) in th.mem.items(): self.emulator.words[w] = data
        th.mem = {}
        return th.simplify()

    def search(self):
        done = set()
        self.todo, self.waiting = [()], collections.defaultdict(list)
        while self.todo:
            writes = self.todo.pop()
            key = self.identity(writes), writes[-1:]
            if key in done: continue
            done.add(key)
            self.orders += 1
            r = self.alone(self.first, writes)
            self.check_races(r)
            if isinstance(r.failure, NoVerdict): raise r.failure
            if r.limited: self.complete, self.why = False, f"a thread can write more than {MAX_AHEAD} times without waiting"
            if r.failure or r.stuck:
                raise self.explain(writes) or r.failure or Failure("deadlock or livelock")
            for end in r.ends:
                for log in self.logs(end, writes):
                    self.outcomes[tuple(sorted(x[1:] for x in log if x[0] == "saw"))] += 1
                    for what, key, *hit in log:
                        if what == "reached": self.reached[key] = self.reached.get(key, False) or hit[0]
            if self.dead(writes, r): continue
            if len(writes) >= MAX_WRITES: self.complete, self.why = False, f"more than {MAX_WRITES} writes to shared memory"
            else:
                for w, view in r.promises.items():
                    if self.needed(writes, w, view): self.todo.append(writes + (w,))

    def logs(self, end, writes):
        """What a thread that ends like this can log, together with the threads that it leaves behind, and those that they leave."""
        left = [{log for e in self.alone(k, writes).ends for log in self.logs(e, writes)} for k in end.kids]
        return {sum(logs, end.log) for logs in itertools.product(*left)}

    def dead(self, writes, r):
        """Whether two threads can keep their promises only if they are the next to write to the same place, as when both have
        promised what they do inside a lock. Then no execution has this order of writes. The test for one thread is another
        write there, with the value that is there already: a promise that needs the old write cannot come after the new one."""
        places, writers = collections.defaultdict(set), {w.thread for w in writes}
        for w in r.promises:
            if w.thread in writers and w.data is not None: places[w.address, w.size].add(w.thread)
        for (address, n), threads in places.items():
            if len(threads) < 2: continue
            needing = 0
            old = next((w for w in reversed(writes) if w.address < address + n and address < w.address + w.size), None)
            if old and (old[:2] != (address, n) or old.data is None): continue
            for t in threads:
                starts = [self.first] if t == self.first.id else [k for k in r.starts.values() if k.id == t]
                tests = [(k, old.data if old else self.at_start(k, address, n)) for k in starts]
                trials = [data and self.alone(k, writes + (Write(address, n, data, None),)) for k, data in tests]
                needing += bool(trials) and all(trial and not trial.able and not trial.limited for trial in trials)
            if needing > 1: return True
        return False

    def at_start(self, th, address, n):
        """The bytes that th finds there if no thread has written to them in the order, or None if they are freed."""
        if address >= weak_models.QUEUES: return bytes(1)
        w = address & ~7
        word = (th.notes.get(w) or th.mem.get(w) or (self.emulator.word(w),))[0]
        return word and word[address & 7:(address & 7) + n]

    def needed(self, writes, w, view):
        """Whether to look at the order with `w` after `writes`. If w and the last write use different memory and nothing puts them in
        this order, then the swapped order gives the same executions. There are three reasons for the order: the address (one of
        the two orders must stay), w comes after the last write in its own thread (`view`), or a thread sees the last write and
        then loads what was there before w. The search may learn the third one later."""
        if not writes: return True
        last = writes[-1]
        if w.address + w.size > last.address or view >> len(writes) - 1 & 1: return True
        keys = [(last.address, last.thread, unit) for unit in range(w.address & ~3, w.address + w.size, 4)]
        if any(k in self.noticed for k in keys): return True
        for k in keys: self.waiting[k].append(writes + (w,))
        return False

    def notice(self, write, unit):
        """A thread has seen `write`, and what it loads from the 4 bytes at `unit` must not be older."""
        key = write.address, write.thread, unit
        if key not in self.noticed:
            self.noticed.add(key)
            self.todo += self.waiting.pop(key, ())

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
        first = start.new_reads.bit_length()
        view, order = sum(i < first for i in kept), tuple(writes[i] for i in kept)
        key = start.key[:7], start.key[18:], view, order
        if key not in self.results:
            th = start.copy()
            th.start, th.new_reads, th.new_writes = 0, at(view), at(view)
            self.results[key] = Alone(self, th.simplify(), order)
        r = self.results[key]
        for n in bits(start.new_reads):
            for unit in r.loads: self.notice(writes[n - 1], unit)
        return r.moved(lambda v: union((at(kept[n - 1] + 1) for n in bits(v)), start.new_reads))


class Alone:
    """All that one thread can do, on its own, for one order of the shared writes.
    ok: it can keep all promises. promises: {a write that can come next in the order: the view that it must come after}.
    able: it can keep its own promises, whatever the threads do that it creates. starts: {key: the start of a thread that it creates}.
    loads: the RACY memory that it loads, in units of 4 bytes. accesses: {4 bytes: those to ORDERED memory, also of the threads that it
    creates: (thread, hb, whether it writes, address, size, whether it synchronizes)}. Only what comes after no write ahead of the order. ends: a list of End.
    failure: a Failure or NoVerdict that it can reach, or None. stuck: it can wait for ever once no thread writes.
    limited: it or a thread that it creates was stopped at MAX_AHEAD.
    nodes: its graph, kept only while the search looks for a trace. These are then nodes: failed, where it has the failure or has created a
    thread that has it; stuck_at; ended, {End: node}; settled, one where it has kept its promises."""

    def __init__(self, search, first, order, run=True):
        self.arch = search.arch
        self.search, self.emulator, self.order, self.count, self.t = search, search.emulator, order, len(order), first.id
        self.times_of, self.tidied, self.size, self.loads, self.seen = {}, {}, 0, set(), set()
        self.accesses, self.trace, self.limited = collections.defaultdict(set), None, False
        first.promises = frozenset(i for i, w in enumerate(order, 1) if w.thread == self.t and i > first.start)
        if run: self.explore(first)

    def moved(self, change):
        """The same for the full order of writes. change: gives the view there."""
        new = Alone.__new__(Alone)
        new.accesses = self.accesses
        new.ok, new.failure, new.stuck, new.size, new.loads, new.able = self.ok, self.failure, self.stuck, self.size, self.loads, self.able
        new.limited, new.promises = self.limited, {w: change(view) for w, view in self.promises.items()}
        new.ends = [e._replace(view=change(e.view)) for e in self.ends]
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
        self.size = len(nodes)
        if search.tracing: self.nodes = nodes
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
        kids = lambda th: [self.kid(k) for k in th.kids.values() if not k.new_reads >> self.count]
        settled = {i for i, (th, _) in enumerate(nodes) if not th.promises and needed <= {*th.kids, *self.joined(th)} and all(k.ok for k in kids(th))}
        good = leading_to(settled, previous)
        self.ok = 0 in good
        self.able = self.ok or 0 in leading_to({i for i, (th, _) in enumerate(nodes) if not th.promises}, previous)
        self.promises, self.ends, self.failure, self.stuck, self.starts = {}, {}, None, False, {}
        if not self.ok: return
        writing, added = set(), set()

        def promise(writes):
            for w, view in writes: self.promises[w] = self.promises.get(w, 0) | view

        for i in good:
            for j, promises, spurious in self.next[i]:
                if promises and j in good:
                    promise(promises)
                    if not spurious: writing.add(i)
            self.starts.update((k.key, k) for k in nodes[i][0].kids.values() if not k.new_reads >> self.count)
            for k in kids(nodes[i][0]):
                if id(k.accesses) in added: continue
                added.add(id(k.accesses))
                promise(k.promises.items())
                self.loads |= k.loads
                for unit, found in k.accesses.items(): self.accesses[unit] |= found
        waits = {}  # {node: the thread that it wants to join}
        for i in sorted(settled):
            th, ahead = nodes[i]
            if ahead: continue
            # A thread that it created fails only if this one has kept its promises too: it may have to join that thread first.
            for failure in [th.stop if th.stop != "end" else None, *(k.failure for k in kids(th))]:
                if failure and worse(self.failure, failure) is not self.failure: self.failure, self.failed = failure, i
            if th.stop == "end": self.ends.setdefault(self.end(th, first), i)
            elif th.stop: pass
            elif (model := search.models.get(th.pc)) and model.name == "pthread_join":
                waits[i] = self.kid(th.kids[weak_models.joined(search, th, th.regs[self.arch.RESULT])])
        self.ended, self.ends = self.ends, list(self.ends)
        self.settled = min((i for i in settled if not nodes[i][1]), default=0)
        moving = leading_to(writing | {i for i in settled if nodes[i][0].stop} | {i for i, k in waits.items() if not k.stuck}, real)
        for i in sorted(settled):
            th, ahead = nodes[i]
            if ahead or self.stuck: continue
            others = kids(th)
            if any(not k.ends and not k.stuck for k in others): continue
            if i in waits: self.stuck = waits[i].stuck
            elif th.stop == "end": self.stuck = any(k.stuck for k in others)
            else: self.stuck = i not in moving
            self.stuck_at = i

    def kid(self, start):
        """What a thread that this one creates can do, for the same order."""
        r = self.search.alone(start, self.order)
        self.limited |= r.limited
        return r

    def useful(self, th, ahead):
        """Whether th can still keep its promises, and add to them if it has made writes ahead of the order."""
        low = (th.control | th.new_writes).bit_length()
        if ahead and low > self.count: return False
        for t in th.promises:
            w = self.order[t - 1]
            if t <= low or self.behind(th, w.address, w.size) >> t - 1: return False
        return True

    def joined(self, th):
        """Threads that th.id created and that have ended."""
        return {k for (creator, n), k in self.search.ids.items() if creator == th.id and n < th.created and k not in th.kids}

    def end(self, th, first):
        gone = weak_models.ranges(th.id)
        left = lambda w: not any(lo <= w < hi for lo, hi in gone)
        mem = frozenset((w, d) for w, (d, _) in th.mem.items() if first.mem.get(w, (None,))[0] != d and left(w))
        notes = frozenset((w, (d, 0, stamp)) for w, (d, _, stamp) in th.notes.items() if left(w))
        return End(th.regs[self.arch.RESULT], mem, th.everything(), passed(th.id, th.clock), tuple(th.kids.values()), th.log, passed(th.id, th.hb), notes)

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
        th.start, th.alone, th.mixed, th.silent, th.monitor = now, True, False, frozenset(), None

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
        for known in th.mem, th.notes:
            for w in [w for w in known if lo <= w < (hi if th.stop == "end" else th.regs[self.arch.SP] & ~7)]: del known[w]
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
        key = (th.id, th.pc, tuple(th.regs), th.hb, th.sent, th.heard, th.unsent, th.fenced, th.clock, th.heap, th.log, th.alone, tuple(start.views),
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
                    if count > PRIVATE_STEPS and not th.alone: return th, count, True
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
            elif th.heard != note: th.heard = joined(th.heard, note) if th.heard else note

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
            if t and (old := self.write_at(t, ahead).note): note = joined(old, note) if note else old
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


def in_order(events):
    """The Steps of all threads in the order in which they take effect. events: {thread: its Events in the order of the program}. A step that
    takes effect before an earlier one of its thread gets that one as `over`."""
    waiting = {}
    for t, own in events.items():
        moments, queue = {}, []
        for e in own:
            step, moment = e.step, max(e.moment, max((moments.get(a, (0, 0)) for a, _ in e.step.reads + e.step.writes), default=(0, 0)))
            for a, _ in step.writes: moments[a] = moment
            over = next((old.step for old, m in queue if m > moment and old.step.reads + old.step.writes), None)
            queue.append((e._replace(step=step._replace(over=over)), moment))
        waiting[t] = sorted(queue, key=lambda x: x[1])
    starts, out, last = {e.kid.id for own in events.values() for e in own if e.kid and not e.end}, [], None

    def ready(t):
        event = waiting[t][0][0]
        return t not in starts and not (event.end and waiting.get(event.kid.id))

    while any(waiting.values()):
        left = [t for t in waiting if waiting[t]]
        last = min([t for t in left if ready(t)] or left, key=lambda t: (waiting[t][0][1], t != last, t))
        event, _ = waiting[last].pop(0)
        if event.kid and not event.end: starts.discard(event.kid.id)
        out.append(event.step)
    return out


def worse(a, b):
    """The one to report: a failure of the test, else a step that is not modelled."""
    return a if isinstance(a, Failure) or b is None else b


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


def joined(a, b):
    """What a load learns from two notes."""
    notes = dict(a[1])
    merge(notes, a[0], b[1], lambda w: (bytes(8), 0))
    return merged(a[0], b[0]), frozenset(notes.items())


def split(writes):
    """Cuts writes at 8-byte boundaries."""
    for a, d in writes:
        while d:
            n = min(len(d), 8 - a % 8)
            yield a, d[:n]
            a, d = a + n, d[n:]
