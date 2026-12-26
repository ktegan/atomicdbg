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
import collections, copy, itertools, time

from . import arm64, riscv64, weak_models
from .clocks import at, before, bits, passed, union
from .layout import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS, STUB, Failure, NoVerdict, OutOfTime
from .weak_memory import MAX_AHEAD, Runner, UsesOrder
from .weak_state import ORDERED, PRIVATE, RACY, Thread, Write

# How a thread can end. mem: what it changed. view: that of all that it did. kids: threads that it did not join.
End = collections.namedtuple("End", "result mem view clock kids log hb notes")

ARCHES = {"aarch64": arm64, "riscv64": riscv64}
MAX_WRITES = 200          # in the order of writes
TRACE_TIME = 60           # seconds to find the trace of a failure


def search_for(process, start_time, limit):
    """The Search for a copied program (process.py)."""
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
    first.single = True
    models = {a: m for n, m in weak_models.FUNCTIONS.items() for a in process.symbols.get(n, [])}
    return Search(emulator, models, [STUB + end], first.simplify(), start_time + limit, handles, process, arch)


class Restart(Exception):
    """The search learned something that changes earlier results."""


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
        if th.single: return PRIVATE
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

    def where_failed(self):
        """{thread: its position in the code and those of its callers}, for the threads that the failure is about."""
        return {t: [pc, *self.callers(th)] for t, pc, th in self.here}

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
                if self.first.single and self.initial is self.first: self.first = self.prologue()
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
            try: th = Runner(self, ()).proceed(self.first.copy(), ())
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
        """Looks at one order of writes after another. The writes that a thread can promise next extend it."""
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
        key = start.content, view, order
        if key not in self.results:
            th = start.copy()
            th.start, th.new_reads, th.new_writes = 0, at(view), at(view)
            self.results[key] = Alone(self, th.simplify(), order)
        r = self.results[key]
        for n in bits(start.new_reads):
            for unit in r.loads: self.notice(writes[n - 1], unit)
        return r.moved(lambda v: union((at(kept[n - 1] + 1) for n in bits(v)), start.new_reads))


class Alone(Runner):
    """All that one thread can do, on its own, for one order of the shared writes.
    ok: it can keep all promises. promises: {a write that can come next in the order: the view that it must come after}.
    able: it can keep its own promises, whatever the threads do that it creates. starts: {key: the start of a thread that it creates}.
    loads: the RACY memory that it loads, in units of 4 bytes. accesses: {4 bytes: those to ORDERED memory, also of the threads that it
    creates: (thread, hb, whether it writes, address, size, whether it synchronizes)}. Only what comes after no write ahead of the order. ends: a list of End.
    failure: a Failure or NoVerdict that it can reach, or None. stuck: it can wait for ever once no thread writes.
    limited: it or a thread that it creates was stopped at MAX_AHEAD.
    nodes: its graph, kept only while the search looks for a trace. These are then nodes: failed, where it has the failure or has created a
    thread that has it; stuck_at; ended, {End: node}; settled, one where it has kept its promises."""

    def __init__(self, search, first, order):
        super().__init__(search, order)
        self.t = first.id
        first.promises = frozenset(i for i, w in enumerate(order, 1) if w.thread == self.t and i > first.start)
        self.explore(first)

    def moved(self, change):
        """The same result for a longer order of writes, whose other writes the thread does not use. change: gives the view there."""
        new = copy.copy(self)
        new.promises = {w: change(view) for w, view in self.promises.items()}
        new.ends = [e._replace(view=change(e.view)) for e in self.ends]
        return new

    # ------------------------------------------------------------ the graph
    def explore(self, first):
        """Builds the graph of the thread's states. Then goes backwards from those where all promises are kept, since only the states that
        lead there can occur. Sets the results."""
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
        """The End of a thread. Its stack and thread data are gone. mem has only what differs from its start."""
        gone = weak_models.ranges(th.id)
        left = lambda w: not any(lo <= w < hi for lo, hi in gone)
        mem = frozenset((w, d) for w, (d, _) in th.mem.items() if first.mem.get(w, (None,))[0] != d and left(w))
        notes = frozenset((w, (d, 0, stamp)) for w, (d, _, stamp) in th.notes.items() if left(w))
        return End(th.regs[self.arch.RESULT], mem, th.everything(), passed(th.id, th.clock), tuple(th.kids.values()), th.log, passed(th.id, th.hb), notes)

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


