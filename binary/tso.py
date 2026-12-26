"""Explores every execution of a compiled test on x86-TSO.

Each thread has a store buffer. A state is explored once, so loops need no limit. The search chooses the order of
- the loads of shared memory,
- the instructions that empty the store buffer, thread starts, joins and system calls,
- the moments when the oldest store of a buffer reaches memory.
Xavier has the same machine: a store buffer per thread, with "the oldest store reaches memory" as a step of its own, and no
choice where a step touches nothing shared.

A word is shared if one thread writes it, another uses it, and no thread start or join orders the two. The search begins
with no shared words, and begins again whenever it finds a new one."""
import collections, hashlib, itertools, marshal, struct, time

from . import tso_models
from .clocks import before, merged, passed
from .layout import MAX_THREADS, STACK, STACKS, Failure, NoVerdict, OutOfTime, Step
from .x86 import DONE, R, Emulator, words

# buffer: ((address, bytes, address of the instruction), ...), the oldest store first.
# pending: the shared words that the next load reads, if they are several. Each is loaded on its own.
# latched: ((address, bytes), ...), those that are loaded.
# wait: None, or (futex address, whether it has a timeout). heap: bytes allocated so far.
# clock: a vector clock that counts the threads which each thread has started.
Thread = collections.namedtuple("Thread", "regs clock buffer latched pending wait heap", defaults=((), (), (), None, 0))
# mem: {word address: 8 bytes}, what differs from the start. freed: {word address: thread that freed it}. log: ADBG_OBSERVE.
State = collections.namedtuple("State", "threads mem freed log")
PRIVATE_STEPS = 2000      # after so many, a thread stops at its next load: it may spin on a word not yet known as shared
MAX_PRIVATE = 20_000_000  # instructions without a stop


class NewSharedWord(Exception):
    """An access shows that a word is shared. The search must start again, since it took earlier accesses to it for private ones."""


class Search:
    """The search for one test. run() does it. It goes depth first: enter() goes to a state, moves() lists the steps from there, and take()
    makes one. Between two such steps, advance() runs a thread as far as nothing that it does matters to others.
    threads, freed, log: as in State, for the current one. The emulator has its memory. created: threads that must run to their first step.
    reached: {ADBG_REACHABLE: whether an execution got there}.
    parents: {state: (the one before it, the Step)}, for the trace. sources: {state: all that lead to it}, for check_progress()."""

    def __init__(self, process, start_time, limit):
        self.process, self.emulator, self.deadline = process, Emulator(process), start_time + limit
        self.shared, self.accesses = set(), collections.defaultdict(set)  # {word: {(thread, its clock, whether it writes)}}
        self.models = {a: m for n, m in tso_models.FUNCTIONS.items() for a in process.symbols.get(n, [])}
        self.threads, self.freed, self.log, self.created, self.reached = [], {}, (), [], {}
        self.here = []  # (thread, address of its next instruction, of its stack) for the threads that a failure is about

    # ------------------------------------------------------------ memory, as thread t sees it
    def share(self, t, address, n, write):
        """Records an access. Returns the words of it that are shared."""
        clock, shared = self.threads[t].clock, []
        for w in words(address, n):
            known = self.accesses[w]
            if (t, clock, write) not in known:
                if w not in self.shared and any((write or wrote) and u != t and not before(u, other, clock) and not before(t, clock, other)
                                                for u, other, wrote in known):
                    self.shared.add(w)
                    raise NewSharedWord
                known.add((t, clock, write))
            if w in self.shared: shared.append(w)
        return shared

    def check_alive(self, address, n):
        if self.freed and any(w in self.freed for w in words(address, n)): raise Failure("use of freed memory")

    def load(self, t, address, n):
        self.share(t, address, n, False)
        self.check_alive(address, n)
        out = bytearray(self.emulator.read(address, n))
        for a, d, _ in self.threads[t].buffer:
            for i, b in enumerate(d):
                if address <= a + i < address + n: out[a + i - address] = b
        return bytes(out)

    def store(self, t, address, data, rip=0, at_once=False):
        """Puts a store into thread t's buffer. One that no other thread can see goes to memory at once. at_once: this one
        does so too. The buffer must then be empty."""
        self.check_alive(address, len(data))
        if self.share(t, address, len(data), True) and not at_once:
            th = self.threads[t]
            self.threads[t] = th._replace(buffer=th.buffer + ((address, data, rip),))
        else: self.emulator.write(address, data)

    def free(self, t, address, size):
        block = words(address, max(size, 1))
        if any(w in self.freed for w in block): raise Failure("double free")
        self.share(t, address, max(size, 1), True)
        self.freed = {**self.freed, **dict.fromkeys(block, t)}
        self.emulator.forget(address, address + size)

    # ------------------------------------------------------------ threads
    def new_thread(self, creator, function, argument):
        t = len(self.threads)
        if t == MAX_THREADS: raise NoVerdict(f"more than {MAX_THREADS} threads")
        parent = self.threads[creator]
        clock = passed(creator, parent.clock)
        self.threads.append(Thread(self.emulator.start(t, function, argument), clock + (0,) * (t + 1 - len(clock))))
        self.threads[creator] = parent._replace(clock=clock)
        self.created.append(t)
        return self.emulator.thread_pointers[t]

    def join(self, t, target):
        """Orders all that thread `target` did before what thread t does next."""
        self.threads[t] = self.threads[t]._replace(clock=merged(self.threads[t].clock, passed(target, self.threads[target].clock)))

    def wake(self, t, result):
        self.threads[t] = self.threads[t]._replace(regs=returned(self.threads[t].regs, result), wait=None)
        self.created.append(t)

    def advance(self, t, visible, woken=()):
        """Runs thread t up to its next visible step. visible: the first one may be visible. Returns that one's Step."""
        e, th = self.emulator, self.threads[t]
        e.set_regs(th.regs)
        first, count, event = visible, 0, None
        while True:
            rip = e.get_regs()[0]
            if rip == DONE: break
            model, self.here = self.models.get(rip), [(t, rip, e.get_regs()[R["rsp"]])]
            kind, text, _, n = ("model", model.name, 0, 1) if model else e.instruction(rip)
            if kind == "unknown": raise NoVerdict(f"the test runs {text}")
            if kind == "trap": raise Failure("trap instruction")
            if kind == "local": e.run(rip, n, ())
            elif kind == "syscall" or kind == "model" and model.at_once:
                if not first and not (model and not self.threads[t].buffer and model.at_once(self, self.settled(t))): break
                if first: event = self.step = Step(t, model.name if model else tso_models.syscall_name(e.get_regs()), rip, (), ())
                regs = e.get_regs()
                self.threads[t] = self.threads[t]._replace(regs=regs)
                if model: result = model.act(self, t, *(regs[R[r]] for r in ("rdi", "rsi", "rdx", "rcx")))
                else: result = tso_models.syscall(self, t, regs, woken)
                if result is None: return event
                e.set_regs(self.leave(t, regs, result) if model else returned(regs, result))
            elif kind == "model":
                regs = e.get_regs()
                e.set_regs(self.leave(t, regs, model.act(self, t, *(regs[R[r]] for r in ("rdi", "rsi", "rdx", "rcx")))))
            else:
                stop = count > PRIVATE_STEPS and not first
                done = self.access(t, rip, kind, first, stop)
                if done is None: break
                if first: event = self.step = done
            first = False
            count += n
            if count % 1024 < n and time.time() > self.deadline: raise OutOfTime
            if count > MAX_PRIVATE: raise NoVerdict(f"a thread runs {MAX_PRIVATE} instructions without a step that others can see")
        self.rest(t)
        return event

    def settled(self, t):
        """Thread t, whose registers are now up to date."""
        self.threads[t] = self.threads[t]._replace(regs=self.emulator.get_regs())
        return t

    def leave(self, t, regs, result):
        """The registers after a modelled function returns."""
        regs, sp = list(regs), regs[R["rsp"]]
        regs[R["rip"]], regs[R["rsp"]] = struct.unpack("<Q", self.load(t, sp, 8))[0], sp + 8
        regs[R["rax"]] = result & (1 << 64) - 1
        return tuple(regs)

    def access(self, t, rip, kind, visible, stop):
        """Runs an instruction that accesses memory. If others can see that and `visible` is not set, undoes it and returns
        None. stop: a load counts as visible."""
        e, th = self.emulator, self.threads[t]
        before = e.get_regs()
        e.run(rip, 1, [(a, d) for a, d, _ in th.buffer] + list(th.latched))
        reads, writes = list(e.reads), list(e.writes)
        for a, n in reads: self.check_alive(a, n)
        for a, d in writes: self.check_alive(a, len(d))
        loaded = sorted({w for a, n in reads for w in self.share(t, a, n, False)})
        stored = [bool(self.share(t, a, len(d), True)) for a, d in writes]
        if kind == "barrier": seen = loaded or any(stored) or th.buffer
        else: seen = loaded or stop and reads
        if seen and not visible:
            e.set_regs(before)
            if kind != "barrier" and len(loaded) > 1: self.threads[t] = th._replace(pending=tuple(loaded))
            return None
        event = Step(t, "run", rip, tuple((a, self.seen(th, a, n)) for a, n in reads), tuple(writes))
        if kind == "barrier":
            for a, d in writes: e.write(a, d)
        else:
            for (a, d), shared in zip(writes, stored):
                if shared: self.store(t, a, d, rip)
                else: e.write(a, d)
        if th.latched or th.pending: self.threads[t] = self.threads[t]._replace(latched=(), pending=())
        return event

    def seen(self, th, address, n):
        """What thread th sees at an address."""
        out = bytearray(self.emulator.read(address, n))
        for a, d in [(a, d) for a, d, _ in th.buffer] + list(th.latched):
            for i, b in enumerate(d):
                if address <= a + i < address + n: out[a + i - address] = b
        return bytes(out)

    def rest(self, t):
        """Saves the registers of a thread that stops. Forgets what is dead: the stack below its red zone, and for a thread
        that has ended all but its result."""
        e, regs = self.emulator, self.emulator.get_regs()
        stack = STACKS + t * STACK
        if regs[0] == DONE:
            e.forget(stack, stack + STACK)
            regs = tuple(r if i in (R["rip"], R["rbx"]) else 0 for i, r in enumerate(regs))
        else: e.forget(stack, regs[R["rsp"]] - 128 & ~7)
        self.threads[t] = self.threads[t]._replace(regs=regs)

    # ------------------------------------------------------------ states
    def enter(self, s):
        self.threads, self.freed, self.log, self.created = list(s.threads), s.freed, s.log, []
        self.emulator.set_memory(s.mem)

    def state(self):
        """The current state, once the threads that were started or woken have run to their first visible step."""
        for t in self.created: self.advance(t, False)
        return State(tuple(self.threads), dict(self.emulator.mem), self.freed, self.log)

    def moves(self, s):
        """The steps possible in state s, which is the current one: (thread, what, argument)."""
        for t, th in enumerate(s.threads):
            if th.buffer: yield t, "store", None
            if th.regs[0] == DONE: continue
            if th.wait:
                yield t, "timeout" if th.wait[1] else "wake", None
                continue
            model = self.models.get(th.regs[0])
            kind = "model" if model else self.emulator.instruction(th.regs[0])[0]
            if kind != "memory" and th.buffer: continue
            if model and not model.enabled(self, t): continue
            waiters = tso_models.futex_waiters(self, th.regs) if kind == "syscall" else None
            if waiters:
                for chosen in itertools.combinations(*waiters): yield t, "run", chosen
            elif len(th.pending) - len(th.latched) > 1:
                left = [w for w in th.pending if w not in dict(th.latched)]
                for w in left: yield t, "load", w
            else: yield t, "run", ()

    def take(self, s, move):
        """Makes a move from state s. Returns the Step and the new state."""
        self.enter(s)
        t, what, argument = move
        th = s.threads[t]
        self.step = None
        if what == "store":
            address, data, rip = th.buffer[0]
            self.step = Step(t, what, rip, (), ((address, data),))
            if any(self.freed.get(w, t) != t for w in words(address, len(data))): raise Failure("a store reaches freed memory")
            self.emulator.write(address, data)
            self.threads[t] = th._replace(buffer=th.buffer[1:])
        elif what == "load":
            value = self.seen(th, argument, 8)
            self.step = Step(t, what, th.regs[0], ((argument, value),), ())
            self.threads[t] = th._replace(latched=th.latched + ((argument, value),))
        elif what in ("wake", "timeout"):
            self.step = Step(t, what, th.regs[0], (), ())
            self.wake(t, 0 if what == "wake" else tso_models.TIMED_OUT)
        else: self.advance(t, True, argument)
        return self.step, self.state()

    def size(self):
        return f"{len(self.parents)} states"

    def run(self):
        """Searches. Returns the number of runs of each outcome, or raises Failure. self.complete tells if it finished."""
        while True:
            try:
                return self.search()
            except NewSharedWord: pass
            except OutOfTime:
                self.complete, self.why = False, "stopped at --time"
                return self.outcomes

    def search(self):
        self.parents, self.sources, self.ends, self.positions = {}, collections.defaultdict(list), set(), {}
        self.outcomes, self.complete, self.reached, self.step = collections.Counter(), True, {}, None
        self.enter(State((), {}, {}, ()))
        self.last = None
        self.threads.append(Thread(self.emulator.start(0, self.process.test, back=DONE), (0,)))
        self.created.append(0)
        first = self.state()
        key = identity(first)
        self.parents[key] = None
        stack = [(first, key, self.possible(first, key))]
        while stack:
            if time.time() > self.deadline: raise OutOfTime
            s, key, moves = stack[-1]
            if not moves:
                stack.pop()
                continue
            self.last, self.here = key, []
            move = moves.pop()
            step, new = self.take(s, move)
            new_key = identity(new)
            if move[1] != "wake": self.sources[new_key].append(key)
            if new_key in self.parents: continue
            self.parents[new_key] = key, step
            stack.append((new, new_key, self.possible(new, new_key)))
        self.check_progress()
        return self.outcomes

    def possible(self, s, key):
        """The moves from the current state s, which is new. Counts the outcome of an execution that ends here."""
        moves = list(self.moves(s))
        self.positions[key] = [(t, th.regs[0], th.regs[R["rsp"]]) for t, th in enumerate(s.threads) if th.regs[0] != DONE]
        if any(m[1] != "wake" for m in moves): return moves[::-1]
        self.last, self.step = key, None
        self.here = self.positions[key]
        if self.here: raise Failure("deadlock: " + ", ".join(f"T{t} waits in {self.where(s.threads[t])}" for t, *_ in self.here))
        self.outcomes[tuple(sorted(s.log))] += 1
        self.ends.add(key)
        return []

    def where(self, th):
        model = self.models.get(th.regs[0])
        return model.name if model else f"a futex call on {self.process.describe(th.wait[0])}" if th.wait else hex(th.regs[0])

    def check_progress(self):
        """Fails if the threads can reach a state from which the test never ends, whatever they do."""
        ending, todo = set(self.ends), list(self.ends)
        while todo:
            for k in self.sources[todo.pop()]:
                if k not in ending:
                    ending.add(k)
                    todo.append(k)
        doomed = [key for key in self.parents if key not in ending]  # in the order of discovery
        if not doomed: return
        never = not self.parents[doomed[0]]
        self.last = doomed[-1 if never else 0]
        self.step, self.here = None, [(t, rip, 0) for t, rip, _ in self.positions[self.last]]
        raise Failure("livelock: no execution ends" if never else "livelock: from here the test never ends")

    def where_failed(self):
        """{thread: its position in the code and those of its callers}, for the threads that the failure is about."""
        return {t: [rip, *self.callers(stack)] for t, rip, stack in self.here}

    def callers(self, stack):
        """Addresses in the functions that called the code which now runs with the stack pointer `stack`, or 0. They are what
        looks like a return address, so some may be wrong."""
        if not stack: return []
        data = self.emulator.read(stack, min(1024, -stack % STACK))
        return [a - 1 for a in struct.unpack(f"<{len(data) // 8}Q", data[:len(data) // 8 * 8]) if self.process.is_code(a)]

    def path(self):
        """The Steps up to the failure."""
        steps, key = [self.step] if self.step else [], self.last
        while key is not None and self.parents[key]:
            key, step = self.parents[key]
            steps.append(step)
        return steps[::-1]


def identity(s):
    """A state's 128-bit hash. It leaves out where a buffered store comes from."""
    threads = tuple((th.regs, th.clock, tuple((a, d) for a, d, _ in th.buffer), *th[3:]) for th in s.threads)
    return hashlib.blake2b(marshal.dumps((threads, sorted(s.mem.items()), sorted(s.freed), s.log), 2), digest_size=16).digest()


def returned(regs, result):
    """The registers after a system call."""
    regs = list(regs)
    regs[R["rip"]] += 2
    regs[R["rax"]] = result & (1 << 64) - 1
    regs[R["rcx"]] = regs[R["r11"]] = 0
    return tuple(regs)
