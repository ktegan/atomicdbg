"""Thread starts, joins and system calls on ARM64 and RISC-V, and the calls to library.py. Glibc's locks run as
compiled, on top of the futex calls.

A model is a function that may ask for a choice (Call.pick). The search then runs it once for each answer."""
import itertools, struct

from . import library
from .clocks import at, merged, passed
from .layout import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS, STUB, Failure, NoVerdict
from .weak_state import ORDERED, PRIVATE, RACY, Thread

# The waiters of the futex at address a are a word of the order of writes, at QUEUES + 2 * a: one byte for each waiting thread.
# The kernel changes them under a lock.
QUEUES = 1 << 62
WAIT, WAKE, WAIT_BITSET, WAKE_BITSET, TIMED_OUT, AGAIN = 0, 1, 9, 10, -110, -11
# Linux has the same numbers on ARM64 and RISC-V.
FUTEX, NANOSLEEP, CLOCK_NANOSLEEP, WRITE = 98, 101, 115, 64
IGNORED = {124: "sched_yield", NANOSLEEP: "nanosleep", CLOCK_NANOSLEEP: "clock_nanosleep", 233: "madvise", 135: "rt_sigprocmask"}


class Undecided(Exception):
    """A model asks for a choice that was not made yet. args: the number of options."""


class Blocked(Exception):
    """The thread waits."""


class Call:
    """One run of a model, on a copy of the thread's state. It is also the interface that library.py needs. alone: the Runner of the thread.
    script: the choices to make. new, promises: what it writes, as in Runner.steps. waits: the thread goes to sleep in the call.
    spurious: it woke without a reason. As an Instruction, it is a plain store without registers."""
    acquire = release = 0    # its loads and stores are plain ones
    address, noresult = (), False
    kind = "store"

    def __init__(self, alone, th, ahead, script):
        self.alone, self.search, self.th, self.ahead, self.script = alone, alone.search, th.copy(), ahead, script
        self.new, self.promises, self.used, self.spurious, self.waits, self.failure = (), (), 0, False, False, None

    def pick(self, options, always=False):
        """One of the options. always: ask even if there is one only, because it adds to the order of writes."""
        if not options: raise Blocked
        if len(options) == 1 and not always: return options[0]
        self.used += 1
        if self.used > len(self.script): raise Undecided(len(options))
        return options[self.script[self.used - 1]]

    # What library.py needs
    @property
    def pc(self): return self.th.pc
    @property
    def thread(self): return self.th.id
    @property
    def heap(self): return self.th.heap
    @heap.setter
    def heap(self, value): self.th.heap = value

    def load(self, address, n):
        data = b""
        while n:
            step = min(n, 8 - address % 8)
            _, d, view, times = self.pick(self.alone.choices(self.th, self.ahead + self.new, self, address, step))
            if d is None: raise Failure("use of freed memory")
            self.alone.note(self.th, "run", self.pc, ((address, d),), moment=self.alone.moment(self.th, address, step, view, times))
            self.alone.saw(self.th, self, address, step, view, times)
            data, address, n = data + d, address + step, n - step
        return data

    def store(self, address, data):
        while data:
            step = min(len(data), 8 - address % 8)
            self.write(address, data[:step])
            address, data = address + step, data[step:]

    def write(self, address, data, size=None, seen=None):
        shared = self.search.share(self.th, address, size or len(data), True) == RACY
        self.th, new, promises = self.pick(self.alone.write(self.th, self.ahead + self.new, self, address, data, 0, 0, seen, size=size), shared)
        if self.th.stop: raise self.th.stop
        self.new, self.promises = self.new + new, self.promises + promises

    def free(self, address, size):
        size, mem = max(size, 1) + 7 & ~7, self.th.mem
        notes = self.th.notes
        if any((notes.get(w) or mem.get(w) or "x")[0] == b"" for w in range(address, address + size, 8)): raise Failure("double free")
        kind = self.search.share(self.th, address, size, True)
        if kind == RACY: self.write(address, None, size)
        elif kind == ORDERED: self.alone.record(self.th, self.ahead + self.new, self, address, size, True)
        self.alone.drop(self.th, address, size, kind)
        if kind != PRIVATE: self.alone.note(self.th, "free", self.pc)

    def string(self, address):
        out = b""
        while b"\0" not in out: out += self.alone.private(self.th, address + len(out), 1)[0]
        return out[:-1].decode(errors="replace")

    def note_size(self, start, size): return self.search.sizes.setdefault(start, size) == size

    def noted_size(self, p):
        if HEAPS <= p < HEAPS + MAX_THREADS * HEAP: return self.search.sizes.get(p)
        return (int.from_bytes(self.alone.private(self.th, p - 8, 8)[0], "little") & ~7) - 8  # allocated before the test: glibc's header

    def observe(self, entry): self.th.log = tuple(sorted((*self.th.log, ("saw", *entry)), key=repr))

    def reach(self, key, hit):
        if ("reached", key, hit) not in self.th.log: self.th.log = tuple(sorted((*self.th.log, ("reached", key, hit)), key=repr))


class Model:
    """What replaces a function or a system call. act: runs it with a Call and the arguments, and returns its result.
    uses_order: it is a step of its own, since it uses the order of writes."""

    def __init__(self, name, act):
        self.name, self.act = name, act
        self.uses_order = act in (pthread_create, pthread_join)

    def leave(self, alone, th, result):
        """Goes on after the call."""
        arch = alone.search.arch
        if self.act is not syscall: arch.leave(th, result)
        else: th.regs[arch.RESULT], th.views[arch.RESULT], th.pc = result & (1 << 64) - 1, 0, th.pc + 4

    def runs(self, alone, th, ahead):
        """All ways to run it: Calls that have ended. None if it asks for no choice but waits."""
        scripts, out = [()], []
        while scripts:
            script = scripts.pop()
            c = Call(alone, th, ahead, script)
            try:
                result = self.act(c, *(th.regs[r] for r in alone.search.arch.ARGUMENTS))
                if not c.waits: self.leave(alone, c.th, result)
                out.append(c)
            except Undecided as u: scripts += [(*script, k) for k in range(u.args[0])]
            except Blocked: pass
            except (Failure, NoVerdict) as failure:
                c.failure = failure
                out.append(c)
        return out

    def run(self, alone, th, ahead):
        """The state after it, if there is nothing to choose, else None."""
        c = Call(alone, th, ahead, ())
        try: result = self.act(c, *(th.regs[r] for r in alone.search.arch.ARGUMENTS))
        except (Undecided, Blocked): return None
        if c.waits or c.spurious: return None
        self.leave(alone, c.th, result)
        return c.th


# ---------------------------------------------------------------- threads
def pthread_create(c, out, attributes, function, argument, *_):
    th, search = c.th, c.search
    if search.starting: raise Blocked
    t = search.thread_id(th.id, th.created)
    if t >= MAX_THREADS: raise NoVerdict(f"more than {MAX_THREADS} threads")
    c.store(out, struct.pack("<Q", search.handles[t][0]))
    th = c.th
    view = th.everything()
    if th.id != search.first.id: search.note_whole(th.id)
    if not th.single and view.bit_length() > th.start: search.note_whole(t)
    th.see(view)
    th.clock, th.hb = passed(th.id, th.clock), passed(th.id, th.hb)
    mem = {w: (d, 0) for w, (d, _) in th.mem.items()}
    kid = Thread(t, function, search.arch.start(argument, STACKS + (t + 1) * STACK - 4096, STUB, search.handles[t][1], th.regs), mem,
                   th.clock + (0,) * (t + 1 - len(th.clock)))
    kid.new_reads = kid.new_writes = view
    kid.notes = {w: (d, 0, stamp) for w, (d, _, stamp) in th.notes.items()}
    kid.hb = th.hb + (0,) * (t + 1 - len(th.hb))
    kid.start = th.start
    th.kids[t], th.created, th.single = kid.simplify(c.alone), th.created + 1, False
    c.alone.note(th, "pthread_create", th.pc, kid=kid)
    return 0


def joined(search, th, handle):
    """The thread that `handle` is."""
    t = next((t for t, h in enumerate(search.handles) if h[0] == handle), None)
    if t is None: raise Failure("pthread_join of something that is no thread")
    if t not in th.kids: raise NoVerdict("a thread joins one that it did not create")
    return t


def pthread_join(c, handle, result, *_):
    th, search = c.th, c.search
    t = joined(search, th, handle)
    kid = th.kids[t]
    if kid.new_reads >> c.alone.count: raise Blocked  # it has started after writes that are not in the order yet
    end = c.pick(c.alone.kid(kid).ends, always=True)  # a step of its own: the kid may also fail
    for w, data in end.mem:
        start = (kid.mem.get(w) or (c.alone.emulator.word(w),))[0]
        if not data: c.alone.drop(th, w, 8, PRIVATE)
        elif not start or w not in th.notes and th.mem.get(w, (start,))[0] == start: th.mem[w] = data, 0
        else:  # both changed other bytes of the word
            for k in range(8):
                if data[k] != start[k]: c.alone.put(th, w + k, data[k:k + 1], 0, PRIVATE)
    c.alone.take(th, (end.hb, end.notes))
    th.see(end.view)
    c.alone.note(th, "pthread_join", th.pc, kid=kid, end=end)
    th.clock = merged(th.clock, end.clock)
    del th.kids[t]
    th.kids.update((k.id, k) for k in end.kids)
    th.log = tuple(sorted(th.log + end.log, key=repr))
    th.mixed = True
    if not th.kids and th.id == search.first.id and not c.ahead: c.alone.settle(th)
    if result: c.store(result, struct.pack("<Q", end.result))
    return 0


# ---------------------------------------------------------------- system calls
def check_time(c, address):
    seconds, nanoseconds = struct.unpack("<qq", c.load(address, 16))
    if seconds < 0 or not 0 <= nanoseconds < 10 ** 9: raise NoVerdict("a system call with an invalid time is not modelled")


def syscall(c, a0, a1, a2, a3, *_):
    number = c.th.regs[c.search.arch.SYSCALL_NUMBER]
    if number == FUTEX: return futex(c, a0, a1 & 127, a2 & 0xffffffff, a3)
    if number == CLOCK_NANOSLEEP and a0 not in (0, 1): raise NoVerdict(f"clock_nanosleep with clock {a0} is not modelled")
    if number in (NANOSLEEP, CLOCK_NANOSLEEP): check_time(c, a0 if number == NANOSLEEP else a2)
    if number in IGNORED: return 0
    if number == WRITE: return a2
    raise NoVerdict(f"system call {number} is not modelled")


def futex(c, address, operation, value, timeout):
    queue, alone = QUEUES + 2 * address, c.alone
    if operation in (WAIT, WAIT_BITSET):
        if c.th.wait:  # it is asleep, since the time c.th.wait
            events = [t for t in alone.times(queue, 8, c.ahead) if t > c.th.wait and c.thread not in alone.write_at(t, c.ahead).data]
            if not events: raise Blocked
            c.th.wait = None
            c.th.see(at(events[0]))
            alone.learn(c.th, events[0], c.ahead, True)
            return 0
        if timeout: check_time(c, timeout)
        barrier(c.th)
        _, data, view, times = c.pick(alone.choices(c.th, c.ahead, c, address, 4))
        if data is None: raise Failure("use of freed memory")
        alone.saw(c.th, c, address, 4, view, times)
        c.th.see(view)
        alone.note(c.th, "futex wait", c.pc)
        if data != struct.pack("<I", value): return AGAIN
        # A wakeup without a reason is the same as no wait at all: nothing else can tell.
        what = c.pick(["sleep"] * (not c.th.single) + ["wake"] + ["timeout"] * bool(timeout), always=True)
        if what != "sleep":
            c.spurious = what == "wake"
            alone.note(c.th, what, c.pc)
            return 0 if what == "wake" else TIMED_OUT
        seen, waiting = c.pick(waiters(c, queue))
        c.write(queue, waiting + bytes([c.thread]), 8, seen)
        now = c.th.coherence[queue, 8].bit_length()
        alone.loading(at(now), address, 4, c.ahead + c.new)  # what it has seen must still be there
        source = times if type(times) is int else max(times or (0,))
        if any(source < t < now for t in alone.times(address, 4, c.ahead)): raise Blocked  # the value has changed before it sleeps
        c.th.wait, c.waits = now, True
        return None
    if operation in (WAKE, WAKE_BITSET):
        if c.th.single: return 0
        barrier(c.th)
        seen, waiting = c.pick(waiters(c, queue))
        count = min(value, len(waiting))
        if not count:
            c.th.see(at(seen))
            alone.note(c.th, "futex wake", c.pc)
            return 0
        c.release = True
        woken = c.pick(list(itertools.combinations(waiting, count)))
        c.write(queue, bytes(t for t in waiting if t not in woken), 8, seen)
        c.th.see(c.th.coherence[queue, 8])
        alone.note(c.th, "futex wake", c.pc)
        return count
    raise NoVerdict(f"futex operation {operation} is not modelled")


def barrier(th):
    th.see(th.old_reads | th.old_writes)


def waiters(c, queue):
    """What a futex call can find: [(time, the waiting threads)]."""
    c.search.share(c.th, queue, 8, True)
    c.alone.loading(c.th.new_reads, queue, 8, c.ahead)
    low, times = (c.th.new_reads | c.alone.behind(c.th, queue, 8)).bit_length(), c.alone.times(queue, 8, c.ahead)
    first = max((t for t in times if t <= low), default=0)
    return [(t, c.alone.write_at(t, c.ahead).data if t else b"") for t in [first] + [t for t in times if t > low]]


FUNCTIONS = {n: Model(n, f) for n, f in {**library.FUNCTIONS, "pthread_create": pthread_create, "pthread_join": pthread_join}.items()}
SYSCALL = Model("system call", syscall)


def ranges(t):
    """The stack and the thread data of thread t."""
    return (STACKS + t * STACK, STACKS + (t + 1) * STACK), (BLOCKS + t * BLOCK, BLOCKS + (t + 1) * BLOCK)
