"""Thread starts, joins and system calls on x86, and the calls to library.py. Glibc's locks run as compiled. Xavier models all
pthread functions; here futex calls are enough for the rest of them.

A model is called with the search and the number of the thread, whose registers hold the arguments."""
import dataclasses, struct, typing

from . import library
from .layout import HEAP, HEAPS, MAX_THREADS, Failure, NoVerdict
from .x86 import DONE, R


@dataclasses.dataclass
class Model:
    """What replaces a function. act: runs it for a thread, with its arguments, and returns its result. enabled: whether it can run now."""
    name: str
    act: typing.Callable
    # Set for a model that needs an empty store buffer. It tells whether the model can run at once: other threads then see no
    # difference. Otherwise the search chooses when it runs.
    at_once: typing.Callable = None
    enabled: typing.Callable = lambda search, t: True


class Call:
    """The interface that library.py needs."""

    def __init__(self, search, t):
        self.search, self.thread = search, t
        self.string = search.emulator.string

    @property
    def heap(self): return self.search.threads[self.thread].heap

    @heap.setter
    def heap(self, value): self.search.threads[self.thread] = self.search.threads[self.thread]._replace(heap=value)

    def load(self, address, n): return self.search.load(self.thread, address, n)
    def store(self, address, data): self.search.store(self.thread, address, data)
    def free(self, address, size): self.search.free(self.thread, address, size)

    def note_size(self, start, size):
        """The 16 bytes before a block hold its size and the inverse of its address. No data of the test looks like that."""
        self.search.emulator.write(start - 16, struct.pack("<2Q", size, ~start & (1 << 64) - 1))
        return True

    def noted_size(self, p):
        size, mark = struct.unpack("<2Q", self.search.emulator.read(p - 16, 16))
        if HEAPS <= p < HEAPS + MAX_THREADS * HEAP: return size if mark == ~p & (1 << 64) - 1 else None
        return (mark & ~7) - 8  # allocated before the test: glibc's header

    def observe(self, entry): self.search.log += (entry,)
    def reach(self, key, hit): self.search.reached[key] = self.search.reached.get(key, False) or hit


def in_library(name, function):
    return Model(name, lambda search, t, *arguments: function(Call(search, t), *arguments))


# ---------------------------------------------------------------- threads
MULTIPLE_THREADS = 0x18  # the field of the control block that is set once there are several threads


def pthread_create(s, t, out, attributes, function, argument):
    for name in "__libc_single_threaded", "__libc_single_threaded_internal":  # glibc's locks are not atomic while these are set
        for a in s.process.symbols.get(name, []): s.store(t, a, b"\0", at_once=True)
    s.store(t, s.threads[t].regs[R["fs_base"]] + MULTIPLE_THREADS, struct.pack("<I", 1), at_once=True)
    s.store(t, out, struct.pack("<Q", s.new_thread(t, function, argument)), at_once=True)
    return 0


def handle_is_private(s, t):
    return not s.share(t, s.threads[t].regs[R["rdi"]], 8, True)


def joined(s, t):
    target = s.threads[t].regs[R["rdi"]]
    if target not in s.emulator.thread_pointers[:len(s.threads)]: raise Failure("pthread_join of something that is no thread")
    return s.emulator.thread_pointers.index(target)


def join_enabled(s, t):
    other = s.threads[joined(s, t)]
    return other.regs[0] == DONE and not other.buffer


def pthread_join(s, t, thread, result, *_):
    target = joined(s, t)
    s.join(t, target)
    if result: s.store(t, result, struct.pack("<Q", s.threads[target].regs[R["rbx"]]))
    return 0


FUNCTIONS = {m.name: m for m in [
    *(in_library(n, f) for n, f in library.FUNCTIONS.items()),
    Model("pthread_create", pthread_create, handle_is_private), Model("pthread_join", pthread_join, join_enabled, join_enabled)]}


# ---------------------------------------------------------------- system calls
# All of these empty the store buffer: the kernel takes a lock.
FUTEX, WAIT, WAKE, WAIT_BITSET, WAKE_BITSET, TIMED_OUT, AGAIN = 202, 0, 1, 9, 10, -110, -11
IGNORED = {24: "sched_yield", 35: "nanosleep", 230: "clock_nanosleep", 28: "madvise", 14: "rt_sigprocmask"}


def check_time(s, t, address):
    seconds, nanoseconds = struct.unpack("<qq", s.load(t, address, 16))
    if seconds < 0 or not 0 <= nanoseconds < 10 ** 9: raise NoVerdict("a system call with an invalid time is not modelled")


def syscall_name(regs):
    if regs[R["rax"]] == FUTEX: return "futex wait" if regs[R["rsi"]] & 127 in (WAIT, WAIT_BITSET) else "futex wake"
    return IGNORED.get(regs[R["rax"]], "system call")


def futex_waiters(s, regs):
    """The threads that a wake call may choose from, and how many it wakes. None for other calls."""
    if regs[R["rax"]] != FUTEX or regs[R["rsi"]] & 127 not in (WAKE, WAKE_BITSET): return None
    waiting = [t for t, th in enumerate(s.threads) if th.wait and th.wait[0] == regs[R["rdi"]]]
    return waiting, min(len(waiting), regs[R["rdx"]] & 0xffffffff)


def syscall(s, t, regs, woken):
    """Runs a system call. Returns its result, or None if the thread now waits."""
    number, address, operation, value, timeout = (regs[R[r]] for r in ("rax", "rdi", "rsi", "rdx", "r10"))
    if number == FUTEX:
        operation &= 127
        if operation in (WAIT, WAIT_BITSET):
            if timeout: check_time(s, t, timeout)
            if s.load(t, address, 4) != struct.pack("<I", value & 0xffffffff): return AGAIN
            s.threads[t] = s.threads[t]._replace(wait=(address, bool(timeout)))
            return None
        if operation in (WAKE, WAKE_BITSET):
            for other in woken: s.wake(other, 0)
            return len(woken)
        raise NoVerdict(f"futex operation {operation} is not modelled")
    if number == 230 and address not in (0, 1): raise NoVerdict(f"clock_nanosleep with clock {address} is not modelled")
    if number in (35, 230): check_time(s, t, address if number == 35 else value)
    if number in IGNORED: return 0
    if number == 1: return value  # write
    raise NoVerdict(f"system call {number} is not modelled")
