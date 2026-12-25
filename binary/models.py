"""What replaces the start and end of threads, the heap, and system calls. All other code runs as compiled, glibc's locks
included. Xavier models all pthread functions; here futex calls are enough for the rest of them.

A model is called with the search and the number of the thread, whose registers hold the arguments."""
import dataclasses, struct, typing

from .emulator import DONE, HEAP, HEAPS, MAX_THREADS, R, Failure
from .process import NoVerdict


@dataclasses.dataclass
class Model:
    name: str
    act: typing.Callable
    # Set for a model that needs an empty store buffer. It tells whether the model can run at once: other threads then see no
    # difference. Otherwise the search chooses when it runs.
    at_once: typing.Callable = None
    enabled: typing.Callable = lambda search, t: True


# ---------------------------------------------------------------- the heap
# Addresses are never used twice, so an access to a freed block is always noticed. 16 bytes before a block hold its size.
def allocate(search, t, size, align=16):
    th = search.threads[t]
    start = HEAPS + t * HEAP + (th.heap + 16 + align - 1) // align * align
    end = start - HEAPS - t * HEAP + max(size, 1)
    if end > HEAP: raise NoVerdict(f"a thread allocates more than {HEAP >> 20} MB")
    search.threads[t] = th._replace(heap=(end + 15) // 16 * 16)
    search.emulator.write(start - 16, struct.pack("<Q", size + 1))
    return start


def block_size(search, p):
    if HEAPS <= p < HEAPS + MAX_THREADS * HEAP:
        size = struct.unpack("<Q", search.emulator.read(p - 16, 8))[0]
        if not size or p % 16: raise Failure(f"free of {p:#x}, which malloc did not return")
        return size - 1
    return (struct.unpack("<Q", search.emulator.read(p - 8, 8))[0] & ~7) - 8  # allocated before the test: glibc's header


def malloc(s, t, size, *_): return allocate(s, t, size)
def calloc(s, t, n, size, *_): return allocate(s, t, n * size)
def aligned_alloc(s, t, align, size, *_): return allocate(s, t, size, max(align, 16))


def posix_memalign(s, t, out, align, size, *_):
    s.store(t, out, struct.pack("<Q", allocate(s, t, size, max(align, 16))))
    return 0


def free(s, t, p, *_):
    if p: s.free(t, p, block_size(s, p))
    return 0


def realloc(s, t, p, size, *_):
    new = allocate(s, t, size)
    if p:
        old = block_size(s, p)
        data = s.load(t, p, min(old, size))
        for i in range(0, len(data), 8): s.store(t, new + i, data[i:i + 8])
        s.free(t, p, old)
    return new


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


# ---------------------------------------------------------------- the test's macros, and what ends a test
def assert_fail(s, t, message, source, *_):
    raise Failure(f"assertion failed: {s.emulator.string(message)}  ({place(s.emulator.string(source))})")


def place(source):
    """file.cpp:12 of a "/path/file.cpp:12:0"."""
    return source.rsplit("/", 1)[-1].rsplit(":", 1)[0]


def reachable(s, t, name, hit, source, *_):
    key = s.emulator.string(name), place(s.emulator.string(source))
    s.reached[key] = s.reached.get(key, False) or bool(hit & 0xffffffff)
    return 0


def observe(s, t, name, value, *_):
    s.log += ((s.emulator.string(name), value - (value >> 63 << 64)),)
    return 0


def fails(what):
    def act(s, t, *_): raise Failure(what)
    return act


def c_assert(s, t, text, file, line, *_):
    raise Failure(f"assertion failed: {s.emulator.string(text)}  ({s.emulator.string(file).rsplit('/', 1)[-1]}:{line})")


def unmodelled(name):
    def act(s, t, *_): raise NoVerdict(f"the test calls {name}, which is not modelled")
    return act


FUNCTIONS = {m.name: m for m in [
    Model("malloc", malloc), Model("calloc", calloc), Model("realloc", realloc), Model("free", free),
    Model("aligned_alloc", aligned_alloc), Model("memalign", aligned_alloc), Model("posix_memalign", posix_memalign),
    Model("malloc_usable_size", lambda s, t, p, *_: block_size(s, p) if p else 0),
    Model("pthread_create", pthread_create, handle_is_private), Model("pthread_join", pthread_join, join_enabled, join_enabled),
    Model("pthread_detach", lambda *_: 0),
    Model("__adbg_assert_fail", assert_fail), Model("__adbg_reachable", reachable), Model("__adbg_observe", observe),
    Model("__assert_fail", c_assert), Model("abort", fails("abort")), Model("_ZSt9terminatev", fails("std::terminate")),
    Model("__stack_chk_fail", fails("stack smashing detected")),
    *(Model(n, unmodelled(n)) for n in (
        "clock_gettime", "gettimeofday", "time", "pthread_exit", "pthread_cancel", "pthread_kill", "exit", "_exit", "fork", "vfork", "dlopen",
        "pthread_setspecific", "tss_set", "_setjmp", "__sigsetjmp", "longjmp", "pthread_timedjoin_np", "pthread_clockjoin_np", "pthread_tryjoin_np"))]}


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
