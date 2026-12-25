"""What replaces the heap, the test's macros and what ends a test, on every processor. All other code runs as compiled.

Each function gets a `call`, which the search of the memory model provides:
    thread, heap              the calling thread; the bytes that it has allocated so far
    load, store, free         access memory as the thread does
    string(address)           the C string there
    note_size, noted_size     remember the size of a block
    observe, reach            record what ADBG_OBSERVE and ADBG_REACHABLE saw"""
import struct
from itertools import combinations

from .layout import HEAP, HEAPS, Failure
from .process import NoVerdict


# ---------------------------------------------------------------- the heap
# Addresses are never used twice, so an access to a freed block is always noticed.
def allocate(c, size, align=16):
    base = HEAPS + c.thread * HEAP
    start = base + (c.heap + 16 + align - 1) // align * align
    while (end := start - base + max(size, 1)) <= HEAP:
        if c.note_size(start, size):
            c.heap = (end + 15) // 16 * 16
            return start
        start += align
    raise NoVerdict(f"a thread allocates more than {HEAP >> 20} MB")


def block_size(c, p):
    size = c.noted_size(p)
    if size is None: raise Failure(f"free of {p:#x}, which malloc did not return")
    return size


def malloc(c, size, *_): return allocate(c, size)
def calloc(c, n, size, *_): return allocate(c, n * size)
def aligned_alloc(c, align, size, *_): return allocate(c, size, max(align, 16))


def posix_memalign(c, out, align, size, *_):
    c.store(out, struct.pack("<Q", allocate(c, size, max(align, 16))))
    return 0


def free(c, p, *_):
    if p: c.free(p, block_size(c, p))
    return 0


def realloc(c, p, size, *_):
    new = allocate(c, size)
    if p:
        old = block_size(c, p)
        data = c.load(p, min(old, size))
        for i in range(0, len(data), 8): c.store(new + i, data[i:i + 8])
        c.free(p, old)
    return new


# ---------------------------------------------------------------- the test's macros, and what ends a test
def assert_fail(c, message, source, *_):
    raise Failure(f"assertion failed: {c.string(message)}  ({place(c.string(source))})")


def place(source):
    """file.cpp:12 of a "/path/file.cpp:12:0"."""
    return source.rsplit("/", 1)[-1].rsplit(":", 1)[0]


def reachable(c, name, hit, source, *_):
    c.reach((c.string(name), place(c.string(source))), bool(hit & 0xffffffff))
    return 0


def observe(c, name, value, *_):
    c.observe((c.string(name), value - (value >> 63 << 64)))
    return 0


def fails(what):
    def act(c, *_): raise Failure(what)
    return act


def c_assert(c, text, file, line, *_):
    raise Failure(f"assertion failed: {c.string(text)}  ({c.string(file).rsplit('/', 1)[-1]}:{line})")


def unmodelled(name):
    def act(c, *_): raise NoVerdict(f"the test calls {name}, which is not modelled")
    return act


FUNCTIONS = {
    "malloc": malloc, "calloc": calloc, "realloc": realloc, "free": free, "aligned_alloc": aligned_alloc, "memalign": aligned_alloc,
    "posix_memalign": posix_memalign, "malloc_usable_size": lambda c, p, *_: block_size(c, p) if p else 0,
    "pthread_detach": lambda *_: 0,
    "__adbg_assert_fail": assert_fail, "__adbg_reachable": reachable, "__adbg_observe": observe,
    "__assert_fail": c_assert, "abort": fails("abort"), "_ZSt9terminatev": fails("std::terminate"),
    "__stack_chk_fail": fails("stack smashing detected"),
    **{n: unmodelled(n) for n in (
        "clock_gettime", "gettimeofday", "time", "pthread_exit", "pthread_cancel", "pthread_kill", "exit", "_exit", "fork", "vfork", "dlopen",
        "pthread_setspecific", "tss_set", "_setjmp", "__sigsetjmp", "longjmp", "pthread_timedjoin_np", "pthread_clockjoin_np", "pthread_tryjoin_np")}}
