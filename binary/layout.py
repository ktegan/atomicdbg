"""Where the emulator puts what the threads of a test use. The failure of a test and the steps to it."""
import collections

MAX_THREADS = 32
STACKS, STACK = 0x100000000000, 1 << 18  # the address of thread t's stack is STACKS + t * STACK
BLOCKS, BLOCK = 0x110000000000, 1 << 20  # its thread_local variables and control block
HEAPS, HEAP = 0x120000000000, 1 << 24    # what it allocates
STUB = 0x130000000000                    # where a thread function returns to


# One step, for the trace. what: run (an instruction), load, store (one reaches memory), fence, fail (a store-exclusive), wake, timeout, or the
# name of a call. over: an earlier step of the thread that takes effect later.
Step = collections.namedtuple("Step", "thread what rip reads writes over", defaults=(None,))


class Failure(Exception):
    """The test fails."""
