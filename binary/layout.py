"""Where the emulator puts what the threads of a test use, and the errors of a test."""

MAX_THREADS = 32
STACKS, STACK = 0x100000000000, 1 << 18  # the address of thread t's stack is STACKS + t * STACK
BLOCKS, BLOCK = 0x110000000000, 1 << 20  # its thread_local variables and control block
HEAPS, HEAP = 0x120000000000, 1 << 24    # what it allocates
STUB = 0x130000000000                    # where a thread function returns to


class Failure(Exception):
    """The test fails."""
