# Limitations

## The search

### Bounded search
A pass means "no bug within these bounds":
- The search is exhaustive only up to the preemption bound. `--time` raises
  the bound as far as time allows.
- A thread makes at most `--stale-repeat` stale reads of one location in a row.
- A weak CAS fails spuriously at most `--spurious` times in a row.

The PASS line names the last two only if they removed a choice that could
matter. The search grows quickly with the number of threads that run at the
same time.

### Load buffering
With the default `--model rc11`, a load only reads writes that have already
executed. The load-buffering outcome (`r1 = r2 = 1` in LB) then never appears,
although the C++ standard allows it. With `--model c++`:
- Some loads never read later writes: those of atomics over 16 bytes, and
  those that overlap atomics of other sizes. If a search may have needed that,
  the PASS line says so.
- It follows the promising semantics, with the differences listed in
  [CHANGES.md](../validate/cat/CHANGES.md).
- The C++ axioms allow more, because the standard only recommends against
  out-of-thin-air values. One example is a cycle closed only by a release
  write. Another is a cycle through release/acquire or a mutex, whose keeping
  write copies a value read after the cycle. No hardware shows these outcomes.
- A value is never offered if it is written only in executions that read it
  from itself (a self-justifying cycle).
- Tests where a thread's writes may depend on what it reads from another
  thread can take several times longer than with `rc11`:
  - Each round of values searches all executions again.
  - Each new certification runs extra executions.
  - A promise that can no longer be kept is sometimes dropped only when its
    writer can no longer write.

### `--model mca`
The compiler is assumed to move operations only as their memory orders allow.
A compiler that reasoned about the whole program could in principle do more,
up to all that `c++` allows.

`atomic_signal_fence` orders nothing between threads, as in the standard. So
code that relies on it as a compiler barrier, with x86 for the rest, fails
under `--model x86`, although the compiled program is correct.

### Progress
Every write is assumed to reach the other threads eventually, and every thread
that can run is assumed to run eventually. AMD's manual, read literally, lets
a store be delayed for any length of time. Rattle's x86 model makes the same
assumption as atomicdbg.

### Polling through a lock
A loop around `try_lock` or `sem_trywait`, or one that locks a mutex to look at
a plain flag, is not recognized as spinning. The search then runs such loops up to
`--max-steps`, and the PASS line says so.

### Deadlines
Reading a clock once does not advance it. So code that takes the time, does
some work and checks once whether a deadline has passed finds it passed only if
another thread's wait or sleep took that long.
Waits, sleeps and loops that poll a clock do reach theirs.

## Memory

### Racy scopes
A racy scope is code marked with `ADBG_RACY_SCOPE()`. Its plain accesses are
deliberate data races, such as a seqlock's copy of its payload. The checker
treats them as relaxed atomic accesses to units of a few bytes. Below, a racy
read or write is one made in such a scope.
- Units are `--granule` bytes, default 8, or smaller. They end wherever some
  racy access in the test starts or ends. So if the test copies a struct of two
  `int`s and also writes one of them, the copy may tear between the two.
- A racy access to an atomic counts as a relaxed one. A racy read may cover
  part of the atomic: it then reads those bytes of any value that a relaxed
  load could return. A racy write to part of an atomic is an error. So is a
  racy write to a whole atomic of more than `--granule` bytes.
- A unit does not tear: aligned scalar moves of up to 8 bytes are single-copy
  atomic on x86, AArch64 and RISC-V. A `memcpy` or `memset` may instead run as
  a string instruction, which may store its bytes in any order. glibc uses
  `REP MOVSB` for larger copies. If code relies on each word of a racy copy
  being whole, check it with `--granule 1`.
- Smaller units multiply the executions. Prefer `--random` when the search
  cannot finish. For example, `examples/seqlock_test.cpp` takes 3420
  executions at `--granule 4`, and does not finish in 100,000 at 2 or 1. At 1,
  those 100,000 miss the bug in the unfenced version. `--random 100000
  --seed 1` finds it at execution 223.
- x86 lets a string store write a byte again after another processor has
  stored to it. So a racy `memset` or `memcpy` may store a unit again after
  another thread's write, until the thread's next operation. This applies to
  all models except `aarch64`, `riscv`, `power` and `armv7`.

### Large atomics and mixed sizes
- Atomics of more than 8 bytes support load, store, exchange and
  compare-exchange, as libatomic does; up to 256 bytes.
- A load that overlaps atomics of other sizes, as in `std::shared_ptr`, reads
  the newest value of each. The PASS line says so if it could have read an
  older one. Other atomic accesses of mixed sizes are errors.
- `memory_order_consume` counts as `memory_order_acquire`, as in C++26 and in
  the main compilers.

### Freed memory
- A use of freed memory is reported as `use_after_free`, or as a `data_race` if
  no synchronisation orders the free and the use. Only
  [`--no-reuse`](freed-memory.md) finds these uses:
  - by code that atomicdbg does not compile, except the library calls it knows
  - of a block that no other thread can reach
  - of a block that has been allocated again, which counts as the new one
  - after a `delete` that the program defines, in a file that atomicdbg does not
    compile.

  Even `--no-reuse` misses these:
  - A use of a block in the program's own memory pool, unless the pool has
    [marks](freed-memory.md#your-own-memory-pool).
  - A use of a block if the program replaces `malloc`.
  - A use by a system call, such as `write`. The call returns `EFAULT`.
  - A use of a block that was allocated before the test, by code that atomicdbg
    does not compile.
- An allocation may return memory that was freed before, as in the ABA
  problem. The search only sees the block that glibc's `malloc` picks. Other
  allocators pick others. An allocation is also not a point where another
  thread may run, so the search never sees a free that comes just before it. If an atomic
  has held a pointer to a freed block that an allocation could get, the PASS
  line names this limit.

## Threads and system calls

### Threads
At most 32 threads, created with `std::thread`, `pthread_create` or C11
`thrd_create`. Instrumented code in any other thread is an error. So are
`pthread_barrier_wait`, `pthread_cancel` and joins that may give up
(`pthread_tryjoin_np` and the timed ones), and results made ready at thread
exit (`std::promise::set_value_at_thread_exit`).

### Signals
All threads of a test share one kernel thread, so they also share one signal
mask. `raise` works. `pthread_kill` stops the test with an error.

### Locks
- Unlocking a mutex that the thread does not hold is reported as undefined
  behaviour, also for a recursive mutex. POSIX returns `EPERM` for that type.
- Robust mutexes act as plain ones. If their owner ends, the next thread to
  lock it waits forever.
- A lock that is held when the test starts belongs to the test's own thread.
- A mutex that is freed while locked, or whose owner ends, is not reported.

### Futexes
Only futex calls made through `syscall()` are intercepted, as libstdc++ makes
them. Inline `syscall` instructions are not. These are modelled, with Linux's
results and errors:
- `futex`: wait, wake, the bitset forms, requeue, cmp_requeue and wake_op;
- the futex2 calls `futex_wait`, `futex_wake`, `futex_requeue` and
  `futex_waitv`.

PI (priority inheritance) and NUMA futexes stop the test with an error.

Each operation acts as a seq_cst fence, like the kernel's full barriers. As in
the kernel:
- A wait reads the futex word, as a relaxed load, and blocks in one step.
- A wait after a wake reads the newest write that the wake saw, or a newer
  one.
- Wake does not synchronize with wait.
- A shared wake does not find a private waiter.
- A wait may return 0 spuriously. `--spurious` sets how many times in a row.

### libstdc++ wait/notify
`std::atomic::wait` with a release store, and `std::latch`, report deadlocks.
These are lost wakeups in libstdc++ itself, and the report says so.
`--ignore libstdc++-notify` skips these executions.
- **Cause:** notify loads the waiter count with seq_cst, and skips the futex
  wake if it reads 0. C++ allows that load to be stale while the waiter still
  reads the old value (store buffering). Only a seq_cst write by the notifying
  thread prevents this.
- **Models:** `--model mca` reports it too, because the compiler may move the
  load before the write. In hardware, x86 allows the release-store case. ARM
  and POWER forbid both.
- **Not affected:** `std::barrier`. It waits on a one-byte proxy, and notify
  first makes a seq_cst RMW on that.
- **Versions:** GCC 15 and the March 2026 GCC 16 snapshot have the bug. GCC's
  development branch adds a seq_cst fence before the load.

### Blocking system calls
A call that waits for another thread, such as `read` on a pipe, stops the
whole execution. It ends as a hang.

## The build

### Optimization level
Tests are built at `-O0` by default. The compiler then reorders nothing, and
all reordering comes from the memory model.

Spin detection also relies on this. It hashes the stack of the instrumented
code and its `thread_local` variables, and at `-O0` locals live on the stack.
At higher `--opt` levels a loop may keep its state in registers. It can then
be taken for a pure spinner.

### Uninstrumented code
Object files and libraries linked into a test are invisible to the checker, as
are atomics in system libraries other than the ones
[modelled](how-it-works.md). The same holds for inline assembly that is not a
fence. If such code gets a pointer to an object that another thread uses at
the same time, the result is not exhaustive and names the call. A call through
a function pointer, or a pointer that the code finds elsewhere, is not
noticed.

### Copies of whole classes
The compiler copies an object with its padding. A derived class may keep a
member in the padding at the end of its base (`struct B { int a; char b; };`
as a non-aggregate, `struct D : B { char c; };`). Copying the base part of such
an object then counts as an access to that member, and may be reported as a
race on it.

## `adbg strengthen`
- It runs on x86-64 only. It prefers what is cheap there, also when `--model`
  names other hardware. ARM64 and RISC-V need an instruction for almost every
  stronger order.
- **The result is one set of changes** from which no single change can go. Other
  sets may work too, and may be cheaper or nicer to read.
- **Where a fence can go.** It tries an acquire or `seq_cst` fence before each
  load, and a release or `seq_cst` fence after each store. If the order comes
  from a macro, constant or parameter, it also tries the other side. An
  operation whose value is used inside a larger expression gets no fence after
  it. Operations in macros get none.
- **A free change can still slow the code down a little.** It can keep the
  compiler from moving other operations. The command prints how the compiled
  code changes.

## `adbg reorder`
- **Locations** are identified by declaration: the variable and member path,
  with `p->f` and `(*p).f` the same. Different pointers are assumed not to
  alias. A reassigned pointer or a changed index gives a new location each
  time, so only barriers order those operations. Two `atomic_ref` objects count
  as two locations, even if they refer to the same variable.
- **Dependencies** do not order operations: C++ only keeps them for
  `memory_order_consume`.
- **Memory orders** are found by evaluating constant expressions, template
  arguments and parameters of inlined calls. Any other memory order is taken
  as relaxed, so no ordering is claimed from it.
- **Calls** are inlined up to three levels deep, when the body is in the translation unit
  and not in a system header. `--no-inline` turns this off. Virtual calls are
  not inlined. A function whose atomics all come from callees is listed only
  when `--func` names it.
- **Locals** count as shared when a lambda captures them by reference or their
  address is taken. A local passed by reference to a function that is not
  inlined is missed.
- **Racy scopes** are treated as relaxed atomics, as in the runtime. A scope
  around a call covers the callee.

## `adbg binary`
- **The verdict holds for one program file.** The output has its hash and the
  compilers that made it. The C library is the one that the program loads. On
  x86 it is told that the processor has no AVX, so it may choose other string
  functions than usual.
- **Another processor's program** is started in QEMU, as an ARMv8.4 processor
  for ARM64. `QEMU_CPU` chooses another one. The C library may then choose other
  functions than on your processor.
- **No verdict.** The test is not checked, and the output says why, if it uses
  AVX, x87, SVE or RISC-V vector instructions, the ARM64 copy instructions
  (`CPY`, `SET`), non-temporal stores, the clock, `pthread_exit`,
  thread-specific data, or a system call other than plain futex waits and
  wakes, sleeps and `write`. More than 32 threads give no verdict either.
- **Data races are not reported.** Machine code does not show which accesses
  are atomic. Use `adbg check` for them. A race that this compiler makes
  harmful is found if an assertion notices it.
- **Memory is not reused.** `malloc` never returns the same address twice. So
  every use of freed memory is found, but an ABA problem that needs a reused
  block is not.
- **Timeouts** may expire at any moment, and sleeps take no time.
- **RISC-V code for the RVA23 profile** uses vector instructions. Ubuntu's Clang
  and C library are built for it. Compile with `-march=rv64gc`, and use a C
  library that is built so, such as Debian's.
- **Unaligned and 16-byte accesses** are split into 8-byte parts. Some
  processors do more at once, so a failure that needs a torn 16-byte access may
  be impossible on yours.
- **ARM64 and RISC-V take longer than x86.** They allow more executions. Code
  that takes the C library's loader lock, such as a `thread_local` variable with
  a destructor, may need a minute or two: raise `--time`.
- **Copies of single bytes** that another thread reads at the same time have too
  many orders on ARM64 and RISC-V. Clang makes them for `memcpy` on RISC-V if it
  does not know the alignment. `-mno-strict-align` makes it copy whole words.
- **Loops that count** without a limit have no end of new states. The search
  then stops at `--time` (60 seconds for each test by default), and a pass says
  "not exhaustive".
- **States are compared by a 128-bit hash.**
