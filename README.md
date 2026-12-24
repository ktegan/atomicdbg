# atomicdbg

Tools for debugging and validating C++ atomics and memory orders.

- **`adbg check`** runs small concurrent tests under the C++ memory model. It
  explores thread interleavings and, for every atomic load, every value the
  standard allows it to return, stale values included. It reports assertion
  failures, data races, deadlocks and livelocks with the failing execution. It
  also answers "does A always happen before B?".
- **`adbg reorder`** is a static view of each function. It shows which memory
  operations the compiler or CPU may reorder. For each pair that stays in
  order, it names the rule responsible.
- **`adbg weaken`** finds the weakest memory orders for which the tests still
  pass. It flags orders on operations that the tests never execute, rather
  than weakening them.
- **`adbg stress`** runs the tests natively, optimized, many times on this
  machine. It can show a bug, but not that there is none.

The core prints text and writes JSON. `ui/render.py` turns that JSON into an
HTML graph; nothing in the core depends on it.

## Requirements and build

clang and LLVM 21 (`llvm-21-dev`, `libclang-21-dev`), CMake, Python 3. `adbg`
builds the tool on first use, or explicitly:

```sh
./adbg build
```

## Writing a test

```cpp
#include <atomicdbg.h>   // in include/; harmless in production builds
#include <atomic>
#include <thread>

ADBG_TEST(message_passing) {
  std::atomic<int> flag{0};
  int data = 0;
  std::thread t([&] { data = 42; flag.store(1, std::memory_order_release); });
  if (flag.load(std::memory_order_acquire))
    ADBG_ASSERT(data == 42, "saw the flag but not the data");
  t.join();
}
```

- `ADBG_TEST(name)` defines a test. It is run many times, so it must be
  deterministic apart from thread scheduling.
- `ADBG_ASSERT(cond, msg)` fails the execution if `cond` is false. The message
  is optional.
- `ADBG_REACHABLE(cond, name)` fails the run if `cond` is never true. Use it
  to confirm that a weak outcome can actually happen.
- `ADBG_RACY_SCOPE()` marks deliberate races, such as a seqlock payload copy.
  Plain accesses inside the scope are modelled as relaxed atomics of
  `--granule` bytes, so torn and stale copies are explored instead of being
  reported as data races.
- `ADBG_OBSERVE(name, value)` records part of the outcome, such as a
  register of a litmus test read after the threads are joined. A passing
  run lists every distinct outcome, so a test can be compared with another
  tool's set of allowed outcomes.

Tests may also be written in C with `<stdatomic.h>` and pthreads
(`examples/seqlock_cases.c`); `ADBG_TEST` then registers with a constructor.

Keep tests small: 2–3 threads and a few operations each. Bugs in memory
ordering almost always show up at that size.

## Commands

```sh
./adbg check examples/fastqueue_test.cpp
./adbg check examples/fastqueue_test.cpp --test fastqueue_fixed --hb fastqueue.h:27 fastqueue.h:57
./adbg reorder examples/fastqueue_test.cpp --func write --query 27,35
./adbg weaken examples/spsc_test.cpp --target examples/spsc_ring.h
./adbg explain examples/seqlock_cases.c --test no_fences
./adbg stress examples/seqlock_cases.c --time 10
./adbg check tests/litmus/mp.cpp --json out.json && ui/render.py out.json   # -> out.html
tests/run.py                                                               # all tests
```

`tests/run.py` runs the tests in parallel, longest first by the times of the
previous run.

`check` options:
- `--model M`: the memory model, default `rc11`. [How it works](docs/how-it-works.md)
  describes the others.
  - `c++` follows the C++ standard. It also allows load buffering, where a
    load reads a write that runs later.
  - `mca` is `c++` limited to hardware that shows each write to all other
    threads at once.
  - `x86`, `aarch64` (or `arm64`) and `riscv` are `mca` with that
    architecture's RMW instructions.
  - `power` and `armv7` are the same as `c++`.
- `--bound N`: preemption bound, default 2; -1 means unbounded.
- `--time SEC`: iterative deepening. Searches with preemption bound 0, 1,
  2, ... until the search is exhaustive or the time runs out. Overrides
  `--bound`.
- `--jobs N`: search in N processes. Each takes a part of the search tree,
  and gives parts of its own to idle ones. They share the table of executions
  found, so the counts and the verdict are the same as with one process. A
  failing test may report a different failing execution. `--stats` shows more
  certification runs, because the processes do not share those results within
  a round. Not with `--random`.
- `--checkpoint FILE`: saves the search to FILE every 10 minutes and on
  SIGINT or SIGTERM. A stopped run exits with status 3. Running the same
  command again resumes from FILE, and FILE is deleted when the search ends.
  `--jobs`, `--checkpoint-every`, `--max-execs`, `--timeout`, `--quiet` and
  `--stats` may differ. The build, the other arguments and the environment
  must be the same; otherwise adbg refuses to resume. Needs
  `--test`. Not with `--random`. The file holds the table of executions
  found, about 25 MB.
- `--checkpoint-every SEC`: save interval for `--checkpoint`, default 600.
- `--random N`: sample N random executions instead of searching exhaustively.
- `--max-steps`, `--max-execs`, `--timeout`: limits on executions. The
  search varies the latest choices first. If `--max-execs` or `--time` stops
  it, the early choices have barely varied, and the output says so. `--random`
  samples all choices.
- `--stats`: after each test, count the discarded runs by reason, and the
  runs spent certifying promises. For finding where a slow search goes.
- `--stale-repeat N`: how many stale reads of one location a thread may make
  in a row, default 2.
- `--promise-events N`: for `--model c++` and the models built on it. A load
  may read a value that no thread has written yet. This option drops the
  execution if the value is still unwritten after N events. The default is 0,
  no limit. Some loops need it: without it, the search may keep guessing
  values that no thread can write, until it reaches `--max-execs`. This
  happens only where the promise analysis cannot help. Load buffering
  in the litmus corpus needs up to 21 events, counting thread start-up.
- `--no-promise-analysis`, `--fail-if-not-safe`: see the promise analysis in
  [How it works](docs/how-it-works.md).
- `--spurious N`: how many times in a row a `compare_exchange_weak` may fail
  spuriously, or a condition variable or futex wait may wake spuriously.
  Default 1.
- `--granule`: unit size for racy scopes.
- `--hb A B`: every execution of B must have an execution of A that happens
  before it. Each of A and B is written as `file:line`, or just `line`.
  B matches by line and by trailing path components (`b.h` matches
  `dir/b.h`, not `ab.h`). They are atomic operations, fences, or reads and
  writes of memory that threads share. Calls that lock or wait do not count.
- `--ignore SPEC`: do not report failures that match SPEC. After a matching
  data race, the thread goes on. Any other matching failure drops the
  execution, and the search goes on. The result line counts the executions
  each spec matched. SPEC is `KIND[:PLACE]`:
  - KIND is a failure as printed (`assertion`, `data_race`, `deadlock`,
    `livelock`, ...) or `*`.
  - PLACE is a file or `file:line`. It matches the failing operation, the
    other access of a data race, or a stuck thread.

  `libstdc++-notify` skips the libstdc++ lost wakeup described under
  Limitations. `--ignore-file FILE` reads specs from FILE, one per line. `#`
  starts a comment.
- `--graphs FILE`: append every explored execution to FILE as one JSON line,
  for an independent check (`validate/check_graphs.py`). It includes every plain
  access. With these logged, fewer executions count as equal, so the search
  may run more of them. It finds the same behaviours.
- `-I`, `-D`, `--std`, `--opt`, `--cxxflags ...`: passed to the compiler.
  Inputs that are not C or C++ sources (objects, libraries) are linked
  uninstrumented, with a warning.

Compiled tests are cached in `build/tests`, reused while their sources, the
headers they include and the tool are unchanged. The cache keeps binaries
used in the last two days, up to `ADBG_CACHE_MB` (default 1024) megabytes.
`ADBG_CACHE` names another directory for it.

Each test prints one line:
- `PASS ... (exhaustive)`: every execution was explored.
- `PASS ... (exhaustive up to ...)`: every execution within the listed
  limits was explored; the limits name the options that raise them.
- `PASS ... (not exhaustive)` or `(stopped at ...)`: part of the search was
  cut off, for example by `--max-steps` (counted as pruned).
- `INCOMPLETE`: every execution was cut off, so nothing was checked.
- `FAIL`: a bug, with the execution that shows it.

Exit status:
- 0: every test passed.
- 1: a test did not pass, or the code did not compile.
- 2: an option is wrong, no test matches, or an output file cannot be written.
- 3: a `--checkpoint` run was stopped by a signal. The same command resumes it.

`explain` explains a failing execution by the standard's rules. It runs a
test, with the same options as `check`, or reads a report from `check --json`.
It shows:
- what synchronizes with what
- which reads see an older value, and why no happens-before forbids it
- which accesses race

It then lists changes that make the execution impossible. It first tries
making one memory order stronger or adding one fence. If neither works, it
tries two such changes in different threads.

`weaken` accepts a result only when the search finishes; a search cut off by
`--max-execs` or `--max-steps` weakens nothing. The result names the limits it
holds within, such as the preemption bound. Orders that a macro, constant or
parameter chooses are listed, and stay as they are. It changes one order at a time and starts with those that
cost a barrier. So the result is a local optimum: another combination of
orders may be cheaper.

It then compares the machine code before and after each change, on the machine
it runs on. A weaker order that changes nothing there is only a remark, and
`--write` leaves that order alone:

```
  spsc_ring.h:17         seq_cst could be acquire, but on x86_64 it makes no difference; left as it is
  spsc_ring.h:19         seq_cst -> release: +3 movq, -3 xchgq
```

Such an order may still make a difference on another machine.

## Example: the "When Nanoseconds Matter" queue

`examples/fastqueue.h` is a broadcast queue in the style of David Gross's
CppCon 2024 talk. The writer marks the slot it is about to overwrite with a
*release* store of `mWriteCounter`, then copies the payload. The reader copies
the payload, then checks `mWriteCounter` with an *acquire* load.

```
FAIL  fastqueue_talk  (assertion, execution 4)
  assertion failed: reader accepted a torn or overwritten message
  ...
     25  T1   store release  mWriteCounter = 48                         fastqueue.h:30
     29  T1   store relaxed  mBuffer = 3  [racy]                        fastqueue.h:35
     ...
     35  T0   load  relaxed  mBuffer -> 3  [racy]  (from #29)           fastqueue.h:52
     39  T0   load  acquire  mWriteCounter -> 32  (from #15) STALE      fastqueue.h:59
```

A release store only keeps *earlier* operations before it. An acquire load
only keeps *later* operations after it. So the reader can see the new payload
and still see the old counter. `adbg reorder` reports the same thing
statically:

```
FastQueue<Msg, 2>::write  (fastqueue.h:24-39)
    1    30  store release  mWriteCounter                         v2
    2    35  store relaxed (memcpy, racy scope)  *dst             ^1
  note: line 35 (store *dst) can become visible before the release store on line 30 ...
        use a release fence before line 35 if readers must see line 30 first.
```

The fix is the seqlock pattern from Boehm's paper "Can seqlocks get along with
programming language memory models?":
- writer: relaxed store, `atomic_thread_fence(release)`, then the copy
- reader: the copy, `atomic_thread_fence(acquire)`, then a relaxed load

`fastqueue_fixed` passes.

## Validation

`validate/` checks atomicdbg against independent references; see
`validate/README.md` for how to run each check and for the latest results.
- herd7 (herdtools7) on about 4,700 litmus tests. Most are generated with
  diyone7: the classic shapes with two to four threads, with every combination
  of memory orders, and with each kind of fence between relaxed accesses. The
  rest are herdtools7's own C tests. Both tools must allow the same outcomes.
- `validate/bounds.py` checks `--model c++` against two models. The C++20
  axioms must allow every outcome it finds. It must find every outcome of the
  IMM hardware model.
- `validate/axioms.py` checks every explored execution (`--graphs`):
  coherence, atomicity, the seq_cst order S, data races. It is written from
  the standard's text and shares no code with the runtime.
- GenMC on programs with loops (`validate/genmc_diff.py`).
- Hardware models: herd7's x86, AArch64 and RISC-V models run each test. They
  run it compiled with the standard mappings (`herd_diff.py --arch`), and as
  clang -O2 compiles it (`compiler_diff.py`). `--model x86|aarch64|riscv` must
  allow every outcome they allow.
- Hardware: litmus7 runs the tests on this machine. atomicdbg must allow every
  outcome the machine shows (`validate/hw_run.py`).

`docs/seqlock.md` applies all of these to ten seqlock variants. It says
which are correct in C++, which only happen to work on x86, and which fail on
AArch64 or RISC-V as compiled.

## How it works

An LLVM pass replaces every atomic, fence and shared plain access in the test
with a call into a runtime. The runtime runs one thread at a time. It chooses
which thread goes next and which write each load reads, and searches all
choices depth-first. [docs/how-it-works.md](docs/how-it-works.md) has the
details: the models, load buffering, spinning, and what the search skips.

## Limitations

- **Bounded search:** a pass means "no bug within these bounds":
  - The search is exhaustive only up to the preemption bound. `--time` raises
    the bound as far as time allows.
  - A thread makes at most `--stale-repeat` stale reads of one location in a
    row.
  - A weak CAS fails spuriously at most `--spurious` times in a row.

  The output names the last two only if they removed a choice that could
  matter. Each pruned branch still costs a fork, so the search grows
  quickly with the number of concurrent threads.
- **Polling through a lock:** a loop around `try_lock`, or one that locks a
  mutex to look at a plain flag, is not recognized as spinning. The search then
  runs such loops up to `--max-steps`, and the PASS line says so.
- **`memory_order_consume`** counts as `memory_order_acquire`, as in
  C++26 and in the main compilers.
- **`--model mca`:** the compiler is assumed to move operations only as
  their memory orders allow. A compiler that reasoned about the whole
  program could in principle do more, up to all that `c++` allows.
- **Load buffering:** with the default `--model rc11`, a load only reads
  writes that have already executed. The load-buffering outcome (`r1 = r2 = 1`
  in LB) then never appears, although the C++ standard allows it. With
  `--model c++`:
  - Some loads never read later writes: those of atomics over 16 bytes, those
    that overlap atomics of other sizes, and racy ones if the write covers only
    part of a `--granule` unit. If a search may have needed that, the PASS line
    says so.
  - It follows the promising semantics, with the differences listed in
    `validate/cat/CHANGES.md`.
  - The C++ axioms allow more, because the standard only recommends against
    out-of-thin-air values. One example is a cycle closed only by a release
    write. Another is a cycle through release/acquire or a mutex whose
    keeping write copies a value read after the cycle. No hardware shows
    these outcomes.
  - A value is never offered if it is written only in executions that read it
    from itself (a self-justifying cycle).
  - Some tests take several times longer than with `rc11`: those where a
    thread's writes may depend on what it reads from another. There are three
    reasons. Each round of values searches all executions again. Each new
    certification runs extra executions. A promise that can no longer be kept
    is sometimes dropped only when its writer can no longer write.
  - As with `rc11`, the search misses executions that need more than `--bound`
    preemptions or `--stale-repeat` stale reads.
- **Futexes:** only futex calls made through `syscall()` are intercepted, as
  libstdc++ makes them. Inline `syscall` instructions are not. Wait, wake,
  the bitset forms, requeue, cmp_requeue and wake_op are modelled, with
  Linux's results and errors. PI futexes and the futex2 calls (`futex_wait`,
  `futex_wake`, `futex_requeue`, `futex_waitv`) stop the test with an error.
  Each operation acts as a seq_cst fence, like the kernel's full barriers. As
  in the kernel:
  - A wait reads the futex word, as a relaxed load, and blocks in one step.
  - A wait after a wake reads the newest write that the wake saw, or a newer
    one.
  - Wake does not synchronize with wait.
  - A shared wake does not find a private waiter.
  - A wait may return 0 spuriously. `--spurious` sets how many times in a row.
- **libstdc++ wait/notify:** `std::atomic::wait` with a release store, and
  `std::latch`, report deadlocks. These are lost wakeups in libstdc++ itself,
  and the report says so.
  - **Cause:** notify loads the waiter count with seq_cst, and skips the futex
    wake if it reads 0. C++ allows that load to be stale while the waiter
    still reads the old value (store buffering). Only a seq_cst write by the
    notifying thread prevents this.
  - **Models:** `--model mca` reports it too, because the compiler may move
    the load before the write. In hardware, x86 allows the release-store case.
    ARM and POWER forbid both.
  - **Not affected:** `std::barrier`. It waits on a one-byte proxy, and
    notify first makes a seq_cst RMW on that.
  - **Versions:** GCC 15 and the March 2026 GCC 16 snapshot have the bug.
    GCC's development branch adds a seq_cst fence before the load.

  `--ignore libstdc++-notify` skips these executions.
- **Threads:** at most 32 threads, created with `std::thread`,
  `pthread_create` or C11 `thrd_create`. Instrumented code in any other
  thread is an error. So are `pthread_barrier_wait`, `pthread_cancel` and
  joins that may give up (`pthread_tryjoin_np` and the timed ones).
- **Locks:**
  - unlocking a mutex that the thread does not hold is reported as undefined
    behaviour, also for a recursive mutex. POSIX returns `EPERM` for that type.
  - robust mutexes act as plain ones. If their owner ends, the next thread to
    lock it waits for ever.
  - a mutex that is freed while locked, or whose owner ends, is not reported.
- **Blocking system calls:** a call that waits for another thread, such as
  `read` on a pipe, stops the whole execution. It ends as a hang.
- **Memory errors:** using freed memory is reported only as a race: if no
  synchronisation orders the free and the use. For other uses, run the test
  under AddressSanitizer without atomicdbg.
- **Heap addresses:** an allocation may return memory that was freed before,
  as in the ABA problem. The search only sees the block that glibc's `malloc`
  picks. Other allocators pick others. If an atomic has held a pointer to a
  freed block that an allocation could get, the PASS line names this limit.
- **Deadlines:** reading a clock once moves it by nothing. So code that takes
  the time, does some work and checks once whether a deadline has passed never
  finds it passed. Waits, sleeps and loops that poll a clock do reach theirs.
- **Optimization level:** tests are built at `-O0` by default. The compiler
  then reorders nothing, and all reordering comes from the memory model. Spin
  detection also relies on this. It hashes the stack of the instrumented code
  and its `thread_local` variables, and at `-O0` locals live on the stack. At
  higher `--opt` levels a loop may keep its state in registers. It can then be
  taken for a pure spinner.
- **Racy scopes:**
  - a racy write that covers only part of a unit is placed last in
    modification order, after all other writes to the unit.
  - units are `--granule` bytes, default 8. Aligned scalar moves of up to 8
    bytes are single-copy atomic on x86, AArch64 and RISC-V. A `memcpy` or
    `memset` may instead run as a string instruction, which may store its
    bytes in any order. glibc uses `REP MOVSB` for larger copies. If code
    relies on each word of a racy copy being whole, check it with
    `--granule 1`.
  - smaller units multiply the executions. For `examples/seqlock_test.cpp`,
    the search is exhaustive at `--granule 4` (3420 executions). With
    `--max-execs 100000`, it does not finish at 2 or 1. At 1, those 100,000
    executions miss the bug in the unfenced version. `--random 100000 --seed 1` finds it at execution
    223. Prefer `--random` when the search cannot finish.
  - x86 lets a string store write a byte again after another processor has
    stored to it. So a racy `memset` or `memcpy` may store a unit again after
    another thread's write, until the thread's next operation. This applies to
    all models except `aarch64`, `riscv`, `power` and `armv7`.
- **Progress:** every write is assumed to reach the other threads eventually.
  Every thread that can run is assumed to run eventually.
  AMD's manual, read literally, lets a store be delayed for any length of
  time. Rattle's x86 model makes the same assumption as atomicdbg.
- **Large atomics:** atomics of more than 8 bytes support load, store,
  exchange and compare-exchange, as libatomic does; up to 256 bytes.
- **Mixed sizes:** a load that overlaps atomics of other sizes, as in
  `std::shared_ptr`, reads the newest value of each. The PASS line says so if
  it could have read an older one. Other accesses of mixed sizes are errors.
- **Uninstrumented code:** object files and libraries linked into a test are
  invisible to the checker, as are atomics in system libraries other than
  the ones [modelled](docs/how-it-works.md). The same holds for inline assembly
  that is not a fence. If such code gets a pointer to an object that another
  thread uses at the same time, the result is not exhaustive and names the
  call. A call through a function pointer, or a pointer that the code finds
  elsewhere, is not noticed.
- **`adbg reorder`:**
  - identifies locations by declaration: the variable and member path, with
    `p->f` and `(*p).f` the same. It assumes different pointers do not alias.
    A reassigned pointer or a changed index gives a new location each time, so
    only barriers order those operations
  - does not order operations through dependencies: C++ only keeps them for
    `memory_order_consume`
  - evaluates constant expressions, template arguments and parameters of
    inlined calls to find memory orders. It takes any other memory order as
    relaxed, and so claims no ordering from it
  - inlines calls up to 4 deep (`--no-inline` turns this off), when the
    body is in the translation unit and not in a system header. Virtual
    calls are not inlined, and a racy scope around a call covers the
    callee. A function whose atomics all come from callees is listed only
    when `--func` names it
  - treats a local as shared when a lambda captures it by reference or its
    address is taken. It misses a local passed by reference to a function that
    is not inlined
  - treats racy-scope accesses as relaxed atomics, as the runtime does

The JSON formats are described in [docs/json-format.md](docs/json-format.md).

## License

MIT. See [LICENSE](LICENSE).
