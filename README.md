# atomicdbg

Tools for debugging and validating C++ atomics and memory orders.

- **`adbg check`** runs small concurrent tests under a model of the C++ memory
  model. It explores thread interleavings and, for every atomic load, every
  value the standard allows it to return (stale values included). It reports
  assertion failures, data races, deadlocks and livelocks with the failing
  execution, and answers "does A always happen before B?".
- **`adbg reorder`** is a static view of each function. It shows which memory
  operations the compiler or CPU may reorder. For each pair that stays in
  order, it names the rule responsible.
- **`adbg weaken`** finds the weakest memory orders for which the tests still
  pass. It flags orders on operations that the tests never execute, rather
  than weakening them.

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
- `ADBG_ASSERT(cond, msg)` fails the execution.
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
./adbg check tests/litmus/mp.cpp --json out.json && ui/render.py out.json   # -> out.html
tests/run.py                                                               # litmus, examples, reorder
```

`adbg check` reuses a compiled test binary while the sources, the headers
they include and the tool are unchanged. `tests/run.py` runs the tests in
parallel, longest first by the times of the previous run.

`check` options:
- `--model M`: the memory model, default `rc11`. The others are described
  under How it works.
  - `c++` follows the C++ standard. It also allows load buffering, where a
    load reads a write that runs later (see Load buffering).
  - `mca` is `c++` limited to hardware that shows each write to all other
    threads at once (see Multi-copy atomic).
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
  happens only where the promise analysis (below) cannot help. Load buffering
  in the litmus corpus needs up to 21 events, counting thread start-up.
- `--no-promise-analysis`, `--fail-if-not-safe`: see the promise analysis
  under How it works.
- `--spurious N`: how many times in a row a `compare_exchange_weak` may fail
  spuriously, or a condition variable or futex wait may wake spuriously.
  Default 1.
- `--granule`: unit size for racy scopes.
- `--hb A B`: every execution of B must have an execution of A that happens
  before it. Each of A and B is written as `file:line`, or just `line`.
  B matches by line and by trailing path components (`b.h` matches
  `dir/b.h`, not `ab.h`).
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
  for an independent check (`validate/check.py`). It includes every plain
  access. With these logged, fewer executions count as equal, so the search
  may run more of them. It finds the same behaviours.
- `-I`, `-D`, `--std`, `--opt`, `--cxxflags ...`: passed to the compiler.
  Inputs that are not C or C++ sources (objects, libraries) are linked
  uninstrumented, with a warning.

Compiled tests are cached in `build/tests`, reused while their sources, the
headers they include and the tool are unchanged. The cache keeps binaries
used in the last two days, up to `ADBG_CACHE_MB` (default 1024) megabytes.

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
- 2: an option is wrong, or no test matches.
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

`weaken` accepts a result only when the search is exhaustive (within the
preemption bound); a search cut off by `--max-execs` or `--max-steps`
weakens nothing. It changes one order at a time and starts with those that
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
FAIL  fastqueue_talk  (assertion, execution 23)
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
- GenMC on programs with loops (`validate/cases.py`).
- Hardware models: herd7's x86, AArch64 and RISC-V models run each test. They
  run it compiled with the standard mappings (`herd_diff.py --arch`), and as
  clang -O2 compiles it (`compiled.py`). `--model x86|aarch64|riscv` must
  allow every outcome they allow.
- Hardware: litmus7 runs the tests on this machine. atomicdbg must allow every
  outcome the machine shows (`validate/hw_run.py`).

`docs/seqlock.md` applies all of these to ten seqlock variants. It says
which are correct in C++, which only happen to work on x86, and which fail on
AArch64 or RISC-V as compiled.

## How it works

- **Instrumentation** (`pass/`). An LLVM pass, loaded with
  `-fpass-plugin`, replaces each of the following with a call into the
  runtime:
  - atomic loads, stores, RMWs and CAS operations, including libatomic's
    calls for atomics larger than 8 bytes
  - fences, including `_mm_mfence` and inline assembly with `mfence` or a
    `lock` prefix (taken as seq_cst fences)
  - memcpy and memset, and the reads of strlen, strcmp, memcmp, memchr and
    similar functions
  - plain loads and stores that might reach shared memory, including
    `thread_local` variables whose address escapes

  Stack slots whose address never escapes are skipped. Helper functions from
  `<atomic>` are inlined first, so every event points at the user's source
  line.
- **Runtime** (`runtime/`). Threads run one at a time. Before each visible
  operation, the scheduler chooses which thread runs next.
  - **Loads:** each load may read any write that coherence and
    happens-before allow. The runtime tracks this with vector clocks, release
    sequences and fences. An RMW reads a write no other RMW has read and is
    placed right after it in modification order.
  - **Promise analysis** (`pass/PromiseAnalysis.cpp`): finds reads that never
    need a promised value (see Load buffering). A read is cleared if no later
    write can depend on it. That holds when, after the read, its thread
    starts no thread and writes nothing that another thread reads.
    - A points-to analysis of the whole program decides this for each read at
      compile time.
    - Some code it cannot follow: external functions it has no model of,
      integers turned into pointers, inline assembly, and several
      instrumented translation units. Reads there may still take promised
      values. The PASS line counts them as "not covered", with the reason.
    - It has models of threads, locks, allocation, the C++ exception ABI,
      libatomic, and the C library functions whose effects LLVM describes.
    - `--fail-if-not-safe` fails at the first read it does not cover. A pass
      then means it covered every read.
    - `--no-promise-analysis` turns it off.
    - Each cleared read is checked at run time. The run fails with "the
      promise analysis is wrong" if a later write of its thread is read by
      another thread, or if its thread starts one.
    - It can change which executions fit in a preemption bound, because a
      value from a later write can replace a preemption. Without a bound, the
      executions found are the same.
    - `validate/fuzz.py` compares results with and without it, on generated
      programs and the litmus corpus. It also checks that planted bugs in the
      analysis are caught.

    A seqlock reader's retry loop needs this analysis. Without it, guessed
    values stay open until the writer finishes, and the search does not end.
  - **Load buffering** (`--model c++`): a load, RMW or CAS may also read a
    promised value, which some later write must then provide. An execution
    with promises counts only if it meets three conditions:
    - A later write keeps each promise. Which write does so is a choice.
    - The keeping thread could have promised the value. This is the
      certification rule of the promising semantics (Kang et al., POPL 2017).
      The thread runs alone, from its state at the first read of the value,
      and must write the value. It may read only writes already executed. The
      threads it starts run too.
    - The whole execution passes the C++20 checks once every promise is kept:
      coherence, RMW atomicity, and the seq_cst order.

    Certification rules out values out of thin air. For example, it forbids
    load buffering with a dependency on both sides (`r = x; y = r` against
    `r = y; x = r`). Arm and POWER forbid that too. It allows load buffering
    when one side's write does not depend on its read. To certify, the
    runtime replays the execution to the read and searches that thread's own
    choices, up to 64 executions. The results are cached. It checks each new
    promise at once, for every thread that may still write. If none can keep
    the promise, it drops the execution.

    Failures and `ADBG_REACHABLE` hits found while a promise is open count
    only after the C++20 checks pass. A thread with a data race goes on.
    Other failures stop the thread. A thread can follow a promised pointer to
    memory that is not yet allocated, and then crash or hang. The runtime
    drops such an execution if its signal handlers cannot recover, and the
    result names this among its limits. A trace shows a promised read as
    `(promised: a later write's value, not yet written)`.

    A release never keeps a promise, as in the promising semantics. This
    covers a release write, and a write after a release fence, when the
    release comes after the first read. Arm, POWER and RISC-V keep the
    thread's earlier reads before a release. So load buffering needs a
    relaxed write on the cycle. The keeping write may still belong to the
    release sequence of an earlier release. It then synchronizes with a
    reader that acquires, but only if the release came before the acquire.

    The rest is pruning:
    - Promises are only for cycles, where the keeping write may depend on the
      read through program order and reads-from. A lock or wait counts as
      depending on everything before it. Any other later write needs no
      promise: the search reaches the same execution by running the writer
      first.
    - The values offered come from earlier executions. A value is offered if
      a thread wrote it after reading something, and another thread could
      still write it. The search repeats while it finds new values, up to 8
      rounds and 16 values per location.
    - Accesses that happen after a promised read must respect the promised
      write's place in modification order. A reread may read the promised
      write itself or a later promised one. It may pass over at most
      `--stale-repeat` open promises on the location.
    - Promise reads count as stale reads for `--stale-repeat`.
    - An execution is dropped once no thread that may still write a promised
      value can depend on its read.
  - **seq_cst:** executions are built without a total order S. After each
    operation, the C++20 constraints on S (strongly happens-before,
    coherence, fences) are checked for a cycle. A cycle means that no S
    explains the execution, and it is dropped.
  - **Multi-copy atomic** (`--model mca`): the compiler may reorder first,
    and the hardware then shows each write to all other threads at once.
    x86, AArch64 and RISC-V do this. POWER and 32-bit Arm do not, and
    `--model c++` covers them.

    The compiler may move an operation as far as its memory order allows:
    - not before an earlier acquire
    - not after a later release
    - not past a seq_cst operation, if it is one itself
    - not past an operation on the same location
    - not past a seq_cst fence
    - an earlier read stays before an acquire fence and all that follows it
    - a later write stays after a release fence and all that precedes it

    The hardware may also reorder within a thread. For example, on x86 a
    store may pass a later load. The compiler may make all these reorderings
    too, so they need no rule of their own.

    An execution counts only if one order of all operations fits:
    - these constraints and happens-before
    - reads-from between threads (a thread may read its own write early)
    - modification order
    - from-reads: a read comes before the writes after the one it read

    An RMW is one point in that order if the hardware runs it as one
    instruction, as with x86 locked instructions and RISC-V AMOs. Otherwise
    it is a read and a separate later write, as in a load-exclusive and
    store-exclusive pair. The model assumes such pairs for every RMW with
    `aarch64` and `mca`, since compilers emit LDAXR/STLXR loops without LSE
    atomics, and for compare-exchange with `riscv`. In a pair, acquire orders
    what follows the read, and release orders what precedes the write. Later
    stores may become visible before the write.

    The runtime makes this check after each read of an older write, each
    write placed before a newer one, and each kept promise. One result is
    that readers with acquire loads cannot disagree on the order of two
    writes (IRIW).
  - **Non-temporal stores** (`__builtin_nontemporal_store`, `_mm_stream_*`):
    x86 orders a `MOVNT*` store only by `SFENCE`, `MFENCE` and locked
    instructions. A thread's non-temporal store is performed at any later
    point, up to its next RMW, seq_cst store or fence, `_mm_sfence`,
    synchronisation call or end. It is also performed before the thread's next
    access to the same bytes. A release store or fence does not publish it. `rc11`, `c++`,
    `mca` and `x86` use these rules, as C++ gives the builtins no meaning
    of its own (Rust's is stricter: only `_mm_sfence` orders them). The
    other hardware models treat them as plain stores, which is how those
    architectures order them. Non-temporal loads are plain loads.
  - **Blocking:** pthread mutexes (also recursive and timed), rwlocks,
    spinlocks, `pthread_once`, function-local statics, condition variables,
    `sem_t`, C11 `mtx_t`, `cnd_t` and `call_once`, and futex calls
    (`std::atomic::wait/notify`, `std::latch`, `std::barrier`,
    `std::counting_semaphore`) block the thread in the scheduler. Lost
    wakeups then show up as deadlocks. Condition variable and futex waits
    may wake spuriously.
  - **Time:** during a test, clocks show the time the run started plus a
    virtual offset, the same in every execution. A wait with a deadline may
    time out: for free when no other thread can run, otherwise at the cost
    of a preemption. A timeout advances the clock to the deadline; reading a
    clock twice with nothing in between advances it by 1 ms.
  - **Spinning:** a thread spins if it reads the newest value at the same
    place again, and none of its own atomic writes in between changed a value
    for good. A guard set and cleared around each poll changes nothing for
    good. Such writes still let other threads run, since one may be waiting
    for the value in between.

    It also spins from the fourth pass in a row on which it did change
    something, such as a counter of its polls. Such a loop never makes a
    livelock: if it runs forever, the execution ends at `--max-steps` or
    `--timeout`.

    A spinning thread yields:
    - If its stack is unchanged too, running it again would only repeat
      itself. It waits until another thread makes progress.
    - Otherwise it may continue at the cost of a preemption. That pays for up
      to 64 more spin reads while the other threads stall. With `--bound -1`
      it may do so at most 8 times in a row.

    The execution is a livelock when no thread can make progress and every
    waiting thread has gone around its loop once more.
  - **Search:** every scheduling and read-value choice is a branch in a
    depth-first search. Each execution runs in a child process.
    `--max-execs` counts discarded executions too.
    - On x86-64, an execution leaves stopped copies of itself at its choices,
      at most 64. A later one starts from the last copy on its path, so it
      repeats little of what came before.
    - Without a preemption bound, a thread's start, `pthread_create` and
      `pthread_join` are not choices: their order against other threads'
      steps changes nothing.
  - **Pruning:** the search skips an interleaving if it reaches an execution
    graph already explored with at least as many preemptions left.
    - An execution graph is each thread's events, what each read read from,
      and the modification order of each location. The result line counts
      distinct complete graphs, as herd7 and GenMC do.
    - Heap addresses depend on the order in which threads allocate. So a
      graph names heap memory by the allocating thread, its count of
      allocations, and the offset. Values that point into the heap are named
      the same way.
    - The test runs with glibc's per-thread malloc cache off. That cache
      returns blocks when an OS thread exits, and the search does not control
      that moment. With it off, a run gives the same result each time.
  - **Mixed sizes:** a load that overlaps atomic locations of other sizes
    (as `std::shared_ptr` reads both counts at once) reads the newest value
    of each. Atomic locations never written are dropped when a differently
    sized access covers them.
  - **Race detection:** plain accesses go through FastTrack-style race
    detection.
- **Static analysis** (`reorder/`). A clang tool builds a flow graph of the
  memory operations in each function, from clang's CFG. The bodies of called
  functions are inlined.
  - It applies the one-directional barrier rules of acquire, release, seq_cst
    and fences.
  - It keeps operations on the same location in order. The exception is a
    store followed by a load, which store forwarding can satisfy early.
  - A pair is ordered only if it is ordered on every path.
  - In a loop, it also compares operations across iterations, including an
    operation with itself.
  - It does not compare operations in different branches.

## Limitations

- **Bounded search:** a pass means "no bug within these bounds":
  - The search is exhaustive only up to the preemption bound. `--time` raises
    the bound as far as time allows.
  - A thread makes at most `--stale-repeat` stale reads of one location in a
    row.
  - A weak CAS fails spuriously at most `--spurious` times in a row.

  The last two caps apply only when the option they cut would differ from the
  last one. The output lists the caps that did apply. Each pruned branch still
  costs a fork, so the search grows quickly with the number of concurrent
  threads.
- **`--model mca`:** the compiler is assumed to move operations only as
  their memory orders allow. A compiler that reasoned about the whole
  program could in principle do more, up to all that `c++` allows.
- **Load buffering:** with the default `--model rc11`, a load only reads
  writes that have already executed. The load-buffering outcome (`r1 = r2 = 1`
  in LB) then never appears, although the C++ standard allows it. With
  `--model c++`:
  - Loads of racy scopes, and of atomics over 16 bytes, never read later
    writes. If a search may have needed that, it says it is not complete.
  - Certification follows the promising semantics. The thread that writes the
    value must be able to write it alone, at the first read of the value and
    after each later step. Its stores go after those of other threads. It may
    place one earlier only if it really makes that store. Each certification
    tries at most 64 executions, and the output says if that cut anything
    off. `validate/cat/CHANGES.md` lists the remaining differences.
  - The C++ axioms allow more, because the standard only recommends against
    out-of-thin-air values. One example is a cycle closed only by a release
    write. Another is a cycle through release/acquire or a mutex whose
    keeping write copies a value read after the cycle. No hardware shows
    these outcomes.
  - A value is never offered if it is written only in executions that read it
    from itself (a self-justifying cycle).
  - Tests whose threads read each other's values take several times longer
    than with `rc11`. `examples/spsc_test.cpp` takes about 8 times the CPU
    time, and `seqlock_test.cpp` about 10. There are three reasons. Each round
    of values searches all executions again. Each new certification runs extra
    executions. A promise that can no longer be kept is sometimes dropped only
    when its writer can no longer write.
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
- **Optimization level:** tests are built at `-O0` by default. The compiler
  then reorders nothing, and all reordering comes from the memory model. Spin
  detection also relies on this. It hashes the stack of the instrumented code,
  and at `-O0` locals live there. At higher `--opt` levels a loop may keep its
  state in registers, and can then be taken for a pure spinner.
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
    the search is exhaustive at `--granule 4` (3420 executions). At 2 and 1 it
    reaches `--max-execs 100000`. At 1, those 100,000 executions miss the bug
    in the unfenced version. `--random 100000 --seed 1` finds it at execution
    223. Prefer `--random` when the search cannot finish.
  - x86 lets a string store write a byte again after another processor has
    stored to it. So a racy `memset` or `memcpy` may store a unit again after
    another thread's write, until the thread's next operation. This applies to
    all models except `aarch64`, `riscv`, `power` and `armv7`.
- **Progress:** every write is assumed to reach the other threads eventually.
  Every thread that can run is assumed to run eventually (see Spinning).
  AMD's manual, read literally, lets a store be delayed for any length of
  time. Rattle's x86 model makes the same assumption as atomicdbg.
- **Large atomics:** atomics of more than 8 bytes support load, store,
  exchange and compare-exchange, as libatomic does; up to 256 bytes.
- **Uninstrumented code:** object files and libraries linked into a test are
  invisible to the checker, as are atomics in system libraries other than
  those listed under Blocking.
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
