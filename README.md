# atomicdbg

Tools for debugging and validating C++ atomics and memory orders.

- **`adbg check`** runs small concurrent tests under a model of the C++ memory
  model. It explores thread interleavings and, for every atomic load, every
  value the standard allows it to return (stale values included). It reports
  assertion failures, data races, deadlocks and livelocks with the failing
  execution, and answers "does A always happen before B?".
- **`adbg reorder`** is a static per-function view of which memory operations
  the compiler or CPU may reorder, with the rule that keeps each ordered pair
  in place.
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
- `--model M`: the memory model, default `rc11`. `c++` follows the C++
  standard, which also allows load buffering: a load may read a write that
  runs later in the same thread interleaving (see Load buffering below).
  `mca` is `c++` limited to what can happen after any reordering the memory
  orders allow the compiler, on hardware that shows each write to all other
  threads at once (see Multi-copy atomic below). Hardware names: `x86`,
  `aarch64` (or `arm64`) and `riscv` mean `mca` with that architecture's
  RMW instructions; `power` and `armv7` mean `c++`.
- `--bound N`: preemption bound, default 2; -1 means unbounded.
- `--time SEC`: iterative deepening. Searches with preemption bound 0, 1,
  2, ... until the search is exhaustive or the time runs out. Overrides
  `--bound`.
- `--jobs N`: search in N processes. Each takes a part of the search tree
  and hands parts of its own to idle ones. They share the table of
  executions found, so the counts and verdict are those of one process.
  A failing test may report a different failing execution. Certification
  results are not shared within a round, so `--stats` shows more
  certification runs. Not with `--random`.
- `--checkpoint FILE`: saves the search to FILE every 10 minutes and on
  SIGINT or SIGTERM. A stopped run exits with status 3. Running the same
  command again resumes from FILE, with any `--jobs`, and FILE is deleted
  when the search ends. The build, the other arguments and the
  environment must be the same; otherwise adbg refuses to resume. Needs
  `--test`. Not with `--random`. The file holds the table of executions
  found, about 25 MB.
- `--checkpoint-every SEC`: save interval for `--checkpoint`, default 600.
- `--random N`: sample N random executions instead of searching exhaustively.
- `--max-steps`, `--max-execs`, `--timeout`: limits on executions. The
  search varies the latest choices first, so one cut off by `--max-execs`
  or `--time` has barely varied the early ones, and says so; `--random`
  samples all of them.
- `--stats`: after each test, count the discarded runs by reason, and the
  runs spent certifying promises. For finding where a slow search goes.
- `--stale-repeat N`: how many stale reads of one location a thread may make
  in a row, default 2.
- `--promise-events N`: with `--model c++` and the models built on it, drop
  an execution once a value read from a later write has stayed unwritten
  for N events (default 0, no limit). Looping code whose reads the promise
  analysis (below) cannot clear may otherwise keep guessing values that no
  thread can write and stop at `--max-execs`. Load buffering in the litmus
  corpus needs up to 21 events, counting thread start-up.
- `--no-promise-analysis`, `--fail-if-not-safe`: see the promise analysis
  under How it works.
- `--spurious N`: how many times in a row a `compare_exchange_weak` may fail
  spuriously, or a condition variable wait may wake spuriously, default 1.
- `--granule`: unit size for racy scopes.
- `--hb A B`: every execution of B must have an execution of A that happens
  before it. Each of A and B is written as `file:line`, or just `line`.
  B matches by line and by trailing path components (`b.h` matches
  `dir/b.h`, not `ab.h`).
- `--ignore SPEC`: do not report failures that match SPEC. A matching data
  race is passed over and the thread goes on; another matching failure
  drops the execution and the search goes on. The result line counts the
  executions each spec matched. SPEC is `KIND[:PLACE]`: KIND is a
  failure as printed (`assertion`, `data_race`, `deadlock`, `livelock`, ...)
  or `*`; PLACE is a file or `file:line` where the failing operation, the
  other access of a data race, or a stuck thread is. `libstdc++-notify`
  skips the libstdc++ lost wakeup described under Limitations.
  `--ignore-file FILE` reads specs from FILE, one per line (`#` starts a
  comment).
- `--graphs FILE`: append every explored execution as one JSON line, with
  every plain access, for an independent check (`validate/check.py`).
  Logging plain accesses gives the search fewer states to merge, so it may
  run more executions; the behaviours found are the same.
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

Exit status is 0 if every test passes and 1 otherwise.

`explain` runs a test (taking the `check` options) or reads a report from
`check --json` and explains the failing execution by the standard's rules:
what synchronizes with what, which reads see an older value and why no
happens-before forbids it, which accesses race. It then lists the changes
that make the execution impossible: one memory order made stronger or one
fence added, or else two such changes in different threads.

`weaken` accepts a result only when the search is exhaustive (within the
preemption bound); a search cut off by `--max-execs` or `--max-steps`
weakens nothing.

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
- herd7 (herdtools7) on about 4,700 litmus tests: every two-to-four-thread
  cycle of the classic shapes over every combination of memory orders and
  fences (generated with diyone7), plus herdtools7's own C tests. Allowed
  outcome sets must be equal.
- `validate/axioms.py`, a checker written from the standard's text with no
  code shared with the runtime, checks every explored execution
  (`--graphs`): coherence, atomicity, the seq_cst order S, data races.
- GenMC on programs with loops (`validate/cases.py`).
- Hardware models: each test compiled with the standard mappings, and as
  clang -O2 actually compiles it, run on herd7's x86, AArch64 and RISC-V
  models; every outcome they allow must be one `--model x86|aarch64|riscv`
  allows (`herd_diff.py --arch`, `compiled.py`).
- Hardware: litmus7 runs the tests natively; every outcome the machine
  shows must be one atomicdbg allows (`validate/hw_run.py`).

`docs/seqlock.md` applies all of these to ten seqlock variants: which are
correct in C++, which only happen to work on x86, and which fail on AArch64
or RISC-V as compiled.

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
  - **Promise analysis** (`pass/PromiseAnalysis.cpp`): a read needs no
    promised values if nothing its thread may do after it (in program
    order, through calls and returns) writes what another thread reads, and
    the thread starts no thread after it: no later write can then depend on
    the read. A whole-program points-to analysis decides this per read at
    compile time; where it cannot follow the code (calls to external
    functions it has no model of, integers turned into pointers, inline
    assembly, several instrumented translation units) the read keeps
    promises, and the PASS line counts such reads as "not covered", with
    the reason. Its models of external functions: threads, locks,
    allocation, the C++ exception ABI, libatomic, and the C library
    functions whose effects LLVM describes.
    `--fail-if-not-safe` instead fails at the first such read, so a pass
    means the analysis covered every read; `--no-promise-analysis` offers
    promises everywhere. At run time each cleared read is checked: if
    another thread reads a later write of its thread, or the thread starts
    one, the run fails with "the promise analysis is wrong". Under a
    preemption bound the analysis can change which executions fit in the
    bound (a value from a later write can stand in for a preemption); the
    executions found without a bound are the same.
    `validate/fuzz.py` compares the results with and without the analysis
    on generated programs and the litmus corpus, and checks that planted
    analysis bugs are caught. Without the analysis a seqlock reader's retry
    loop keeps guesses open until the writer finishes, and the search does
    not end.
  - **Load buffering** (`--model c++`): a load, RMW or CAS may also read a
    promised value: one that a write executed later must provide. An
    execution with promises counts only if:
    - a later write keeps each promise (which write is a choice);
    - the keeping thread could have promised the value, as in the
      promising semantics (Kang et al., POPL 2017): running alone from
      where it was at the first read of the value (with the threads it
      spawns, reading writes already executed), it writes the value. This
      rules out values out of thin air, including load buffering with a
      dependency on both sides (`r = x; y = r` against `r = y; x = r`),
      which Arm and POWER forbid too, but allows it when one side's write
      does not depend on its read. The runtime checks this by replaying the
      execution to that read and searching that thread's own choices (up to
      64 executions, cached). It checks each new promise at once, for every
      thread that may still write, and drops the execution if none can
      keep it;
    - once all promises are kept, the whole execution passes the C++20
      checks: coherence (write-write, write-read, read-write, read-read) and
      RMW atomicity over happens-before, and the seq_cst order. Failures and
      `ADBG_REACHABLE` hits found while a promise is open count only then;
      a thread with a data race goes on, other failures stop it. An
      execution that crashes beyond its signal handlers or times out with a
      promise open (a thread can follow a promised pointer to memory not
      yet allocated) is dropped, and the result names this among its
      limits. A trace shows such a read as `(promised: a later write's
      value, not yet written)`.

    As in the promising semantics, a write that releases through its own
    thread after the first read (a release write, or one after a release
    fence) never keeps a promise: Arm, POWER and RISC-V keep the thread's
    earlier reads before it, so load buffering needs a relaxed write on the
    cycle. A keeping write that carries an earlier release (through its
    release sequence) synchronizes with each reader that acquires only if
    that release came before the acquire.

    The rest is pruning. Promises are only for cycles, where the keeping
    write may depend on the read through program order and reads-from (a
    lock or wait counts as depending on everything before it): any other
    later write gives an execution the search also reaches by running the
    writer first. The values offered are those written in earlier
    executions by a thread that had read something, and that another thread
    could still write; the search repeats while it finds new ones (up to 8
    rounds, 16 values per location). Accesses that happen after a promised
    read only read or write what can come after the promised write in
    modification order; a reread may read the promised write itself or a
    later promised one (up to `--stale-repeat` open promises before it on
    the location). Promise reads count as stale reads for `--stale-repeat`.
    An execution is dropped once no thread that may still write a promised
    value can depend on its read.
  - **seq_cst:** executions are built without a total order S. After each
    operation, the C++20 constraints on S (strongly happens-before,
    coherence, fences) are checked for a cycle, and an execution that no S
    explains is dropped.
  - **Multi-copy atomic** (`--model mca`): the compiler may move an operation as far as
    memory orders allow: not before an earlier acquire, not after a later
    release, not past a seq_cst operation if it is one, and not past an
    operation on the same location; reads may pass an acquire fence, and
    writes a release fence, only the other way. The hardware then shows
    each write to all other threads at once, and any reordering it does
    within a thread (on x86, a store passing a later load) is one the
    compiler may make too. So an execution counts
    only if one order of all operations fits these constraints,
    happens-before, reads-from between threads (a thread may read its own
    write early), modification order, and from-reads (a read comes before
    the writes after the one it read). An RMW is one point in that order
    when the hardware runs it as one instruction (x86 locked instructions,
    RISC-V AMOs), but a read and a separate later write when it may run as
    a load-exclusive/store-exclusive pair (every RMW for `aarch64` and
    `mca`, since compilers emit LDAXR/STLXR loops without LSE atomics;
    compare-exchange for `riscv`): acquire then orders what follows the
    read, release what precedes the write, and later stores may become
    visible before the write. The runtime checks this after each
    read of an older write, write placed before a newer one, or kept
    promise. This forbids, for example, readers that disagree on the order
    of two writes (IRIW) when they load with acquire. x86, AArch64 and
    RISC-V show each write to all other threads at once; POWER and 32-bit
    Arm do not, and `--model c++` covers them.
  - **Non-temporal stores** (`__builtin_nontemporal_store`, `_mm_stream_*`):
    x86 orders a `MOVNT*` store only by `SFENCE`, `MFENCE` and locked
    instructions. A thread's non-temporal store is performed at any later
    point up to its next RMW, seq_cst store or fence, `_mm_sfence`,
    synchronisation call or end, and before its next access to the same
    bytes; a release store or fence does not publish it. `rc11`, `c++`,
    `mca` and `x86` use these rules, as C++ gives the builtins no meaning
    of its own (Rust's is stricter: only `_mm_sfence` orders them). The
    other hardware models treat them as plain stores, which is how those
    architectures order them. Non-temporal loads are plain loads.
  - **Blocking:** pthread mutexes (also recursive and timed), rwlocks,
    spinlocks, `pthread_once`, function-local statics, condition variables,
    `sem_t`, and futex calls (`std::atomic::wait/notify`, `std::latch`,
    `std::barrier`, `std::counting_semaphore`) block the thread in the
    scheduler, so lost wakeups show up as deadlocks. Condition variable
    waits may wake spuriously.
  - **Time:** during a test, clocks show the time the run started plus a
    virtual offset, the same in every execution. A wait with a deadline may
    time out: for free when no other thread can run, otherwise at the cost
    of a preemption. A timeout advances the clock to the deadline; reading a
    clock twice with nothing in between advances it by 1 ms.
  - **Spinning:** a thread that reads the newest value at the same place
    again, with no atomic write of its own in between that changed a value
    for good, is spinning and yields. Writes that restore what the thread
    wrote before (a guard set and cleared around each poll) do not count;
    they still let other threads run, since one may be waiting for the
    value in between. If its stack is unchanged too, running it again
    would only repeat itself, so it waits until another thread makes
    progress; when no thread can, and every such thread has gone around
    its loop again (reread a location it already reread since the last
    progress), the execution is a livelock. Otherwise it
    may continue at the cost of a preemption, which pays for up to 64 more
    spin reads while the other threads stall (with `--bound -1`, at most 8
    times in a row).
  - **Search:** every scheduling and read-value choice is a branch in a
    depth-first search. Each execution runs in a forked child process
    (about 1 ms each); `--max-execs` counts discarded executions too.
  - **Pruning:** interleavings that reach an execution graph already
    explored, with at least as many preemptions left, are skipped. The
    result line counts distinct complete execution graphs (each thread's
    events, what each read read from, and the modification order of each
    location), as herd7 and GenMC count executions. A location in heap memory
    the test allocated, and a value that points into one, is named by the
    allocating thread, its count of allocations and the offset, not by its
    address, which depends on the order in which threads allocated. The test
    runs with glibc's per-thread malloc cache off (it returns blocks to the
    heap when an OS thread exits, at a time the search does not control), so
    a run gives the same result each time.
  - **Mixed sizes:** a load that overlaps atomic locations of other sizes
    (as `std::shared_ptr` reads both counts at once) reads the newest value
    of each. Atomic locations never written are dropped when a differently
    sized access covers them.
  - **Race detection:** plain accesses go through FastTrack-style race
    detection.
- **Static analysis** (`reorder/`). A clang tool builds a flow graph of each
  function's memory operations from its clang CFG, with the bodies of called
  functions inlined. It applies the one-directional barrier rules of
  acquire, release, seq_cst and fences, and same-location ordering
  (except a store followed by a load of the same location, which store
  forwarding can satisfy early), through a data flow over the graph: a pair
  is ordered only if it is ordered on every path. Loops pair operations
  across iterations, an operation with itself included; operations in
  different branches are not compared.

## Limitations

- **Bounded search:** the search is exhaustive only up to the preemption
  bound (`--time` raises it as far as time allows). A thread makes at most
  `--stale-repeat` stale reads of one location in a row, and a weak CAS
  fails spuriously at most `--spurious` times in a row. These caps apply
  only when the cut-off option would differ from the last one; the output
  lists those that did. A pass means "no bug within these bounds". Each
  pruned branch still costs a fork, so the search grows quickly with the
  number of concurrent threads.
- **`--model mca`:** the compiler is assumed to move operations only as
  their memory orders allow. A compiler that reasoned about the whole
  program could in principle do more, up to all that `c++` allows.
- **Load buffering:** with the default `--model rc11`, loads only read
  writes that have already executed, so the load-buffering outcome
  (`r1 = r2 = 1` in LB) is never produced, although the C++ standard allows
  it. With `--model c++`:
  - loads of racy scopes and of atomics over 16 bytes never read later
    writes (a search that may have needed it says it is not complete);
  - certification is close to, not the same as, the promising semantics:
    the writing thread runs alone reading only executed writes, at most 64
    executions are tried (the output says if that cut anything off), and
    it is checked once, at the first read. The C++ standard's axioms alone,
    without its recommendation against out-of-thin-air values, allow more:
    for example a cycle through release/acquire or a mutex whose keeping
    write copies a value read after the cycle, or one closed only by a
    release write; no hardware produces these;
  - a value written only in an execution that reads it from itself (a
    self-justifying cycle) is never offered;
  - each round of values searches all executions again, and a promise
    whose keeping writer never comes to depend on the read is dropped
    only once that writer can no longer write, and each new certification
    costs extra executions. So tests whose threads read each other's values
    take several times longer than with `rc11` (CPU time for
    `examples/spsc_test.cpp`: about 8 times; `seqlock_test.cpp`: about 10);
  - load-buffering-free executions that need more than `--bound`
    preemptions or `--stale-repeat` stale reads are missed, as with `rc11`.
- **Futexes:** only futex calls made through `syscall()` (as libstdc++
  does) are intercepted; inline `syscall` instructions are not. Wait and
  wake each act as a seq_cst fence, like the kernel's full barriers, and
  wait reads the futex word as a relaxed load. As in the kernel, a wait
  reads the word and blocks in one step, and a wait after a wake reads at
  least the newest write to the word the wake saw. Wake does not
  synchronize with wait.
- **libstdc++ wait/notify:** notify skips the futex wake when its seq_cst
  load of the waiter count reads 0. Unless the notifying thread's write was
  seq_cst, C++ allows that load to be stale while the waiter still reads the
  old value (store buffering), so `std::atomic::wait` with a release store
  and `std::latch` report deadlocks. These are lost wakeups in libstdc++
  itself, also with `--model mca`, as the compiler may move the load before
  the write; the report says so. In hardware, x86 allows the release-store
  case, and ARM and POWER forbid both. (`std::barrier` waits on a one-byte
  proxy, whose notify makes a seq_cst RMW first, so it is not affected.) GCC 15 and the
  March 2026 GCC 16 snapshot have the bug; GCC's development branch adds a
  seq_cst fence before the load. `--ignore libstdc++-notify` skips these
  executions.
- **Threads:** at most 32 threads, created with `std::thread` or
  `pthread_create`.
- **Optimization level:** tests are built at `-O0` by default, so the
  compiler does not reorder anything and all reordering comes from the
  memory model. Spin detection hashes the stack of the instrumented code,
  which assumes locals live in memory as they do at `-O0`; at higher `--opt`
  levels a loop that keeps its state in registers can be taken for a pure
  spinner.
- **Racy scopes:**
  - a racy write that covers only part of a unit is placed last in
    modification order, after all other writes to the unit.
  - units are `--granule` bytes, default 8, because aligned scalar moves of
    up to 8 bytes are single-copy atomic on x86, AArch64 and RISC-V. A
    `memcpy` or `memset` may instead run as a string instruction (glibc
    uses `REP MOVSB` for larger copies), whose bytes may be stored in any
    order. Code that relies on a racy copy being whole per word needs
    `--granule 1`. Smaller units multiply the executions: for
    `examples/seqlock_test.cpp` the search is exhaustive at `--granule 4`
    (3420 executions) and reaches `--max-execs 100000` at 2 and 1. At
    `--granule 1` those 100,000 depth-first executions miss the unfenced
    version's bug, which `--random 100000 --seed 1` finds at execution
    223: prefer `--random` when the search cannot finish.
  - x86 lets a string store to a byte be repeated after another
    processor's store to it. So a racy `memset` or `memcpy` may store a
    unit again, after another thread's write to it, until the thread's
    next operation (models other than `aarch64`, `riscv`, `power` and
    `armv7`).
- **Progress:** every write is assumed to reach the other threads
  eventually, and every thread that can run to run eventually (see
  Spinning). AMD's manual, read literally, lets a store be delayed for any
  length of time; Rattle's x86 model makes the same assumption as
  atomicdbg.
- **Large atomics:** atomics of more than 8 bytes support load, store,
  exchange and compare-exchange, as libatomic does; up to 256 bytes.
- **Uninstrumented code:** object files and libraries linked into a test are
  invisible to the checker, as are atomics in system libraries other than
  those listed under Blocking.
- **`adbg reorder`:**
  - identifies locations by declaration (variable and member path, with
    `p->f` and `(*p).f` the same) and assumes different pointers do not
    alias. A location expression whose value can change between operations
    (a reassigned pointer, a changed index) gets a unique location, so it is
    ordered only by barriers
  - does not order operations through dependencies: C++ only keeps them for
    `memory_order_consume`
  - takes memory orders that are not constants as relaxed, so that no
    ordering is claimed from them; constant expressions, template arguments
    and parameters of inlined calls are evaluated
  - inlines calls up to 4 deep (`--no-inline` turns this off), when the
    body is in the translation unit and not in a system header. Virtual
    calls are not inlined, and a racy scope around a call covers the
    callee. A function whose atomics all come from callees is listed only
    when `--func` names it
  - treats a local as shared when a lambda captures it by reference or its
    address is taken; a local passed by reference to a function that is not
    inlined is not seen as shared
  - treats racy-scope accesses as relaxed atomics, as the runtime does

The JSON formats are described in [docs/json-format.md](docs/json-format.md).

## License

MIT. See [LICENSE](LICENSE).
