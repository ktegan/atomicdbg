# How atomicdbg works

[Which command do I need?](choosing.md) is the place to start.
[Limitations](limitations.md) has what the tool does not cover, and [the map of the
source](code.md) says where the code is.

## Instrumentation (`pass/`)

An LLVM pass, loaded with `-fpass-plugin`, replaces each of the following with
a call into the runtime:
- atomic loads, stores, RMWs and CAS operations, including libatomic's calls
  for atomics larger than 8 bytes
- fences, including `_mm_mfence` and inline assembly with `mfence`, `dmb ish`
  or a `lock` prefix (taken as seq_cst fences)
- memcpy, memset, strlen, strcmp, strcpy, strncpy, memcmp, memchr, strchr and
  similar functions
- plain loads and stores that might reach shared memory, including
  `thread_local` variables whose address escapes
- x86 gathers, scatters and masked vector loads and stores. Each element is an
  access of its own, in the order of the elements. Elements that the mask
  leaves out are not accessed.

`pass/External.cpp` lists what the calls that are not instrumented do. The
pass reports any other call that gets a pointer to memory other threads may
see. The runtime then checks whether another thread accesses the same object
with no happens-before order between the access and the call. If so, the call
may hide a race, and the result is not exhaustive.

Stack slots whose address never escapes are skipped. Helper functions from
`<atomic>` are inlined first, so every event points at the user's source line.

## Runtime (`runtime/`)

Threads run one at a time. Before each visible operation, the scheduler
chooses which thread runs next.

The runtime is linked into the test. It must not run the test's instrumented code
itself. So it has its own names for `malloc` and `operator new`, and its own copies
of the C++ library's inline functions. `runtime/hide.sh` renames them.

### Loads

Each load may read any write that coherence and happens-before allow. The
runtime tracks this with vector clocks, release sequences and fences. An RMW
reads a write no other RMW has read and is placed right after it in
modification order.

### Load buffering (`--model c++`)

A load, RMW or CAS may also read a promised value, which some later write must
then provide. An execution with promises counts only if it meets three
conditions:
- A later write keeps each promise. Which write does so is a choice.
- The keeping thread could have promised the value (certification, below).
- The whole execution passes the C++20 checks once every promise is kept:
  coherence, RMW atomicity, and the seq_cst order.

**Certification** is the rule of the promising semantics (Kang et al., POPL
2017). The thread that keeps the promise must be able to write the value
alone, together with the threads it starts.
- It must be able to do so from its state at the first read of the value, and
  again after each later step.
- While it runs alone, it may read only writes already executed. Its stores go
  after those of other threads. It may place one earlier only if it really
  makes that store.
- This rules out values out of thin air. For example, it forbids load
  buffering with a dependency on both sides (`r = x; y = r` against
  `r = y; x = r`). Arm and POWER forbid that too. It allows load buffering when one
  side's write does not depend on its read.
- The runtime replays the execution to the read and searches that thread's own
  choices, up to 64 executions. The output says if that cut anything off. The
  results are cached.
- Each new promise is checked at once, for every thread that may still write.
  If none can keep the promise, the execution is dropped.

Failures and `ADBG_REACHABLE` hits found while a promise is open count only
after the C++20 checks pass. A thread with a data race goes on. Other failures
stop the thread. A thread can follow a promised pointer to memory that is not
yet allocated, and then crash or hang. The runtime drops such an execution if
its signal handlers cannot recover, and the result names this among its
limits. A trace shows a promised read as `(promised: a later write's value,
not yet written)`.

A release never keeps a promise, as in the promising semantics. This covers a
release write, and a write after a release fence, when the release comes after
the first read. Arm, POWER and RISC-V keep the thread's earlier reads before a
release. So load buffering needs a relaxed write on the cycle. The keeping
write may still belong to the release sequence of an earlier release. It then
synchronizes with a reader that acquires, but only if the release came before
the acquire.

The rest is pruning:
- Promises are only for cycles, where the keeping write may depend on the read
  through program order and reads-from. A lock or wait counts as depending on
  everything before it. Any other later write needs no promise: the search
  reaches the same execution by running the writer first.
- The values offered come from earlier executions. A value is offered if a
  thread wrote it after reading something, and another thread could still
  write it. The search repeats while it finds new values, up to 8 rounds and
  16 values per location.
- Accesses that happen after a promised read must respect the promised write's
  place in modification order. A reread may read the promised write itself or
  a later promised one. It may pass over at most `--stale-repeat` open
  promises on the location.
- Promise reads count as stale reads for `--stale-repeat`.
- An execution is dropped once no thread that may still write a promised value
  can depend on its read.

### Promise analysis (`pass/PromiseAnalysis.cpp`)

The analysis finds reads that never need a promised value. A read is cleared
if no later write can depend on it. That holds when, after the read,
its thread starts no thread and writes nothing that another thread reads.
- A points-to analysis of the whole program decides this for each read at
  compile time.
- Some code it cannot follow: external functions it has no model of, integers
  turned into pointers, inline assembly, and several instrumented translation
  units. Reads there may still take promised values. The PASS line counts them
  as "not covered", with the reason.
- It has models of threads, locks, allocation, the C++ exception ABI,
  libatomic, and the C library functions whose effects LLVM describes.
- `--fail-if-not-safe` fails at the first read it does not cover. A pass then
  means it covered every read.
- `--no-promise-analysis` turns it off.
- Each cleared read is checked at run time. The run fails with "the promise
  analysis is wrong" if a later write of its thread is read by another thread,
  or if its thread starts one.
- With a preemption bound, the analysis can change which executions are found:
  reading a later write's value can save a preemption. Without a bound, the
  executions found are the same.
- `validate/analysis_fuzz.py` compares results with and without it, on
  generated programs and the litmus corpus. It also checks that planted bugs
  in the analysis are caught.

A seqlock reader's retry loop needs this analysis. Without it, guessed values
stay open until the writer finishes, and the search does not end.

### seq_cst

Executions are built without a total order S. After each operation, the C++20
constraints on S (strongly happens-before, coherence, fences) are checked for
a cycle. A cycle means that no S explains the execution, and it is dropped.

The coherence rule is the one of RC11. The wording of C++20 is stricter, but by
mistake: x86 processors break it (LWG 3941). `validate/cat/CHANGES.md` has the
details.

### Multi-copy atomic (`--model mca`)

The compiler may reorder first, and the hardware then shows each write to all
other threads at once. x86, AArch64 and RISC-V do this. POWER and 32-bit Arm
do not, and `--model c++` covers them.

The compiler may move an operation as far as its memory order allows:
- not before an earlier acquire
- not after a later release
- not past a seq_cst operation, if it is one itself
- not past an operation on the same location, except a load past an earlier
  store: the thread may read its own store early
- not past a seq_cst fence
- an earlier read stays before an acquire fence and all that follows it
- a later write stays after a release fence and all that precedes it

The hardware may also reorder within a thread. For example, on x86 a store may
pass a later load. The compiler may make all these reorderings too, so they
need no rule of their own.

An execution counts only if one order of all operations fits:
- these constraints and happens-before
- reads-from between threads (a thread may read its own write early)
- modification order
- from-reads: a read comes before the writes after the one it read

An RMW is one point in that order if the hardware runs it as one instruction,
as with x86 locked instructions and RISC-V AMOs. Otherwise it is a read and a
separate later write, as in a load-exclusive and store-exclusive pair. The
model assumes such pairs for every RMW with `aarch64` and `mca`, since
compilers emit LDAXR/STLXR loops without LSE atomics, and for compare-exchange
with `riscv`. In a pair, acquire orders what follows the read, and release
orders what precedes the write. Later stores may become visible before the
write.

The runtime makes this check after each read of an older write, each write
placed before a newer one, and each kept promise. One result is that readers
with acquire loads cannot disagree on the order of two writes (IRIW).

### Non-temporal stores (`__builtin_nontemporal_store`, `_mm_stream_*`)

x86 orders a `MOVNT*` store only by `SFENCE`, `MFENCE` and locked
instructions. A thread's non-temporal store is performed at any later point,
up to its next RMW, seq_cst store or fence, `_mm_sfence`, synchronisation call
or end. It is also performed before the thread's next access to the same
bytes. A release store or fence does not publish it. `rc11`, `c++`, `mca` and
`x86` use these rules, as C++ gives the builtins no meaning of its own (Rust's
is stricter: only `_mm_sfence` orders them). The other hardware models treat
them as plain stores, which is how those architectures order them.
Non-temporal loads are plain loads.

### Blocking

These calls block the thread in the scheduler, so lost wakeups show up as
deadlocks:
- pthread mutexes (also recursive and timed), rwlocks, spinlocks and
  `pthread_once`
- condition variables and `sem_t`
- function-local statics
- C11 `mtx_t`, `cnd_t` and `call_once`
- futex calls, which `std::atomic::wait/notify`, `std::latch`, `std::barrier`
  and `std::counting_semaphore` make

Condition variable and futex waits may wake spuriously.
`pthread_mutex_trylock` and similar calls, and waits that time out, are steps
of the thread too. C++ allows a `try_lock` to fail spuriously; here it never
does. Unlocking a mutex, or waiting on a condition variable with it, without
holding it is a failure.

The operations on one object have one order in each execution. A relaxed store
after an unlock, post or notify may take effect before it, except with
`--model rc11`. Another thread can then see the store and still find the lock
taken.

### Time

During a test, clocks show the time the run started plus a virtual offset, the
same in every execution. A wait with a deadline may time out: for free when no
other thread can run, otherwise at the cost of a preemption. A timeout
advances the clock to the deadline. Sleeping is such a wait, so it takes no
real time.

A thread that reads a clock twice with nothing in between, or in a spin loop,
may be waiting for a time. Each such reading advances the clock, first by 1
ms, then by twice as much each time. So any deadline passes within a few dozen
passes. Reading a clock is not a scheduling point: other threads do not run
between it and the operation before.

### Spinning

A thread spins if it reads the newest value at the same place again, and none
of its own atomic writes in between changed a value for good. A guard set and
cleared around each poll changes nothing for good. Such writes still let other
threads run, since one may be waiting for the value in between.

It also spins from the fourth pass in a row on which it did change something,
such as a counter of its polls. Such a loop never makes a livelock: if it runs
forever, the execution ends at `--max-steps` or `--timeout`.

A spinning thread yields:
- If its stack, its `thread_local` variables and the other memory it writes
  hold what they held before, running it again would only repeat itself. It
  waits until another thread makes progress.
- Otherwise it may continue at the cost of a preemption. That pays for up to
  64 more spin reads while the other threads stall. With `--bound -1` it may
  do so at most 8 times in a row.

Each call the test makes starts on a cleared stack (4 KB). Otherwise the
leftovers of earlier calls would make equal passes look different.

The execution is a livelock when no thread can make progress and every waiting
thread has gone around its loop once more.

### Search

Every scheduling and read-value choice is a branch in a depth-first search.
Each execution runs in a child process. `--max-execs` counts discarded
executions too.
- On x86-64, an execution leaves stopped copies of itself at its choices, at
  most 64. A later one starts from the last copy on its path, so it repeats
  little of what came before.
- Without a preemption bound, a thread's start, `pthread_create` and
  `pthread_join` are not choices: their order against other threads' steps
  changes nothing.

### Pruning

The search skips an interleaving if it reaches an execution graph already
explored with at least as many preemptions left.
- An execution graph is each thread's events, what each read read from, and
  the modification order of each location. The result line counts distinct
  complete graphs, as herd7 and GenMC do. With `--time` it adds up those of all
  bounds.
- Heap addresses depend on the order in which threads allocate. So a graph
  names heap memory by the allocating thread, its count of allocations, and
  the offset. Values that point into the heap are named the same way.
- If an allocation gets memory that was freed before, the state records whose
  block it was. The order of the frees is not recorded. It decides which freed
  block a later allocation gets.
- The test runs with glibc's per-thread malloc cache off. That cache returns
  blocks when an OS thread exits, and the search does not control that moment.
  With it off, a run gives the same result each time.
- Without a bound, the search also uses sleep sets (Godefroid,
  *Partial-Order Methods for the Verification of Concurrent Systems*, 1996).
  Two steps commute if both orders give the same graphs: for example, steps
  on different locations, or two stores to one location. If a thread's step
  was tried first and the other threads' steps since then commute with it, it
  does not run again. If one of them wrote the location that the step reads,
  the step runs again, but reads only the new writes.
  - This changes neither the outcomes nor the verdict. A wait loop may be
    counted with fewer idle passes.
  - It needs a search in one order. So it is off with `--jobs` and with
    `--ignore`. With a preemption bound it is off too, because the order of
    steps then decides which executions fit the bound.
  - While a thread has promised a write, no step is skipped.

### Mixed sizes

A load that overlaps atomic locations of other sizes (as `std::shared_ptr`
reads both counts at once) reads the newest value of each. If it could have
read an older one, that is a limit of the search. Atomic locations never
written are dropped when a differently sized access covers them.

Accesses in racy scopes use units that no access covers only in part. The
checker does not know all accesses in advance, so it learns the units:
- A new unit covers what the first access to it covers, up to `--granule` bytes.
- If a later access covers only part of a unit, the execution is discarded. The
  search notes where that access starts and ends, and starts again with smaller
  units.
- An atomic access that overlaps racy units makes them one location in the same
  way.

A racy read of part of an atomic is a relaxed load of the whole that uses only
those bytes. Reads of different bytes of one atomic do not order each other.

### Race detection

Plain accesses go through FastTrack-style race detection.

## Static analysis (`reorder/`)

A clang tool builds a flow graph of the memory operations in each function,
from clang's CFG. The bodies of called functions are inlined.
- It applies the one-directional barrier rules of acquire, release, seq_cst
  and fences.
- It keeps operations on the same location in order.
- It treats a read-modify-write as a load, then a store. Acquire orders only
  the load, and release only the store.
- It does not chain the rules. If x stays before c, and c before y, y may
  still become visible before x.
- Operands that C++ may run in either order are not ordered.
- A pair is ordered only if it is ordered on every path.
- In a loop, it also compares operations across iterations, including an
  operation with itself.
- It does not compare operations in different branches.

## Compiled programs (`binary/`)

`adbg binary` runs the compiled program in an emulator. There are two searches:
one for x86, and one for ARM64 and RISC-V. Both follow Xavier: Abhijith Ananth Bharadwaj,
[Explicit-State Model Checking of Concurrent x86-64 Assembly](https://www.ssrg.ece.vt.edu/theses/Bharadwaj_AA_T_2020.pdf),
MSc thesis, Virginia Tech, 2020. These ideas are from it:
- The compiled program is emulated, one instruction at a time.
- On x86, each thread has a store buffer that holds bytes. "The oldest store reaches
  memory" is a step of its own, which the search schedules.
- Only loads, those steps, and instructions that empty the buffer need a
  scheduling choice, and only if they touch shared memory.
- Functions that start and join threads, and futex calls, are replaced by
  models.

These parts differ from Xavier:
- **Start.** The program runs natively, or in QEMU, up to the test, and stops
  itself there.
  Its memory is then copied into the emulator. So dynamic libraries and
  constructors need no model.
- **Library code.** Mutexes, condition variables and semaphores are not
  modelled. glibc's own code runs, down to its futex calls.
- **Repeated states.** Xavier reduces the search by the order of dependent
  steps. `adbg binary` instead explores each state once: the registers,
  buffers, memory and freed blocks. That also makes loops finite, and finds
  livelocks: states from which no execution ends.
- **Shared memory.** A word is shared if one thread writes it, another uses it,
  and no thread start or join orders the two. The search begins with no shared
  words. When it finds a new one, it begins again.

### x86

The store buffers are those of x86-TSO (Owens, Sarkar and Sewell,
[A better x86 memory model](https://www.cl.cam.ac.uk/~pes20/weakmemory/x86tso-paper.tphols.pdf), 2009):
- Stores reach memory in program order. A load takes each byte from the
  thread's newest buffered store to it, or else from memory.
- `LOCK` instructions, `XCHG` with memory, `MFENCE` and system calls wait until
  the buffer is empty.
- An access that crosses an 8-byte boundary is split there. The parts of a load
  may be read in any order.

### ARM64 and RISC-V

These processors also run loads and stores out of order, so a store buffer is
not enough. The model is Promising-ARM/RISC-V: Pulte, Pichon-Pharabod, Kang, Lee
and Hur,
[Promising-ARM/RISC-V: a simpler and faster operational concurrency model](https://doi.org/10.1145/3314221.3314624),
PLDI 2019. The authors proved it equal to the official models:
- Memory is a list of writes. A thread may promise a write before it reaches
  the store, if it can still make that store when it runs alone.
- Each register has a view: the last write in the list that its value depends
  on. Views of loads, stores and fences say which writes a load must see, and
  how early a store may be promised.

The search is as in that paper: it first chooses the order of all writes, then
runs each thread alone against that order. An order counts only if every thread
makes its writes. These parts are new:
- **Order step by step.** Each thread's states are explored once for the start
  of an order, and used again for all orders that begin the same way.
- **Data without races.** Memory that locks or flags protect needs no place in
  the order. Dolan, Sivaramakrishnan and Madhavapeddy,
  [Bounding data races in space and time](https://doi.org/10.1145/3192366.3192421),
  PLDI 2018, explain why. The search assumes that all data is such, and checks
  that each access happens after the writes to it. When one does not, that word
  joins the order, and the search begins again. Acquire and release
  instructions synchronize, and so do fences.
- **Loops.** A loop that reads the same writes again adds no new state.

A failure needs a trace that a person can follow. So the search runs the failing
order again and puts the threads' steps in one sequence. A step that takes
effect earlier than its place in the program says "before its store to X".

The two processors differ in a few rules:
- On RISC-V an atomic operation such as `amoadd` is one step. What comes after
  its load also comes after its store. On ARM64 a later load may go between.
- On ARM64 `LDAPR` orders less than `LDAR`. RISC-V has no such pair.
- A RISC-V fence names the accesses that it orders, such as `fence r,rw`.

| file | what it does |
|---|---|
| `runtime/binary.c` | the main program, which stops itself before the test |
| `binary/process.py` | copies the stopped process, and reads its symbols |
| `binary/library.py` | the heap, the test's macros, and what ends a test |
| `binary/layout.py` | the addresses of stacks and heaps, and the steps of a trace |
| `binary/x86.py` | x86: runs instructions in Unicorn, and reports their memory accesses |
| `binary/tso_models.py` | x86: threads and system calls |
| `binary/tso.py` | x86: the store buffers and the search |
| `binary/stepper.py` | ARM64 and RISC-V: runs one instruction in Unicorn |
| `binary/arm64.py`, `binary/riscv64.py` | which registers an instruction uses, and how it orders memory |
| `binary/weak_models.py` | ARM64 and RISC-V: threads and system calls |
| `binary/weak_state.py` | ARM64 and RISC-V: the state of a thread |
| `binary/weak_memory.py` | ARM64 and RISC-V: runs a thread by the rules of the memory model |
| `binary/promising.py` | ARM64 and RISC-V: the search, and an overview of the model |
| `binary/clocks.py` | vector clocks, and views as sets of writes |
| `driver/binary.py` | builds the tests, and prints the results |
