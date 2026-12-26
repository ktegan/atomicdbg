# atomicdbg

atomicdbg finds bugs in C++ atomics and memory orders. You write a small test
with threads. It explores how the threads can interleave, and every value that
the C++ memory model lets each atomic load return, stale ones included.

This writer publishes `data` through `flag`, but the store is only relaxed
(`examples/publish_test.cpp`):

```cpp
#include <atomicdbg.h>
#include <atomic>
#include <thread>

ADBG_TEST(publish) {
  std::atomic<int> flag{0};
  int data = 0;
  std::thread t([&] {
    data = 42;
    flag.store(1, std::memory_order_relaxed); // must be release
  });
  if (flag.load(std::memory_order_acquire))
    ADBG_ASSERT(data == 42, "saw the flag but not the data");
  t.join();
}
```

`adbg check` finds the bug and shows the execution:

```
FAIL  publish  (data_race, execution 2)
  data race on data: T0 plain read at publish_test.cpp:19 conflicts with a plain write by T1 at publish_test.cpp:15;
    neither happens before the other
  ...
      #  thr  operation                                                  source
      4  T1   write plain    data (4 bytes)                              publish_test.cpp:15
      6  T1   store relaxed  flag = 1                                    publish_test.cpp:16
      8  T0   load  acquire  flag -> 1  (from #6)                        publish_test.cpp:18
      9  T0   read  plain    data (4 bytes)                              publish_test.cpp:19
```

With a release store, the test passes:

```
PASS  publish  2 executions (exhaustive up to 2 preemptions)
```

## Commands

| command | what it does |
|---|---|
| [`adbg check`](#adbg-check) | Explores the executions of a test. Reports assertion failures, data races, uses of freed memory, deadlocks and livelocks |
| [`adbg explain`](#adbg-explain) | Explains a failure by the standard's rules, and lists changes that prevent it |
| [`adbg weaken`](#adbg-weaken) | Makes the code faster: finds weaker memory orders for which the tests still pass, and shows what each saves on this machine |
| [`adbg strengthen`](#adbg-strengthen) | Makes the code work on more hardware: finds stronger orders and fences with which the tests pass, first those that are free on x86 |
| [`adbg reorder`](#adbg-reorder) | Shows which memory operations of a function may be reordered, without running it |
| [`adbg stress`](#adbg-stress) | Runs the tests natively many times. It can show a bug, but not that there is none |
| [`adbg binary`](#adbg-binary) | Checks the machine code that your compiler made of the tests, on every execution that x86, ARM64 or RISC-V allows |

All of them print text. `check` and `reorder` also write JSON
([formats](docs/json-format.md)), and `ui/render.py` turns that into an HTML
graph.

## Build

You need clang and LLVM 21 (`llvm-21-dev`, `libclang-21-dev`), CMake and
Python 3. `adbg` builds itself on first use, or explicitly:

```sh
./adbg build
tests/run.py      # the test suite
```

## Writing a test

Include `atomicdbg.h`. It is harmless in a production build.

- `ADBG_TEST(name)` defines a test. It runs many times, so it must behave the
  same each time, apart from thread scheduling.
- `ADBG_ASSERT(cond, msg)` fails if `cond` is false. The message is optional.
- `ADBG_REACHABLE(cond, name)` fails if it runs and `cond` is never true. Use it
  to confirm that a weak outcome can happen. Put it where the test always gets
  to, not inside an `if`: a macro that never runs is not noticed.
- `ADBG_OBSERVE(name, value)` records part of the outcome. A passing run lists
  every distinct outcome. Two threads may not record the same name at the same
  time.
- `ADBG_RACY_SCOPE()` marks deliberate data races, such as the payload copy of a
  seqlock. Plain accesses inside it act as relaxed atomics of up to `--granule`
  bytes. Torn and stale copies are then explored, not reported as data races.
- `ADBG_POOL_FREE(p, n)` and `ADBG_POOL_ALLOC(p, n)` go into a memory pool of
  your own. Uses of its free blocks are then reported, as for `free`. See
  [Freed memory](docs/options.md#freed-memory).

Keep tests small: 2 or 3 threads with a few operations each. Bugs in memory
ordering almost always show up at that size.

Tests may also be written in C, with `<stdatomic.h>` and pthreads
(`examples/seqlock_cases.c`).

## `adbg check`

```sh
./adbg check examples/spsc_test.cpp
./adbg check examples/fastqueue_test.cpp --test fastqueue_fixed --hb fastqueue.h:27 fastqueue.h:57
./adbg check examples/seqlock_test.cpp --json out.json; ui/render.py out.json   # -> out.html
```

The second command also checks that line 27 always happens before line 57.

The options you are most likely to need:

| option | meaning |
|---|---|
| `--test NAME` | Run only this test |
| `--model M` | The memory model. `rc11` (default) is C++ without load buffering, `c++` includes it. `x86`, `aarch64`, `riscv`, `power` and `armv7` model hardware |
| `--bound N` | At most N preemptions per execution, default 2. -1 means unbounded |
| `--time SEC` | Raise the bound from 0 for as long as time allows, and try the search without a bound |
| `--jobs N` | Search in N processes |
| `--checkpoint FILE` | Save a long search, and resume it with the same command |
| `--random N` | Sample N random executions, when the search is too large to finish |
| `--no-reuse` | Find more uses of freed memory. Use it in addition to the normal search |
| `--ignore SPEC` | Skip a known failure |

[Options](docs/options.md) describes these and the rest.

Each test prints one line:
- `PASS ... (exhaustive)`: every execution was explored.
- `PASS ... (exhaustive up to ...)`: every execution within the listed limits
  was explored. The limits name the options that raise them.
- `PASS ... (not exhaustive)` or `(stopped at ...)`: part of the search was cut
  off.
- `INCOMPLETE`: every execution was cut off, so nothing was checked.
- `FAIL`: a bug, with the execution that shows it.

Exit status:
- 0: every test passed.
- 1: a test did not pass, or the code did not compile.
- 2: an option is wrong, no test matches, or an output file cannot be written.
- 3: a signal stopped a `--checkpoint` run. The same command resumes it.

## `adbg explain`

```sh
./adbg explain examples/seqlock_cases.c --test no_fences
```

It runs a test with the same options as `check`, or reads a report from
`check --json`. It shows:
- what synchronizes with what
- which reads see an older value, and why no happens-before forbids it
- which accesses race

It then lists changes that make the execution impossible. It first tries to
strengthen one memory order or add one fence. If that is not enough, it tries
two such changes in different threads.

## `adbg weaken`

```sh
./adbg weaken examples/spsc_test.cpp --target examples/spsc_ring.h
```

It tries weaker memory orders one at a time, and keeps those for which the
tests still pass. It then compares the machine code before and after each
change:

```
  spsc_ring.h:17         seq_cst could be acquire, but on x86_64 it makes no difference; left as it is
  spsc_ring.h:19         seq_cst -> release: +3 movq, -3 xchgq
```

`--write` applies the changes to the source, except those that make no
difference on this machine. They may still make one on another machine.

- **Only what the tests cover counts.** An order on an operation that no test
  executes is reported, not weakened. A search that is cut off weakens nothing.
- **The result is a local optimum.** It starts with the orders that cost a
  barrier. Another combination of orders may be cheaper.
- **Orders that a macro, constant or parameter chooses** are listed, and stay as
  they are.

## `adbg strengthen`

```sh
./adbg strengthen my_test.cpp --target my_queue.h
```

It finds stronger orders and fences with which failing tests pass. It prefers
those that are free on x86.

Some code works on x86 only because x86 orders more than C++ promises. x86
needs no instruction for acquire, release and most fences, so such code can
often become portable for free:

```
x86: the compiled tests pass, over every execution
--model aarch64: the tests fail

The tests pass with these 2 changes (found in 12 runs):
  my_queue.h:34          new release fence after the store       writeCounter.store(n, std::memory_order_release)
  my_queue.h:64          new acquire fence before the load       writeCounter.load(std::memory_order_acquire)

What they change in the compiled code (clang -O2):
  x86     no change
  ARM64   +3 dmb ish, +1 dmb ishld
  RISC-V  +1 fence r, rw, +3 fence rw, w
```

- It first checks the compiled tests on x86, if [`adbg binary`](#adbg-binary)
  can run.
- It then turns on every change that is free on x86, and removes those that the
  tests do not need. It prefers stronger orders to new fences, and avoids
  `seq_cst`.
- `--model` chooses the hardware to support: `aarch64` by default. `--model c++`
  covers all of it.
- If the free changes are not enough, it also tries `seq_cst` stores and
  fences. Each costs a barrier on x86, so it removes these first, and marks
  those that stay. This also repairs code that fails on x86 itself.
- It also runs the tests with every atomic operation as `seq_cst`. If they
  still fail, no memory order can fix the code, and it says so.
- It counts instructions, and does not measure time. One change counts several
  times if the compiler copied its function to several places. The lines for
  ARM64 and RISC-V need the [libraries](#adbg-binary) for that processor.
- Only what the tests cover counts. `--write` changes the sources.

## `adbg reorder`

`examples/fastqueue.h` is a broadcast queue in the style of David Gross's
CppCon 2024 talk "When Nanoseconds Matter". The writer marks the slot it is
about to overwrite with a release store of `mWriteCounter`, then copies the
payload. The reader copies the payload, then checks `mWriteCounter` with an
acquire load.

```sh
./adbg reorder examples/fastqueue_test.cpp --func write --query 30,35
```

```
FastQueue<Msg, 2>::write  (fastqueue.h:24-39)
    #  line  operation                                                    can move past
    1    30  store release  mWriteCounter                                 v2
    2    35  store relaxed (memcpy, racy scope)  *dst                     ^1
    3    37  store release  mReadCounter                                  -
  ...
  query: line 30 (store release  mWriteCounter) vs line 35 (store relaxed (memcpy, racy scope)  *dst)
    CAN be reordered: no rule orders them.
```

A release store only keeps *earlier* operations before it, and an acquire load
only keeps *later* operations after it. So the reader can see the new payload
and still see the old counter. `adbg check examples/fastqueue_test.cpp` finds
that execution:

```
FAIL  fastqueue_talk  (assertion, execution 4)
  assertion failed: reader accepted a torn or overwritten message
  ...
     25  T1   store release  mWriteCounter = 48                          fastqueue.h:30
     29  T1   store relaxed  mBuffer = 3  [racy]                         fastqueue.h:35
     ...
     35  T0   load  relaxed  mBuffer -> 3  [racy]  (from #29)            fastqueue.h:52
     39  T0   load  acquire  mWriteCounter -> 32  (from #15) STALE       fastqueue.h:59
```

The fix is the seqlock pattern from Boehm's paper "Can seqlocks get along with
programming language memory models?":
- writer: relaxed store, `atomic_thread_fence(release)`, then the copy
- reader: the copy, `atomic_thread_fence(acquire)`, then a relaxed load

`fastqueue_fixed` in the same file does this, and passes.
[Seqlocks](docs/seqlock.md) compares ten variants. It says which are correct in
C++, which only happen to work on x86, and which fail on AArch64 or RISC-V as
compiled.

## `adbg stress`

```sh
./adbg stress examples/seqlock_cases.c --test no_fences --time 10
```

It builds the tests with optimization and without instrumentation, and runs
them on this machine. It prints how often each outcome came up. `--tsan` adds
ThreadSanitizer.

## `adbg binary`

```sh
pip install unicorn capstone      # in a virtual environment, if your system asks for one
./adbg binary examples/spsc_test.cpp
ADBG_CXX=g++ ./adbg binary examples/spsc_test.cpp --opt=-O3 --cxxflags -flto
```

`adbg check --model x86` asks whether the source is correct with any compiler.
`adbg binary` asks whether the finished program is correct on the processor it
was built for. It builds the tests with your compiler, linker and flags, and
emulates the machine code with that processor's memory model. A pass says, for
example, "every execution on x86": loops and preemptions have no limit. The verdict holds for that program only. Another
compiler, or another flag, may give another one.

It can also check a program that you built yourself. Compile the tests with
`-DADBG_STRESS -Iinclude`, link `runtime/binary.c`, and do not strip it:

```sh
./adbg binary ./my-tests
```

It checks Linux programs for x86-64, ARM64 and RISC-V. The program's file says
which processor it is for. To build and check tests for another processor than
yours, install QEMU (`qemu-user`) and that processor's libraries, such as
`libstdc++-14-dev-arm64-cross`:

```sh
./adbg binary examples/spsc_test.cpp --target aarch64
./adbg binary examples/spsc_test.cpp --target riscv64 --cxxflags=-march=rv64gc
```

`--target` needs Clang. For GCC, set `ADBG_CXX` and `ADBG_CC` to a cross
compiler instead. `ADBG_SYSROOT` names a directory with the libraries, if they
are not where your distribution puts them.

A test that does something it does not model, such as reading the clock, gets
no verdict ([limitations](docs/limitations.md#adbg-binary)). The design follows
[Xavier](docs/how-it-works.md#compiled-programs-binary), a model checker for
x86-64 programs. The search for ARM64 and RISC-V follows
[Promising-ARM/RISC-V](docs/how-it-works.md#arm64-and-risc-v).

## Limits

- **A pass holds within the limits on its line**, such as 2 preemptions. Raise
  them with `--bound` or `--time`.
- **Load buffering needs `--model c++`** or a hardware model. The default
  leaves it out.
- **Code that is not compiled into the test is invisible**, such as linked
  libraries and most inline assembly.
- **Tests are built at `-O0`.** All reordering comes from the memory model, not
  from the compiler.
- **`std::atomic::wait` and `std::latch` may report a deadlock** that is a bug
  in libstdc++. `--ignore libstdc++-notify` skips it.

[Limitations](docs/limitations.md) has the full list.

## Validation

atomicdbg is checked against independent references:
- **herd7**, on about 4,700 litmus tests: both must allow the same outcomes.
- **Published models:** `--model c++` must stay within the C++20 axioms, and
  find every outcome of the IMM hardware model.
- **Hardware models:** `--model x86`, `aarch64` and `riscv` must allow every
  outcome that herd7's models of that hardware allow. The tests are compiled
  with the standard mappings, and by clang -O2.
- **Real hardware:** litmus7 runs the tests. atomicdbg must allow every outcome
  that the machine shows.
- **GenMC**, on programs with loops.
- **Machine code:** `adbg binary` must find exactly the outcomes of herd7's
  x86, AArch64 and RISC-V models, on more than 1,000 assembly tests each. For C++ tests built by GCC and
  clang, `--model x86` must allow every outcome it finds.
- **The standard's text:** a separate program checks every explored execution
  against rules written from it. It shares no code with the runtime.

[Validation](validate/README.md) says how to run each check.
[Results](validate/RESULTS.md) has the latest numbers.

## How it works

An LLVM pass replaces every atomic, fence and shared plain access in the test
with a call into a runtime. The runtime runs one thread at a time. It chooses
which thread goes next and which write each load reads, and searches all
choices depth-first. `adbg binary` is separate: it emulates the compiled
program. [How it works](docs/how-it-works.md) has the details.

## License

MIT. See [LICENSE](LICENSE). `adbg binary` uses
[Unicorn](https://www.unicorn-engine.org) (GPL-2) and
[Capstone](https://www.capstone-engine.org) (BSD). They are not part of
atomicdbg, and you install them yourself.
