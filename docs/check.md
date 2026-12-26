# Find a bug: `adbg check` and `adbg explain`

`adbg check` runs a test under every order of its threads, and with every value
that each atomic load may return, up to limits that it prints.

It reports:
- failed assertions
- data races
- uses of freed memory ([more](freed-memory.md))
- deadlocks and lost wakeups
- livelocks: loops that can spin forever

## Writing a test

```cpp
#include "spsc_ring.h"
#include <atomicdbg.h>
#include <thread>

ADBG_TEST(spsc_in_order) {
  SpscRing<int, 2> q;
  std::thread producer([&] {
    for (int i = 1; i <= 3; ++i)
      while (!q.push(i)) {
      }
  });
  for (int want = 1; want <= 3; ++want) {
    int v;
    while (!q.pop(v)) {
    }
    ADBG_ASSERT(v == want, "values arrived out of order or corrupted");
  }
  producer.join();
}
```

Keep tests small: 2 or 3 threads with a few operations each. Bugs in memory
ordering almost always show up at that size.

`atomicdbg.h` is harmless in a production build. It has these macros:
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
  seqlock. Put it in the same block as the accesses. Plain accesses in the rest
  of that block act as relaxed atomics of up to `--granule` bytes. Torn and stale
  copies are then explored, not reported as data races.
- `ADBG_POOL_FREE(p, n)` and `ADBG_POOL_ALLOC(p, n)` go into a
  [memory pool of your own](freed-memory.md#your-own-memory-pool).

Tests may also be written in C, with `<stdatomic.h>` and pthreads
(`examples/seqlock_cases.c`).

## Running it

```sh
./adbg check examples/spsc_test.cpp
./adbg check examples/seqlock_test.cpp --test seqlock_with_fences --model c++
```

The options you are most likely to need:

| option | meaning |
|---|---|
| `--test NAME` | Run only this test |
| `--model M` | The memory model. [Which model?](choosing.md#which-model) |
| `--time SEC` | Search further for as long as time allows |
| `--bound N` | At most N preemptions per execution, default 2. -1 means unbounded |
| `--jobs N` | Search in N processes |
| `--checkpoint FILE` | Save a long search, and resume it with the same command |
| `--random N` | Sample N random executions, when the search is too large to finish |
| `--no-reuse` | Find more uses of freed memory. Use it in addition to the normal search |
| `--ignore SPEC` | Skip a known failure |

A *preemption* is a switch away from a thread that could have gone on.
[Options](options.md) describes these and the rest.

## Reading the result

Each test prints one line:
- `PASS ... (exhaustive)`: every execution was explored.
- `PASS ... (exhaustive up to ...)`: every execution within the listed limits
  was explored. The limits name the options that raise them.
- `PASS ... (not exhaustive)` or `(stopped at ...)`: part of the search was cut
  off.
- `INCOMPLETE`: every execution was cut off, so nothing was checked.
- `FAIL`: a bug, with the execution that shows it.

This is the end of a failure in `examples/seqlock_test.cpp`. The reader accepted
a copy that is half new and half old:

```
FAIL  seqlock_without_fences  (assertion, execution 65)
  assertion failed: reader returned a torn value
  ...
      #  thr  operation                                                  source
     16  T1   store release  seq = 2                                     seqlock_test.cpp:30
     19  T1   store relaxed  seq = 3                                     seqlock_test.cpp:24
     22  T1   store relaxed  a = 2  [racy]                               seqlock_test.cpp:28
     ...
     27  T0   load  relaxed  a -> 2  [racy]  (from #22)                  seqlock_test.cpp:40
     28  T0   load  relaxed  b -> 1  [racy]  (from #12) STALE            seqlock_test.cpp:40
     29  T0   load  relaxed  seq -> 2  (from #16) STALE                  seqlock_test.cpp:43
```

- `(from #22)` names the write that the load read from.
- `STALE` marks a load that returned an older value than the newest one.
- `[racy]` marks an access in a racy scope.

`--json out.json` writes the same as JSON, and `ui/render.py out.json` turns that
into an HTML graph.

Exit status:
- 0: every test passed.
- 1: a test did not pass, or the code did not compile.
- 2: an option is wrong, no test matches, or an output file cannot be written.
- 3: a signal stopped a `--checkpoint` run. The same command resumes it.

## Checking an order directly

`--hb A B` also checks that line B never runs unless line A happens before it.
This one asks whether each slot is written before it is read:

```sh
./adbg check examples/spsc_test.cpp --hb spsc_ring.h:18 spsc_ring.h:26
```

## `adbg explain`

```sh
./adbg explain examples/seqlock_test.cpp --test seqlock_without_fences
```

It runs a test with the same options as `check`, or reads a report from
`check --json`. It shows:
- what synchronizes with what
- which reads see an older value, and why no happens-before forbids it
- which accesses race

It names the paragraph of the C++ standard behind each step. It then lists
changes that make the execution impossible. It first tries to strengthen one
memory order or add one fence. If that is not enough, it tries two such changes
in different threads.
