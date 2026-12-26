# Options of `adbg check`

`adbg explain` takes the same options, except `--hb`, `--checkpoint`,
`--results`, `--graphs`, `--quiet` and `--stats`. `adbg weaken` takes the ones
that choose the model, the size of the search and the build. `adbg COMMAND
--help` lists them all.

## Memory model

`--model M`, default `rc11`:

| model | what it allows |
|---|---|
| `rc11` | The C++ rules without load buffering: a load reads only writes that have already run |
| `c++` | The C++ standard. A load may also read a write that runs later (load buffering) |
| `mca` | `c++`, limited to hardware that shows each write to all other threads at once |
| `x86`, `aarch64` (or `arm64`), `riscv` | `mca` with that architecture's RMW instructions |
| `power`, `armv7` | The same as `c++` |

[How it works](how-it-works.md) describes the models.

These options apply to `c++` and the models built on it:
- `--promise-events N`: a load may read a value that no thread has written
  yet. This option drops the execution if the value is still unwritten after N
  events. The default is 0, no limit. Without a limit, some loops keep the
  search guessing values that no thread can write, until it reaches
  `--max-execs`. This happens only where the promise analysis cannot help.
  Load buffering in the litmus corpus needs up to 21 events, counting thread
  start-up.
- `--no-promise-analysis`: lets every read take a later write's value. The
  search is slower. It is there to check the analysis.
- `--fail-if-not-safe`: fails at the first read that the promise analysis does
  not cover. [How it works](how-it-works.md) describes the analysis.

## Size of the search

- `--bound N`: at most N preemptions per execution, default 2. -1 means
  unbounded. With -1, a search in one process skips many equivalent orders of
  steps that `--jobs` has to try.
- `--time SEC`: searches with bounds 0, 1 and 2, then without a bound, then
  with bounds 3, 4, ... until the search is exhaustive or the time runs out.
  Bounds 1 and 2 end at half of the time. If they end earlier, the search
  without a bound gets half of the time that is left. Overrides `--bound`.
- `--stale-repeat N`: how many stale reads of one location a thread may make
  in a row, default 2.
- `--spurious N`: how many times in a row a `compare_exchange_weak` may fail
  spuriously, or a condition variable or futex wait may wake spuriously.
  Default 1.
- `--granule N`: the most bytes copied as one unit in racy scopes: 1, 2, 4 or
  8, default 8.
- `--max-execs N`: stops the search after N executions, default 1000000.
  Discarded ones count.
- `--max-steps N`: cuts off an execution after N operations, default 20000.
- `--timeout SEC`: ends an execution that takes longer, default 10.
- `--random N`: runs N random executions instead of searching.
  `--seed N` chooses which ones, default 1. The preemption bound is then off,
  unless `--bound` is given.

The search varies the latest choices first. If `--max-execs` or `--time` stops
it, the early choices have barely varied, and the output says so. `--random`
samples all choices.

## Freed memory

`--no-reuse` finds uses of freed memory that the normal search misses, such as
those by code that atomicdbg does not compile. Each block gets pages of its own.
They are locked when the block is freed, and never used again. The failure is
`use_after_free`. For code that atomicdbg does not compile, it names the library
and the last operation before the use.

An ABA problem needs a freed block that is used again, so this search does not
find it. Run the tests without `--no-reuse` as well. The PASS line names this
limit. Each block takes at least one page, usually 4 KB.
[Limitations](limitations.md) lists what is still missed.

atomicdbg does not know when a program's own memory pool frees a block. Say so
in the pool:

```cpp
void put(Node *n) {
  ADBG_POOL_FREE(&n->value, sizeof n->value);
  ... // push n onto the free list
}
Node *get() {
  ... // pop n from the free list
  ADBG_POOL_ALLOC(&n->value, sizeof n->value);
  return n;
}
```

- A use of a free block is reported, also without `--no-reuse`.
- The pool must order each free before the next allocation of the block, for
  example with release and acquire. Otherwise the two are a data race.
- Leave out the bytes that the pool uses while the block is free, such as the
  link of the free list.
- After `ADBG_POOL_ALLOC` the bytes are a new object. Put it before the
  constructor.
- Only `adbg check` and the commands that use it act on these macros. For
  `adbg stress` and `adbg binary` they do nothing.

## Long searches

- `--jobs N`: searches in N processes. Each takes a part of the search tree,
  and gives parts of its own to idle ones. The counts and the verdict are the
  same as with one process. A failing test may report a different failing
  execution. Not with `--random`.
- `--checkpoint FILE`: saves the search to FILE every 10 minutes, and on
  SIGINT or SIGTERM. A run stopped by a signal exits with status 3. The same
  command resumes from FILE, and FILE is deleted when the search ends.
  - It needs `--test`, and does not work with `--random`.
  - The build, the environment and the other arguments must be the same.
    Otherwise adbg refuses to resume. Only `--jobs`, `--checkpoint-every`,
    `--max-execs`, `--timeout`, `--quiet` and `--stats` may differ.
  - FILE holds the table of executions found, about 35 MB. With `--bound -1`
    in one process it also holds the states seen, about 100 MB in all. Such a
    search continues in one process, whatever `--jobs` says.
- `--checkpoint-every SEC`: the time between saves, default 600.
- `--stats`: after each test, counts the discarded executions by reason, and
  the runs spent certifying promises. It shows where a slow search spends its
  time. With `--jobs` there are more certification runs, because the processes
  do not share those results within a round.

## What to check

- `--test NAME`: runs only this test.
- `--hb A B`: every execution of B must have an execution of A that happens
  before it.
  - A and B are written as `file:line`, or just `line` for the first file.
    They match by trailing path components: `b.h` matches `dir/b.h`, not
    `ab.h`.
  - They are atomic operations, fences, or reads and writes of memory that
    threads share. Calls that lock or wait do not count.
- `--ignore SPEC`: does not report failures that match SPEC, written
  `KIND[:PLACE]`. The result line counts the executions that each spec matched.
  - KIND is a failure as printed (`assertion`, `data_race`,
    `use_after_free`, `deadlock`, `livelock`, ...) or `*`.
  - PLACE is a file or `file:line`. It matches the failing operation, the
    other access of a data race, or a stuck thread.
  - After a matching data race, the thread goes on. Any other matching failure
    drops the execution, and the search goes on.
  - `--ignore libstdc++-notify` skips the
    [lost wakeup in libstdc++](limitations.md#libstdc-waitnotify).
- `--ignore-file FILE`: reads such specs from FILE, one per line. `#` starts a
  comment.

## Output files

- `--json FILE`: a report on the last test, with the failing execution.
  `ui/render.py FILE` turns it into an HTML graph.
- `--results FILE`: appends one JSON line per test.
- `--graphs FILE`: appends one JSON line per explored execution, for an
  independent check (`validate/check_graphs.py`). It includes every plain
  access. Fewer executions then count as equal, so the search may run more of
  them. It finds the same behaviours.
- `--quiet`: does not print the outcomes, or the trace of a failure.

[JSON formats](json-format.md) describes the files.

## Build

`-I`, `-D`, `--std`, `--opt` and `--cxxflags ...` go to the compiler.
`--cxxflags` must come last. Inputs that are not C or C++ sources, such as
objects and libraries, are linked uninstrumented, with a warning.

Compiled tests are cached in `build/tests`. A test is rebuilt when its
sources, the headers they include or the tool change. The cache keeps the
binaries used in the last two days, up to `ADBG_CACHE_MB` megabytes (default
1024). `ADBG_CACHE` names another directory for it.
