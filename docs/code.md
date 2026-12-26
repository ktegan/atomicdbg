# A map of the source

[How it works](how-it-works.md) explains the methods. This page says where the
code is, and what to know before you change it.

```
 your test ──► clang + pass/ ──► test binary, linked with runtime/ ──► report
                (instruments)     (searches the executions)

 your test ──► clang or gcc, nothing instrumented ──► binary/   adbg binary
 your source ──► reorder/                                       adbg reorder, weaken, strengthen
```

| directory | language | what it does |
|---|---|---|
| `adbg`, `driver/` | Python | the command line: compiles tests, runs them, and changes memory orders for `weaken` and `strengthen` |
| `pass/` | C++ | the LLVM pass that turns memory accesses into calls |
| `runtime/` | C++ | the checker, linked into each test |
| `reorder/` | C++ | the static analysis, on Clang's syntax tree |
| `binary/` | Python | the checker for compiled programs, on an emulator |
| `validate/` | Python | comparisons with other tools, and `explain.py`, the core of `adbg explain` |
| `ui/` | Python | makes web pages from JSON reports |
| `tests/` | | see [Contributing](../CONTRIBUTING.md) |

## `runtime/`

Several processes take part:
- **The explorer** decides which execution comes next. It never runs the test
  itself, so a crash of the test does it no harm.
- **An execution** is a child process that runs the test once. Its first choices
  are given. It makes the others itself, and records them all.
- **A snapshot** is a stopped copy of an execution. Later executions start from it
  and need not repeat its choices.
- **A worker** (`--jobs`) is an explorer for a part of the search.

They share the memory in `shared.h`. Everything else in an execution is a plain
global variable of its process.

| files | what they do |
|---|---|
| **the explorer** | |
| `main`, `options` | start |
| `explore` | checks one test: runs the search with one bound or several, and decides the verdict |
| `search` | the depth-first search over choices |
| `run` | runs one execution in a child process, as the explorer sees it |
| `parallel`, `work` | `--jobs`: the search in several workers |
| `checkpoint` | saves a search to a file |
| `report` | text and JSON |
| **one execution** | |
| `execution` | how it starts, fails and ends |
| `choice` | asks for the next choice, or replays it |
| `threads`, `sched`, `switch` | the test's threads, which one runs next, and virtual time |
| `entry` | what the instrumented code calls (`abi.h`) |
| `atomics` | the atomic operations. Its first comment lists the steps of each |
| `access` | plain accesses, and data races |
| `sync`, `futex`, `time`, `c11` | replacements for the functions of the C library |
| `alloc`, `heap`, `pages` | the test's memory |
| **the memory model** | |
| `memory` | locations, writes, and what a load may read |
| `order` | checks an execution as a whole, such as the seq_cst order |
| `promise`, `offers` | `--model c++`: reads of later writes |
| `certification.h`, `certify` | whether a thread can keep a promise: the data, and the rules |
| `analysis` | what the pass found out about promises |
| **less work** | |
| `graph` | stops at states that were explored before |
| `commute` | sleep sets: skips orders that make no difference |
| `spin` | loops that wait |
| `snapshot` | the stopped copies |
| **not part of `adbg check`** | |
| `stress.c`, `binary.c` | the main programs of `adbg stress` and `adbg binary` |

A few names are everywhere, so they are short:

| name | what it is |
|---|---|
| `S` | the shared memory. `ExecOut` in it is what one execution reports, and `TestOut` what all of them add up to |
| `O` | the options |
| `T`, `self` | the threads, and the one that runs |
| `W` | the writes of this execution, by number |
| `Ops` | its atomic operations |
| `Locs` | its atomic locations, by address |
| `Promises` | the promises not kept yet |

Rules that the compiler does not check:
- **The runtime must not run instrumented code.** In a test's process, call no
  function that libstdc++.so defines and that allocates. Do not initialise a
  function's `static` variable with a call.
- **State that decides what can happen later belongs in the state hash**, in
  `stateHash` (`graph.cpp`) or `Thread::tell`. Otherwise the search takes two
  different states for the same one, and misses executions.
- **A new field of `TestOut` needs a line in `mergeWorker`** (`tables.cpp`).
  Otherwise `--jobs` loses it.
- **A new call in `Instrumenter::handleCall` needs its condition in `wantedCall`
  too** (`pass/`). Otherwise the pass never gets there.

## `pass/`

| files | what they do |
|---|---|
| `AtomicDbgPass` | the plugin |
| `Instrumenter` | replaces accesses with calls |
| `RuntimeCalls.h` | declares these calls, from `runtime/abi.h` |
| `Sharing` | which memory other threads may see |
| `External` | what functions do that the pass cannot look into |
| `PointsTo`, `PromiseAnalysis` | which loads can never need a promise |
| `VectorAccess` | takes vector instructions apart |
| `SourceNames` | names for reports |
| `Mutant.h` | planted bugs, to test the checks of the analysis |

## `binary/`

[Compiled programs](how-it-works.md#compiled-programs-binary) has the list of
files. x86 and the weaker processors have a search each:

| | x86 | ARM64 and RISC-V |
|---|---|---|
| runs an instruction | `x86.py` | `stepper.py`, `arm64.py`, `riscv64.py` |
| the memory model | in `tso.py` | `weak_state.py`, `weak_memory.py` |
| the search | `tso.py` | `promising.py` |
| threads and system calls | `tso_models.py` | `weak_models.py` |

Both searches have the same few members for `driver/binary.py`: `run`,
`complete`, `why`, `reached`, `size`, `path` and `where_failed`.
