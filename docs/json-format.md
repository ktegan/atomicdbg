# JSON formats

The check and reorder reports are single JSON objects with `"tool": "atomicdbg"`, a `"kind"`
and `"version": 1`. `ui/render.py` is one consumer. Other UIs can rely on the
fields below.

## `adbg check --json FILE` (`"kind": "check"`)

The report on one test. With several tests, the file holds the last test's
report, so pass `--test` to choose one.

`--results FILE` appends a line per test instead, each a JSON object with the
same fields except `locations`, `events`, `edges` and `output`.

| field | meaning |
|---|---|
| `tests` | number of tests in the run; the report is on the last one checked |
| `test`, `result` (`pass`/`fail`/`incomplete`), `status`, `message` | outcome. `incomplete` means every execution was cut off (status `bound`), so nothing was checked. `message` says what failed or what cut the executions off, and is empty on a pass. `status` is one of `ok assertion data_race use_after_free deadlock livelock happens_before signal hang bound error` |
| `model` | `--model` as given: `rc11`, `c++`, `mca` or a hardware name (`x86`, `aarch64`, `arm64`, `riscv`, `power`, `armv7`) |
| `base_model` | the model it means: `rc11`, `c++` or `mca` |
| `ignored[]` | `{spec, executions}` per `--ignore` spec: how many executions it matched |
| `executions`, `pruned`, `preemption_bound` | search statistics |
| `complete` | true when the search finished |
| `exhaustive` | true when the search finished and no limit cut off an execution. The limits are the preemption bound, `--max-steps`, `--promise-events`, and the caps on stale reads, spurious failures, spinning and later-write values |
| `limits[]` | for a passing test: the caps the search ran into, with the text of the PASS line, e.g. `2 stale reads in a row (--stale-repeat)` |
| `limit_kinds[]` | for a passing test: a fixed name for each entry of `limits`: `bound max-steps events choices stale-repeat spurious spin offers promise-events certification unpromised unconfirmed mixed-size wide-values heap-reuse unseen-call` |
| `promise_analysis` | with `--model c++`, `mca` or a hardware name: `{cleared, may, uncovered}`, how many reads need no later writes' values, may need them, and are not covered by the analysis |
| `how` | for a passing test: how far the search went (`exhaustive`, `exhaustive up to ...`, `stopped at --max-execs, ...`) |
| `hb_query` | `{a, b, checks}` when `--hb` was given |
| `fail_src`, `fail_event` | where the failure happened (src object, event id, or -1) |
| `race` | for `data_race`: `{tid, what, src}` of the earlier conflicting access |
| `locations[]` | `{id, name, addr, size, racy}` for every location in the trace: atomics, racy-scope units, plain objects, mutexes |
| `events[]` | the failing execution in execution order (empty on a pass) |
| `edges[]` | `{from, to, type}` between event ids |
| `output` | what the program printed in that execution |
| `outcomes[]` | each distinct set of `ADBG_OBSERVE` values over the passing executions, as `{name: value}` |
| `outcomes_complete` | false if the table of outcomes filled up |
| `deterministic` | false if the test did not repeat itself under the same schedule. Its results may then be incomplete |

Fields of each entry in `events[]`:
- `id`, `tid`
- `kind`: one of `load store rmw cas_fail fence read write spawn start end join lock unlock wait notify assert free poll`.
  `poll` is a call that looked at a lock or semaphore without taking it: a
  failed `try_lock`, a wait that timed out, or `sem_getvalue`. Its `value` is
  how many were available.
  `read` and `write` are plain accesses. `free` (only with `--graphs`) ends
  the storage at `addr`, `size`. A later access there is to a new object.
- `order`: `relaxed`, `consume`, `acquire`, `release`, `acq_rel` or `seq_cst`
- `loc`: index into `locations`, or -1
- `addr`, `size`
- `value`: the value loaded or stored. For an RMW, the new value.
- `old`: for an RMW, the previous value
- `rf`: the event this load read from. -1 means the initial value. -2 in a
  load means a promised value that no write has provided yet. In other events
  -2 means nothing.
- `stale`: true if the load read a value that was not the newest
- `racy`: true for an access inside a racy scope
- `pair`: with `--model mca` or a hardware name, true for an RMW the
  hardware may run as a load-exclusive/store-exclusive pair. That is every RMW
  for `aarch64`, `arm64` and `mca`, and compare-exchange for `riscv`. The
  RMW's read and write are then separate points in the single order of
  operations.
- `sync`: the release event this event synchronizes with, or -1. A lock names
  only the last unlock. It also synchronizes with the earlier ones, except a
  reader's lock with readers' unlocks.
- `shared`: true if a reader locks or unlocks a rwlock
- `mo_next`: the next write to the same location in modification order, or -1
- `other`: the other thread for spawn and join events
- `label`: one-line text
- `src`: `{file, line, col, text}`, or null

Edge `type`:
- `po`: program order, consecutive events of one thread
- `rf`: reads-from, from a write to the load that read it
- `sw`: synchronizes-with, from a release to an acquire, including thread
  spawn/join and mutex unlock/lock
- `mo`: modification order, between consecutive writes to one location

## `adbg check --graphs FILE`

Appends one JSON object per line for every explored execution that was not cut
off. Its fields are `test`, `status`, `model`, `base_model`, `outcome` (the
`ADBG_OBSERVE` values), and `locations[]` and `events[]` as above. It includes
every plain access, so races can be checked without the runtime.

## `adbg reorder --json FILE` (`"kind": "reorder"`)

`functions[]`, each with:

| field | meaning |
|---|---|
| `name`, `file`, `line_start`, `line_end` | the function (template instantiations are listed separately) |
| `ops[]` | memory operations, including those of inlined callees, in control-flow order (fields below) |
| `must_precede[]` | `{from, to, reason}`: when op `to` runs after op `from`, it cannot be reordered before it. It is left out if some op on every path between them is ordered with both, and then the pair is in none of the lists |
| `may_swap[]` | `[a, b]` pairs of ops (not fences) where `b` can run after `a` but may be reordered before it |
| `may_swap_part[]` | the same, but only for the load or the store of a read-modify-write; the rest of the pair keeps its order |
| `notes[]` | explanations of common pitfalls |

Ops in different branches are in none of the lists either. If `from`/`a` comes after
`to`/`b` in `ops[]`, the pair is in a loop and spans two iterations.

Fields of each entry in `ops[]`:
- `id`
- `line`, `col`
- `kind`: one of `load store rmw fence read write`
- `order`
- `loc`: the location as written in the source
- `what`: the method or construct, such as `fetch_add`, `memcpy` or `=`
- `text`: the source expression
- `atomic`
- `implicit_order`: true when the order is the default seq_cst
- `label`: one-line text
- `inlined_from`: the called function the op comes from, if any

`adbg-reorder --sites FILE -- ARGS` prints `{"sites": [...]}` instead. It lists
each `memory_order` argument with `{file, line, offset, length, kind, order,
implicit, text}`. `begin` and `end` are the operation's offsets in the file.
`before` and `after` are where a statement can go that runs right before or
after it. They are -1 if there is no such place, as in the condition of a loop.
`adbg weaken` and `adbg strengthen` use this to change the sources.
