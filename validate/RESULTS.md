# Results

From the last full run (2026-12-16, herdtools7 7.59, clang 21.1, GenMC v0.20.0,
AMD Ryzen 7 5800H). The tables come from `validate/results.py` over the
reports. `README.md` has the commands. The herd7 comparisons, `hw_run.py` and
`test_axioms.py` were run again at commit 0205558 (2026-12-21). The herd7
tables were the same. All 27 axiom tests passed. No hardware state was outside
atomicdbg's (below).

The herd7 comparisons except riscv were run again at commit 63767f7
(2026-12-22), with the same results. atomicdbg alone was then run again at
8c8bc70, which has `--jobs`, `--checkpoint` and the full futex model. For
`c++`, `rc11` and x86 it ran both corpora. For aarch64 it ran the RMW corpus,
because without RMWs the aarch64 model is the same as x86. Every test had the
same verdict, states and execution count. This run did not check the
executions with `axioms.py`.

The same four runs were repeated at commit 69d6c44 (2026-12-23), which has the
faster search. All 22,436 tests had the same verdict, states and execution
count. This time `axioms.py` checked every execution. None broke an axiom of
its model. All 33 axiom tests passed. riscv was not run again.

`fuzz.py` was run at the same commit. It generated 1,986 programs with 3,972
tests, and ran each test with and without the promise analysis. 3,872 tests
were compared, with no difference. The other 100 reached the limit on
executions. All 9 planted analysis bugs were caught.

Both were repeated at commit dbb229d (2026-12-23), after the runtime was split
into files and the recognition of spin loops was corrected. All 22,436 corpus
tests had the same verdict, states and execution count, and no execution broke
an axiom. All 35 axiom tests passed. `fuzz.py` compared 585 of 606 generated
tests, with no difference. The other 21 reached the limit on executions. All 9
planted bugs were caught.

## atomicdbg against herd7

The main corpus is diyone7's classic shapes, plus herdtools7's own C tests.
Each shape has every combination of memory orders. It also has each kind of
fence, one kind per test, between relaxed accesses. The RMW corpus
(`gen_corpus.py --rmw`) adds exchanges placed before other accesses, as in a
seqlock writer.

| report | reference | tests | result | passing searches exhaustive | not translated |
|---|---|---|---|---|---|
| `rc11.json` | herd7 `rc11-cpp20.cat` vs `--model rc11` | 4768 | match 4765, herd_error 3 | 4750/4750 | 3 |
| `c++.json` | herd7 `cpp20-promising.cat` vs `--model c++` | 4768 | match 4765, herd_error 3 | 4750/4750 | 3 |
| `x86.json` | herd7 x86 model, standard mappings vs `--model x86` | 4768 | match 2731, allows_more_than_hardware 2012, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `aarch64.json` | herd7 aarch64 model, standard mappings vs `--model aarch64` | 4768 | match 4516, allows_more_than_hardware 227, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `riscv.json` | herd7 riscv model, standard mappings vs `--model riscv` | 4768 | match 4407, allows_more_than_hardware 336, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `rmw-rc11.json` | herd7 `rc11-cpp20.cat` vs `--model rc11` | 2033 | match 2033 | 2033/2033 | 0 |
| `rmw-c++.json` | herd7 `cpp20-promising.cat` vs `--model c++` | 2033 | match 2033 | 2033/2033 | 0 |
| `rmw-x86.json` | herd7 x86 model, standard mappings vs `--model x86` | 2033 | match 1433, allows_more_than_hardware 600 | 2033/2033 | 0 |
| `rmw-aarch64.json` | herd7 aarch64 model, standard mappings vs `--model aarch64` | 2033 | match 1855, allows_more_than_hardware 178 | 2033/2033 | 0 |
| `rmw-riscv.json` | herd7 riscv model, standard mappings vs `--model riscv` | 2033 | match 1918, allows_more_than_hardware 115 | 2033/2033 | 0 |

- `match`: the same set of final states, or both report the data race.
  Against the C++ models (`rc11`, `c++`), each test also has the same number
  of distinct executions as in herd7.
- `herd_error`: herd7 cannot run the test (128-bit values); listed in
  `expected-rc11.txt`.
- `race_extra` (hardware models): atomicdbg reports a data race. The C++ test
  has undefined behaviour whatever the hardware does.
- `not_translated` (hardware models): `asm.py` cannot translate the test to
  assembly. These 12 tests have branches, address arithmetic or 128-bit
  values.
- `allows_more_than_hardware`: atomicdbg allows states the hardware model
  forbids. This is expected. `--model x86|aarch64|riscv` allows every
  reordering the compiler may make, but the hardware model sees only one
  compilation. The opposite would be unsound, and never occurs: the hardware
  never allows a state that atomicdbg forbids.
- Every explored execution of every run was also checked by `axioms.py`;
  none broke an axiom of its model.

## Model bounds

`bounds.py` checks `--model c++` against two models. Every state it finds must
be one the C++20 axioms allow (herd7, `cpp20.cat`). It must find every state
the IMM hardware model allows (GenMC `--imm`). Both held on every test. The
exception is a few states that GenMC allows only through RC11's weaker seq_cst
rule.

| tests | count | beyond RC11, IMM allows | beyond RC11, IMM forbids | only RC11's seq_cst rule allows | only the axioms allow |
|---|---|---|---|---|---|
| main corpus, generated part | 4699 | 394 | 145 | 12 | 113 |
| RMW corpus | 2033 | 40 | 32 | 0 | 24 |
| dependency tests (`gen_corpus.py --deps`) | 119 | 18 | 24 | 0 | 15 |

- The columns count states. The first two are the states that `--model c++`
  finds and RC11 forbids.
- `validate/models` has a test for each kind of difference.
  `cat/CHANGES.md` explains them.
- The atomicdbg results for the two corpora are from commit 63767f7. They are
  the same at 8c8bc70 and 69d6c44.
- On the dependency tests, `--model c++` also has the same states as
  `cpp20-promising-ctrl.cat` in all 119.

## Compiled code and hardware

| check | tests | result |
|---|---|---|
| `compiled.py` (clang -O2 assembly on herd7's models), RMW corpus | 2033 × aarch64, riscv, x86 | 0 states outside atomicdbg's |
| `compiled.py`, main corpus | 4768 × aarch64 (v8.0 and v8.1 LSE), riscv, x86; 4745–4748 compiled and run per target | 0 states outside atomicdbg's |
| `hw_run.py` (litmus7 on this x86 machine), main corpus | 4749 tests, 5374M iterations | 0 states outside atomicdbg's; 2645 allowed states not seen |
| `hw_run.py`, generated part of the main corpus, at 0205558 | 4699 tests, 5182M iterations | 0 states outside atomicdbg's; 3042 allowed states not seen |
| `nt_stress.cpp` (seqlock, non-temporal payload stores) | no SFENCE; SFENCE; plain stores | 20.9M torn and 72K stale of 26.4M accepted reads; 0 of 18.3M; 0 of 11.3M. atomicdbg fails the first and passes the others (`tests/litmus/nontemporal.cpp`) |

`compiled.py` skips about 20 tests per target, for one of three reasons:
- atomicdbg has no result for the test, because it was not translated or herd7
  failed on it.
- herd7 rejects the assembly.
- The compiler rejects the C code. It writes through a const pointer, or uses
  an atomic operation on a plain location.

`hw_run.py` could not build one test (C05).

`adbg stress` on `tests/litmus/nontemporal.cpp` shows no failure in 11M runs
of `seqlock_release` (20 s). Each run starts new threads, so a late
non-temporal store rarely meets a read. `nt_stress.cpp` keeps both threads
running.

## Programs with loops

`validate/cases.py examples/seqlock_cases.c`: atomicdbg (`--model rc11`,
exhaustive up to 2 stale reads in a row) and GenMC (RC11, unbounded) give
the expected verdict on all ten seqlock variants. `docs/seqlock.md` has
every layer for these variants, including the litmus versions on each
hardware model, the compiled code, and stress runs on this machine.

`--model c++` gives the same verdicts on all ten variants. The search is
exhaustive up to 2 stale reads in a row, and takes under a minute for all
ten. On the four passing ones it finds as many distinct executions as
`--model rc11` (1634, 1634, 1626, 1626), so load buffering adds none.

This works because the promise analysis clears the reader's loads. It cannot do
so if the reader's own writes reach the writer, as with `fetch_add(0)` in
`read_dont_modify_write`. If such a reader loops, a passing search does not
finish without `--promise-events`.
