# Results

Made with herdtools7 7.59, clang 21.1 and GenMC v0.20.0 on an AMD Ryzen 7
5800H. `validate/report_table.py` prints the herd7 tables from the reports.
`README.md` has the commands.

The last run of each check:

| check | commit | date | result |
|---|---|---|---|
| herd7: `rc11`, `c++`, x86 and aarch64 on both corpora | 89f6d71 | 2026-12-26 | 27,204 tests, as in the table below |
| herd7: `rc11` and `c++` again, `rc11-cpp20.cat` and `cpp20-promising.cat` corrected | ef0c971 | 2026-12-26 | 13,602 tests, the same results |
| the same tests with racy scopes for the relaxed locations: `rc11`, `c++` and x86 | e281cf0 | 2026-12-25 | all 1,456 tests that have such locations give the results of the atomic versions |
| herd7: riscv on both corpora | 5356015 | 2026-12-26 | as below |
| `axioms.py` on every execution of these tests | e281cf0 | 2026-12-25 | none breaks an axiom |
| `test_axioms.py` | 5356015 | 2026-12-26 | all 37 pass |
| herd7 on the own-store corpus, all models | 5356015 | 2026-12-26 | as below |
| `locks_diff.py`, `c++`, `rc11` and `mca` | b814527 | 2026-12-26 | 309 programs compared, no difference |
| `analysis_fuzz.py`, generated programs | e281cf0 | 2026-12-25 | 412 of 422 tests compared, no difference; 10 reached the limit on executions. 1,359 more at 1f6183f, 1,193 at 33d2a51 |
| `analysis_fuzz.py`, planted bugs | 33d2a51 | 2026-12-26 | all 9 caught |
| `reorder_rules.py`, `c++` and `aarch64` | b21c0c1 | 2026-12-26 | 9,728 pairs, none wrong. `c++`: 5,522 ordered, 3,223 seen out of order, 311 not ordered but never seen out of order |
| `sampled.py`, four models | 623b1d7 | 2026-12-25 | 250 of 320 programs compared, `--random` finds nothing that the search misses; 70 searches were not exhaustive. 496 of 600 more at af294cb |
| `bounds.py` | 5356015 | 2026-12-26 | no problem. The 61 tests in `models/` again at 3e8cb87 |
| `sleep_sets_fuzz.py`, all four searches | ef0c971 | 2026-12-26 | 316 programs compared, no difference |
| all tests in `tests/litmus` with and without `ADBG_NO_MERGE`: `rc11`, `c++`, x86 | ef0c971 | 2026-12-26 | 1,332 pairs of finished searches equal. `racy_memcmp` differs: the call is not modelled, and the verdict says so |
| `hw_run.py`, generated part of the main corpus | 0205558 | 2026-12-21 | no state outside atomicdbg's |
| `hw_run.py`, 60 tests of the own-store corpus | 5356015 | 2026-12-26 | no state outside atomicdbg's |
| `compiler_diff.py` | | 2026-12-16 | no state outside atomicdbg's |

Without RMWs the aarch64 model is the same as x86. So its main corpus is run
less often.

## atomicdbg against herd7

The main corpus is diyone7's classic shapes, plus herdtools7's own C tests.
Each shape has every combination of memory orders. It also has each kind of
fence, one kind per test, between relaxed accesses. The RMW corpus
(`gen_corpus.py --rmw`) adds exchanges placed before other accesses, as in a
seqlock writer. The own-store corpus (`gen_corpus.py --early`) has threads that
read their own stores.

| report | reference | tests | result | passing searches exhaustive | not translated |
|---|---|---|---|---|---|
| `rc11.json` | herd7 `rc11-cpp20.cat` vs `--model rc11` | 4768 | match 4765, herd_error 3 | 4750/4750 | 3 |
| `c++.json` | herd7 `cpp20-promising.cat` vs `--model c++` | 4768 | match 4764, herd_error 4 | 4750/4750 | 3 |
| `x86.json` | herd7 x86 model, standard mappings vs `--model x86` | 4768 | match 2731, allows_more_than_hardware 2012, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `aarch64.json` | herd7 aarch64 model, standard mappings vs `--model aarch64` | 4768 | match 4516, allows_more_than_hardware 227, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `riscv.json` | herd7 riscv model, standard mappings vs `--model riscv` | 4768 | match 4407, allows_more_than_hardware 336, race_extra 13, not_translated 12 | 4750/4750 | 3 |
| `rmw-rc11.json` | herd7 `rc11-cpp20.cat` vs `--model rc11` | 2033 | match 2033 | 2033/2033 | 0 |
| `rmw-c++.json` | herd7 `cpp20-promising.cat` vs `--model c++` | 2033 | match 2033 | 2033/2033 | 0 |
| `rmw-x86.json` | herd7 x86 model, standard mappings vs `--model x86` | 2033 | match 1433, allows_more_than_hardware 600 | 2033/2033 | 0 |
| `rmw-aarch64.json` | herd7 aarch64 model, standard mappings vs `--model aarch64` | 2033 | match 1855, allows_more_than_hardware 178 | 2033/2033 | 0 |
| `rmw-riscv.json` | herd7 riscv model, standard mappings vs `--model riscv` | 2033 | match 1918, allows_more_than_hardware 115 | 2033/2033 | 0 |
| `early-rc11.json` | herd7 `rc11-cpp20.cat` vs `--model rc11` | 2298 | match 2298 | 2298/2298 | 0 |
| `early-c++.json` | herd7 `cpp20-promising.cat` vs `--model c++` | 2298 | match 2298 | 2298/2298 | 0 |
| `early-x86.json` | herd7 x86 model, standard mappings vs `--model x86` | 2298 | match 1404, allows_more_than_hardware 894 | 2298/2298 | 0 |
| `early-aarch64.json` | herd7 aarch64 model, standard mappings vs `--model aarch64` | 2298 | match 1880, allows_more_than_hardware 418 | 2298/2298 | 0 |
| `early-riscv.json` | herd7 riscv model, standard mappings vs `--model riscv` | 2298 | match 2094, allows_more_than_hardware 204 | 2298/2298 | 0 |

- `match`: the same set of final states, or both report the data race.
  Against the C++ models (`rc11`, `c++`), each test also has the same number
  of distinct executions as in herd7.
- `herd_error`: herd7 cannot run the test (128-bit values, or a value out of
  thin air under `c++`). `expected-rc11.txt` and `expected-c++.txt` list them.
- `race_extra` (hardware models): atomicdbg reports a data race. The C++ test
  has undefined behaviour whatever the hardware does.
- `not_translated` (hardware models): `mappings.py` cannot translate the test to
  assembly. These 12 tests have branches, address arithmetic or 128-bit
  values.
- `allows_more_than_hardware`: atomicdbg allows states the hardware model
  forbids. This is expected. `--model x86|aarch64|riscv` allows every
  reordering the compiler may make, but the hardware model sees only one
  compilation. The opposite would be unsound, and never occurs: the hardware
  never allows a state that atomicdbg forbids.
- Every explored execution of every run was also checked by `axioms.py`;
  none broke an axiom of its model.

For a sample of 179 tests, `herd_diff.py --racy` runs herd7 on the relaxed
atomic version. Under `rc11` all match. Under `c++` 169 match. The other 10 are
dependency tests, which differ in the same way with plain atomics.

## Model bounds

`bounds.py` checks `--model c++` against two models. Every state it finds must
be one the C++20 axioms allow (herd7, `cpp20.cat`). It must find every state
the IMM hardware model allows (GenMC `--imm`). Both held on every test.

| tests | count | beyond RC11, IMM allows | beyond RC11, IMM forbids | only the axioms allow |
|---|---|---|---|---|
| main corpus, generated part | 4699 | 394 | 145 | 113 |
| RMW corpus | 2033 | 40 | 32 | 24 |
| dependency tests (`gen_corpus.py --deps`) | 119 | 18 | 24 | 15 |

- The columns count states. The first two are the states that `--model c++`
  finds and RC11 forbids.
- `validate/models` has a test for each kind of difference.
  `cat/CHANGES.md` explains them.
- On the dependency tests, `--model c++` also has the same states as
  `cpp20-promising-ctrl.cat` in all 119.

## Compiled code and hardware

| check | tests | result |
|---|---|---|
| `compiler_diff.py` (clang -O2 assembly on herd7's models), RMW corpus | 2033 × aarch64, riscv, x86 | 0 states outside atomicdbg's |
| `binary_diff.py` (`adbg binary` against herd7's x86 model) | 1043 assembly tests of up to 6 edges and 4 threads, 6434 outcomes | all equal |
| `weak_diff.py`, ARM64 (`adbg binary` against herd7's AArch64 model) | 3048 assembly tests: diy7, two access sizes, competing atomics, guarded data; 23658 outcomes | all equal; herd7 did not finish 157 more |
| `weak_diff.py`, RISC-V | 1548 assembly tests: random, guarded data; 15940 outcomes | all equal; herd7 did not finish 57 more, and `adbg binary` 1 |
| `weak_reductions.py` | the tests of `races.cpp`, ARM64 and RISC-V | the same outcomes |
| `riscv64_instructions.py` | 75 instructions, 120 inputs | all equal |
| `binary_diff.py` on the main and RMW corpora, GCC and clang, `-O0` and `-O2` | 500 tests × 4 builds | 0 outcomes outside `--model x86` |
| `compiler_diff.py`, main corpus | 4768 × aarch64 (v8.0 and v8.1 LSE), riscv, x86; 4745–4748 compiled and run per target | 0 states outside atomicdbg's |
| `hw_run.py` (litmus7 on this x86 machine), main corpus | 4749 tests, 5374M iterations | 0 states outside atomicdbg's; 2645 allowed states not seen |
| `hw_run.py`, generated part of the main corpus, at 0205558 | 4699 tests, 5182M iterations | 0 states outside atomicdbg's; 3042 allowed states not seen |
| `nt_stress.cpp` (seqlock, non-temporal payload stores) | no SFENCE; SFENCE; plain stores | 20.9M torn and 72K stale of 26.4M accepted reads; 0 of 18.3M; 0 of 11.3M. atomicdbg fails the first and passes the others (`tests/litmus/nontemporal.cpp`) |

`compiler_diff.py` skips about 20 tests per target, for one of three reasons:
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

`validate/genmc_diff.py examples/seqlock_cases.c`: atomicdbg (`--model rc11`,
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
