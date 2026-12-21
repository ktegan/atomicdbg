# Results

From the last full run (2026-12-16, herdtools7 7.59, clang 21.1, GenMC v0.20.0,
AMD Ryzen 7 5800H). The tables come from `validate/results.py` over the
reports; see `README.md` for the commands. A rerun of the herd7 comparisons,
`hw_run.py` and `test_axioms.py` at commit 0205558 (2026-12-21) gave the same
herd7 tables, 27/27 axiom tests, and 0 hardware states outside atomicdbg's
(below).

## atomicdbg against herd7

The main corpus is diyone7's classic shapes with every combination of
memory orders and fences, plus herdtools7's own C tests. The RMW corpus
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

- `match`: the same set of final states (or both report the data race).
  Against the C++ models (`rc11`, `c++`) also the same number of distinct
  executions: every test's count equals herd7's.
- `herd_error`: herd7 cannot run the test (128-bit values); listed in
  `expected-rc11.txt`.
- `race_extra`, `not_translated` (hardware models): atomicdbg reports the
  data race a C++ test has, which stays undefined behaviour whatever the
  hardware does; 12 tests have branches, address arithmetic or 128-bit
  values, which `asm.py`'s textbook mappings do not translate to assembly.
- `allows_more_than_hardware`: atomicdbg allows states the hardware model
  forbids. Expected: `--model x86|aarch64|riscv` allows every reordering
  the compiler may make, and the hardware model sees one fixed compilation.
  The unsound direction (the hardware allows a state atomicdbg forbids)
  never occurs.
- Every explored execution of every run was also checked by `axioms.py`;
  none broke an axiom of its model.

## Compiled code and hardware

| check | tests | result |
|---|---|---|
| `compiled.py` (clang -O2 assembly on herd7's models), RMW corpus | 2033 × aarch64, riscv, x86 | 0 states outside atomicdbg's |
| `compiled.py`, main corpus | 4768 × aarch64 (v8.0 and v8.1 LSE), riscv, x86; 4745–4748 compiled and run per target | 0 states outside atomicdbg's |
| `hw_run.py` (litmus7 on this x86 machine), main corpus | 4749 tests, 5374M iterations | 0 states outside atomicdbg's; 2645 allowed states not seen |
| `hw_run.py`, generated part of the main corpus, at 0205558 | 4699 tests, 5182M iterations | 0 states outside atomicdbg's; 3042 allowed states not seen |
| `nt_stress.cpp` (seqlock, non-temporal payload stores) | no SFENCE; SFENCE; plain stores | 20.9M torn and 72K stale of 26.4M accepted reads; 0 of 18.3M; 0 of 11.3M. atomicdbg fails the first and passes the others (`tests/litmus/nontemporal.cpp`) |

`compiled.py` skips about 20 tests per target: atomicdbg has no result for
them (its own tests are not translated, or herd7 errors), herd7 rejects the
assembly, or the C is not valid for the compiler (writes through const
pointers, atomic operations on plain locations). `hw_run.py` could not build
one test (C05).

`adbg stress` on `tests/litmus/nontemporal.cpp` shows no failure (11M runs of
`seqlock_release` in 20 s): each run starts new threads, so a late
non-temporal store rarely meets a read. `nt_stress.cpp` keeps both threads
running.

## Programs with loops

`validate/cases.py examples/seqlock_cases.c`: atomicdbg (`--model rc11`,
exhaustive up to 2 stale reads in a row) and GenMC (RC11, unbounded) give
the expected verdict on all ten seqlock variants. `docs/seqlock.md` has
every layer for these variants, including the litmus versions on each
hardware model, the compiled code, and stress runs on this machine.

`--model c++` gives the same verdicts on all ten variants, exhaustively (up
to 2 stale reads in a row) in about 15 minutes for all ten: the promise
analysis clears the reader's loads. On the four passing ones it finds the
same number of distinct executions as `--model rc11` (1634, 1634, 1626,
1626): load buffering adds none. Where the analysis cannot clear a looping
reader's loads (the reader's own writes reach the writer, as with
`fetch_add(0)` in `read_dont_modify_write`), a search that passes does not
finish without `--promise-events`.
