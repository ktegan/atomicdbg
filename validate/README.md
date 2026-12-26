# Validation

Checks of atomicdbg against references that share no code with it. Each
answers a different question:

| check | question | reference |
|---|---|---|
| `herd_diff.py` | does atomicdbg find exactly the outcomes the model allows? | herd7 with `cat/rc11-cpp20.cat` (`--model rc11`) or `cat/cpp20-promising.cat` (`--model c++`) |
| `herd_diff.py --arch A` | does the hardware model allow anything atomicdbg forbids? | herd7's aarch64 / x86 / riscv models, on the test compiled with the standard mappings (`mappings.py`) |
| `compiler_diff.py --arch A` | does the code a real compiler emits allow anything atomicdbg forbids? | herd7's hardware models, on clang -O2's assembly for each thread |
| `binary_diff.py` | does `adbg binary` find exactly the outcomes that x86 allows? | herd7's x86-TSO model, on assembly tests from diy7 |
| `binary_diff.py DIR` | does a program built by GCC or clang ever show an outcome that `--model x86` forbids? | `adbg binary`, on C11 tests at `-O0` and `-O2` |
| `weak_diff.py` | does `adbg binary` find exactly the outcomes that ARM64 and RISC-V allow? | herd7's AArch64 and RISC-V models, on assembly tests from diy7 and `gen_guarded.py` |
| `weak_reductions.py` | does the ARM64 and RISC-V search lose outcomes because it assumes data without races? | the same search without that |
| `riscv64_instructions.py` | are the RISC-V instructions right that Unicorn does not know? | QEMU |
| `bounds.py` | does `--model c++` lie between two published models? | the C++20 axioms (herd7, `cat/cpp20.cat`) above, IMM (GenMC `--imm`) below |
| `check_graphs.py` | is every explored execution consistent? | `axioms.py`, written from [intro.races] and [atomics.order] |
| `genmc_diff.py` | do verdicts on programs with loops agree? | GenMC (RC11, loops unbounded) |
| `hw_run.py` | does this machine show any outcome atomicdbg forbids? | litmus7, compiled by gcc -O2 and run natively |
| `nt_stress.cpp` | does a seqlock that streams its payload with non-temporal stores tear here, and does SFENCE stop it? | the program, compiled by clang -O2 and run natively |
| `analysis_fuzz.py` | does the promise analysis change the result on generated programs? Do the generated programs catch planted bugs in it? | atomicdbg without the analysis |
| `analysis_probes.py` | does the promise analysis ever clear a read that a later write depends on? | generated programs with a known dependency |
| `sampled.py` | does the search skip an outcome or a failure of locks, semaphores, condition variables, futexes, timeouts, clocks, loops or accesses of two sizes? | random runs, which do not use what the search has seen |
| `locks_diff.py` | does a mutex give other outcomes than a lock made of atomics, on random programs? | atomicdbg's atomics, which herd7 checks |
| `sleep_sets_fuzz.py` | does the unbounded search lose results on random programs? | atomicdbg without sleep sets (`--jobs 2`), with a large `--bound`, and without merging equal states |
| `test_axioms.py` | does `axioms.py` reject executions that break each axiom? | hand-written executions |
| `test_checks.py` | do the checks above recognize each kind of difference? | hand-written results |

Each check exits with 0 only if it compared something, found no problem, and
knows why anything was left out (`verdict.py`). It prints what it did not
check.

`tests/run.py` runs `test_axioms.py`, `test_checks.py`, `genmc_diff.py`, and
`bounds.py` on `models/`. It also runs `check_graphs.py` on a few tests, and
`sampled.py`, `sleep_sets_fuzz.py` and `locks_diff.py` on a few programs. The
other checks are run by hand.

The other files are not checks:
- `explain.py` implements `adbg explain`.
- `gen_corpus.py` generates the litmus tests.
- `report_table.py` prints the tables of `RESULTS.md` from the reports of
  `herd_diff.py`.
- `conditions.py` prints, from such reports, whether atomicdbg's and herd7's
  outcomes satisfy each test's `exists` clause.
- `adbg_run.py`, `herd7.py` and `genmc.py` run the tools and read their
  answers. `litmus.py` parses litmus tests. `mappings.py` compiles them for an
  architecture. `axioms.py` checks an execution. `report.py` is the file format
  of `herd_diff.py`.

## Setup

herdtools7 (herd7, diyone7, litmus7) from opam:

    opam switch create adbg 5.2.1 && opam install herdtools7
    export PATH=~/.opam/adbg/bin:$PATH

GenMC (optional, for `genmc_diff.py` and `bounds.py`): built from source into
`build/genmc-src/Release/bin/genmc` (LLVM 21).

## Running

    validate/gen_corpus.py build/litmus/gen      # ~4,700 tests
    P="build/litmus/gen build/herdtools7-src/gen/tests/C build/herdtools7-src/herd/tests/instructions/C"
    validate/herd_diff.py --model rc11 $P --report build/litmus/rc11.json
    validate/herd_diff.py --model c++  $P --report build/litmus/c++.json
    validate/herd_diff.py --arch x86   $P --report build/litmus/x86.json
    validate/herd_diff.py --arch aarch64 --adbg-from build/litmus/x86.json $P --report build/litmus/aarch64.json
    validate/hw_run.py --adbg-from build/litmus/x86.json build/litmus/gen
    validate/compiler_diff.py --arch aarch64 --adbg-from build/litmus/aarch64.json build/litmus/gen
    validate/genmc_diff.py examples/seqlock_cases.c

`--report FILE` always writes, and `--adbg-from REPORT` always reads. A script
that reads a report refuses one about another model. It prints a note if the
report was made at another commit.

`herd_diff.py --racy` checks racy scopes in the same way. Each location with
only relaxed loads and stores becomes a plain variable accessed in racy scopes.

Threads that read their own writes, which hardware may do early:

    validate/gen_corpus.py build/litmus/early --early

RMWs placed before other accesses (as in a seqlock writer), which diy7 does
not generate:

    validate/gen_corpus.py build/litmus/rmw --rmw   # ~2,000 exchange variants

The seqlock variants of `examples/seqlock_cases.c` as litmus tests (one
writer update, one reader attempt; the condition is a torn read that
validates), for every layer:

    for m in rc11 c++; do validate/herd_diff.py --model $m validate/seqlock --report build/litmus/seqlock/$m.json; done
    for a in x86 aarch64 riscv; do validate/herd_diff.py --arch $a validate/seqlock --report build/litmus/seqlock/$a.json; done
    validate/conditions.py build/litmus/seqlock/*.json
    validate/compiler_diff.py --arch aarch64 --conditions --adbg-from build/litmus/seqlock/aarch64.json validate/seqlock
    validate/hw_run.py --conditions --adbg-from build/litmus/seqlock/x86.json validate/seqlock

`docs/seqlock.md` has the results.

`herd_diff.py` checks every explored execution with `axioms.py` too
(`--no-check` skips it). Known differences, with reasons, are in
`expected-MODEL.txt`; any other difference makes it exit 1. With `--arch`,
three kinds are not failures: `not_translated`, `allows_more_than_hardware`
and `race_extra`. A C++ data race stays undefined behaviour, but the hardware
models have no races.

Tests with dependencies between a load and a later store have their own
corpus and model:

    validate/gen_corpus.py build/litmus/deps --deps
    validate/herd_diff.py --model c++ --cat cpp20-promising-ctrl.cat build/litmus/deps

`models/` has one small test for each point where the models differ, with the
verdict expected from each model. `bounds.py` checks these. On other tests it
checks only the bounds. It can take atomicdbg's results from a report:

    validate/bounds.py
    validate/bounds.py --adbg-from build/litmus/c++.json build/litmus/gen

`reorder_rules.py` checks the rules of `adbg reorder`. It asks the checker
whether another thread can see two operations out of order, for every pair of
operations with a fence, an operation or nothing between them:

    validate/reorder_rules.py build/reorder-rules

## The reference models

- `cat/cpp20.cat` is the C++20 axioms. It starts from herd7's RC11. It makes
  the change that C++20 makes to release sequences. It keeps RC11's seq_cst
  order, as the wording of C++20 has a mistake (LWG 3941). It drops RC11's axiom against load buffering.
- `cat/rc11-cpp20.cat` keeps that axiom.
- `cat/cpp20-promising.cat` has a different rule instead: releases are never
  promised. This comes from the promising semantics. The model cannot detect
  out-of-thin-air values, so it matches `--model c++` only on tests without
  dependencies.

`cat/CHANGES.md` explains every change, with its source and its tests. It also
lists where `--model c++` differs from the published models.

## Results

See `RESULTS.md` (written from the reports of the last full run;
`validate/report_table.py REPORT...` prints its tables).
