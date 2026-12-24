# Validation

Checks of atomicdbg against references that share no code with it. Each
answers a different question:

| check | question | reference |
|---|---|---|
| `herd_diff.py` | does atomicdbg find exactly the outcomes the model allows? | herd7 with `cat/rc11-cpp20.cat` (`--model rc11`) or `cat/cpp20-promising.cat` (`--model c++`) |
| `herd_diff.py --arch A` | does the hardware model allow anything atomicdbg forbids? | herd7's aarch64 / x86 / riscv models, on the test compiled with the standard mappings (`asm.py`) |
| `compiled.py --arch A` | does the code a real compiler emits allow anything atomicdbg forbids? | herd7's hardware models, on clang -O2's assembly for each thread |
| `bounds.py` | does `--model c++` lie between two published models? | the C++20 axioms (herd7, `cat/cpp20.cat`) above, IMM (GenMC `--imm`) below |
| `check.py` | is every explored execution consistent? | `axioms.py`, written from [intro.races] and [atomics.order] |
| `cases.py` | do verdicts on programs with loops agree? | GenMC (RC11, loops unbounded) |
| `hw_run.py` | does this machine show any outcome atomicdbg forbids? | litmus7, compiled by gcc -O2 and run natively |
| `nt_stress.cpp` | does a seqlock that streams its payload with non-temporal stores tear here, and does SFENCE stop it? | the program, compiled by clang -O2 and run natively |
| `conditions.py` | which outcomes satisfy each test's `exists` clause, for atomicdbg and herd7? | the reports of the runs above |
| `fuzz.py` | does the promise analysis change the result on generated programs, and does it catch planted bugs? | atomicdbg without the analysis |
| `hard.py` | does the promise analysis ever clear a read that a later write depends on? | generated programs with a known dependency |
| `sampled.py` | does the search skip an outcome of locks, semaphores, timeouts or clocks? | random runs, which do not use what the search has seen |
| `test_axioms.py` | does `axioms.py` reject executions that break each axiom? | hand-written executions |

Four files are not checks. `explain.py` implements `adbg explain`, on top of
`axioms.py`. `gen_corpus.py` generates the tests. `results.py` prints the
tables of `RESULTS.md`. `litmus.py`, `asm.py` and `checker.py` are shared code.
`tests/run.py` runs `test_axioms.py`, `cases.py`, and `bounds.py` on `models/`.
It also runs `check.py` on a few tests, and `sampled.py` on a few programs. The other checks are run by hand.

## Setup

herdtools7 (herd7, diyone7, litmus7) from opam:

    opam switch create adbg 5.2.1 && opam install herdtools7
    export PATH=~/.opam/adbg/bin:$PATH

GenMC (optional, for `cases.py` and `bounds.py`): built from source into
`build/genmc-src/Release/bin/genmc` (LLVM 21).

## Running

    validate/gen_corpus.py                       # build/litmus/gen: ~4,700 tests
    P="build/litmus/gen build/herdtools7-src/gen/tests/C build/herdtools7-src/herd/tests/instructions/C"
    validate/herd_diff.py --model rc11 $P --report build/litmus/rc11.json
    validate/herd_diff.py --model c++  $P --report build/litmus/c++.json
    validate/herd_diff.py --arch x86   $P --report build/litmus/x86.json
    validate/herd_diff.py --arch aarch64 --adbg-from build/litmus/x86.json $P --report build/litmus/aarch64.json
    validate/hw_run.py --report build/litmus/x86.json build/litmus/gen
    validate/compiled.py --arch aarch64 --report build/litmus/aarch64.json build/litmus/gen
    validate/cases.py examples/seqlock_cases.c
    validate/test_axioms.py                      # the checker's own tests

RMWs placed before other accesses (as in a seqlock writer), which diy7 does
not generate:

    validate/gen_corpus.py build/litmus/rmw --rmw   # ~2,000 exchange variants

The seqlock variants of `examples/seqlock_cases.c` as litmus tests (one
writer update, one reader attempt; the condition is a torn read that
validates), for every layer:

    for m in rc11 c++; do validate/herd_diff.py --model $m validate/seqlock --report build/litmus/seqlock/$m.json; done
    for a in x86 aarch64 riscv; do validate/herd_diff.py --arch $a validate/seqlock --report build/litmus/seqlock/$a.json; done
    validate/conditions.py build/litmus/seqlock/*.json
    validate/compiled.py --arch aarch64 --conditions --report build/litmus/seqlock/aarch64.json validate/seqlock
    validate/hw_run.py --conditions --report build/litmus/seqlock/x86.json validate/seqlock

`docs/seqlock.md` has the results.

`herd_diff.py` checks every explored execution with `axioms.py` too
(`--no-check` skips it). Known differences, with reasons, are in
`expected-MODEL.txt`; any other difference makes it exit 1.

Tests with dependencies between a load and a later store have their own
corpus and model:

    validate/gen_corpus.py build/litmus/deps --deps
    validate/herd_diff.py --model c++ --cat cpp20-promising-ctrl.cat build/litmus/deps

`models/` has one small test for each point where the models differ, with the
verdict expected from each model. `bounds.py` checks these. On other tests it
checks only the bounds. It can take atomicdbg's results from a report:

    validate/bounds.py
    validate/bounds.py --adbg-from build/litmus/c++.json build/litmus/gen

## The reference models

- `cat/cpp20.cat` is the C++20 axioms. It starts from herd7's RC11. It makes
  the two changes that C++20 makes, to release sequences and to the seq_cst
  order. It drops RC11's axiom against load buffering.
- `cat/rc11-cpp20.cat` keeps that axiom.
- `cat/cpp20-promising.cat` has a different rule instead: releases are never
  promised. This comes from the promising semantics. The model cannot detect
  out-of-thin-air values, so it matches `--model c++` only on tests without
  dependencies.

`cat/CHANGES.md` explains every change, with its source and its tests. It also
lists where `--model c++` differs from the published models.

## Results

See `RESULTS.md` (written from the reports of the last full run;
`validate/results.py REPORT...` prints its tables).
