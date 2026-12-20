# Validation

Checks of atomicdbg against references that share no code with it. Each
answers a different question:

| check | question | reference |
|---|---|---|
| `herd_diff.py` | does atomicdbg find exactly the outcomes the model allows? | herd7 with `cat/rc11-cpp20.cat` (`--model rc11`) or `cat/cpp20-promising.cat` (`--model c++`) |
| `herd_diff.py --arch A` | does the hardware model allow anything atomicdbg forbids? | herd7's aarch64 / x86 / riscv models, on the test compiled with the standard mappings (`asm.py`) |
| `compiled.py --arch A` | does the code a real compiler emits allow anything atomicdbg forbids? | herd7's hardware models, on clang -O2's assembly for each thread |
| `check.py` | is every explored execution consistent? | `axioms.py`, written from [intro.races] and [atomics.order] |
| `cases.py` | do verdicts on programs with loops agree? | GenMC (RC11, loops unbounded) |
| `hw_run.py` | does this machine show any outcome atomicdbg forbids? | litmus7, compiled by gcc -O2 and run natively |
| `nt_stress.cpp` | does a seqlock that streams its payload with non-temporal stores tear here, and does SFENCE stop it? | the program, compiled by clang -O2 and run natively |
| `conditions.py` | per test, do atomicdbg and herd7 agree on the `exists` clause? | the reports of the runs above |

## Setup

herdtools7 (herd7, diyone7, litmus7) from opam:

    opam switch create adbg 5.2.1 && opam install herdtools7
    export PATH=~/.opam/adbg/bin:$PATH

GenMC (optional, for `cases.py`): built from source into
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

## The reference models

`cat/rc11-cpp20.cat` is herd7's RC11 (Lahav et al., PLDI 2017) with two
changes that the C++20 standard makes:
- release sequences: only RMWs continue one, not later writes of the
  releasing thread (P0982);
- the seq_cst order: coherence-ordered-before is transitive
  ([atomics.order] p3.4), so `scb` uses `eco` where RC11 has `mo | rb`.
  Without this, RC11 allows IRIW with seq_cst loads and non-seq_cst stores
  (`IRIW+poscscs+RelRlx` and 11 others), which C++20 forbids. atomicdbg and
  `axioms.py` follow the standard.

`cat/cpp20-promising.cat` replaces RC11's no-thin-air axiom (po ∪ rf
acyclic) with one that allows load buffering unless dependencies, or reads
before a release write or a release fence of their thread, form the cycle. atomicdbg's `--model c++` finds load buffering by promises; the cat
model approximates the same set on litmus tests.

## Results

See `RESULTS.md` (written from the reports of the last full run;
`validate/results.py REPORT...` prints its tables).
