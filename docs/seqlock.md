# Is this seqlock correct? A worked example

Seqlocks start a lot of arguments. The usual answers are "it works on x86",
"the standard says it's UB", and "the Linux kernel does it this way". All
three can be true at once, because they answer different questions. This page
asks each question separately for ten seqlock variants, using several
independent tools.

The code is in `examples/seqlock_cases.c`. It uses C11 atomics and pthreads,
so GenMC can check the same file. All but `plain_data` are also in
`validate/seqlock/*.litmus`, cut down to one writer update and one reader
attempt. herd7 and litmus7 check those versions.

The question is always the same. A reader's sequence-number check passes. Can
it still return a torn pair, half old and half new?

## The layers

| Layer | Question | Tools |
|---|---|---|
| C++ | Does the C++20 memory model allow a torn read (or a data race)? | atomicdbg `--model rc11` and `--model c++`; GenMC (RC11); herd7 with the C++20 cat models in `validate/cat/` |
| Compiler and hardware model | May a conforming compiler, followed by this kind of hardware, produce one? | atomicdbg `--model x86/aarch64/riscv`; herd7's architecture models on the textbook C++-to-assembly mappings (`validate/mappings.py`) |
| Compiled code | Does the code clang 21 actually emits at -O2 allow one, under the vendor's architecture model? | `validate/compiler_diff.py`: clang's assembly run through herd7's AArch64, RISC-V and X86_64 models |
| Hardware | Does this machine show one? | `adbg stress` on the C file; litmus7 on the litmus tests (x86-64, AMD Ryzen 7 5800H) |

Each layer is weaker than the one above it. If the standard allows a torn
read, a future compiler may produce it even when today's does not. If the
compiled code allows it, a CPU of that architecture may show it even when
the one on your desk never does.

## Verdicts

✗ means a torn read is possible (or was observed). ✓ means none is
possible, or none was seen.

| Variant | C++ | compiler + x86 | compiler + AArch64 | compiler + RISC-V | clang x86 | clang AArch64 v8.0 | clang AArch64 v8.1 (LSE) | clang RISC-V | x86 hardware |
|---|---|---|---|---|---|---|---|---|---|
| `plain_data` | data race (UB) | | | | | | | | |
| `fences_atomic_data` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `no_fences` | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | ✓ |
| `acquire_second_load` | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | ✓ |
| `seq_cst_counter` | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ |
| `linux_style` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `acquire_payload` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `rmw_odd_increment` | ✗ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ |
| `read_dont_modify_write` | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `all_seq_cst` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

How these were reached:

- **C++.**
  - C file: atomicdbg `--model rc11` and GenMC v0.20.0 give the same verdict
    on all ten variants (`validate/genmc_diff.py`). atomicdbg's passes are
    exhaustive up to 2 stale reads in a row in the reader's retry loop.
    GenMC's are unbounded.
  - C file with load buffering: `--model c++` also gives the same verdicts,
    and finds no execution that rc11 does not have. The search is exhaustive
    up to `--stale-repeat 2`, and takes under a minute for all ten. It can
    finish because the promise analysis clears the reader's loads.
  - Litmus versions: atomicdbg `--model rc11` and `--model c++` produce the
    same outcome sets as herd7 with `rc11-cpp20.cat` and
    `cpp20-promising.cat`.
- **Compiler + hardware.** atomicdbg `--model x86/aarch64/riscv` on the
  litmus tests, compared with herd7 on the textbook mappings.
  - AArch64 and RISC-V: the outcome sets are equal, with one exception.
    `--model aarch64` also allows what an LL/SC exchange allows (see
    `rmw_odd_increment`).
  - x86: atomicdbg allows more than herd7's x86-TSO. The compiler may make
    reorderings that TSO does not.
- **Compiled code.** `validate/compiler_diff.py --arch A [--cflags=-march=armv8.1-a]
  --conditions validate/seqlock`. herd7's verdict on each test's
  condition, for clang 21.1.8 -O2.
- **Hardware.** litmus7 ran each litmus test 20,000,000 times (gcc -O2,
  four threads). `adbg stress` ran each C variant about 3 million times in
  5 s, and no read tore. The reader returned the value between the writer's
  two updates (`returned=1`) in 48 to 128 of those runs for six variants, in
  about 300 for `plain_data`, and in 70,000 to 96,000 for the three whose
  writer runs locked instructions.

## Why each surprising cell is what it is

**`no_fences`, `acquire_second_load`: broken in C++, fine on x86 as
compiled.** In the reader, the payload loads are relaxed and come before
the second counter load. An acquire load only orders what comes *after* it.
So the payload loads may run after the counter is re-read. On x86 no
reordering of loads is visible, and clang does not move them, so these
variants work there by accident. The column "compiler + x86" shows that a
conforming compiler could still break them on x86.

**`seq_cst_counter`: broken in C++, though some compiled code happens to work.**
seq_cst on the counter does not order the relaxed payload accesses. clang's
RISC-V mapping puts a full fence *before* each seq_cst load. That fence
happens to order the payload loads before the second counter load. Its
AArch64 mapping (`LDAR`) does not, so the reader can tear on AArch64. The
same source therefore works on RISC-V and fails on AArch64.

**`rmw_odd_increment`: depends on the AArch64 core.** The writer makes the
counter odd with `fetch_add(1, acq_rel)` instead of a store followed by a
release fence. The payload stores that follow are relaxed. A reader that has
not synchronized with the RMW may see them before the RMW's write.
- On x86 the locked instruction is a full barrier.
- On RISC-V `amoadd.w.aqrl` is a single instruction ordered both ways.
- On AArch64 with LSE atomics (v8.1+, `LDADDAL`) herd7's model forbids
  the torn read.
- On ARMv8.0, the RMW is an `LDAXR`/`STLXR` loop, and the payload stores
  may become visible before the `STLXR`. A reader can then see the new
  payload with the old counter.

Without `-march`, clang 21 inlines the LL/SC loop. GCC 10 and later
default to `-moutline-atomics`, which picks LSE at run time when the CPU
has it. So the same binary can be correct on a Graviton 2 (LSE) and tear
on a Cortex-A72 (Raspberry Pi 4, ARMv8.0).

**`read_dont_modify_write`: incorrect in C++, but every compiled version
here is safe.** Boehm's read-dont-modify-write reader replaces the second
counter load with `fetch_add(0, release)`.
- In C++, a release orders the payload loads only for a thread that acquires
  from this RMW. The writer never reads the counter with acquire, so nothing
  synchronizes. The RMW may then read the old even value.
- On hardware, a release RMW keeps earlier loads before its write. The RMW is
  atomic, so its read is then current too.
- clang turns `fetch_add(0)` into `MFENCE; MOV` on x86. On AArch64 it emits an
  `LDXR`/`STLXR` loop (v8.0) or `LDSETL` (LSE). On RISC-V it emits
  `amoor.w.rl`. All of them are safe.

So C++ says no, and every architecture says yes. A future compiler could break
this reader and still conform to the standard.

## Answers to the usual claims

- "Boehm's version (`fences_atomic_data`) is correct": yes, at every
  layer.
- "The Linux version (`linux_style`) is correct": yes, as C++ too, if
  `smp_rmb`/`smp_wmb` are written as acquire/release fences.
- "seq_cst on the counter is enough": no. It is broken in C++, and clang's
  AArch64 code tears.
- "An acq_rel RMW instead of the release fence is fine": no. It is broken
  in C++, and the code tears on ARMv8.0 cores.
- "Streaming the payload with `_mm_stream_si64` is fine on x86": not
  without `_mm_sfence` before the closing counter store. The release fence
  emits no instruction on x86, and does not order non-temporal stores.
  Without the `SFENCE`, 20.9M of the 26.4M reads that this machine accepted
  were torn, and 72K were stale. With it, none of 18.3M were
  (`validate/nt_stress.cpp`).
- "It passed millions of runs on my x86 box": this machine never showed a
  torn read for any variant, including five that C++ does not allow.
  Testing on x86 says nothing about the standard or about other
  architectures.

## Limits

- The C file's passes are exhaustive only up to `--stale-repeat 2`, and
  only for one writer making two updates. The litmus versions are
  exhaustive, but use one update and one reader attempt.
- `--model c++` (load buffering) on the looping C file relies on the promise
  analysis. The reader writes nothing that the writer reads. So no later write
  can depend on the reader's loads, and they need no guessed values. Without
  the analysis (`--no-promise-analysis`), the guesses stay open until the
  writer finishes, and the search stops at `--max-execs`. Adding
  `--promise-events 10` lets it finish in about an hour per variant. The
  verdicts and execution counts are then the same.
- Every model assumes a store is performed even if a later store to the
  same location overwrites it. AMD's manual (APM 2 §7.2), read literally,
  lets the CPU drop such a store. That would hide the writer's odd counter
  from readers. No chip is known to do this. x86-TSO, herd7 and Rattle's x86
  model make the same assumption.
- No AArch64 or RISC-V hardware was available. Those columns rest on the
  vendors' models as herd7 implements them, not on observation.
- The compiled-code columns are for one compiler version and these flags.
  gcc, or another clang version, may emit different code.

## Reproducing

```
validate/genmc_diff.py examples/seqlock_cases.c                 # atomicdbg vs GenMC
./adbg check examples/seqlock_cases.c --model c++ --bound -1 --fail-if-not-safe
./adbg stress examples/seqlock_cases.c --time 10           # this machine
validate/herd_diff.py --model rc11 --report r.json validate/seqlock
validate/herd_diff.py --arch aarch64 --report a.json validate/seqlock
validate/herd_diff.py --arch x86 --report x.json validate/seqlock
validate/conditions.py r.json a.json x.json                # verdict per model
validate/compiler_diff.py --arch aarch64 --adbg-from a.json --conditions validate/seqlock
validate/compiler_diff.py --arch aarch64 --cflags=-march=armv8.1-a --adbg-from a.json --conditions validate/seqlock
validate/hw_run.py --adbg-from x.json --conditions validate/seqlock
./adbg explain examples/seqlock_cases.c --test rmw_odd_increment
```
