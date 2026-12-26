# Make x86 code portable: `adbg strengthen`

Some code works on x86 only because x86 orders more than C++ promises. x86 needs
no instruction for acquire, release and most fences. So such code can often
become portable for free. `adbg strengthen` finds stronger orders and fences with
which failing tests pass, and prefers those that are free on x86.

```sh
./adbg strengthen examples/seqlock_test.cpp --test seqlock_without_fences
```

This seqlock has no fences. The command finds the two that Hans Boehm's paper on
seqlocks calls for:

```
x86: the compiled tests pass, over every execution
--model aarch64: the tests fail

The tests pass with these 2 changes (found in 16 runs):
  seqlock_test.cpp:24    new release fence after the store       seq.store(s + 1, std::memory_order_relaxed)
  seqlock_test.cpp:43    new acquire fence before the load       seq.load(std::memory_order_relaxed)

What they change in the compiled code (clang -O2):
  x86     same instructions in another order
  ARM64   +2 dmb ish, +1 dmb ishld
  RISC-V  +1 fence r, rw, +2 fence rw, w
```

`--target FILE` names the file to change. Without it, that is the test file.
`--write` changes the sources.

## How it searches

1. It checks the compiled tests on x86, if [`adbg binary`](binary.md) can run.
2. It runs the tests with every atomic operation as `seq_cst`. If they still
   fail, no memory order can fix the code, and it says so.
3. It turns on every change that is free on x86, and removes those that the tests
   do not need. It prefers stronger orders to new fences, and avoids `seq_cst`.
4. If the free changes are not enough, it also tries `seq_cst` stores and fences.
   Each costs a barrier on x86, so it removes these first, and marks those that
   stay. This also repairs code that fails on x86 itself.

## Before you trust the result

- **`--model` chooses the hardware to support**, `aarch64` by default.
  `--model c++` covers all of it.
- **Only what the tests cover counts.**
- **It counts instructions, and does not measure time.** One change counts several
  times if the compiler copied its function to several places.
- **The lines for ARM64 and RISC-V** need the
  [libraries for that processor](binary.md#another-processor).
- It runs on x86-64 only. [Limitations](limitations.md#adbg-strengthen) has more.
