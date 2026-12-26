# Which command do I need?

Start with `adbg check`. It is the main tool, and the others build on it or
answer a narrower question.

| your question | command |
|---|---|
| Is my code correct C++? | [`adbg check`](check.md), then `adbg check --model c++` |
| I only ship for one processor. Is my source correct there, with any compiler? | `adbg check --model x86` (or `aarch64`, `riscv`) |
| Is the program that my compiler built correct on its processor? | [`adbg binary`](binary.md) |
| Does it fail on the machine in front of me? | [`adbg stress`](binary.md#adbg-stress) |
| Why does this test fail, and what would fix it? | [`adbg explain`](check.md#adbg-explain) |
| Which memory orders are stronger than they need to be? | [`adbg weaken`](weaken.md) |
| It works on x86. What does it need on ARM64? | [`adbg strengthen`](strengthen.md) |
| May these two lines of a function swap? | [`adbg reorder`](reorder.md) |

All but `reorder` run tests that you write with `ADBG_TEST`. The same test file
works for all of them.

## "Correct" has four meanings

People often disagree about atomic code because they answer different questions.
Each row allows less than the one above it, so code that is correct in one row
is also correct in the rows below. The reverse is not true.

| correct for | must survive | command |
|---|---|---|
| **C++** | every compiler and every processor that follow the standard, also future ones | `adbg check --model c++` |
| **one kind of processor** | every compiler, but only this hardware | `adbg check --model x86` |
| **one compiled program** | every execution that the processor's rules allow | `adbg binary` |
| **one machine** | what happened to occur in these runs | `adbg stress` |

Aim for the first row. The code then keeps working when the compiler, its flags
or the processor change. The lower rows are useful when you:
- have to know whether a program that already ships is affected
- rely on something that C++ does not promise, on purpose
- want to show that a bug is real, and not only theoretical

## One bug, four answers

`examples/publish_test.cpp` hands `data` to another thread through `flag`. The
store to `flag` should be a release store, but it is relaxed:

```cpp
data = 42;
flag.store(1, std::memory_order_relaxed);   // must be release
```

**This machine.** On an x86 desktop the test never fails:

```
$ adbg stress examples/publish_test.cpp --time 3
PASS  publish  1747843 runs in 3.0s, 0 failed
```

**The compiled program, on x86.** That was not luck. x86 keeps stores in order,
and this compiler did not swap them:

```
$ adbg binary examples/publish_test.cpp
PASS  publish  every execution on x86  (11 states, 0.4 s)
```

**The compiled program, on ARM64.** The same source, compiled for ARM64, can
fail:

```
$ adbg binary examples/publish_test.cpp --arch aarch64
FAIL  publish  assertion failed: saw the flag but not the data
```

**C++.** The source was wrong all along:

```
$ adbg check examples/publish_test.cpp
FAIL  publish  (data_race, execution 2)
```

`adbg check --model x86` fails too. The hardware would keep the stores in order,
but a compiler may still swap them.

**The fix.** `adbg strengthen` finds the missing release order, and shows that
it costs nothing on x86:

```
$ adbg strengthen examples/publish_test.cpp
  publish_test.cpp:16    store relaxed -> release                flag.store(1, std::memory_order_relaxed)
  ...
  x86     no change
  ARM64   +1 stlr, -1 str
```

[Is this seqlock correct?](seqlock.md) asks the same questions about ten versions
of a harder algorithm.

## Which model?

`--model` chooses the rules for `check`, `explain`, `weaken` and `strengthen`.

| you want | use |
|---|---|
| a fast check while you write the code | `rc11`, the default |
| the final check of portable code | `c++` |
| code for one kind of processor only | `x86`, `aarch64` or `riscv` |

`rc11` leaves out one thing that C++ allows: *load buffering*, where a load
returns a value that another thread stores only later. Few processors show it,
but the standard and the ARM64 rules allow it. `c++` includes it, and can take
several times longer. So a pass with `rc11` alone is not a pass for all of C++.

[Options](options.md#memory-model) lists the other models. `power` and `armv7`
have the same rules as `c++`.

## A routine that works

1. Write a small test: 2 or 3 threads, with a few operations each.
2. Run `adbg check` after each change.
3. If it fails, read the trace. If that is not enough, run `adbg explain`.
4. When it passes, run it once with `--model c++`, and with more time:
   `--time 60`.
5. Before you make an order weaker by hand, let `adbg weaken` try it.

## What a pass means

The PASS line says how far the search went.
- `exhaustive`: the test cannot fail under this model.
- `exhaustive up to 2 preemptions`: it cannot fail with that few switches between
  threads. Most bugs need no more, but some do. `--time` and `--bound` go further.
- `not exhaustive`: the search was cut off. Something may be left.

No command can find a bug that your test does not reach. If no test empties the
queue, then nothing is known about an empty queue.
[Limitations](limitations.md) has the rest.
