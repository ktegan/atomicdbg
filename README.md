# atomicdbg

**Finds the bugs in lock-free C++ that testing misses.**

Code with `std::atomic` can pass a million test runs and still be wrong. The bug
waits for an unlucky moment, another compiler or an ARM processor. atomicdbg does
not wait. It runs a small test under every order of the threads, and with every
value that the C++ memory model lets each load return.

This test hands `data` to another thread through `flag`, but uses the wrong memory
order (`examples/publish_test.cpp`):

```cpp
#include <atomicdbg.h>
#include <atomic>
#include <thread>

ADBG_TEST(publish) {
  std::atomic<int> flag{0};
  int data = 0;
  std::thread t([&] {
    data = 42;
    flag.store(1, std::memory_order_relaxed); // must be release
  });
  if (flag.load(std::memory_order_acquire))
    ADBG_ASSERT(data == 42, "saw the flag but not the data");
  t.join();
}
```

Run normally on an x86 desktop, it passed 1.7 million times in a row. `adbg check`
finds the bug in its second execution, and shows how it happens:

```
FAIL  publish  (data_race, execution 2)
  data race on data: T0 plain read at publish_test.cpp:19 conflicts with a plain write by T1 at publish_test.cpp:15;
    neither happens before the other
  ...
      #  thr  operation                                                  source
      4  T1   write plain    data (4 bytes)                              publish_test.cpp:15
      6  T1   store relaxed  flag = 1                                    publish_test.cpp:16
      8  T0   load  acquire  flag -> 1  (from #6)                        publish_test.cpp:18
      9  T0   read  plain    data (4 bytes)                              publish_test.cpp:19
```

With a release store, the test passes:

```
PASS  publish  2 executions (exhaustive up to 2 preemptions)
```

## Try it

You need Linux, Clang and LLVM 21, CMake and Python 3. On Ubuntu 26.04:

```sh
sudo apt install clang-21 llvm-21-dev libclang-21-dev cmake make python3
git clone https://github.com/ktegan/atomicdbg && cd atomicdbg
./adbg check examples/publish_test.cpp      # builds the tool first
```

Then write a [test of your own](docs/check.md#writing-a-test).

## Which command do I need?

Start with `adbg check`. The others answer narrower questions about the same test.

| your question | command |
|---|---|
| Is my code correct C++? | [`adbg check`](docs/check.md) |
| Why does it fail, and what would fix it? | [`adbg explain`](docs/check.md#adbg-explain) |
| Which memory orders are stronger than they need to be? | [`adbg weaken`](docs/weaken.md) |
| It works on x86. What does it need on ARM64? | [`adbg strengthen`](docs/strengthen.md) |
| Is the program that my compiler built correct? | [`adbg binary`](docs/binary.md) |
| Does it fail on this machine? | [`adbg stress`](docs/binary.md#adbg-stress) |
| May these two lines swap? | [`adbg reorder`](docs/reorder.md) |

**[Which command do I need?](docs/choosing.md)** takes one bug through them. It
also says when to use which memory model: `rc11` (the default), `c++`, `x86`,
`aarch64`, `riscv` and others.

## What it finds

- **Wrong memory orders**, with the execution that shows the failure
- **Data races, deadlocks, lost wakeups and livelocks**
- **[Uses of freed memory](docs/freed-memory.md)**, also in your own memory pool
- **Torn reads** in seqlocks and similar code. [Is this seqlock
  correct?](docs/seqlock.md) compares ten versions at every level, from the C++
  standard to the hardware
- **Slow memory orders**: barriers that your tests show to be unnecessary

It understands `std::atomic`, `std::atomic_ref`, C11 atomics, fences, mutexes,
condition variables, semaphores, futexes, `std::shared_ptr` and sleeps.

## Can I trust it?

atomicdbg is checked against references that share no code with it:
- **The memory models.** On 9,099 litmus tests it gives the same outcomes as
  [herd7](https://github.com/herd/herdtools7), the standard tool for memory
  models, for `rc11` and `c++`. The only exceptions are 4 tests that herd7 itself
  cannot run.
- **Real hardware.** An x86 machine ran 4,749 of these tests, 5 billion times in
  all. It never showed an outcome that atomicdbg rules out.
- **Machine code.** `adbg binary` finds exactly the outcomes of herd7's x86, ARM64
  and RISC-V models, on more than 1,000 assembly tests each.

[Validation](validate/README.md) describes every check and how to repeat it.
[Results](validate/RESULTS.md) has the latest numbers.

## What to keep in mind

- **A pass covers your test, within the limits on its line**, such as 2
  preemptions. `--time` searches further.
- **The default model leaves out load buffering**, which few processors show but
  C++ allows. Run `--model c++` before you call code portable.
- **Tests must be small**: 2 or 3 threads with a few operations each.
- **Code that is not compiled into the test is invisible**, such as linked
  libraries and most inline assembly.

[Limitations](docs/limitations.md) has the full list.

## More

- [Options](docs/options.md) of `adbg check`, and its [JSON
  formats](docs/json-format.md)
- [How it works](docs/how-it-works.md), and [a map of the source](docs/code.md)
- [Contributing](CONTRIBUTING.md) and [changes](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE). `adbg binary` uses
[Unicorn](https://www.unicorn-engine.org) (GPL-2) and
[Capstone](https://www.capstone-engine.org) (BSD). They are not part of
atomicdbg, and you install them yourself.
