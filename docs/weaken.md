# Make it faster: `adbg weaken`

Many programs use `seq_cst` everywhere because it is safe. On x86, each such
store costs a full barrier. `adbg weaken` finds the weaker memory orders with
which your tests still pass, and shows what each one saves.

```sh
./adbg weaken examples/spsc_test.cpp --target examples/spsc_ring.h
```

`--target` names the file to change. Without it, that is the test file.

It tries weaker orders one at a time, and keeps those for which the tests still
pass. It then compares the machine code before and after each change:

```
6 of 6 executed orders can be weakened under --model rc11.

Compiled code on this machine (x86_64, clang -O2):
  spsc_ring.h:17         seq_cst could be acquire, but on x86_64 it makes no difference; left as it is
  spsc_ring.h:19         seq_cst -> release: +3 movq, -3 xchgq
```

`--write` applies the changes to the source, except those that make no
difference on this machine. They may still make one on another machine.

## Before you trust the result

- **Only what the tests cover counts.** An order on an operation that no test
  executes is reported, not weakened. A search that is cut off weakens nothing.
- **Portable code needs `--model c++`.** The default model leaves out load
  buffering, so an order that only prevents that looks unnecessary.
- **The result is a local optimum.** It starts with the orders that cost a
  barrier. Another combination of orders may be cheaper.
- **Orders that a macro, constant or parameter chooses** are listed, and stay as
  they are.

It counts instructions, and does not measure time.
