# Check the compiled program: `adbg binary` and `adbg stress`

[`adbg check`](check.md) asks whether the source is correct with any compiler.
The commands on this page ask about the program that your compiler built.

| | `adbg binary` | `adbg stress` |
|---|---|---|
| runs | an emulator with the processor's memory model | this machine |
| covers | every execution that the processor allows | what happens to occur |
| a pass means | the program cannot fail these tests on that processor | nothing was seen |
| a failure means | such a processor may fail | this machine does fail |

## `adbg binary`

```sh
pip install unicorn capstone      # in a virtual environment, if your system asks for one
./adbg binary examples/spsc_test.cpp
ADBG_CXX=g++ ./adbg binary examples/spsc_test.cpp --opt=-O3 --cxxflags -flto
```

It builds the tests with your compiler, linker and flags. It then emulates the
machine code with the processor's memory model. A pass says, for example, "every
execution on x86": loops and preemptions have no limit.

The verdict holds for that program only. Another compiler, or another flag, may
give another one.

### A program that you built yourself

Compile the tests with `-DADBG_STRESS -Iinclude`, link `runtime/binary.c`, and do
not strip the program:

```sh
./adbg binary ./my-tests
```

### Another processor

It checks Linux programs for x86-64, ARM64 and RISC-V. The program's file says
which processor it is for. To build and check tests for another processor than
yours, install QEMU (`qemu-user`) and that processor's libraries, such as
`libstdc++-14-dev-arm64-cross`:

```sh
./adbg binary examples/spsc_test.cpp --arch aarch64
./adbg binary examples/spsc_test.cpp --arch riscv --cxxflags=-march=rv64gc
```

`--arch` needs Clang. For GCC, set `ADBG_CXX` and `ADBG_CC` to a cross compiler
instead. `ADBG_SYSROOT` names a directory with the libraries, if they are not
where your distribution puts them.

### What it does not cover

- **Data races are not reported**, because machine code does not show which
  accesses are atomic. Use `adbg check` for them.
- **A test that does something it does not model**, such as reading the clock,
  gets no verdict. [Limitations](limitations.md#adbg-binary) has the list.

The design follows [Xavier](how-it-works.md#compiled-programs-binary), a model
checker for x86-64 programs. The search for ARM64 and RISC-V follows
[Promising-ARM/RISC-V](how-it-works.md#arm64-and-risc-v).

## `adbg stress`

```sh
./adbg stress examples/seqlock_cases.c --test no_fences --time 10
```

It builds the tests with optimization and without instrumentation, and runs them
on this machine. It prints how often each outcome came up. `--tsan` adds
ThreadSanitizer.

It can show that a bug is real. It cannot show that there is none: the
[publish example](choosing.md#one-bug-four-answers) passed 1.7 million runs, and
is wrong.
