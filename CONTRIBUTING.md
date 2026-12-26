# Contributing

Reports of wrong verdicts are the most useful. Send the smallest test that shows
one, the command, and what you expected. Say which commit of atomicdbg you use.

## Build and test

```sh
sudo apt install clang-21 llvm-21-dev libclang-21-dev cmake make python3 g++
python3 -m venv ~/adbg-env && . ~/adbg-env/bin/activate
pip install unicorn capstone         # only for adbg binary

./adbg build
tests/run.py                         # all tests: 5 to 10 minutes on 16 threads
tests/run.py mp.cpp tools.py::weaken # only cases with one of these in their names
```

Each failure is a line that starts with `BAD`. Tests that need something you do
not have, such as QEMU, say `not checked` and count as passed.

## Where to add a test

| what you change | where its test goes |
|---|---|
| the memory model or the runtime | `tests/litmus/`: an `ADBG_TEST`, with `// expect NAME: STATUS` if it must not pass |
| `adbg binary` | `tests/binary/`, with the comments that its first lines explain |
| `adbg reorder` | `tests/reorder/reorder.cpp` |
| options and commands | a function in `tests/tools.py`, listed at the end of that file |

A bug fix needs a test that fails without it.

If you change what the memory model allows, run the comparison with herd7 too.
[Validation](validate/README.md) has the commands. State why the change is right:
the C++ standard, a paper, or a run on hardware.

## Code

- [A map of the source](docs/code.md) says where everything is. It also has a few
  rules that no compiler checks.
- Comments say what the code does not: a reason, a unit, a rule to keep. They
  describe the code as it is, not how it came about.
- Documentation uses short sentences with one idea each.
