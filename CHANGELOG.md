# Changes

## 0.1.0 (not released yet)

The first version.

- `adbg check`: explores the executions of a test under the C++ memory model
  (`rc11`, `c++`) or that of a processor (`x86`, `aarch64`, `riscv`, `power`,
  `armv7`)
- `adbg explain`: which rules of C++ a failing execution depends on, and what would
  prevent it
- `adbg weaken` and `adbg strengthen`: find weaker orders that suffice, or stronger
  ones that are needed
- `adbg reorder`: which operations of a function may swap
- `adbg binary`: checks compiled programs for x86-64, ARM64 and RISC-V
- `adbg stress`: runs a test many times on this machine
