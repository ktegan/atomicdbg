// Replaces atomics, fences and plain accesses that other threads may see with
// calls into the runtime (runtime/abi.h), and adds calls for allocations and
// for calls of code that is not instrumented.
#pragma once

#include "llvm/IR/Module.h"

namespace adbg {

void instrument(llvm::Module &M);

} // namespace adbg
