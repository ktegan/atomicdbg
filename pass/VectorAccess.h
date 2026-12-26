// Rewrites vector intrinsics that access memory element by element, such as
// gathers and masked loads, into one plain access per element. The analyses and
// the instrumentation then need to know only plain loads and stores.
#pragma once
#include "llvm/IR/Module.h"

namespace adbg {

void expandVectorAccesses(llvm::Module &M);

} // namespace adbg
