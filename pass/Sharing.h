// Which memory other threads may see.
#pragma once

#include "llvm/IR/Module.h"
#include <set>

namespace adbg {

class Sharing {
public:
  explicit Sharing(const llvm::Module &M);
  // Whether another thread may access the object that P points to. False for
  // stack slots and thread_locals whose address never escapes, and constants.
  bool mayBeShared(const llvm::Value *P) const;

private:
  // Thread-locals whose address may reach another thread: any defined in
  // another translation unit, or whose address is captured here.
  std::set<const llvm::GlobalVariable *> SharedTLS;
};

} // namespace adbg
