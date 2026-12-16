// Which atomic reads need promises under --model c++ (see PromiseAnalysis.cpp).
#pragma once

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/Module.h"
#include <functional>
#include <string>

namespace adbg {

enum class Verdict {
  Keep,    // a later write may depend on the read: promises are needed
  Prune,   // no later write can depend on the read
  Unknown, // the analysis cannot tell (why says what it could not follow)
};

struct ReadVerdict {
  Verdict v;
  std::string why;
};

// Verdicts for the atomic loads, RMWs and compare-exchanges of M. `where`
// names an instruction's source location for the reasons given.
llvm::DenseMap<const llvm::Instruction *, ReadVerdict>
analysePromises(llvm::Module &M, std::function<std::string(const llvm::Instruction *)> where);

} // namespace adbg
