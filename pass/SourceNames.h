// Names from the source, for reports: places, variables and struct fields.
#pragma once

#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include <optional>
#include <string>

namespace adbg {

// Whether the function is in a system header.
bool inSystemHeader(const llvm::DIScope &S);

// The source name of a stack slot, or "" for compiler temporaries. Needs
// -fno-discard-value-names.
std::string variableName(const llvm::AllocaInst &A);

class SourceNames {
public:
  explicit SourceNames(llvm::Module &M);

  // "file:line:col" of I: of the innermost place that is not in a system header.
  static std::string place(const llvm::Instruction &I);
  static bool inSystemHeader(const llvm::Instruction &I); // no such place

  struct Field {
    llvm::Value *address;
    uint64_t size;
    std::string name; // "mWriteCounter", or "ring.mWriteCounter" of a local variable
  };
  // The struct field that the access at I through P falls in. Follows pointers
  // through GEPs and through locals that are stored exactly once (`this`).
  std::optional<Field> field(const llvm::Instruction &I, llvm::Value *P, const llvm::DominatorTree &DT) const;

private:
  const llvm::DataLayout &DL;
  llvm::DenseMap<std::pair<llvm::Type *, uint64_t>, llvm::StringRef> FieldNames; // (struct, index) -> name
};

} // namespace adbg
