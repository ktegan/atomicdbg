#include "SourceNames.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstIterator.h"

using namespace llvm;

namespace adbg {

static std::string filePath(const DIScope &S) {
  StringRef F = S.getFilename(), D = S.getDirectory();
  if (F.starts_with("/") || D.empty()) return F.str();
  return (D + "/" + F).str();
}

bool inSystemHeader(const DIScope &S) {
  std::string P = filePath(S);
  return StringRef(P).starts_with("/usr/") || StringRef(P).contains("/include/c++/");
}

std::string variableName(const AllocaInst &A) {
  StringRef N = A.getName();
  if (N.contains(".tmp")) return "temporary";
  if (N.empty() || N.contains('.') || N == "retval" || isdigit(N[0])) return "";
  return N.str();
}

// LLVM makes value names unique per function ("mWritePos3"). The shortest
// name given to any GEP of the same field is the source name.
SourceNames::SourceNames(Module &M) : DL(M.getDataLayout()) {
  for (Function &F : M)
    for (Instruction &I : instructions(F))
      if (auto *G = dyn_cast<GetElementPtrInst>(&I))
        if (auto *Idx = G->getNumIndices() == 2 ? dyn_cast<ConstantInt>(G->getOperand(2)) : nullptr;
            Idx && isa<StructType>(G->getSourceElementType()) && G->hasName() && !G->getName().contains('.')) {
          StringRef &N = FieldNames[{G->getSourceElementType(), Idx->getZExtValue()}];
          if (N.empty() || G->getName().size() < N.size()) N = G->getName();
        }
}

bool SourceNames::inSystemHeader(const Instruction &I) {
  for (const DILocation *L = I.getDebugLoc().get(); L; L = L->getInlinedAt())
    if (!adbg::inSystemHeader(*L->getScope())) return false;
  return true;
}

std::string SourceNames::place(const Instruction &I) {
  const DILocation *Last = nullptr;
  for (const DILocation *L = I.getDebugLoc().get(); L; L = L->getInlinedAt()) {
    Last = L;
    if (!adbg::inSystemHeader(*L->getScope())) break;
  }
  if (!Last) return "?";
  return filePath(*Last->getScope()) + ":" + std::to_string(Last->getLine()) + ":" + std::to_string(Last->getColumn());
}

// Whether G is a field of std::atomic or one of its bases. The atomic object
// has the better name.
static bool insideAtomic(const GetElementPtrInst &G, const StructType &ST) {
  const DILocation *L = G.getDebugLoc().get();
  return L && inSystemHeader(*L->getScope()) && ST.hasName() && ST.getName().contains("atomic");
}

std::optional<SourceNames::Field> SourceNames::field(const Instruction &I, Value *P, const DominatorTree &DT) const {
  for (int depth = 0; depth < 16; ++depth) {
    if (auto *G = dyn_cast<GetElementPtrInst>(P)) {
      auto *ST = dyn_cast<StructType>(G->getSourceElementType());
      auto *Idx = G->getNumIndices() == 2 ? dyn_cast<ConstantInt>(G->getOperand(2)) : nullptr;
      if (ST && Idx && G->hasName() && !G->getName().contains('.') && DT.dominates(G, &I) && !insideAtomic(*G, *ST)) {
        std::string N = FieldNames.lookup({ST, Idx->getZExtValue()}).str();
        if (auto *A = dyn_cast<AllocaInst>(G->getPointerOperand()))
          if (std::string V = variableName(*A); !V.empty()) N = V + "." + N;
        Type *FT = ST->getElementType(Idx->getZExtValue());
        return Field{G, DL.getTypeAllocSize(FT), N};
      }
      P = G->getPointerOperand();
    } else if (auto *L = dyn_cast<LoadInst>(P)) {
      auto *A = dyn_cast<AllocaInst>(L->getPointerOperand());
      StoreInst *Only = nullptr;
      for (User *U : A ? A->users() : L->users()) {
        auto *S = dyn_cast<StoreInst>(U);
        if (!A || (S && S->getPointerOperand() == A && Only)) return {};
        if (S && S->getPointerOperand() == A) Only = S;
      }
      if (!Only) return {};
      P = Only->getValueOperand();
    } else {
      return {};
    }
  }
  return {};
}

} // namespace adbg
