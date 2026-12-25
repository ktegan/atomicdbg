#include "SourceNames.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfo.h"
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
  // LLVM numbers the names of allocas; debug information has the source's.
  for (DbgVariableRecord *D : findDVRDeclares(const_cast<AllocaInst *>(&A)))
    if (!D->getDebugLoc()->getInlinedAt() && !D->getVariable()->isArtificial()) return D->getVariable()->getName().str();
  StringRef N = A.getName();
  if (N.contains(".tmp")) return "temporary";
  if (N.empty() || N.contains('.') || N == "retval" || isdigit(N[0])) return "";
  return N.str();
}

struct NamedField { StructType *type; uint64_t index; };

// The struct field that G computes the address of, if G has a name for it.
static std::optional<NamedField> namedField(const GetElementPtrInst &G) {
  auto *ST = dyn_cast<StructType>(G.getSourceElementType());
  auto *Idx = G.getNumIndices() == 2 ? dyn_cast<ConstantInt>(G.getOperand(2)) : nullptr;
  if (!ST || !Idx || !G.hasName() || G.getName().contains('.')) return {};
  return NamedField{ST, Idx->getZExtValue()};
}

// The only store to A, or null.
static const StoreInst *onlyStore(const AllocaInst &A) {
  const StoreInst *Only = nullptr;
  for (const User *U : A.users())
    if (auto *S = dyn_cast<StoreInst>(U); S && S->getPointerOperand() == &A) {
      if (Only) return nullptr;
      Only = S;
    }
  return Only;
}

// LLVM makes value names unique per function ("mWritePos3"). The shortest
// name given to any GEP of the same field is the source name, once digits that
// make it no member of any class are dropped.
SourceNames::SourceNames(Module &M) : DL(M.getDataLayout()) {
  for (Function &F : M)
    for (Instruction &I : instructions(F))
      if (auto *G = dyn_cast<GetElementPtrInst>(&I))
        if (auto F = namedField(*G)) {
          StringRef &N = FieldNames[{F->type, F->index}];
          if (N.empty() || G->getName().size() < N.size()) N = G->getName();
        }
  DebugInfoFinder Finder;
  Finder.processModule(M);
  StringSet<> Members;
  for (const DIType *T : Finder.types())
    if (T->getTag() == dwarf::DW_TAG_member) Members.insert(T->getName());
  for (auto &[Field, N] : FieldNames)
    for (StringRef S = N; !S.empty(); S = S.drop_back()) {
      if (Members.contains(S)) { N = S; break; }
      if (!isdigit(S.back())) break;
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
      if (auto F = namedField(*G); F && DT.dominates(G, &I) && !insideAtomic(*G, *F->type)) {
        std::string N = FieldNames.lookup({F->type, F->index}).str();
        if (auto *A = dyn_cast<AllocaInst>(G->getPointerOperand()))
          if (std::string V = variableName(*A); !V.empty()) N = V + "." + N;
        return Field{G, DL.getTypeAllocSize(F->type->getElementType(F->index)), N};
      }
      P = G->getPointerOperand();
    } else if (auto *L = dyn_cast<LoadInst>(P)) {
      auto *A = dyn_cast<AllocaInst>(L->getPointerOperand());
      const StoreInst *S = A ? onlyStore(*A) : nullptr;
      if (!S) return {};
      P = const_cast<Value *>(S->getValueOperand());
    } else {
      return {};
    }
  }
  return {};
}

} // namespace adbg
