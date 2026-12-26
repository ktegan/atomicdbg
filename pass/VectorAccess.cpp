#include "VectorAccess.h"

#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"

using namespace llvm;

namespace adbg {
namespace {

// An intrinsic that accesses memory, taken apart.
struct Access {
  Value *Stored = nullptr;  // the vector it stores, or null for a load
  Value *Default = nullptr; // a load's result where the mask is off; null: zero
  Value *Mask = nullptr;    // an element is accessed if its sign bit is set; null: all are
  Value *Base = nullptr;    // a pointer, or a vector of them
  Value *Index = nullptr;   // a vector of offsets from Base in units of Scale. Null: the elements are adjacent
  uint64_t Scale = 1;
  bool Packed = false;      // elements that the mask leaves out take no memory
};

std::optional<Access> takeApart(const IntrinsicInst &I) {
  Access A;
  auto arg = [&](unsigned i) { return I.getArgOperand(i); };
  unsigned n = I.arg_size();
  switch (I.getIntrinsicID()) {
  case Intrinsic::masked_expandload: A.Packed = true; [[fallthrough]];
  case Intrinsic::masked_load:
  case Intrinsic::masked_gather:
    A.Base = arg(0), A.Mask = arg(n - 2), A.Default = arg(n - 1);
    return A;
  case Intrinsic::masked_compressstore: A.Packed = true; [[fallthrough]];
  case Intrinsic::masked_store:
  case Intrinsic::masked_scatter:
    A.Stored = arg(0), A.Base = arg(1), A.Mask = arg(n - 1);
    return A;
  default: break;
  }
  StringRef N = I.getCalledFunction()->getName();
  if (!N.consume_front("llvm.x86.")) return {};
  if (N.starts_with("sse3.ldu.") || N.starts_with("avx.ldu.")) {
    A.Base = arg(0);
  } else if (N.starts_with("avx.maskload.") || N.starts_with("avx2.maskload.")) {
    A.Base = arg(0), A.Mask = arg(1);
  } else if (N.starts_with("avx.maskstore.") || N.starts_with("avx2.maskstore.")) {
    A.Base = arg(0), A.Mask = arg(1), A.Stored = arg(2);
  } else if (N.starts_with("avx2.gather.") || N.starts_with("avx512.mask.gather")) {
    A.Default = arg(0), A.Base = arg(1), A.Index = arg(2), A.Mask = arg(3), A.Scale = cast<ConstantInt>(arg(4))->getZExtValue();
  } else if (N.starts_with("avx512.mask.scatter")) {
    A.Base = arg(0), A.Mask = arg(1), A.Index = arg(2), A.Stored = arg(3), A.Scale = cast<ConstantInt>(arg(4))->getZExtValue();
  } else return {};
  return A;
}

unsigned count(const Value *V) { return cast<FixedVectorType>(V->getType())->getNumElements(); }

// Whether element i is accessed.
Value *enabled(IRBuilder<> &B, Value *Mask, unsigned i) {
  if (!Mask) return B.getTrue();
  Value *E = B.CreateExtractElement(Mask, i);
  Type *T = E->getType();
  if (T->isIntegerTy(1)) return E;
  if (T->isFloatingPointTy()) E = B.CreateBitCast(E, B.getIntNTy(T->getPrimitiveSizeInBits()));
  return B.CreateICmpSLT(E, Constant::getNullValue(E->getType()));
}

Value *address(IRBuilder<> &B, const Access &A, Type *Element, unsigned i, Value *Place) {
  if (A.Base->getType()->isVectorTy()) return B.CreateExtractElement(A.Base, i);
  if (!A.Index) return B.CreateGEP(Element, A.Base, Place);
  Value *Offset = B.CreateMul(B.CreateSExt(B.CreateExtractElement(A.Index, i), B.getInt64Ty()), B.getInt64(A.Scale));
  if (isa<ConstantPointerNull>(A.Base)) return B.CreateIntToPtr(Offset, A.Base->getType());
  return B.CreateGEP(B.getInt8Ty(), A.Base, Offset);
}

void expand(IntrinsicInst *I, const Access &A) {
  auto *VT = cast<FixedVectorType>(A.Stored ? A.Stored->getType() : I->getType());
  Type *Element = VT->getElementType();
  IRBuilder<> B(I);
  unsigned n = VT->getNumElements();
  if (A.Index) n = std::min(n, count(A.Index)); // the rest of a gather's result is zero
  Value *Zero = Constant::getNullValue(VT), *Result = Zero;
  Value *Place = B.getInt64(0);
  for (unsigned i = 0; i < n; ++i) {
    Value *On = enabled(B, A.Mask, i);
    Value *Off = A.Default ? B.CreateExtractElement(A.Default, i) : Constant::getNullValue(Element);
    Value *P = address(B, A, Element, i, Place), *Loaded = nullptr;
    auto access = [&](IRBuilder<> &At) {
      if (A.Stored) At.CreateAlignedStore(At.CreateExtractElement(A.Stored, i), P, Align(1));
      else Loaded = At.CreateAlignedLoad(Element, P, Align(1));
    };
    auto *Known = dyn_cast<ConstantInt>(On);
    if (Known && Known->isOne()) access(B);
    else if (!Known) {
      BasicBlock *Before = I->getParent();
      Instruction *Then = SplitBlockAndInsertIfThen(On, I, false);
      IRBuilder<> In(Then);
      In.SetCurrentDebugLocation(I->getDebugLoc());
      access(In);
      B.SetInsertPoint(I->getParent(), I->getParent()->begin());
      if (Loaded) {
        PHINode *Phi = B.CreatePHI(Element, 2);
        Phi->addIncoming(Loaded, Then->getParent());
        Phi->addIncoming(Off, Before);
        Loaded = Phi;
      }
      B.SetInsertPoint(I);
    }
    if (!A.Stored) Result = B.CreateInsertElement(Result, Loaded ? Loaded : Off, i);
    Place = B.CreateAdd(Place, A.Packed ? B.CreateZExt(On, B.getInt64Ty()) : B.getInt64(1));
  }
  if (!A.Stored) I->replaceAllUsesWith(Result);
  I->eraseFromParent();
}

} // namespace

void expandVectorAccesses(Module &M) {
  SmallVector<std::pair<IntrinsicInst *, Access>> Found;
  for (Function &F : M)
    for (Instruction &I : instructions(F))
      if (auto *II = dyn_cast<IntrinsicInst>(&I))
        if (auto A = takeApart(*II); A && isa<FixedVectorType>((A->Stored ? A->Stored : II)->getType())) Found.push_back({II, *A});
  for (auto &[I, A] : Found) expand(I, A);
}

} // namespace adbg
