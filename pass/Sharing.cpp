#include "Sharing.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/IntrinsicInst.h"

using namespace llvm;

namespace adbg {

Sharing::Sharing(const Module &M) {
  for (const GlobalVariable &G : M.globals()) {
    if (!G.isThreadLocal()) continue;
    bool shared = !G.hasLocalLinkage();
    for (const User *U : G.users()) {
      auto *II = dyn_cast<IntrinsicInst>(U);
      if (!II || II->getIntrinsicID() != Intrinsic::threadlocal_address || PointerMayBeCaptured(II, true)) shared = true;
    }
    if (shared) SharedTLS.insert(&G);
  }
}

bool Sharing::mayBeShared(const Value *P) const {
  const Value *O = getUnderlyingObject(P, 16);
  if (auto *A = dyn_cast<AllocaInst>(O))
    return PointerMayBeCaptured(A, /*ReturnCaptures=*/true);
  if (auto *II = dyn_cast<IntrinsicInst>(O); II && II->getIntrinsicID() == Intrinsic::threadlocal_address)
    O = II->getArgOperand(0)->stripPointerCasts();
  if (auto *G = dyn_cast<GlobalVariable>(O))
    return !G->isConstant() && (!G->isThreadLocal() || SharedTLS.count(G));
  return true;
}

} // namespace adbg
