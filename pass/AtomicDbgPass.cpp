// Instruments atomics, fences and possibly-shared plain memory accesses with
// calls into the atomicdbg runtime (runtime/atomics.cpp).
//
// Values are passed through stack temporaries so every type is handled the
// same way. Accesses to stack slots whose address never escapes are skipped.

#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Transforms/IPO/AlwaysInliner.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "External.h"
#include "PromiseAnalysis.h"
#include "../runtime/abi.h"
#include <optional>
#include <set>

using namespace llvm;

namespace {

bool isSystemPath(StringRef P) {
  return P.starts_with("/usr/") || P.contains("/include/c++/");
}

std::string filePath(const DIScope *S) {
  StringRef F = S->getFilename(), D = S->getDirectory();
  if (F.starts_with("/") || D.empty()) return F.str();
  return (D + "/" + F).str();
}

bool isAtomicInst(const Instruction &I) {
  if (auto *L = dyn_cast<LoadInst>(&I)) return L->isAtomic();
  if (auto *S = dyn_cast<StoreInst>(&I)) return S->isAtomic();
  return isa<AtomicRMWInst>(I) || isa<AtomicCmpXchgInst>(I) || isa<FenceInst>(I);
}

// Marks system-header functions that (transitively) contain atomics as
// always_inline, so each atomic event carries the user's call-site location
// rather than a line inside <atomic>.
struct InlineAtomicHelpers : PassInfoMixin<InlineAtomicHelpers> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    SmallPtrSet<Function *, 32> Has;
    for (Function &F : M)
      for (Instruction &I : instructions(F))
        if (isAtomicInst(I)) { Has.insert(&F); break; }
    for (bool Changed = true; Changed;) {
      Changed = false;
      for (Function &F : M) {
        if (F.isDeclaration() || Has.count(&F)) continue;
        for (Instruction &I : instructions(F))
          if (auto *CB = dyn_cast<CallBase>(&I))
            if (Function *C = CB->getCalledFunction(); C && Has.count(C)) {
              Has.insert(&F); Changed = true; break;
            }
      }
    }
    for (Function *F : Has) {
      DISubprogram *SP = F->getSubprogram();
      if (!SP || !isSystemPath(filePath(SP))) continue;
      F->removeFnAttr(Attribute::NoInline);
      F->removeFnAttr(Attribute::OptimizeNone);
      F->addFnAttr(Attribute::AlwaysInline);
    }
    return PreservedAnalyses::none();
  }
};

// The pass hands LLVM's operation codes to the runtime.
static_assert(int(AtomicRMWInst::Xchg) == adbg::RmwXchg && int(AtomicRMWInst::Add) == adbg::RmwAdd &&
              int(AtomicRMWInst::Sub) == adbg::RmwSub && int(AtomicRMWInst::And) == adbg::RmwAnd &&
              int(AtomicRMWInst::Nand) == adbg::RmwNand && int(AtomicRMWInst::Or) == adbg::RmwOr &&
              int(AtomicRMWInst::Xor) == adbg::RmwXor && int(AtomicRMWInst::Max) == adbg::RmwMax &&
              int(AtomicRMWInst::Min) == adbg::RmwMin && int(AtomicRMWInst::UMax) == adbg::RmwUMax &&
              int(AtomicRMWInst::UMin) == adbg::RmwUMin && int(AtomicRMWInst::FAdd) == adbg::RmwFAdd &&
              int(AtomicRMWInst::FSub) == adbg::RmwFSub && int(AtomicRMWInst::FMax) == adbg::RmwFMax &&
              int(AtomicRMWInst::FMin) == adbg::RmwFMin);

struct Instrument : PassInfoMixin<Instrument> {
  Module *M = nullptr;
  const DataLayout *DL = nullptr;
  Type *PtrTy, *I64, *I32, *VoidTy;
  StringMap<Constant *> SrcStrings;
  FunctionCallee FLoad, FStore, FRmw, FCas, FFence, FSfence, FRead, FWrite, FWriteNt, FMemcpy,
      FMemset, FFree, FName, FAccess, FUnseen, FAlloc, FClear;
  std::optional<adbg::Externals> Ext;
  DominatorTree DT;
  DenseMap<const Instruction *, adbg::ReadVerdict> Verdicts;
  std::vector<Constant *> Unanalysed; // (source, reason) pairs of reads the analysis does not cover
  DenseMap<std::pair<Type *, uint64_t>, StringRef> FieldNames;

  // LLVM uniquifies value names per function ("mWritePos3"); the shortest
  // name given to any GEP of the same field is the source name.
  void collectFieldNames(Module &Mod) {
    for (Function &F : Mod)
      for (Instruction &I : instructions(F))
        if (auto *G = dyn_cast<GetElementPtrInst>(&I))
          if (auto *Idx = G->getNumIndices() == 2 ? dyn_cast<ConstantInt>(G->getOperand(2)) : nullptr;
              Idx && isa<StructType>(G->getSourceElementType()) && G->hasName() && !G->getName().contains('.')) {
            StringRef &N = FieldNames[{G->getSourceElementType(), Idx->getZExtValue()}];
            if (N.empty() || G->getName().size() < N.size()) N = G->getName();
          }
  }

  // The runtime function called Name, with the type abi.h declares.
  template <class R, class... A> FunctionCallee entry(StringRef Name, R (*)(A...)) {
    return M->getOrInsertFunction(Name, FunctionType::get(type<R>(), {type<A>()...}, false));
  }
  template <class T> Type *type() {
    if constexpr (std::is_void_v<T>) return VoidTy;
    else if constexpr (std::is_pointer_v<T>) return PtrTy;
    else if constexpr (std::is_same_v<T, uint64_t>) return I64;
    else { static_assert(std::is_same_v<T, int>); return I32; }
  }
#define ADBG_ENTRY(f) entry(#f, (decltype(&f))nullptr)

  static int order(AtomicOrdering O) {
    switch (O) {
    case AtomicOrdering::Acquire: return adbg::Acquire;
    case AtomicOrdering::Release: return adbg::Release;
    case AtomicOrdering::AcquireRelease: return adbg::AcqRel;
    case AtomicOrdering::SequentiallyConsistent: return adbg::SeqCst;
    default: return adbg::Relaxed; // unordered / monotonic
    }
  }

  // "file:line:col" of the innermost non-system frame of I's debug location.
  Constant *src(Instruction *I) {
    std::string S = "?";
    const DILocation *Last = nullptr;
    for (const DILocation *L = I->getDebugLoc().get(); L; L = L->getInlinedAt()) {
      Last = L;
      if (!isSystemPath(filePath(L->getScope()))) break;
    }
    if (Last)
      S = filePath(Last->getScope()) + ":" + std::to_string(Last->getLine()) +
          ":" + std::to_string(Last->getColumn());
    return str(S);
  }

  Constant *str(const std::string &S) {
    auto &C = SrcStrings[S];
    if (!C) {
      IRBuilder<> B(M->getContext());
      C = B.CreateGlobalString(S, "adbg.str", 0, M);
    }
    return C;
  }

  // Source-level name of a stack slot, or "" for compiler temporaries.
  // Needs -fno-discard-value-names.
  static std::string varName(const AllocaInst *A) {
    StringRef N = A->getName();
    if (N.contains(".tmp")) return "temporary";
    if (N.empty() || N.contains('.') || N == "retval" || isdigit(N[0])) return "";
    return N.str();
  }

  // Names the struct field that the access at I through P falls in, so
  // reports say "mWriteCounter" rather than an address. Follows pointers
  // through GEPs and through locals that are stored exactly once (`this`).
  void nameField(IRBuilder<> &B, Instruction *I, Value *P) {
    for (int depth = 0; depth < 16; ++depth) {
      if (auto *G = dyn_cast<GetElementPtrInst>(P)) {
        auto *ST = dyn_cast<StructType>(G->getSourceElementType());
        auto *Idx = G->getNumIndices() == 2 ? dyn_cast<ConstantInt>(G->getOperand(2)) : nullptr;
        if (ST && Idx && G->hasName() && !G->getName().contains('.') && DT.dominates(G, I)) {
          std::string N = FieldNames.lookup({ST, Idx->getZExtValue()}).str();
          if (auto *A = dyn_cast<AllocaInst>(G->getPointerOperand()))
            if (std::string V = varName(A); !V.empty()) N = V + "." + N;
          Type *FT = ST->getElementType(Idx->getZExtValue());
          B.CreateCall(FName, {G, ConstantInt::get(I64, DL->getTypeAllocSize(FT)), str(N)});
          return;
        }
        P = G->getPointerOperand();
      } else if (auto *L = dyn_cast<LoadInst>(P)) {
        auto *A = dyn_cast<AllocaInst>(L->getPointerOperand());
        StoreInst *Only = nullptr;
        for (User *U : A ? A->users() : L->users()) {
          auto *S = dyn_cast<StoreInst>(U);
          if (!A || (S && S->getPointerOperand() == A && Only)) return;
          if (S && S->getPointerOperand() == A) Only = S;
        }
        if (!Only) return;
        P = Only->getValueOperand();
      } else {
        return;
      }
    }
  }

  // Registers named local variables whose address escapes.
  void nameLocals(Function &F) {
    SmallVector<std::pair<AllocaInst *, std::string>, 8> Named;
    for (Instruction &I : F.getEntryBlock())
      if (auto *A = dyn_cast<AllocaInst>(&I))
        if (std::string N = varName(A); !N.empty() && A->getAllocationSize(*DL) &&
                                        PointerMayBeCaptured(A, true))
          Named.push_back({A, N});
    if (Named.empty()) return;
    IRBuilder<> B(&*F.getEntryBlock().getFirstNonPHIOrDbgOrAlloca());
    for (auto &[A, N] : Named)
      B.CreateCall(FName, {A, ConstantInt::get(I64, A->getAllocationSize(*DL)->getFixedValue()), str(N)});
  }

  static Value *pointerOf(Instruction *I) {
    if (auto *L = dyn_cast<LoadInst>(I)) return L->getPointerOperand();
    if (auto *S = dyn_cast<StoreInst>(I)) return S->getPointerOperand();
    if (auto *R = dyn_cast<AtomicRMWInst>(I)) return R->getPointerOperand();
    if (auto *C = dyn_cast<AtomicCmpXchgInst>(I)) return C->getPointerOperand();
    return nullptr;
  }

  // Thread-locals whose address may reach another thread: any defined in
  // another translation unit, or whose address is captured here.
  std::set<const GlobalVariable *> SharedTLS;

  void findSharedTLS(Module &Mod) {
    for (GlobalVariable &G : Mod.globals()) {
      if (!G.isThreadLocal()) continue;
      bool shared = !G.hasLocalLinkage();
      for (User *U : G.users()) {
        auto *II = dyn_cast<IntrinsicInst>(U);
        if (!II || II->getIntrinsicID() != Intrinsic::threadlocal_address || PointerMayBeCaptured(II, true)) shared = true;
      }
      if (shared) SharedTLS.insert(&G);
    }
  }

  bool mayBeShared(Value *Ptr) {
    const Value *O = getUnderlyingObject(Ptr, 16);
    if (auto *A = dyn_cast<AllocaInst>(O))
      return PointerMayBeCaptured(A, /*ReturnCaptures=*/true);
    if (auto *II = dyn_cast<IntrinsicInst>(O); II && II->getIntrinsicID() == Intrinsic::threadlocal_address)
      O = II->getArgOperand(0)->stripPointerCasts();
    if (auto *G = dyn_cast<GlobalVariable>(O))
      return !G->isConstant() && (!G->isThreadLocal() || SharedTLS.count(G));
    return true;
  }

  Value *temp(Function &F, Type *T) {
    IRBuilder<> B(&*F.getEntryBlock().getFirstInsertionPt());
    return B.CreateAlloca(T, nullptr, "adbg.tmp");
  }

  Value *size(Type *T) { return ConstantInt::get(I64, DL->getTypeStoreSize(T)); }

  // An atomic read's order, with the promise analysis's verdict above it.
  Value *readOrder(IRBuilder<> &B, Instruction *I, AtomicOrdering O) {
    auto it = Verdicts.find(I);
    int bits = it == Verdicts.end() || it->second.v == adbg::Verdict::Unknown ? adbg::NotAnalysed
               : it->second.v == adbg::Verdict::Prune ? adbg::NoPromises : 0;
    if (bits == adbg::NotAnalysed) {
      Unanalysed.push_back(src(I));
      Unanalysed.push_back(str(it == Verdicts.end() ? "not analysed" : it->second.why));
    }
    return B.getInt32(order(O) | bits << adbg::kReadBitsShift);
  }

  void handle(Instruction *I) {
    Function &F = *I->getFunction();
    IRBuilder<> B(I);
    if (Value *P = pointerOf(I)) nameField(B, I, P);
    if (auto *MT = dyn_cast<MemTransferInst>(I)) {
      nameField(B, I, MT->getRawDest());
      nameField(B, I, MT->getRawSource());
    }
    if (auto *MS = dyn_cast<MemSetInst>(I)) nameField(B, I, MS->getRawDest());
    if (auto *L = dyn_cast<LoadInst>(I)) {
      Type *T = L->getType();
      Value *Tmp = temp(F, T);
      if (L->isAtomic())
        B.CreateCall(FLoad, {L->getPointerOperand(), size(T), readOrder(B, I, L->getOrdering()), Tmp, src(I)});
      else
        B.CreateCall(FRead, {L->getPointerOperand(), size(T), Tmp, src(I)});
      L->replaceAllUsesWith(B.CreateLoad(T, Tmp));
      L->eraseFromParent();
    } else if (auto *S = dyn_cast<StoreInst>(I)) {
      Type *T = S->getValueOperand()->getType();
      Value *Tmp = temp(F, T);
      B.CreateStore(S->getValueOperand(), Tmp);
      if (S->isAtomic())
        B.CreateCall(FStore, {S->getPointerOperand(), size(T),
                              B.getInt32(order(S->getOrdering())), Tmp, src(I)});
      else
        B.CreateCall(S->getMetadata(LLVMContext::MD_nontemporal) ? FWriteNt : FWrite,
                     {S->getPointerOperand(), size(T), Tmp, src(I)});
      S->eraseFromParent();
    } else if (auto *R = dyn_cast<AtomicRMWInst>(I)) {
      Type *T = R->getType();
      Value *In = temp(F, T), *Out = temp(F, T);
      B.CreateStore(R->getValOperand(), In);
      B.CreateCall(FRmw, {R->getPointerOperand(), size(T),
                          B.getInt32(R->getOperation()), readOrder(B, I, R->getOrdering()), In, Out, src(I)});
      R->replaceAllUsesWith(B.CreateLoad(T, Out));
      R->eraseFromParent();
    } else if (auto *C = dyn_cast<AtomicCmpXchgInst>(I)) {
      Type *T = C->getCompareOperand()->getType();
      Value *Exp = temp(F, T), *Des = temp(F, T), *Out = temp(F, T);
      B.CreateStore(C->getCompareOperand(), Exp);
      B.CreateStore(C->getNewValOperand(), Des);
      Value *Ok = B.CreateCall(
          FCas, {C->getPointerOperand(), size(T),
                 readOrder(B, I, C->getSuccessOrdering()),
                 B.getInt32(order(C->getFailureOrdering())),
                 B.getInt32(C->isWeak()), Exp, Des, Out, src(I)});
      Value *Res = PoisonValue::get(C->getType());
      Res = B.CreateInsertValue(Res, B.CreateLoad(T, Out), 0);
      Res = B.CreateInsertValue(Res, B.CreateICmpNE(Ok, B.getInt32(0)), 1);
      C->replaceAllUsesWith(Res);
      C->eraseFromParent();
    } else if (auto *Fe = dyn_cast<FenceInst>(I)) {
      B.CreateCall(FFence, {B.getInt32(order(Fe->getOrdering())), src(I)});
      Fe->eraseFromParent();
    } else if (auto *MT = dyn_cast<MemTransferInst>(I)) {
      // Bit 0: destination may be shared, bit 1: source may be shared.
      int Shared = (mayBeShared(MT->getRawDest()) ? adbg::SharedDst : 0) | (mayBeShared(MT->getRawSource()) ? adbg::SharedSrc : 0);
      B.CreateCall(FMemcpy, {MT->getRawDest(), MT->getRawSource(),
                             B.CreateZExtOrTrunc(MT->getLength(), I64),
                             B.getInt32(Shared), src(I)});
      MT->eraseFromParent();
    } else if (auto *MS = dyn_cast<MemSetInst>(I)) {
      B.CreateCall(FMemset, {MS->getRawDest(),
                             B.CreateZExt(MS->getValue(), I32),
                             B.CreateZExtOrTrunc(MS->getLength(), I64), src(I)});
      MS->eraseFromParent();
    } else handleCall(cast<CallBase>(I), B);
  }

  // The external function, intrinsic or assembly that CB calls. Of a function
  // of the module only whether it allocates or frees: a test may define those.
  std::optional<adbg::External> external(const CallBase &CB) {
    if (CB.isInlineAsm()) return adbg::Externals::inlineAsm(CB);
    const Function *F = CB.getCalledFunction();
    if (!F) return {};
    adbg::External X = Ext->classify(CB, *F);
    if (!F->isDeclaration()) X.accesses.clear(), X.seen = true;
    return X;
  }

  // Whether the call accesses memory through argument i that other threads
  // may see, as far as X says.
  bool touchesShared(const CallBase &CB, const adbg::External &X, unsigned i) {
    Value *A = CB.getArgOperand(i);
    if (!A->getType()->isPointerTy() || isa<ConstantPointerNull>(A)) return false;
    if (X.effectsKnown && !(i < 64 && (X.reads | X.writes) >> i & 1)) return false;
    return !isLibraryObject(A) && mayBeShared(A);
  }

  // One of libstdc++'s own variables, such as std::cout.
  static bool isLibraryObject(const Value *P) {
    auto *G = dyn_cast<GlobalVariable>(getUnderlyingObject(P, 16));
    return G && G->isDeclaration() && G->getName().starts_with("_ZS");
  }

  // Whether the runtime must be told that it does not see what CB does.
  bool unseen(const CallBase &CB, const adbg::External &X) {
    if (X.seen) return false;
    if (CB.isInlineAsm()) return true;
    for (unsigned i = 0; i < CB.arg_size(); ++i)
      if (touchesShared(CB, X, i)) return true;
    return false;
  }

  bool wantedCall(const CallBase &CB) {
    auto X = external(CB);
    if (!X) return false;
    if (X->frees || !X->sizeArgs.empty() || X->sync || isGenericAtomic(CB) || unseen(CB, *X)) return true;
    return any_of(X->accesses, [&](const adbg::External::Access &A) { return mayBeShared(CB.getArgOperand(A.arg)); });
  }

  void handleCall(CallBase *CB, IRBuilder<> &B) {
    if (isGenericAtomic(*CB)) return handleGeneric(CB, B);
    const adbg::External X = *external(*CB);
    if (X.frees) B.CreateCall(FFree, {CB->getArgOperand(0)});
    if (!X.sizeArgs.empty()) {
      Value *Size = B.getInt64(1);
      for (unsigned i : X.sizeArgs) Size = B.CreateMul(Size, B.CreateZExtOrTrunc(CB->getArgOperand(i), I64));
      noteAlloc(CB, Size);
    }
    if (X.sync == adbg::External::Fence) B.CreateCall(FFence, {B.getInt32(adbg::SeqCst), src(CB)});
    if (X.sync == adbg::External::StoreFence) B.CreateCall(FSfence, {src(CB)});
    for (const auto &A : X.accesses)
      if (mayBeShared(CB->getArgOperand(A.arg))) noteAccess(CB, A);
    if (unseen(*CB, X)) noteUnseen(CB, X, B);
  }

  // Reports the access A of a call to a C string or memory function.
  void noteAccess(CallBase *CB, const adbg::External::Access &A) {
    using Access = adbg::External::Access;
    // Up to the result: known only after the call, which only reads.
    IRBuilder<> B(A.extent == Access::UpToResult ? CB->getNextNode() : CB);
    Value *P = CB->getArgOperand(A.arg), *One = B.getInt64(1);
    Value *Max = A.lengthArg < 0 ? nullptr : B.CreateZExtOrTrunc(CB->getArgOperand(A.lengthArg), I64);
    auto string = [&](Value *S) { // its length with the end, but at most Max
      if (!Max) return B.CreateAdd(B.CreateCall(M->getOrInsertFunction("strlen", I64, PtrTy), {S}), One);
      Value *L = B.CreateCall(M->getOrInsertFunction("strnlen", I64, PtrTy, I64), {S, Max});
      return B.CreateSelect(B.CreateICmpULT(L, Max), B.CreateAdd(L, One), L);
    };
    Value *Len = nullptr;
    switch (A.extent) {
    case Access::Bytes: Len = Max; break;
    case Access::String: Len = string(A.source < 0 ? P : CB->getArgOperand(A.source)); break;
    case Access::UpToResult:
      Len = B.CreateSelect(B.CreateIsNull(CB), Max ? Max : string(P), B.CreateAdd(B.CreatePtrDiff(B.getInt8Ty(), CB, P), One));
    }
    B.CreateCall(FAccess, {P, Len, B.getInt32(A.write), src(CB)});
  }

  // Tells the runtime which memory the call may access without its knowing.
  void noteUnseen(CallBase *CB, const adbg::External &X, IRBuilder<> &B) {
    Value *Null = ConstantPointerNull::get(cast<PointerType>(PtrTy));
    Value *Callee = CB->isInlineAsm() || CB->getCalledFunction()->isIntrinsic() ? Null : CB->getCalledOperand();
    bool any = false;
    for (unsigned i = 0; i < CB->arg_size(); ++i)
      if (touchesShared(*CB, X, i)) {
        bool writes = !X.effectsKnown || (X.writes >> i & 1);
        B.CreateCall(FUnseen, {Callee, CB->getArgOperand(i), B.getInt32(writes), str(X.what), src(CB)});
        any = true;
      }
    if (!any) B.CreateCall(FUnseen, {Callee, Null, B.getInt32(1), str(X.what), src(CB)});
  }

  // libatomic's generic calls for atomics that are not lock-free:
  // (size, ptr, ...) with values passed through memory.
  static bool isGenericAtomic(const CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    if (!C) return false;
    StringRef N = C->getName();
    return N == "__atomic_load" || N == "__atomic_store" || N == "__atomic_exchange" ||
           N == "__atomic_compare_exchange";
  }

  void handleGeneric(CallBase *CB, IRBuilder<> &B) {
    StringRef N = CB->getCalledFunction()->getName();
    auto arg = [&](unsigned i) { return CB->getArgOperand(i); };
    auto i32 = [&](unsigned i) { return B.CreateZExtOrTrunc(arg(i), I32); };
    Value *Size = B.CreateZExtOrTrunc(arg(0), I64), *S = src(CB);
    if (N == "__atomic_load") B.CreateCall(FLoad, {arg(1), Size, i32(3), arg(2), S});
    else if (N == "__atomic_store") B.CreateCall(FStore, {arg(1), Size, i32(3), arg(2), S});
    else if (N == "__atomic_exchange") B.CreateCall(FRmw, {arg(1), Size, B.getInt32(adbg::RmwXchg), i32(4), arg(2), arg(3), S});
    else {
      // On failure the current value is written to *expected.
      Value *Ok = B.CreateCall(FCas, {arg(1), Size, i32(4), i32(5), B.getInt32(0), arg(2), arg(3), arg(2), S});
      CB->replaceAllUsesWith(B.CreateZExt(B.CreateICmpNE(Ok, B.getInt32(0)), CB->getType()));
    }
    CB->eraseFromParent();
  }

  // Tells the runtime about the block an allocation call returned.
  void noteAlloc(CallBase *CB, Value *Size) {
    Instruction *At = CB->getNextNode();
    if (auto *II = dyn_cast<InvokeInst>(CB))
      At = &*SplitEdge(II->getParent(), II->getNormalDest())->getFirstInsertionPt();
    IRBuilder<> A(At);
    A.CreateCall(FAlloc, {CB, A.CreateZExtOrTrunc(Size, I64)});
  }

  // Whether the pass replaces I or adds a runtime call for it.
  bool wanted(Instruction &I) {
    if (isAtomicInst(I)) {
      if (auto *Fe = dyn_cast<FenceInst>(&I))
        return Fe->getSyncScopeID() != SyncScope::SingleThread;
      return true;
    }
    if (auto *L = dyn_cast<LoadInst>(&I))
      return !L->getType()->isScalableTy() && mayBeShared(L->getPointerOperand());
    if (auto *S = dyn_cast<StoreInst>(&I))
      return !S->getValueOperand()->getType()->isScalableTy() &&
             mayBeShared(S->getPointerOperand());
    if (auto *MT = dyn_cast<MemTransferInst>(&I))
      return mayBeShared(MT->getRawDest()) || mayBeShared(MT->getRawSource());
    if (auto *MS = dyn_cast<MemSetInst>(&I)) return mayBeShared(MS->getRawDest());
    if (auto *CB = dyn_cast<CallBase>(&I)) return wantedCall(*CB);
    return false;
  }

  // A constructor that tells the runtime which functions the module defines,
  // and the reads the promise analysis does not cover.
  void registerModule() {
    LLVMContext &C = M->getContext();
    auto table = [&](ArrayRef<Constant *> Items, const char *Name) {
      auto *AT = ArrayType::get(PtrTy, Items.size());
      return new GlobalVariable(*M, AT, true, GlobalValue::PrivateLinkage, ConstantArray::get(AT, Items), Name);
    };
    std::vector<Constant *> Defined;
    for (Function &F : *M)
      if (!F.isDeclaration() && !F.hasLocalLinkage()) Defined.push_back(&F);
    Function *Ctor = Function::Create(FunctionType::get(VoidTy, false), GlobalValue::InternalLinkage, "adbg.analysis", M);
    IRBuilder<> B(BasicBlock::Create(C, "", Ctor));
    B.CreateCall(ADBG_ENTRY(__adbg_analysis), {table(Unanalysed, "adbg.unanalysed"), B.getInt32(Unanalysed.size() / 2)});
    B.CreateCall(ADBG_ENTRY(__adbg_functions), {table(Defined, "adbg.functions"), B.getInt32(Defined.size())});
    B.CreateRetVoid();
    appendToGlobalCtors(*M, Ctor, 65535);
  }

  PreservedAnalyses run(Module &Mod, ModuleAnalysisManager &) {
    M = &Mod;
    DL = &Mod.getDataLayout();
    Ext.emplace(Mod);
    findSharedTLS(Mod);
    LLVMContext &C = Mod.getContext();
    PtrTy = PointerType::getUnqual(C);
    I64 = Type::getInt64Ty(C);
    I32 = Type::getInt32Ty(C);
    VoidTy = Type::getVoidTy(C);
    FLoad = ADBG_ENTRY(__adbg_load);
    FStore = ADBG_ENTRY(__adbg_store);
    FRmw = ADBG_ENTRY(__adbg_rmw);
    FCas = ADBG_ENTRY(__adbg_cas);
    FFence = ADBG_ENTRY(__adbg_fence);
    FSfence = ADBG_ENTRY(__adbg_sfence);
    FRead = ADBG_ENTRY(__adbg_read);
    FWrite = ADBG_ENTRY(__adbg_write);
    FWriteNt = ADBG_ENTRY(__adbg_write_nt);
    FMemcpy = ADBG_ENTRY(__adbg_memcpy);
    FMemset = ADBG_ENTRY(__adbg_memset);
    FFree = ADBG_ENTRY(__adbg_free);
    FName = ADBG_ENTRY(__adbg_name);
    FAccess = ADBG_ENTRY(__adbg_access);
    FUnseen = ADBG_ENTRY(__adbg_unseen);
    FAlloc = ADBG_ENTRY(__adbg_alloc);
    FClear = ADBG_ENTRY(__adbg_clear);
    collectFieldNames(Mod);
    Verdicts = adbg::analysePromises(Mod, [&](const Instruction *I) {
      auto *S = cast<GlobalVariable>(src(const_cast<Instruction *>(I)));
      return cast<ConstantDataArray>(S->getInitializer())->getAsCString().str();
    });

    for (Function &F : Mod) {
      if (F.isDeclaration() || F.getName().starts_with("__adbg")) continue;
      SmallVector<Instruction *, 64> Work, Calls;
      for (Instruction &I : instructions(F)) {
        if (wanted(I)) Work.push_back(&I);
        if (auto *CB = dyn_cast<CallBase>(&I); CB && !isGenericAtomic(*CB) && !isa<IntrinsicInst>(CB) && !CB->isInlineAsm()) Calls.push_back(CB);
      }
      for (Instruction *I : Calls) IRBuilder<>(I).CreateCall(FClear);
      DT.recalculate(F);
      nameLocals(F);
      for (Instruction *I : Work) handle(I);
    }
    registerModule();
    return PreservedAnalyses::none();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "AtomicDbg", "0.1", [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
                  MPM.addPass(InlineAtomicHelpers());
                  MPM.addPass(AlwaysInlinerPass());
                  MPM.addPass(Instrument());
                });
          }};
}
