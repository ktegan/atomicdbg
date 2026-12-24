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
#include "PromiseAnalysis.h"
#include "../runtime/abi.h"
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
      FMemset, FFree, FName, FAccess, FAlloc, FClear;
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
    } else if (auto *CB = dyn_cast<CallBase>(I)) {
      if (Value *Size = allocSize(*CB)) {
        if (isFree(*CB)) B.CreateCall(FFree, {CB->getArgOperand(0)});
        noteAlloc(CB, Size);
      } else if (isFree(*CB)) B.CreateCall(FFree, {CB->getArgOperand(0)});
      else if (isFence(*CB)) B.CreateCall(FFence, {B.getInt32(adbg::SeqCst), src(I)});
      else if (isSfence(*CB)) B.CreateCall(FSfence, {src(I)});
      else if (isGenericAtomic(*CB)) handleGeneric(CB, B);
      else handleString(CB, B);
    }
  }

  // Reads by C string and memory functions, reported as plain accesses.
  void handleString(CallBase *CB, IRBuilder<> &B) {
    StringRef N = CB->getCalledFunction()->getName();
    Value *S = src(CB);
    auto read = [&](IRBuilder<> &B, Value *P, Value *Len) { B.CreateCall(FAccess, {P, B.CreateZExtOrTrunc(Len, I64), B.getInt32(0), S}); };
    auto len = [&](Value *P) { return B.CreateAdd(B.CreateCall(M->getOrInsertFunction("strlen", I64, PtrTy), {P}), B.getInt64(1)); };
    auto nlen = [&](Value *P, Value *Max) {
      Value *L = B.CreateCall(M->getOrInsertFunction("strnlen", I64, PtrTy, I64), {P, Max});
      return B.CreateSelect(B.CreateICmpULT(L, Max), B.CreateAdd(L, B.getInt64(1)), L);
    };
    if (N == "strlen") read(B, CB->getArgOperand(0), len(CB->getArgOperand(0)));
    else if (N == "strnlen") read(B, CB->getArgOperand(0), nlen(CB->getArgOperand(0), B.CreateZExtOrTrunc(CB->getArgOperand(1), I64)));
    else if (N == "strcmp") {
      read(B, CB->getArgOperand(0), len(CB->getArgOperand(0)));
      read(B, CB->getArgOperand(1), len(CB->getArgOperand(1)));
    } else if (N == "strncmp") {
      Value *Max = B.CreateZExtOrTrunc(CB->getArgOperand(2), I64);
      read(B, CB->getArgOperand(0), nlen(CB->getArgOperand(0), Max));
      read(B, CB->getArgOperand(1), nlen(CB->getArgOperand(1), Max));
    } else if (N == "memcmp" || N == "bcmp") {
      read(B, CB->getArgOperand(0), CB->getArgOperand(2));
      read(B, CB->getArgOperand(1), CB->getArgOperand(2));
    } else if (N == "memchr") { // up to and including the match
      IRBuilder<> A(CB->getNextNode());
      Value *P = CB->getArgOperand(0), *Max = A.CreateZExtOrTrunc(CB->getArgOperand(2), I64);
      Value *Upto = A.CreateAdd(A.CreatePtrDiff(A.getInt8Ty(), CB, P), A.getInt64(1));
      read(A, P, A.CreateSelect(A.CreateIsNull(CB), Max, Upto));
    }
  }

  static bool isString(const CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    if (!C) return false;
    StringRef N = C->getName();
    return N == "strlen" || N == "strnlen" || N == "strcmp" || N == "strncmp" || N == "memcmp" || N == "bcmp" ||
           N == "memchr";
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

  // _mm_mfence and inline assembly with mfence or a lock prefix: modelled
  // as seq_cst fences.
  static bool isFence(const CallBase &CB) {
    if (auto *IA = dyn_cast<InlineAsm>(CB.getCalledOperand())) {
      StringRef A = IA->getAsmString();
      return A.contains("mfence") || A.contains("lock ") || A.contains("lock;") || A.contains("lock\t");
    }
    const Function *C = CB.getCalledFunction();
    return C && C->getName() == "llvm.x86.sse2.mfence";
  }

  // _mm_sfence: orders non-temporal stores.
  static bool isSfence(const CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    return C && C->getName() == "llvm.x86.sse.sfence";
  }

  // Bytes allocated by an allocation call, or null if CB is not one.
  Value *allocSize(CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    if (!C || CB.arg_size() == 0 || !CB.getType()->isPointerTy()) return nullptr;
    StringRef N = C->getName();
    if (N == "malloc" || N.starts_with("_Znwm") || N.starts_with("_Znam") || N == "__cxa_allocate_exception")
      return CB.getArgOperand(0);
    if ((N == "realloc" || N == "aligned_alloc") && CB.arg_size() == 2) return CB.getArgOperand(1);
    if (N == "calloc" && CB.arg_size() == 2) {
      IRBuilder<> B(&CB);
      return B.CreateMul(B.CreateZExtOrTrunc(CB.getArgOperand(0), I64), B.CreateZExtOrTrunc(CB.getArgOperand(1), I64));
    }
    return nullptr;
  }

  // Tells the runtime about the block an allocation call returned.
  void noteAlloc(CallBase *CB, Value *Size) {
    Instruction *At = CB->getNextNode();
    if (auto *II = dyn_cast<InvokeInst>(CB))
      At = &*SplitEdge(II->getParent(), II->getNormalDest())->getFirstInsertionPt();
    IRBuilder<> A(At);
    A.CreateCall(FAlloc, {CB, A.CreateZExtOrTrunc(Size, I64)});
  }

  static bool isAlloc(const CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    if (!C) return false;
    StringRef N = C->getName();
    return N == "malloc" || N == "calloc" || N == "realloc" || N == "aligned_alloc" || N.starts_with("_Znwm") ||
           N.starts_with("_Znam") || N == "__cxa_allocate_exception";
  }

  static bool isFree(const CallBase &CB) {
    const Function *C = CB.getCalledFunction();
    if (!C || CB.arg_size() == 0) return false;
    StringRef N = C->getName();
    return N == "free" || N == "realloc" || N.starts_with("_ZdlPv") ||
           N.starts_with("_ZdaPv");
  }

  // libstdc++'s count of futex waiters. Its notify skips the wake when it
  // reads no waiter, which the C++ model allows (store buffering against the
  // waiter's flag load) but hardware practically never shows. Left native, it
  // always reads the newest count.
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
    if (auto *CB = dyn_cast<CallBase>(&I))
      return isFree(*CB) || isAlloc(*CB) || isFence(*CB) || isSfence(*CB) || isGenericAtomic(*CB) ||
             (isString(*CB) && std::any_of(CB->arg_begin(), CB->arg_end(), [&](Value *A) {
                return A->getType()->isPointerTy() && mayBeShared(A);
              }));
    return false;
  }

  // A constructor that gives the runtime the reads the analysis does not
  // cover; the runtime also counts the modules that register.
  void registerAnalysis() {
    LLVMContext &C = M->getContext();
    auto *AT = ArrayType::get(PtrTy, Unanalysed.size());
    auto *Tab = new GlobalVariable(*M, AT, true, GlobalValue::PrivateLinkage, ConstantArray::get(AT, Unanalysed), "adbg.unanalysed");
    Function *Ctor = Function::Create(FunctionType::get(VoidTy, false), GlobalValue::InternalLinkage, "adbg.analysis", M);
    IRBuilder<> B(BasicBlock::Create(C, "", Ctor));
    B.CreateCall(ADBG_ENTRY(__adbg_analysis), {Tab, B.getInt32(Unanalysed.size() / 2)});
    B.CreateRetVoid();
    appendToGlobalCtors(*M, Ctor, 65535);
  }

  PreservedAnalyses run(Module &Mod, ModuleAnalysisManager &) {
    M = &Mod;
    DL = &Mod.getDataLayout();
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
        else if (auto *CB = dyn_cast<CallBase>(&I); CB && !isa<IntrinsicInst>(CB) && !CB->isInlineAsm()) Calls.push_back(CB);
      }
      for (Instruction *I : Calls) IRBuilder<>(I).CreateCall(FClear);
      DT.recalculate(F);
      nameLocals(F);
      for (Instruction *I : Work) handle(I);
    }
    registerAnalysis();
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
