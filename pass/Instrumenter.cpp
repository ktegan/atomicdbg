#include "Instrumenter.h"
#include "External.h"
#include "PromiseAnalysis.h"
#include "RuntimeCalls.h"
#include "Sharing.h"
#include "SourceNames.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <optional>

using namespace llvm;

namespace adbg {
namespace {

// The pass hands LLVM's operation codes to the runtime.
static_assert(int(AtomicRMWInst::Xchg) == RmwXchg && int(AtomicRMWInst::Add) == RmwAdd &&
              int(AtomicRMWInst::Sub) == RmwSub && int(AtomicRMWInst::And) == RmwAnd &&
              int(AtomicRMWInst::Nand) == RmwNand && int(AtomicRMWInst::Or) == RmwOr &&
              int(AtomicRMWInst::Xor) == RmwXor && int(AtomicRMWInst::Max) == RmwMax &&
              int(AtomicRMWInst::Min) == RmwMin && int(AtomicRMWInst::UMax) == RmwUMax &&
              int(AtomicRMWInst::UMin) == RmwUMin && int(AtomicRMWInst::FAdd) == RmwFAdd &&
              int(AtomicRMWInst::FSub) == RmwFSub && int(AtomicRMWInst::FMax) == RmwFMax &&
              int(AtomicRMWInst::FMin) == RmwFMin);

class Instrumenter {
  Module &M;
  const DataLayout &DL = M.getDataLayout();
  RuntimeCalls Runtime{M};
  Externals Ext{M};
  const Sharing Shared{M};
  const SourceNames Names{M};
  const DenseMap<const Instruction *, ReadVerdict> Verdicts = analysePromises(M);
  std::vector<Constant *> Unanalysed; // (source, reason) pairs of reads the analysis does not cover
  StringMap<Constant *> Strings;
  DominatorTree DT; // of the function being instrumented

public:
  explicit Instrumenter(Module &M) : M(M) {}

  void run() {
    for (Function &F : M)
      if (!F.isDeclaration() && !F.hasFnAttribute(Attribute::Naked) && !F.getName().starts_with("__adbg")) instrumentFunction(F);
    registerModule();
  }

private:
  void instrumentFunction(Function &F) {
    SmallVector<Instruction *, 64> Work, Calls;
    for (Instruction &I : instructions(F)) {
      if (wanted(I)) Work.push_back(&I);
      if (auto *CB = dyn_cast<CallBase>(&I); CB && !isGenericAtomic(*CB) && !isa<IntrinsicInst>(CB) && !CB->isInlineAsm()) Calls.push_back(CB);
    }
    // Clears the stack below each call, so that leftovers of earlier calls do not
    // make equal loop passes look different (spin detection).
    for (Instruction *I : Calls) IRBuilder<>(I).CreateCall(Runtime.Clear);
    DT.recalculate(F);
    nameLocals(F);
    for (Instruction *I : Work) replace(I);
  }

  // Whether the pass replaces I or adds a runtime call for it.
  bool wanted(Instruction &I) {
    if (I.isAtomic()) {
      if (auto *Fe = dyn_cast<FenceInst>(&I))
        return Fe->getSyncScopeID() != SyncScope::SingleThread;
      return true;
    }
    if (auto *L = dyn_cast<LoadInst>(&I))
      return !L->getType()->isScalableTy() && Shared.mayBeShared(L->getPointerOperand());
    if (auto *S = dyn_cast<StoreInst>(&I))
      return !S->getValueOperand()->getType()->isScalableTy() &&
             Shared.mayBeShared(S->getPointerOperand());
    if (auto *MT = dyn_cast<MemTransferInst>(&I))
      return Shared.mayBeShared(MT->getRawDest()) || Shared.mayBeShared(MT->getRawSource());
    if (auto *MS = dyn_cast<MemSetInst>(&I)) return Shared.mayBeShared(MS->getRawDest());
    if (auto *CB = dyn_cast<CallBase>(&I)) return wantedCall(*CB);
    return false;
  }

  static int order(AtomicOrdering O) {
    switch (O) {
    case AtomicOrdering::Acquire: return Acquire;
    case AtomicOrdering::Release: return Release;
    case AtomicOrdering::AcquireRelease: return AcqRel;
    case AtomicOrdering::SequentiallyConsistent: return SeqCst;
    default: return Relaxed; // unordered / monotonic
    }
  }

  // ---------------------------------------------------------------- operands

  Constant *str(const std::string &S) {
    auto &C = Strings[S];
    if (!C) C = IRBuilder<>(M.getContext()).CreateGlobalString(S, "adbg.str", 0, &M);
    return C;
  }
  Constant *src(const Instruction *I) { return str(SourceNames::place(*I)); }
  Value *size(Type *T) { return ConstantInt::get(Runtime.I64, DL.getTypeStoreSize(T)); }

  // Values go to and from the runtime in stack slots, so that every type is
  // handled the same way.
  static Value *temp(Instruction *I, Type *T) {
    IRBuilder<> B(&*I->getFunction()->getEntryBlock().getFirstInsertionPt());
    return B.CreateAlloca(T, nullptr, "adbg.tmp");
  }
  static Value *passed(IRBuilder<> &B, Instruction *I, Value *V) {
    Value *Tmp = temp(I, V->getType());
    B.CreateStore(V, Tmp);
    return Tmp;
  }

  // The promise analysis's verdict on the atomic read I: ReadBits. Records a
  // read that the analysis does not cover.
  Value *readBits(IRBuilder<> &B, Instruction *I) {
    auto it = Verdicts.find(I);
    if (it != Verdicts.end() && it->second.v != Verdict::Unknown)
      return B.getInt32(it->second.v == Verdict::Prune ? NoPromises : 0);
    Unanalysed.push_back(src(I));
    Unanalysed.push_back(str(it == Verdicts.end() ? "not analysed" : it->second.why));
    return B.getInt32(NotAnalysed);
  }

  // ---------------------------------------------------------------- names

  void name(IRBuilder<> &B, Value *P, uint64_t Size, const std::string &Name) {
    B.CreateCall(Runtime.Name, {P, B.getInt64(Size), str(Name)});
  }

  // Names the struct field that I accesses through P.
  void nameField(IRBuilder<> &B, Instruction *I, Value *P) {
    if (auto F = Names.field(*I, P, DT)) name(B, F->address, F->size, F->name);
  }

  // Names the local variables whose address escapes.
  void nameLocals(Function &F) {
    IRBuilder<> B(&*F.getEntryBlock().getFirstNonPHIOrDbgOrAlloca());
    for (Instruction &I : F.getEntryBlock())
      if (auto *A = dyn_cast<AllocaInst>(&I))
        if (std::string N = variableName(*A); !N.empty() && A->getAllocationSize(DL) && PointerMayBeCaptured(A, true))
          name(B, A, A->getAllocationSize(DL)->getFixedValue(), N);
  }

  // ---------------------------------------------------------------- instructions

  void replace(Instruction *I) {
    IRBuilder<> B(I);
    if (auto *L = dyn_cast<LoadInst>(I)) load(L, B);
    else if (auto *S = dyn_cast<StoreInst>(I)) store(S, B);
    else if (auto *R = dyn_cast<AtomicRMWInst>(I)) rmw(R, B);
    else if (auto *C = dyn_cast<AtomicCmpXchgInst>(I)) cas(C, B);
    else if (auto *Fe = dyn_cast<FenceInst>(I)) B.CreateCall(Runtime.Fence, {B.getInt32(order(Fe->getOrdering())), src(I)});
    else if (auto *MT = dyn_cast<MemTransferInst>(I)) copy(MT, B);
    else if (auto *MS = dyn_cast<MemSetInst>(I)) set(MS, B);
    else return handleCall(cast<CallBase>(I), B);
    I->eraseFromParent();
  }

  void load(LoadInst *L, IRBuilder<> &B) {
    Value *P = L->getPointerOperand(), *Out = temp(L, L->getType()), *N = size(L->getType());
    nameField(B, L, P);
    if (L->isAtomic()) B.CreateCall(Runtime.Load, {P, N, B.getInt32(order(L->getOrdering())), readBits(B, L), Out, src(L)});
    else B.CreateCall(Runtime.Read, {P, N, Out, src(L)});
    L->replaceAllUsesWith(B.CreateLoad(L->getType(), Out));
  }

  void store(StoreInst *S, IRBuilder<> &B) {
    Value *P = S->getPointerOperand(), *V = S->getValueOperand(), *N = size(V->getType());
    nameField(B, S, P);
    Value *In = passed(B, S, V);
    if (S->isAtomic()) B.CreateCall(Runtime.Store, {P, N, B.getInt32(order(S->getOrdering())), In, src(S)});
    else B.CreateCall(S->getMetadata(LLVMContext::MD_nontemporal) ? Runtime.WriteNt : Runtime.Write, {P, N, In, src(S)});
  }

  void rmw(AtomicRMWInst *R, IRBuilder<> &B) {
    Type *T = R->getType();
    nameField(B, R, R->getPointerOperand());
    Value *In = passed(B, R, R->getValOperand()), *Out = temp(R, T);
    B.CreateCall(Runtime.Rmw, {R->getPointerOperand(), size(T), B.getInt32(R->getOperation()),
                               B.getInt32(order(R->getOrdering())), readBits(B, R), In, Out, src(R)});
    R->replaceAllUsesWith(B.CreateLoad(T, Out));
  }

  void cas(AtomicCmpXchgInst *C, IRBuilder<> &B) {
    Type *T = C->getCompareOperand()->getType();
    nameField(B, C, C->getPointerOperand());
    Value *Expected = passed(B, C, C->getCompareOperand()), *Desired = passed(B, C, C->getNewValOperand()), *Out = temp(C, T);
    Value *Ok = B.CreateCall(Runtime.Cas, {C->getPointerOperand(), size(T), B.getInt32(order(C->getSuccessOrdering())),
                                           B.getInt32(order(C->getFailureOrdering())), readBits(B, C),
                                           B.getInt32(C->isWeak()), Expected, Desired, Out, src(C)});
    Value *Res = B.CreateInsertValue(PoisonValue::get(C->getType()), B.CreateLoad(T, Out), 0);
    C->replaceAllUsesWith(B.CreateInsertValue(Res, B.CreateICmpNE(Ok, B.getInt32(0)), 1));
  }

  void copy(MemTransferInst *MT, IRBuilder<> &B) {
    Value *Dst = MT->getRawDest(), *Src = MT->getRawSource();
    nameField(B, MT, Dst);
    nameField(B, MT, Src);
    int Sides = (Shared.mayBeShared(Dst) ? SharedDst : 0) | (Shared.mayBeShared(Src) ? SharedSrc : 0);
    B.CreateCall(Runtime.Memcpy, {Dst, Src, B.CreateZExtOrTrunc(MT->getLength(), Runtime.I64), B.getInt32(Sides), src(MT)});
  }

  void set(MemSetInst *MS, IRBuilder<> &B) {
    nameField(B, MS, MS->getRawDest());
    B.CreateCall(Runtime.Memset, {MS->getRawDest(), B.CreateZExt(MS->getValue(), Runtime.I32),
                                  B.CreateZExtOrTrunc(MS->getLength(), Runtime.I64), src(MS)});
  }

  // ---------------------------------------------------------------- calls

  // The external function, intrinsic or assembly that CB calls. Of a function
  // of the module only whether it allocates or frees: a test may define those.
  std::optional<External> external(const CallBase &CB) {
    if (CB.isInlineAsm()) return Externals::inlineAsm(CB);
    const Function *F = CB.getCalledFunction();
    if (!F) return {};
    if (F->hasFnAttribute(Attribute::Naked)) {
      External X;
      X.effectsKnown = false, X.what = "naked function " + F->getName().str();
      return X;
    }
    External X = Ext.classify(CB, *F);
    if (!F->isDeclaration()) X.accesses.clear(), X.visible = true;
    return X;
  }

  // Whether the call accesses memory through argument i that other threads
  // may see, as far as X says.
  bool touchesShared(const CallBase &CB, const External &X, unsigned i) {
    Value *A = CB.getArgOperand(i);
    if (!A->getType()->isPointerTy() || isa<ConstantPointerNull>(A)) return false;
    if (X.effectsKnown && !(i < 64 && (X.reads | X.writes) >> i & 1)) return false;
    return !isLibraryObject(A) && Shared.mayBeShared(A);
  }

  // Whether argument i of an intrinsic such as a gather holds several
  // pointers, or is a null base to which others are added.
  static bool hidesPointers(const CallBase &CB, unsigned i) {
    const Value *A = CB.getArgOperand(i);
    return isa<IntrinsicInst>(CB) && (A->getType()->isPtrOrPtrVectorTy() && (A->getType()->isVectorTy() || isa<ConstantPointerNull>(A)));
  }

  // One of libstdc++'s own variables, such as std::cout.
  static bool isLibraryObject(const Value *P) {
    auto *G = dyn_cast<GlobalVariable>(getUnderlyingObject(P, 16));
    return G && G->isDeclaration() && G->getName().starts_with("_ZS");
  }

  // Whether the runtime must be told that it does not see what CB does.
  bool unseen(const CallBase &CB, const External &X) {
    if (X.visible) return false;
    if (CB.isInlineAsm()) return true;
    for (unsigned i = 0; i < CB.arg_size(); ++i)
      if (touchesShared(CB, X, i) || (!X.effectsKnown && hidesPointers(CB, i))) return true;
    return false;
  }

  // Whether handleCall has something to do. The two must have the same conditions.
  bool wantedCall(const CallBase &CB) {
    for (unsigned i = 0; i < CB.arg_size(); ++i)
      if (copiesShared(CB, i)) return true;
    auto X = external(CB);
    if (!X) return false;
    if (X->frees || !X->sizeArgs.empty() || X->sync || isGenericAtomic(CB) || unseen(CB, *X) || reportsPlace(CB, *X)) return true;
    return any_of(X->accesses, [&](const External::Access &A) { return Shared.mayBeShared(CB.getArgOperand(A.arg)); });
  }

  void handleCall(CallBase *CB, IRBuilder<> &B) {
    if (isGenericAtomic(*CB)) return handleGeneric(CB, B);
    for (unsigned i = 0; i < CB->arg_size(); ++i)
      if (copiesShared(*CB, i)) copyArgument(CB, i, B);
    const auto Known = external(*CB);
    if (!Known) return;
    const External &X = *Known;
    if (auto *CI = dyn_cast<CallInst>(CB); CI && CI->isMustTailCall()) CI->setTailCallKind(CallInst::TCK_None);
    if (X.frees) B.CreateCall(X.deletes ? Runtime.Delete : Runtime.Free, {CB->getArgOperand(0), src(CB)});
    if (reportsPlace(*CB, X)) B.CreateCall(Runtime.At, {src(CB)});
    if (!X.sizeArgs.empty()) {
      Value *Size = B.getInt64(1);
      for (unsigned i : X.sizeArgs) Size = B.CreateMul(Size, B.CreateZExtOrTrunc(CB->getArgOperand(i), Runtime.I64));
      noteAlloc(CB, Size);
    }
    if (X.sync == External::Fence) B.CreateCall(Runtime.Fence, {B.getInt32(SeqCst), src(CB)});
    if (X.sync == External::StoreFence) B.CreateCall(Runtime.Sfence, {src(CB)});
    for (const auto &A : X.accesses)
      if (Shared.mayBeShared(CB->getArgOperand(A.arg))) noteAccess(CB, A, X.what);
    if (unseen(*CB, X)) noteUnseen(CB, X, B);
  }

  // Whether to tell the runtime where the call is. Only for calls in the
  // program's own code: in a system header, the place of the thread's last
  // event says as much.
  static bool reportsPlace(const CallBase &CB, const External &X) { return X.replaced && !SourceNames::inSystemHeader(CB); }

  // Whether the call copies argument i, a struct passed by value, from memory
  // that other threads may see.
  bool copiesShared(const CallBase &CB, unsigned i) {
    return CB.isByValArgument(i) && Shared.mayBeShared(CB.getArgOperand(i));
  }

  // Makes that copy, so that the call copies a local variable instead.
  void copyArgument(CallBase *CB, unsigned i, IRBuilder<> &B) {
    Type *T = CB->getParamByValType(i);
    auto *Tmp = cast<AllocaInst>(temp(CB, T));
    Tmp->setAlignment(std::max(Tmp->getAlign(), CB->getParamAlign(i).valueOrOne()));
    B.CreateCall(Runtime.Memcpy, {Tmp, CB->getArgOperand(i), B.getInt64(DL.getTypeAllocSize(T)), B.getInt32(SharedSrc), src(CB)});
    CB->setArgOperand(i, Tmp);
  }

  // Where the result of CB is first available.
  static Instruction *behind(CallBase *CB) {
    if (auto *II = dyn_cast<InvokeInst>(CB)) return &*SplitEdge(II->getParent(), II->getNormalDest())->getFirstInsertionPt();
    return CB->getNextNode();
  }

  // Reports the access A of a call to a C string or memory function.
  void noteAccess(CallBase *CB, const External::Access &A, const std::string &What) {
    using Access = External::Access;
    // Up to the result: known only after the call, which only reads.
    IRBuilder<> B(A.extent == Access::UpToResult ? behind(CB) : CB);
    Value *P = CB->getArgOperand(A.arg), *One = B.getInt64(1);
    Value *Max = A.lengthArg < 0 ? nullptr : B.CreateZExtOrTrunc(CB->getArgOperand(A.lengthArg), Runtime.I64);
    auto string = [&](Value *S) { // its length with the end, but at most Max
      if (!Max) return B.CreateAdd(B.CreateCall(M.getOrInsertFunction("strlen", Runtime.I64, Runtime.Ptr), {S}), One);
      Value *L = B.CreateCall(M.getOrInsertFunction("strnlen", Runtime.I64, Runtime.Ptr, Runtime.I64), {S, Max});
      return B.CreateSelect(B.CreateICmpULT(L, Max), B.CreateAdd(L, One), L);
    };
    Value *Len = nullptr;
    switch (A.extent) {
    case Access::Bytes: Len = Max; break;
    case Access::String: Len = string(A.source < 0 ? P : CB->getArgOperand(A.source)); break;
    case Access::UpToResult:
      Len = B.CreateSelect(B.CreateIsNull(CB), Max ? Max : string(P), B.CreateAdd(B.CreatePtrDiff(B.getInt8Ty(), CB, P), One));
    }
    B.CreateCall(Runtime.Access, {P, Len, B.getInt32(A.write), str(What + " in a racy scope"), src(CB)});
  }

  // Tells the runtime which memory the call may access without its knowing.
  void noteUnseen(CallBase *CB, const External &X, IRBuilder<> &B) {
    Value *Null = ConstantPointerNull::get(cast<PointerType>(Runtime.Ptr));
    Value *Callee = CB->isInlineAsm() || CB->getCalledFunction()->isIntrinsic() ? Null : CB->getCalledOperand();
    bool any = false;
    for (unsigned i = 0; i < CB->arg_size(); ++i)
      if (touchesShared(*CB, X, i)) {
        bool writes = !X.effectsKnown || (X.writes >> i & 1);
        B.CreateCall(Runtime.Unseen, {Callee, CB->getArgOperand(i), B.getInt32(writes), str(X.what), src(CB)});
        any = true;
      }
    if (!any) B.CreateCall(Runtime.Unseen, {Callee, Null, B.getInt32(1), str(X.what), src(CB)});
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
    auto i32 = [&](unsigned i) { return B.CreateZExtOrTrunc(arg(i), Runtime.I32); };
    Value *Size = B.CreateZExtOrTrunc(arg(0), Runtime.I64), *S = src(CB);
    if (N == "__atomic_load") B.CreateCall(Runtime.Load, {arg(1), Size, i32(3), B.getInt32(0), arg(2), S});
    else if (N == "__atomic_store") B.CreateCall(Runtime.Store, {arg(1), Size, i32(3), arg(2), S});
    else if (N == "__atomic_exchange") B.CreateCall(Runtime.Rmw, {arg(1), Size, B.getInt32(RmwXchg), i32(4), B.getInt32(0), arg(2), arg(3), S});
    else {
      // On failure the current value is written to *expected.
      Value *Ok = B.CreateCall(Runtime.Cas, {arg(1), Size, i32(4), i32(5), B.getInt32(0), B.getInt32(0), arg(2), arg(3), arg(2), S});
      CB->replaceAllUsesWith(B.CreateZExt(B.CreateICmpNE(Ok, B.getInt32(0)), CB->getType()));
    }
    CB->eraseFromParent();
  }

  // Tells the runtime about the block an allocation call returned.
  void noteAlloc(CallBase *CB, Value *Size) {
    IRBuilder<> A(behind(CB));
    A.CreateCall(Runtime.Alloc, {CB, A.CreateZExtOrTrunc(Size, Runtime.I64)});
  }

  // ---------------------------------------------------------------- the module

  // A constructor that tells the runtime which functions the module defines,
  // and the reads the promise analysis does not cover.
  void registerModule() {
    LLVMContext &C = M.getContext();
    auto table = [&](ArrayRef<Constant *> Items, const char *Name) {
      auto *AT = ArrayType::get(Runtime.Ptr, Items.size());
      return new GlobalVariable(M, AT, true, GlobalValue::PrivateLinkage, ConstantArray::get(AT, Items), Name);
    };
    std::vector<Constant *> Defined;
    for (Function &F : M)
      if (!F.isDeclaration() && !F.hasLocalLinkage()) Defined.push_back(&F);
    Function *Ctor = Function::Create(FunctionType::get(Runtime.Void, false), GlobalValue::InternalLinkage, "adbg.analysis", &M);
    IRBuilder<> B(BasicBlock::Create(C, "", Ctor));
    B.CreateCall(Runtime.Analysis, {table(Unanalysed, "adbg.unanalysed"), B.getInt32(Unanalysed.size() / 2)});
    B.CreateCall(Runtime.Functions, {table(Defined, "adbg.functions"), B.getInt32(Defined.size())});
    B.CreateRetVoid();
    appendToGlobalCtors(M, Ctor, 65535);
  }
};

} // namespace

void instrument(Module &M) { Instrumenter(M).run(); }

} // namespace adbg
