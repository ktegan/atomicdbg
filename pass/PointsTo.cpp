#include "PointsTo.h"
#include "Mutant.h"
#include "SourceNames.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Operator.h"

using namespace llvm;

namespace adbg {

PointsTo::PointsTo(Module &M) : M(M), DL(M.getDataLayout()), Ext(M) {
  excObj = newObj(Object::Heap, nullptr);
  catObj = newObj(Object::Global, nullptr);
  solve();
}

int PointsTo::newObj(Object::Kind k, const Value *v) {
  Objs.push_back({.kind = k, .v = v});
  return Objs.size() - 1;
}

int PointsTo::obj(Object::Kind k, const Value *v) {
  auto [it, fresh] = ObjOf.try_emplace(v, 0);
  if (fresh) it->second = newObj(k, v);
  return it->second;
}

int PointsTo::unknown(const std::string &why) {
  auto [it, fresh] = UnknownOf.try_emplace(why, 0);
  if (fresh) {
    it->second = newObj(Object::Unknown, nullptr);
    Objs[it->second].why = why;
  }
  return it->second;
}

std::string PointsTo::calledBack(const Function &F) const {
  auto it = ObjOf.find(&F);
  return it == ObjOf.end() ? "" : Objs[it->second].escaped;
}

std::string PointsTo::name(int o) {
  const Object &x = Objs[o];
  switch (x.kind) {
  case Object::Global: return x.v ? x.v->getName().str() : "an error category";
  case Object::Func: return demangle(x.v->getName().str());
  case Object::Stack: {
    auto *A = cast<AllocaInst>(x.v);
    StringRef N = A->getName();
    return (N.empty() ? "a local" : N.str()) + " in " + demangle(A->getFunction()->getName().str());
  }
  case Object::Heap: return x.v ? "heap object allocated at " + SourceNames::place(*cast<Instruction>(x.v)) : "an exception";
  case Object::Unknown: return x.why;
  }
  return "?";
}

namespace {

Pts shift(const Pts &p, int64_t d) {
  Pts r;
  for (Cell c : p) r.insert({c.obj, c.off == AnyOffset || d == AnyOffset ? AnyOffset : c.off + d});
  return r;
}

void merge(Pts &d, const Pts &s) { d.insert(s.begin(), s.end()); }

// Adds p to d; true if d grew. Pointer arithmetic in a loop could make new
// offsets without end. So an object with more than kMaxOffsets cells in d
// gets one cell at an unknown offset instead.
constexpr int kMaxOffsets = 8;
bool insert(Pts &d, const Pts &p) {
  bool grew = false;
  if (&d == &p) return false;
  for (Cell c : p) {
    if (d.count({c.obj, AnyOffset}) || !d.insert(c).second) continue;
    grew = true;
    auto lo = d.lower_bound({c.obj, AnyOffset}), hi = d.lower_bound({c.obj + 1, AnyOffset});
    if (c.off == AnyOffset || std::distance(lo, hi) > kMaxOffsets) {
      d.erase(lo, hi);
      d.insert({c.obj, AnyOffset});
    }
  }
  return grew;
}

} // namespace

void PointsTo::add(const Value *V, const Pts &p) {
  if (!p.empty()) changed |= insert(P[V], p);
}

Pts PointsTo::constPts(const Constant *C) {
  if (auto *F = dyn_cast<Function>(C)) return {{obj(Object::Func, F), 0}};
  if (auto *G = dyn_cast<GlobalVariable>(C)) return {{obj(Object::Global, G), 0}};
  if (auto *GA = dyn_cast<GlobalAlias>(C)) return constPts(GA->getAliasee());
  if (isa<GlobalIFunc>(C)) return unknownPts("ifunc " + C->getName().str());
  if (isa<ConstantData>(C) || isa<BlockAddress>(C)) return {};
  if (auto *CE = dyn_cast<ConstantExpr>(C)) {
    if (auto *G = dyn_cast<GEPOperator>(CE)) {
      APInt Off(DL.getIndexTypeSizeInBits(G->getType()), 0);
      Pts r = shift(constPts(cast<Constant>(G->getPointerOperand())), G->accumulateConstantOffset(DL, Off) ? Off.getSExtValue() : AnyOffset);
      for (const Use &Idx : G->indices()) merge(r, shift(constPts(cast<Constant>(Idx.get())), AnyOffset));
      return r;
    }
    if (CE->getOpcode() == Instruction::IntToPtr && isa<ConstantInt>(CE->getOperand(0)))
      return cast<ConstantInt>(CE->getOperand(0))->isZero() ? Pts{} : unknownPts("a constant integer used as a pointer");
    if (CE->isCast()) return constPts(CE->getOperand(0));
  }
  Pts r;
  for (const Use &U : C->operands()) merge(r, shift(constPts(cast<Constant>(U.get())), AnyOffset));
  return r;
}

const Pts &PointsTo::pts(const Value *V) {
  static const Pts None;
  if (auto *C = dyn_cast<Constant>(V)) {
    auto it = ConstP.find(C);
    return it != ConstP.end() ? it->second : ConstP.emplace(C, constPts(C)).first->second;
  }
  auto it = P.find(V);
  return it == P.end() ? None : it->second;
}

// Whether the content e at off and `bytes` bytes at c may overlap.
static bool overlaps(int64_t off, const Content &e, Cell c, uint64_t bytes) {
  return off == AnyOffset || c.off == AnyOffset || (off < c.off + (int64_t)bytes && off + (int64_t)e.bytes > c.off);
}

// What a load of `bytes` bytes at c may yield.
Pts PointsTo::load(Cell c, uint64_t bytes) {
  Object &o = Objs[c.obj];
  if (o.kind == Object::Unknown) return {c};
  Pts r;
  for (auto &[off, e] : o.mem)
    if (overlaps(off, e, c, bytes)) merge(r, e.pointers);
  return r;
}

void PointsTo::store(Cell c, uint64_t bytes, const Pts &p) {
  Object &o = Objs[c.obj];
  if (o.kind == Object::Unknown) return escape(p, o.why);
  if (o.kind == Object::Func || p.empty()) return;
  auto &e = o.mem[c.off];
  e.bytes = std::max(e.bytes, bytes);
  changed |= insert(e.pointers, p);
}

// Code the analysis cannot see may reach the objects p points to.
void PointsTo::escape(const Pts &p, const std::string &why) {
  for (Cell c : p) {
    Object &o = Objs[c.obj];
    if (o.kind == Object::Unknown || !o.escaped.empty()) continue;
    o.escaped = why;
    changed = true;
  }
}

// Escaped objects may hold anything, and what they point to escapes too.
void PointsTo::spreadEscapes() {
  for (size_t i = 0; i < Objs.size(); ++i) {
    if (Objs[i].escaped.empty() || Objs[i].kind == Object::Unknown) continue;
    std::string why = Objs[i].escaped;
    if (Objs[i].kind == Object::Func) {
      auto *F = cast<Function>(Objs[i].v);
      for (const Argument &A : F->args()) add(&A, unknownPts(why));
      escape(Ret.lookup(F), why);
      continue;
    }
    store({(int)i, AnyOffset}, 1, unknownPts(why));
    Pts all = load({(int)i, AnyOffset}, 1);
    escape(all, why);
  }
}

// Copies n bytes (0: unknown) from src to dst.
void PointsTo::copy(const Value *Dst, const Value *Src, uint64_t n) {
  for (Cell s : pts(Src)) {
    Object &so = Objs[s.obj];
    std::vector<std::pair<int64_t, Content>> parts;
    if (so.kind == Object::Unknown) parts.push_back({AnyOffset, {1, {s}}});
    else
      for (auto &[off, e] : so.mem)
        if (!n || overlaps(off, e, s, n))
          parts.push_back({off, e});
    for (Cell d : pts(Dst))
      for (auto &[off, e] : parts) {
        bool exact = n && off != AnyOffset && s.off != AnyOffset && d.off != AnyOffset && off >= s.off;
        store({d.obj, exact ? d.off + off - s.off : AnyOffset}, e.bytes, e.pointers);
      }
  }
}

std::vector<const Function *> PointsTo::targets(const CallBase &CB, int *unknownTarget) {
  const Value *C = CB.getCalledOperand()->stripPointerCasts();
  if (auto *F = dyn_cast<Function>(C)) return {F};
  std::vector<const Function *> r;
  if (planted(Mutant::LosesIndirectCalls)) return r;
  for (Cell c : pts(C)) {
    if (Objs[c.obj].kind == Object::Func) r.push_back(cast<Function>(Objs[c.obj].v));
    else if (Objs[c.obj].kind == Object::Unknown && unknownTarget) *unknownTarget = c.obj;
  }
  return r;
}

// Binds the argument of the functions f may be, and adds them to run.
void PointsTo::addEntries(const Pts &f, const Pts &arg, Functions &run, bool *hidden) {
  for (Cell c : f) {
    const Function *E = function(c.obj);
    if (hidden && (E ? E->isDeclaration() && !Externals::noEffect(E->getName()) : Objs[c.obj].kind == Object::Unknown)) *hidden = true;
    if (!E) continue;
    run.insert(E);
    if (E->arg_size()) add(E->getArg(0), arg);
  }
}

// std::thread passes a unique_ptr to a state object. The new thread calls the
// state's virtual _M_run, then deletes the state. So every function in the
// state's vtable counts as an entry.
//
// Shared helpers such as unique_ptr<_State> merge pointers, so states of other
// threads may show up too. libstdc++ allocates the state in the function that
// calls _M_start_thread. If any state comes from that function, only those count.
std::vector<Functions> PointsTo::stdThreadEntries(const CallBase &CB, bool *hidden) {
  Pts states, here;
  for (Cell u : pts(CB.getArgOperand(1))) merge(states, load(u, 8));
  for (Cell s : states)
    if (auto *A = dyn_cast_or_null<Instruction>(Objs[s.obj].v); A && A->getFunction() == CB.getFunction()) here.insert(s);
  std::vector<Functions> r;
  for (Cell s : here.empty() ? states : here) {
    Functions run;
    for (Cell vp : load(s, 8)) addEntries(load({vp.obj, AnyOffset}, 8), {s}, run, hidden);
    if (!run.empty()) r.push_back(run);
  }
  return r;
}

std::vector<Functions> PointsTo::spawned(const CallBase &CB, bool *hidden) {
  std::vector<Functions> r;
  for (const Function *F : targets(CB)) {
    StringRef N = F->getName();
    if (!F->isDeclaration() || external(CB, *F).kind != External::StartsThread) continue;
    if (N != "pthread_create" && N != "thrd_create") {
      for (Functions &run : stdThreadEntries(CB, hidden)) r.push_back(std::move(run));
      continue;
    }
    unsigned a = N == "pthread_create" ? 2 : 1; // the entry, then its argument
    Functions es;
    addEntries(pts(CB.getArgOperand(a)), pts(CB.getArgOperand(a + 1)), es, hidden);
    for (const Function *E : es) {
      r.push_back({E});
      changed |= insert(ThreadRets, Ret.lookup(E));
    }
  }
  return r;
}

Pts PointsTo::atExit(const CallBase &CB, External::Kind k) {
  return k == External::AtThreadExit ? pts(CB.getArgOperand(0)) : k == External::SetsKey ? KeyDtors : Pts();
}

Pts PointsTo::runs(const CallBase &CB, External::Kind k) {
  if (k == External::RunsDtors) return ThrowDtors;
  if (k != External::RunsOnce) return atExit(CB, k);
  // libstdc++'s __once_proxy runs the function std::call_once stored in
  // __once_call.
  Pts r;
  for (Cell c : pts(CB.getArgOperand(1))) {
    const Function *I = function(c.obj);
    if (!I || I->getName() != "__once_proxy") r.insert(c);
    else if (auto *V = M.getNamedGlobal("_ZSt11__once_call")) merge(r, load({obj(Object::Global, V), 0}, 8));
  }
  return r;
}

// Binds the first argument of the function c may be.
void PointsTo::bind(Cell c, const Pts &arg) {
  if (const Function *F = function(c.obj); F && F->arg_size()) add(F->getArg(0), arg);
}

void PointsTo::unknownCall(const CallBase &CB, const std::string &what) {
  std::string why = what + " at " + SourceNames::place(CB);
  if (!CB.getType()->isVoidTy()) add(&CB, unknownPts(why));
  for (const Use &A : CB.args()) escape(pts(A.get()), why);
}

void PointsTo::externalCall(const CallBase &CB, const Function &F) {
  const External &X = external(CB, F);
  auto arg = [&](unsigned i) { return pts(CB.getArgOperand(i)); };
  switch (X.kind) {
  case External::Unknown:
    // The handler runs in any later allocation.
    if (F.getName() == "_ZSt15set_new_handlerPFvvE") giveUp("std::set_new_handler at " + SourceNames::place(CB));
    return unknownCall(CB, X.what);
  case External::None:
    if (F.isIntrinsic() && !CB.getType()->isVoidTy()) // arithmetic on integers that hold pointers, or a load
      for (unsigned i = 0; i < CB.arg_size(); ++i) {
        add(&CB, shift(arg(i), AnyOffset));
        if (i < 64 && X.reads >> i & 1)
          for (Cell c : arg(i)) add(&CB, load({c.obj, AnyOffset}, 1));
      }
    return;
  case External::ReturnsArg: return add(&CB, arg(0));
  case External::ReturnsInto: return add(&CB, shift(arg(0), AnyOffset));
  case External::Copies: {
    if (planted(Mutant::LosesMemcpy) && F.isIntrinsic()) return;
    uint64_t n = External::fixedLength;
    if (X.length >= 0) {
      auto *Len = dyn_cast<ConstantInt>(CB.getArgOperand(X.length));
      n = Len ? Len->getZExtValue() : 0;
    }
    for (auto [d, s] : X.copies) copy(CB.getArgOperand(d), CB.getArgOperand(s), n);
    return;
  }
  case External::Allocates: return add(&CB, {{obj(Object::Heap, &CB), 0}});
  case External::Reallocates: {
    Cell h{obj(Object::Heap, &CB), 0};
    add(&CB, {h});
    for (Cell c : arg(0)) store(h, 1, load({c.obj, AnyOffset}, 1));
    return;
  }
  case External::ErrorCategory: return add(&CB, {{catObj, 0}});
  case External::NewException: return add(&CB, {{excObj, 0}});
  case External::Throws:
    changed |= insert(ThrowDtors, arg(2));
    if (CB.getType()->isPointerTy()) add(&CB, {{excObj, AnyOffset}}); // the exception's header
    return;
  case External::Catches:
    add(&CB, shift(arg(0), AnyOffset));
    // A handler for a pointer type gets the thrown pointer itself.
    for (Cell c : arg(0)) add(&CB, load({c.obj, AnyOffset}, 8));
    return;
  case External::RunsDtors:
    for (Cell c : ThrowDtors) bind(c, {{excObj, AnyOffset}});
    return;
  case External::CurrentException:
    for (Cell c : arg(0)) store(c, 8, {{excObj, 0}});
    return;
  case External::WrapsException:
    for (Cell c : arg(0)) store(c, 8, arg(1));
    return;
  case External::MakesResultBase:
    if (auto *V = M.getNamedGlobal("_ZTVNSt13__future_base12_Result_baseE"))
      for (Cell c : arg(0)) store(c, 8, {{obj(Object::Global, V), 16}});
    return;
  case External::StartsThread: spawned(CB); return;
  case External::EndsThread: changed |= insert(ThreadRets, arg(0)); return;
  case External::JoinsThread:
    if (CB.arg_size() == 2)
      for (Cell c : arg(1)) store(c, 8, ThreadRets);
    return;
  case External::RunsOnce: return;
  case External::MakesKey: changed |= insert(KeyDtors, arg(1)); return;
  case External::GetsKey: return add(&CB, KeyVals);
  case External::SetsKey: changed |= insert(KeyVals, arg(1)); [[fallthrough]];
  case External::AtThreadExit:
    for (Cell c : atExit(CB, X.kind)) bind(c, arg(1));
    return;
  case External::VarArgs:
    giveUp("variadic function " + demangle(CB.getFunction()->getName().str()));
    return;
  }
}

void PointsTo::call(const CallBase &CB) {
  const Value *Callee = CB.getCalledOperand()->stripPointerCasts();
  if (isa<InlineAsm>(Callee)) {
    if (External X = Externals::inlineAsm(CB); !X.effectsKnown) giveUp(X.what + " at " + SourceNames::place(CB));
    if (CB.getType()->isVoidTy()) return;
    for (const Use &A : CB.args()) add(&CB, pts(A.get())); // it may return its inputs
    if (settled && holdsPointer(CB.getType()) && pts(&CB).empty())
      add(&CB, unknownPts("a pointer from inline assembly at " + SourceNames::place(CB)));
    return;
  }
  int unknownTarget = -1;
  for (const Function *F : targets(CB, &unknownTarget)) {
    if (!F->isDeclaration()) {
      for (unsigned i = 0; i < CB.arg_size(); ++i) {
        // The callee's copy of a struct passed by value is taken as the same object.
        if (CB.isByValArgument(i))
          for (Cell c : pts(CB.getArgOperand(i))) Objs[c.obj].copied = true;
        if (i < F->arg_size()) add(F->getArg(i), pts(CB.getArgOperand(i)));
        else if (F->isVarArg()) escape(pts(CB.getArgOperand(i)), "passed to variadic function " + demangle(F->getName().str()));
      }
      if (!CB.getType()->isVoidTy()) add(&CB, Ret.lookup(F));
      continue;
    }
    externalCall(CB, *F);
  }
  if (unknownTarget >= 0) unknownCall(CB, "call through " + Objs[unknownTarget].why);
}

void PointsTo::step(const Instruction &I) {
  if (auto *A = dyn_cast<AllocaInst>(&I)) return add(&I, {{obj(Object::Stack, A), 0}});
  if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
    APInt Off(DL.getIndexTypeSizeInBits(G->getType()), 0);
    bool ok = G->accumulateConstantOffset(DL, Off);
    add(&I, shift(pts(G->getPointerOperand()), ok ? Off.getSExtValue() : AnyOffset));
    for (const Use &Idx : G->indices()) add(&I, shift(pts(Idx.get()), AnyOffset));
    return;
  }
  if (auto *C = dyn_cast<CastInst>(&I)) {
    Pts p = pts(C->getOperand(0));
    if (isa<IntToPtrInst>(C) && p.empty() && settled && !isa<ConstantInt>(C->getOperand(0)))
      p = unknownPts("an integer converted to a pointer at " + SourceNames::place(I));
    return add(&I, p);
  }
  if (auto *Ph = dyn_cast<PHINode>(&I)) {
    for (const Use &U : Ph->incoming_values()) add(&I, pts(U.get()));
    return;
  }
  if (auto *S = dyn_cast<SelectInst>(&I)) {
    add(&I, pts(S->getTrueValue()));
    return add(&I, pts(S->getFalseValue()));
  }
  if (auto *L = dyn_cast<LoadInst>(&I)) {
    for (Cell c : pts(L->getPointerOperand())) {
      Pts p = load(c, DL.getTypeStoreSize(L->getType()));
      // Uninstrumented code may set it.
      if (auto *G = dyn_cast_or_null<GlobalVariable>(Objs[c.obj].v); settled && p.empty() && G && !G->isConstant() &&
                                                                     !G->hasLocalLinkage() && holdsPointer(L->getType()))
        p = unknownPts("external variable " + G->getName().str());
      add(&I, p);
    }
    return;
  }
  if (auto *S = dyn_cast<StoreInst>(&I)) {
    if (planted(Mutant::LosesStoresThroughLoadedPointers) && isa<LoadInst>(S->getPointerOperand())) return;
    Pts v = pts(S->getValueOperand());
    for (Cell c : pts(S->getPointerOperand())) store(c, DL.getTypeStoreSize(S->getValueOperand()->getType()), v);
    return;
  }
  if (auto *R = dyn_cast<AtomicRMWInst>(&I)) {
    uint64_t n = DL.getTypeStoreSize(R->getType());
    Pts v = pts(R->getValOperand());
    for (Cell c : pts(R->getPointerOperand())) {
      Pts old = load(c, n);
      add(&I, old);
      if (R->getOperation() == AtomicRMWInst::Xchg) store(c, n, v);
      else store(c, n, shift(v, AnyOffset)), store(c, n, shift(old, AnyOffset));
    }
    return;
  }
  if (auto *X = dyn_cast<AtomicCmpXchgInst>(&I)) {
    uint64_t n = DL.getTypeStoreSize(X->getCompareOperand()->getType());
    Pts v = pts(X->getNewValOperand());
    for (Cell c : pts(X->getPointerOperand())) {
      add(&I, load(c, n));
      store(c, n, v);
    }
    return;
  }
  if (auto *CB = dyn_cast<CallBase>(&I)) return call(*CB);
  if (auto *R = dyn_cast<ReturnInst>(&I)) {
    if (Value *V = R->getReturnValue()) {
      changed |= insert(Ret[I.getFunction()], pts(V));
    }
    return;
  }
  if (isa<LandingPadInst>(&I)) return add(&I, {{excObj, AnyOffset}});
  if (isa<VAArgInst>(&I)) {
    giveUp("variadic function " + demangle(I.getFunction()->getName().str()));
    return;
  }
  if (isa<CmpInst>(&I) || I.getType()->isVoidTy()) return;
  bool keep = isa<ExtractValueInst>(&I) || isa<InsertValueInst>(&I) || isa<ExtractElementInst>(&I) ||
              isa<InsertElementInst>(&I) || isa<ShuffleVectorInst>(&I) || isa<FreezeInst>(&I);
  for (const Use &U : I.operands()) add(&I, keep ? pts(U.get()) : shift(pts(U.get()), AnyOffset));
}

void PointsTo::initGlobal(int o, const Constant *C, int64_t off) {
  if (auto *S = dyn_cast<ConstantStruct>(C)) {
    const StructLayout *SL = DL.getStructLayout(S->getType());
    for (unsigned i = 0; i < S->getNumOperands(); ++i)
      initGlobal(o, S->getOperand(i), off + SL->getElementOffset(i));
    return;
  }
  if (isa<ConstantArray>(C) || isa<ConstantVector>(C)) {
    for (unsigned i = 0; i < C->getNumOperands(); ++i) {
      auto *E = cast<Constant>(C->getOperand(i));
      initGlobal(o, E, off + i * DL.getTypeAllocSize(E->getType()));
    }
    return;
  }
  store({o, off}, DL.getTypeStoreSize(C->getType()), constPts(C));
}

void PointsTo::initGlobals() {
  for (GlobalVariable &G : M.globals()) {
    int o = obj(Object::Global, &G);
    if (G.hasInitializer()) initGlobal(o, G.getInitializer(), 0);
    else if (!Externals::opaqueVariable(G.getName()))
      escape({{o, 0}}, "external variable " + G.getName().str());
  }
}

void PointsTo::solve() {
  initGlobals();
  size_t insts = 0;
  for (const Function &F : M) insts += F.getInstructionCount();
  // Twice to a fixpoint: once settled, integers without pointees become unknown.
  for (bool last : {false, true}) {
    settled = last;
    do {
      changed = false;
      for (const Function &F : M)
        for (const Instruction &I : instructions(F)) step(I);
      spreadEscapes();
      // Imprecision feeds on itself (one function's pointers merged for all
      // its callers): past this the analysis would cost more than it saves.
      size_t cells = 0;
      for (auto &[v, p] : P) cells += p.size();
      if (cells > 20 * insts + 100000) {
        giveUp("the program is too large for the pointer analysis");
        return;
      }
    } while (changed);
  }
  for (Object &o : Objs)
    if (o.kind == Object::Stack) o.shared = o.copied || !o.escaped.empty() || PointerMayBeCaptured(o.v, true);
}

} // namespace adbg
