// Which atomic reads need promises under --model c++.
//
// A read r of thread R takes a value from a later write only if that write
// depends on r. The dependency leaves R through a write that another thread
// reads, a thread that R starts, or a join of R. So r needs no promises if
// two things hold for what R does after r, and for what any thread does after
// a join. "After" is in program order, through calls and returns.
//  * No other thread reads what it may write.
//  * It starts no thread.
// A promise stays open until every thread that could keep it finishes. In
// loops, such as a seqlock reader's, that is most of the cost of the search.
//
// PointsTo.h says which memory each pointer may reach. A verdict that depends
// on something it cannot follow is Unknown, with the reason.
//
// The analysis assumes two things:
//  * The module is the whole instrumented program. The runtime checks that
//    only one module registered.
//  * Uninstrumented code calls back into the module only through function
//    pointers it was given.
//
// ADBG_ANALYSIS_MUTANT=n plants bug n, to check that the differential tests
// (validate/fuzz.py) catch analysis bugs: 1 stores through loaded pointers
// lost, 2 a thread's own reads ignored, 3 memcpy lost, 4 indirect calls lost,
// 5 callees' effects lost, 6 branches and loops after the read ignored, 7
// callers' rest ignored, 8 every read pruned, 9 joins ignored.

#include "PromiseAnalysis.h"
#include "PointsTo.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include <cstdio>
#include <cstdlib>

using namespace llvm;

namespace adbg {
namespace {

struct Effects {
  std::set<int> rd, wr; // objects read and written
  bool spawn = false;   // starts a thread
  int unknown = -1;     // an Unknown object: calls code the analysis cannot see (also in rd and wr)
  bool add(const Effects &o) {
    size_t n = rd.size() + wr.size();
    rd.insert(o.rd.begin(), o.rd.end());
    wr.insert(o.wr.begin(), o.wr.end());
    bool grew = rd.size() + wr.size() != n || (o.spawn && !spawn) || (o.unknown >= 0 && unknown < 0);
    spawn |= o.spawn;
    if (unknown < 0) unknown = o.unknown;
    return grew;
  }
};

struct ReadVerdicts {
  Module &M;
  PointsTo::Where where;
  int mutant;
  PointsTo PT;

  ReadVerdicts(Module &M, PointsTo::Where where, int mutant) : M(M), where(where), mutant(mutant), PT(M, where, mutant) {
    PT.solve();
    if (!PT.giveUp.empty()) return;
    summarise();
    threads();
    continuations();
    if (mutant != 9) joined();
  }

  // --- effects ---

  std::set<int> objs(const Value *Ptr) {
    std::set<int> r;
    for (Cell c : PT.pts(Ptr))
      if (const Object &o = PT.object(c.obj); o.shared && o.kind != Object::Func) r.insert(c.obj);
    return r;
  }

  // Effects of I itself, without those of the module's functions it calls.
  Effects local(const Instruction &I) {
    Effects e;
    auto rd = [&](const Value *P) { auto s = objs(P); e.rd.insert(s.begin(), s.end()); };
    auto wr = [&](const Value *P) { auto s = objs(P); e.wr.insert(s.begin(), s.end()); };
    auto unk = [&](int u) {
      e.unknown = u;
      e.rd.insert(u);
      e.wr.insert(u);
    };
    auto exception = [&] { e.rd.insert(PT.exceptions()), e.wr.insert(PT.exceptions()); };
    if (auto *L = dyn_cast<LoadInst>(&I)) rd(L->getPointerOperand());
    else if (auto *S = dyn_cast<StoreInst>(&I)) wr(S->getPointerOperand());
    else if (auto *R = dyn_cast<AtomicRMWInst>(&I)) rd(R->getPointerOperand()), wr(R->getPointerOperand());
    else if (auto *X = dyn_cast<AtomicCmpXchgInst>(&I)) rd(X->getPointerOperand()), wr(X->getPointerOperand());
    else if (auto *CB = dyn_cast<CallBase>(&I)) {
      int unknownTarget = -1;
      for (const Function *F : PT.targets(*CB, &unknownTarget)) {
        if (!F->isDeclaration()) continue;
        const External &X = PT.external(*CB, *F);
        for (unsigned i = 0; i < CB->arg_size() && i < 64; ++i) {
          if (X.reads >> i & 1) rd(CB->getArgOperand(i));
          if (X.writes >> i & 1) wr(CB->getArgOperand(i));
        }
        e.spawn |= X.kind == External::StartsThread;
        if (X.exception) exception();
        if (!X.effectsKnown) unk(PT.unknown(X.what + " at " + where(&I)));
        for (Cell c : PT.runs(*CB, X.kind)) {
          const Function *D = PT.function(c.obj);
          if (PT.object(c.obj).kind == Object::Unknown) unk(c.obj);
          if (!D || !D->isDeclaration() || Externals::noEffect(D->getName())) continue;
          if (Externals::errorDtor(D->getName())) exception();
          else unk(PT.unknown("call to " + demangle(D->getName().str()) + " through the one at " + where(&I)));
        }
      }
      if (unknownTarget >= 0) unk(unknownTarget);
    }
    return e;
  }

  DenseMap<const Function *, Effects> Summary; // F and everything it calls
  std::map<const Instruction *, Effects> Local;

  // Adds the module's functions in p to r.
  void defined(const Pts &p, std::vector<const Function *> &r) {
    for (Cell c : p)
      if (const Function *F = PT.function(c.obj); F && !F->isDeclaration()) r.push_back(F);
  }

  std::vector<const Function *> callees(const Instruction &I) {
    std::vector<const Function *> r;
    if (auto *CB = dyn_cast<CallBase>(&I))
      if (!isa<InlineAsm>(CB->getCalledOperand()))
        for (const Function *F : PT.targets(*CB)) {
          if (!F->isDeclaration()) r.push_back(F);
          else defined(PT.runs(*CB, PT.external(*CB, *F).kind), r);
        }
    return r;
  }

  // Effects of running I, including the functions it calls.
  Effects run(const Instruction &I) {
    Effects e = Local[&I];
    if (mutant != 5)
      for (const Function *F : callees(I)) e.add(Summary[F]);
    return e;
  }

  void summarise() {
    for (const Function &F : M)
      for (const Instruction &I : instructions(F)) Local[&I] = local(I);
    for (bool grew = true; grew;) {
      grew = false;
      for (const Function &F : M)
        for (const Instruction &I : instructions(F)) {
          Effects e = run(I); // before Summary[&F]: run may grow Summary
          grew |= Summary[&F].add(e);
        }
    }
  }

  // Effects of the instructions that may run after `from` in its function
  // (strictly after it, unless a loop brings it round again).
  Effects after(const Instruction *from) {
    Effects e;
    for (const Instruction *I = from->getNextNode(); I; I = I->getNextNode()) e.add(run(*I));
    std::set<const BasicBlock *> seen;
    std::vector<const BasicBlock *> work(succ_begin(from->getParent()), succ_end(from->getParent()));
    if (mutant == 6) work.clear();
    while (!work.empty()) {
      const BasicBlock *B = work.back();
      work.pop_back();
      if (!seen.insert(B).second) continue;
      for (const Instruction &I : *B) e.add(run(I));
      work.insert(work.end(), succ_begin(B), succ_end(B));
    }
    return e;
  }

  // Effects of what runs after F returns: the rest of every caller.
  DenseMap<const Function *, Effects> Cont;
  void continuations() {
    std::vector<std::pair<const Instruction *, const Function *>> calls; // call site, callee
    for (const Function &F : M)
      for (const Instruction &I : instructions(F))
        for (const Function *C : callees(I)) calls.push_back({&I, C});
    std::map<const Instruction *, Effects> rest;
    for (auto &[I, C] : calls)
      if (!rest.count(I)) rest[I] = after(I);
    for (const Function &F : M)
      if (std::string why = PT.calledBack(F); !why.empty()) {
        Effects &c = Cont[&F];
        c.unknown = PT.unknown("called back by " + why);
        c.rd.insert(c.unknown);
        c.wr.insert(c.unknown);
      }
    // A thread runs its entries in turn (std::thread: _M_run, then the
    // state's destructor).
    for (auto &Es : Runs)
      for (const Function *E : Es)
        for (const Function *E2 : Es) Cont[E].add(Summary[E2]);
    // Thread-local destructors run after everything else in their thread.
    std::vector<const Function *> entries = roots;
    for (auto &Es : Runs) entries.insert(entries.end(), Es.begin(), Es.end());
    for (const Function &F : M)
      for (const Instruction &I : instructions(F))
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          std::vector<const Function *> ds;
          for (const Function *C : PT.targets(*CB))
            if (C->isDeclaration()) defined(PT.atExit(*CB, PT.external(*CB, *C).kind), ds);
          for (const Function *D : ds)
            for (const Function *E : entries)
              if (reach(E).count(&F)) Cont[E].add(Summary[D]);
        }
    if (mutant == 7) return;
    for (bool grew = true; grew;) {
      grew = false;
      for (auto &[I, C] : calls) {
        Effects e = rest[I];
        e.add(Cont[I->getFunction()]);
        grew |= Cont[C].add(e);
      }
    }
  }

  // --- threads ---

  std::vector<const Function *> roots;
  std::map<const Function *, Functions> Reach;  // functions an entry runs, through calls
  std::map<const Function *, Functions> Spawns; // entries a function's spawn calls start
  std::vector<Functions> Runs;                  // entries one thread runs in turn

  void threads() {
    for (const Function &F : M) {
      if (F.getName() == "main" && !F.isDeclaration()) roots.push_back(&F);
      for (const Instruction &I : instructions(F))
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          const Function *C = CB->getCalledFunction();
          if (C && C->getName() == "__adbg_register_test" && CB->arg_size() == 2)
            for (Cell c : PT.pts(CB->getArgOperand(1)))
              if (const Function *T = PT.function(c.obj)) roots.push_back(T);
          bool hidden = false;
          for (auto &run : PT.spawned(*CB, &hidden)) {
            Spawns[&F].insert(run.begin(), run.end());
            Runs.push_back(run);
          }
          if (hidden && PT.giveUp.empty()) PT.giveUp = "a thread with an unknown entry starts at " + where(&I);
        }
    }
  }

  // Per function, the effects of what runs after a join in it.
  std::map<const Function *, Effects> AfterJoin;
  void joined() {
    for (const Function &F : M)
      for (const Instruction &I : instructions(F)) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB || none_of(PT.targets(*CB), [&](const Function *C) {
              return C->isDeclaration() && PT.external(*CB, *C).kind == External::JoinsThread;
            })) continue;
        Effects &e = AfterJoin[&F];
        e.add(Local[&I]); // pthread_join stores the thread's result
        e.add(after(&I));
        e.add(Cont[&F]);
      }
  }

  const Functions &reach(const Function *E) {
    auto [it, fresh] = Reach.try_emplace(E);
    if (fresh) {
      std::vector<const Function *> work{E};
      while (!work.empty()) {
        const Function *F = work.back();
        work.pop_back();
        if (F->isDeclaration() || !it->second.insert(F).second) continue;
        for (const Instruction &I : instructions(*F))
          for (const Function *C : callees(I)) work.push_back(C);
      }
    }
    return it->second;
  }

  // Thread entries of a test with root X (X first), and whether each may run
  // in more than one thread at once.
  std::vector<std::pair<const Function *, bool>> kinds(const Function *X) {
    std::map<const Function *, bool> multi{{X, false}};
    std::vector<const Function *> order{X}, work{X};
    while (!work.empty()) {
      const Function *E = work.back();
      work.pop_back();
      for (const Function *F : reach(E))
        for (const Function *S : Spawns[F]) {
          bool fresh = !multi.count(S);
          multi[S] = true; // spawned threads: taken as possibly several at once
          if (fresh) order.push_back(S), work.push_back(S);
        }
    }
    std::vector<std::pair<const Function *, bool>> r;
    for (const Function *E : order) r.push_back({E, multi[E]});
    return r;
  }

  // How effects a of a thread with entry E reach another thread of a test with
  // entries ks; "" if they do not. Sets why if the analysis cannot tell.
  std::string leaves(const Effects &a, const Function *E, bool multiE,
                     const std::vector<std::pair<const Function *, bool>> &ks, std::string &why) {
    for (auto &[E2, multi2] : ks) {
      if (E2 == E && (!multiE || mutant == 2)) continue;
      const Effects &o = Summary[E2];
      for (int w : a.wr) {
        if (PT.object(w).kind == Object::Unknown) {
          if (!o.rd.empty() && why.empty()) why = PT.object(w).why;
        } else if (o.rd.count(w))
          return "writes " + PT.name(w) + ", which " + demangle(E2->getName().str()) + " reads";
      }
      for (int r : o.rd)
        if (PT.object(r).kind == Object::Unknown && !a.wr.empty() && why.empty()) why = PT.object(r).why;
    }
    return "";
  }

  ReadVerdict verdict(const Instruction &I) {
    if (!PT.giveUp.empty()) return {Verdict::Unknown, PT.giveUp};
    const Function *F = I.getFunction();
    Effects a = run(I);
    a.rd.clear();
    a.add(after(&I));
    a.add(Cont[F]);
    // Code the analysis cannot see may run after the read; a known write
    // that another thread reads still keeps it.
    bool reached = false;
    std::string why;
    for (const Function *X : roots) {
      auto ks = kinds(X);
      for (auto &[E, multiE] : ks) {
        if (!reach(E).count(F)) continue;
        reached = true;
        if (a.spawn) return {Verdict::Keep, "a thread starts after the read"};
        if (std::string s = leaves(a, E, multiE, ks, why); !s.empty()) return {Verdict::Keep, s};
        if (E == X) continue; // the test's own thread is not joined
        for (auto &[J, multiJ] : ks)
          for (const Function *G : reach(J)) {
            auto j = AfterJoin.find(G);
            if (j == AfterJoin.end()) continue;
            if (j->second.spawn) return {Verdict::Keep, "a thread starts after a join"};
            if (std::string s = leaves(j->second, J, multiJ, ks, why); !s.empty())
              return {Verdict::Keep, "after a join, " + demangle(J->getName().str()) + " " + s};
          }
      }
    }
    if (a.unknown >= 0) return {Verdict::Unknown, PT.object(a.unknown).why};
    if (!reached) return {Verdict::Unknown, "not reached from a test function"};
    if (!why.empty()) return {Verdict::Unknown, why};
    return {Verdict::Prune, ""};
  }
};

} // namespace

DenseMap<const Instruction *, ReadVerdict>
analysePromises(Module &M, std::function<std::string(const Instruction *)> where) {
  const char *m = getenv("ADBG_ANALYSIS_MUTANT");
  ReadVerdicts A(M, where, m ? atoi(m) : 0);
  DenseMap<const Instruction *, ReadVerdict> r;
  const char *logPath = getenv("ADBG_ANALYSIS_LOG"); // appends "source verdict reason" per read
  FILE *log = logPath ? fopen(logPath, "a") : nullptr;
  for (const Function &F : M)
    for (const Instruction &I : instructions(F)) {
      bool read = (isa<LoadInst>(I) && cast<LoadInst>(I).isAtomic()) || isa<AtomicRMWInst>(I) ||
                  isa<AtomicCmpXchgInst>(I);
      if (!read) continue;
      ReadVerdict v = A.verdict(I);
      if (A.mutant == 8 && v.v == Verdict::Keep) v = {Verdict::Prune, ""};
      r[&I] = v;
      if (log)
        fprintf(log, "%s %s %s\n", where(&I).c_str(),
                v.v == Verdict::Prune ? "prune" : v.v == Verdict::Keep ? "keep" : "unknown", v.why.c_str());
    }
  if (log) fclose(log);
  return r;
}

} // namespace adbg
