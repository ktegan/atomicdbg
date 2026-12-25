// Which atomic reads need promises under --model c++.
//
// Take a read r in thread R. A promise lets r read a write that runs later. It
// is needed only if that write may depend on r. Otherwise the search finds the
// same execution by running the write first.
//
// Another thread's write can depend on r only through what R does after r:
//  * R writes something that another thread reads.
//  * R starts a thread.
//  * R ends, and a thread that joined it then does one of these.
// If none of them can happen, r needs no promises. "After" is in program
// order, through calls and returns.
//
// Open promises are most of the cost of the search in loops, such as a seqlock
// reader's: each stays open until every thread that could keep it finishes.
//
// PointsTo.h says which memory each pointer may reach. A verdict that depends
// on something it cannot follow is Unknown, with the reason.
//
// The analysis assumes two things:
//  * The module is the whole instrumented program. The runtime checks that
//    only one module registered.
//  * Uninstrumented code calls back into the module only through function
//    pointers it was given. Of the module's variables, it uses those it was
//    given, and sets external pointers that the module leaves null.

#include "PromiseAnalysis.h"
#include "Mutant.h"
#include "PointsTo.h"
#include "SourceNames.h"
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

// A function that a thread of a test starts in.
struct Entry {
  const Function *f;
  bool several; // may run in more than one thread at once
};

class PromiseAnalysis {
  Module &M;
  PointsTo PT;
  std::map<const Instruction *, Effects> Local;    // of the instruction alone
  DenseMap<const Function *, Effects> Summary;     // of the function and all it calls
  DenseMap<const Function *, Effects> AfterReturn; // of what runs after it returns: the rest of every caller
  std::map<const Function *, Effects> AfterJoin;   // of what runs after a join in it
  std::vector<const Function *> Callbacks;         // that code the analysis cannot see may call
  std::vector<const Function *> Roots;             // main and the test functions
  std::vector<Functions> Threads;                  // per started thread, the entries it runs in turn
  std::map<const Function *, Functions> Spawns;    // the entries that its calls start
  std::map<const Function *, Functions> Reach;     // the functions an entry runs, through calls

public:
  explicit PromiseAnalysis(Module &M) : M(M), PT(M) {
    if (!PT.gaveUp().empty()) return;
    for (const Function &F : M)
      if (!PT.calledBack(F).empty()) Callbacks.push_back(&F);
    summarise();
    threads();
    continuations();
    if (!planted(Mutant::IgnoresJoins)) joined();
  }

  ReadVerdict verdict(const Instruction &I);

private:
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
        if (!X.effectsKnown) unk(PT.unknown(X.what + " at " + SourceNames::place(I)));
        for (Cell c : PT.runs(*CB, X.kind)) {
          const Function *D = PT.function(c.obj);
          if (PT.object(c.obj).kind == Object::Unknown) unk(c.obj);
          if (!D || !D->isDeclaration() || Externals::noEffect(D->getName())) continue;
          if (Externals::errorDtor(D->getName())) exception();
          else unk(PT.unknown("call to " + demangle(D->getName().str()) + " through the one at " + SourceNames::place(I)));
        }
      }
      if (unknownTarget >= 0) unk(unknownTarget);
    }
    return e;
  }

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
    if (!planted(Mutant::IgnoresCallees))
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
    if (planted(Mutant::IgnoresBranchesAndLoops)) work.clear();
    while (!work.empty()) {
      const BasicBlock *B = work.back();
      work.pop_back();
      if (!seen.insert(B).second) continue;
      for (const Instruction &I : *B) e.add(run(I));
      work.insert(work.end(), succ_begin(B), succ_end(B));
    }
    return e;
  }

  // --- what runs after a function returns ---

  struct Call { const Instruction *I; const Function *callee; };
  std::vector<Call> calls() {
    std::vector<Call> r;
    for (const Function &F : M)
      for (const Instruction &I : instructions(F))
        for (const Function *C : callees(I)) r.push_back({&I, C});
    return r;
  }

  void addCallbacks() {
    for (const Function *F : Callbacks) {
      Effects &a = AfterReturn[F];
      a.unknown = PT.unknown("called back by " + PT.calledBack(*F));
      a.rd.insert(a.unknown);
      a.wr.insert(a.unknown);
    }
  }

  // What a thread runs besides its first entry.
  void addThreadEnds() {
    // It runs its entries in turn (std::thread: _M_run, then the state's destructor).
    for (auto &Es : Threads)
      for (const Function *E : Es)
        for (const Function *E2 : Es) AfterReturn[E].add(Summary[E2]);
    // Thread-local destructors run after everything else in their thread.
    std::vector<const Function *> entries = Roots;
    for (auto &Es : Threads) entries.insert(entries.end(), Es.begin(), Es.end());
    for (const Function &F : M)
      for (const Instruction &I : instructions(F))
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          std::vector<const Function *> ds;
          for (const Function *C : PT.targets(*CB))
            if (C->isDeclaration()) defined(PT.atExit(*CB, PT.external(*CB, *C).kind), ds);
          for (const Function *D : ds)
            for (const Function *E : entries)
              if (reach(E).count(&F)) AfterReturn[E].add(Summary[D]);
        }
  }

  void continuations() {
    const std::vector<Call> sites = calls();
    std::map<const Instruction *, Effects> rest; // of the caller, after the call
    for (auto &[I, C] : sites)
      if (!rest.count(I)) rest[I] = after(I);
    addCallbacks();
    addThreadEnds();
    if (planted(Mutant::IgnoresCallers)) return;
    for (bool grew = true; grew;) {
      grew = false;
      for (auto &[I, C] : sites) {
        Effects e = rest[I];
        e.add(AfterReturn[I->getFunction()]);
        grew |= AfterReturn[C].add(e);
      }
    }
  }

  // --- threads ---

  void threads() {
    for (const Function &F : M) {
      if (F.getName() == "main" && !F.isDeclaration()) Roots.push_back(&F);
      for (const Instruction &I : instructions(F))
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          const Function *C = CB->getCalledFunction();
          if (C && C->getName() == "__adbg_register_test" && CB->arg_size() == 2)
            for (Cell c : PT.pts(CB->getArgOperand(1)))
              if (const Function *T = PT.function(c.obj)) Roots.push_back(T);
          bool hidden = false;
          for (auto &run : PT.spawned(*CB, &hidden)) {
            Spawns[&F].insert(run.begin(), run.end());
            Threads.push_back(run);
          }
          if (hidden) PT.giveUp("a thread with an unknown entry starts at " + SourceNames::place(I));
        }
    }
  }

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
        e.add(AfterReturn[&F]);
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
        for (const Instruction &I : instructions(*F)) {
          for (const Function *C : callees(I)) work.push_back(C);
          if (Local[&I].unknown >= 0) work.insert(work.end(), Callbacks.begin(), Callbacks.end());
        }
      }
    }
    return it->second;
  }

  // The thread entries of a test with root X. X comes first.
  std::vector<Entry> threadEntries(const Function *X) {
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
    std::vector<Entry> r;
    for (const Function *E : order) r.push_back({E, multi[E]});
    return r;
  }

  // How effects a of a thread that starts in E reach another thread of a test
  // with these entries; "" if they do not. Sets why if the analysis cannot tell.
  std::string reachesOtherThread(const Effects &a, const Entry &E, const std::vector<Entry> &entries, std::string &why) {
    for (auto &[E2, several2] : entries) {
      if (E2 == E.f && (!E.several || planted(Mutant::IgnoresOwnReads))) continue;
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
};

ReadVerdict PromiseAnalysis::verdict(const Instruction &I) {
  if (!PT.gaveUp().empty()) return {Verdict::Unknown, PT.gaveUp()};
  const Function *F = I.getFunction();
  Effects a = run(I);
  a.rd.clear();
  a.add(after(&I));
  a.add(AfterReturn[F]);
  bool reached = false;
  std::string why;
  for (const Function *X : Roots) {
    const std::vector<Entry> entries = threadEntries(X);
    for (const Entry &E : entries) {
      if (!reach(E.f).count(F)) continue;
      reached = true;
      if (a.spawn) return {Verdict::Keep, "a thread starts after the read"};
      if (std::string s = reachesOtherThread(a, E, entries, why); !s.empty()) return {Verdict::Keep, s};
      if (E.f == X) continue; // the test's own thread is not joined
      for (const Entry &J : entries)
        for (const Function *G : reach(J.f)) {
          auto j = AfterJoin.find(G);
          if (j == AfterJoin.end()) continue;
          if (j->second.spawn) return {Verdict::Keep, "a thread starts after a join"};
          if (std::string s = reachesOtherThread(j->second, J, entries, why); !s.empty())
            return {Verdict::Keep, "after a join, " + demangle(J.f->getName().str()) + " " + s};
        }
    }
  }
  // Unknown only now: a write that another thread is known to read decides first.
  if (a.unknown >= 0) return {Verdict::Unknown, PT.object(a.unknown).why};
  if (!reached) return {Verdict::Unknown, "not reached from a test function"};
  if (!why.empty()) return {Verdict::Unknown, why};
  return {Verdict::Prune, ""};
}

} // namespace

DenseMap<const Instruction *, ReadVerdict>
analysePromises(Module &M) {
  PromiseAnalysis A(M);
  DenseMap<const Instruction *, ReadVerdict> r;
  const char *logPath = getenv("ADBG_ANALYSIS_LOG"); // appends "source verdict reason" per read
  FILE *log = logPath ? fopen(logPath, "a") : nullptr;
  for (const Function &F : M)
    for (const Instruction &I : instructions(F)) {
      bool read = (isa<LoadInst>(I) && cast<LoadInst>(I).isAtomic()) || isa<AtomicRMWInst>(I) ||
                  isa<AtomicCmpXchgInst>(I);
      if (!read) continue;
      ReadVerdict v = A.verdict(I);
      if (planted(Mutant::PrunesEveryRead) && v.v == Verdict::Keep) v = {Verdict::Prune, ""};
      r[&I] = v;
      if (log)
        fprintf(log, "%s %s %s\n", SourceNames::place(I).c_str(),
                v.v == Verdict::Prune ? "prune" : v.v == Verdict::Keep ? "keep" : "unknown", v.why.c_str());
    }
  if (log) fclose(log);
  return r;
}

} // namespace adbg
