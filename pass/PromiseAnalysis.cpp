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
// Points-to is inclusion-based (Andersen), context-insensitive and
// field-sensitive by byte offset. The abstract objects are globals, stack
// slots, allocation sites and functions. The analysis cannot follow calls to
// external functions it does not know, integers turned into pointers, or
// inline assembly. These yield an unknown object that may be any object. A
// verdict that depends on one is Unknown, with the reason.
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
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/TargetLibraryInfo.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Transforms/Utils/BuildLibCalls.h"
#include <cstdio>
#include <cstdlib>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <map>
#include <memory>
#include <optional>
#include <unordered_map>
#include <set>

using namespace llvm;

namespace adbg {
namespace {

constexpr int64_t Any = INT64_MIN; // an unknown offset into the object

struct Cell {
  int obj;
  int64_t off;
  bool operator<(const Cell &o) const { return obj != o.obj ? obj < o.obj : off < o.off; }
};
using Pts = std::set<Cell>;

struct Object {
  enum Kind { Global, Stack, Heap, Func, Unknown } kind;
  const Value *v;                                    // global, alloca, allocating call or function
  std::string why;                                   // Unknown: what the analysis could not follow
  std::map<int64_t, std::pair<uint64_t, Pts>> mem;   // contents: offset -> (bytes, pointers)
  std::string escaped;                               // reason, if code the analysis cannot see may reach it
  bool shared = true;                                // false for stack slots whose address is never captured
};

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

bool named(StringRef N, std::initializer_list<const char *> L) {
  for (const char *s : L)
    if (N == s) return true;
  return false;
}

bool starts(StringRef N) {
  return N == "pthread_create" || N == "thrd_create" || N.starts_with("_ZNSt6thread15_M_start_thread");
}
bool joins(StringRef N) { return named(N, {"pthread_join", "thrd_join", "_ZNSt6thread4joinEv"}); }
bool once(StringRef N) { return N == "pthread_once" || N == "call_once"; }
bool makesKey(StringRef N) { return N == "pthread_key_create" || N == "tss_create"; }
bool setsKey(StringRef N) { return N == "pthread_setspecific" || N == "tss_set"; }
bool getsKey(StringRef N) { return N == "pthread_getspecific" || N == "tss_get"; }

// External functions are unknown code unless modelled: by name here and in
// the analysis below, or by LLVM's model of the C library (libEffects).

// No effect on the test's memory, apart from the functions they run (runs).
// Those __cxa_atexit registers run at process exit, after the tests.
bool noEffect(StringRef N) {
  return N.starts_with("__adbg_") || (N.starts_with("_ZSt") && N.contains("__throw_")) || N.starts_with("_ZdlPv") ||
         N.starts_with("_ZdaPv") ||
         named(N, {"free", "putchar", "abort", "_exit", "__assert_fail", "_ZSt9terminatev",
                   "_ZSt21__glibcxx_assert_failPKciS0_S0_", "_ZNSt6thread6_StateD2Ev", "_ZNSt6thread4joinEv",
                   "_ZNSt13__future_base12_Result_baseD2Ev",
                   "_ZNSt6thread6detachEv", "pthread_self", "pthread_equal", "pthread_exit",
                   "pthread_key_delete", "pthread_setspecific", "pthread_getspecific", "thrd_current", "thrd_equal",
                   "thrd_exit", "thrd_detach", "thrd_yield", "tss_delete", "tss_set", "tss_get", "sched_yield", "usleep", "sleep", "rand",
                   "__cxa_throw", "__cxa_rethrow", "__cxa_begin_catch", "__cxa_end_catch", "__cxa_free_exception",
                   "__cxa_get_exception_ptr", "__cxa_current_exception_type", "__cxa_pure_virtual",
                   "__cxa_deleted_virtual", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length",
                   "__cxa_call_terminate", "__cxa_atexit", "__cxa_thread_atexit"});
}
bool allocates(StringRef N) {
  return N.starts_with("_Znwm") || N.starts_with("_Znam") ||
         named(N, {"malloc", "calloc", "aligned_alloc", "__cxa_allocate_exception"});
}
// The format's position for printf and fprintf; -1 for puts and fputs.
int printsFormat(StringRef N) {
  return N == "printf" ? 0 : N == "fprintf" ? 1 : N == "puts" || N == "fputs" ? -1 : -2;
}
// Only read what their pointer arguments point to: puts, fputs, and printf
// and fprintf with a constant format without %n.
bool readsArgs(const CallBase &CB, StringRef N) {
  // Futex waits, wakes and requeues (std::future, std::atomic::wait) read the
  // futex word. Syscall numbers are the host's, which the tests are built for.
  if (N.starts_with("_ZNSt28__atomic_futex_unsigned_base")) return true;
  if (N == "syscall" && CB.arg_size() >= 3) {
    auto *Nr = dyn_cast<ConstantInt>(CB.getArgOperand(0)), *Op = dyn_cast<ConstantInt>(CB.getArgOperand(2));
    if (!Nr || !Op || Nr->getSExtValue() != SYS_futex) return false;
    int64_t cmd = Op->getSExtValue() & FUTEX_CMD_MASK;
    return cmd == FUTEX_WAIT || cmd == FUTEX_WAKE || cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ||
           cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  }
  int f = printsFormat(N);
  if (f == -1) return true;
  if (f < 0 || (unsigned)f >= CB.arg_size()) return false;
  StringRef S;
  if (!getConstantStringInfo(CB.getArgOperand(f), S)) return false;
  for (size_t i = S.find('%'); i != StringRef::npos; i = S.find('%', i + 1)) {
    i = S.find_first_of("diouxXeEfFgGaAcspnm%", i + 1); // the conversion
    if (i == StringRef::npos || S[i] == 'n') return false;
  }
  return true;
}
// std::exception_ptr's functions in libstdc++. They read and write the
// exception_ptr and the exception's reference count; the last release runs
// the exception's destructor (throwDtors).
bool exceptionPtr(StringRef N) {
  return named(N, {"_ZSt17current_exceptionv", "_ZNSt15__exception_ptr13exception_ptrC1EPv",
                   "_ZNSt15__exception_ptr13exception_ptrC2EPv", "_ZNSt15__exception_ptr13exception_ptr9_M_addrefEv",
                   "_ZNSt15__exception_ptr13exception_ptr10_M_releaseEv",
                   "_ZSt17rethrow_exceptionNSt15__exception_ptr13exception_ptrE", "__cxa_init_primary_exception"});
}
// libstdc++'s error categories: static objects whose virtual functions only
// read their arguments and return library data (strings, categories).
bool category(StringRef N) {
  return named(N, {"_ZNSt3_V215system_categoryEv", "_ZNSt3_V216generic_categoryEv", "_ZSt15system_categoryv",
                   "_ZSt16generic_categoryv", "_ZSt15future_categoryv", "_ZSt17iostream_categoryv"});
}
// Copy constructors of std::logic_error and std::runtime_error: the vtable
// pointer and a reference-counted string, whose count is the library's. The
// copy's vtable is libstdc++'s (what() and the destructor: no effect here).
bool copiesError(StringRef N) {
  return named(N, {"_ZNSt11logic_errorC1ERKS_", "_ZNSt11logic_errorC2ERKS_", "_ZNSt13runtime_errorC1ERKS_",
                   "_ZNSt13runtime_errorC2ERKS_"});
}
// Destructors of the standard exceptions whose vtables solve() exempts: they
// release the exception's library-owned string.
bool errorDtor(StringRef N) {
  for (StringRef C : {"St9exception", "St9bad_alloc", "St20bad_array_new_length", "St11logic_error", "St12length_error",
                      "St12out_of_range", "St16invalid_argument", "St12future_error", "St13runtime_error",
                      "St11range_error", "St14overflow_error", "St12system_error"})
    for (StringRef D : {"D0Ev", "D1Ev", "D2Ev"})
      if (N == ("_ZN" + C + D).str()) return true;
  return false;
}
// Constructors of those exceptions from a message: a const char *, or a
// std::string of the C++11 or the old ABI. They read the message, and write
// the object's libstdc++ vtable and string.
bool errorCtor(StringRef N) {
  for (StringRef C : {"St11logic_error", "St12length_error", "St12out_of_range", "St16invalid_argument",
                      "St13runtime_error", "St11range_error", "St14overflow_error"})
    for (StringRef K : {"C1E", "C2E"})
      for (StringRef A : {"PKc", "RKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", "RKSs"})
        if (N == ("_ZN" + C + K + A).str()) return true;
  return false;
}
// Functions that read and write only bytes behind their pointer arguments,
// storing no pointers: std::string's in-place replace.
bool bytesOnly(StringRef N) { return N == "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE15_M_replace_coldEPcmPKcmm"; }
bool runsThrowDtors(StringRef N) {
  return N == "__cxa_end_catch" || N == "_ZNSt15__exception_ptr13exception_ptr10_M_releaseEv";
}
// libatomic's generic calls, for atomics that are not lock-free. Each is
// listed as the copies it makes (destination, source argument). Arg 0 is the
// size.
std::vector<std::pair<unsigned, unsigned>> atomicCopies(StringRef N) {
  if (N == "__atomic_load") return {{2, 1}};
  if (N == "__atomic_store") return {{1, 2}};
  if (N == "__atomic_exchange") return {{3, 1}, {1, 2}};
  if (N == "__atomic_compare_exchange") return {{2, 1}, {1, 3}};
  return {};
}
// Read and write what their pointer arguments point to (locks and
// the flag of pthread_once; nanosleep's remaining time).
bool locks(StringRef N) {
  return N.starts_with("pthread_mutex_") || N.starts_with("pthread_cond_") || N.starts_with("pthread_rwlock_") ||
         N.starts_with("pthread_spin_") || N.starts_with("sem_") || N.starts_with("__cxa_guard_") ||
         N.starts_with("mtx_") || N.starts_with("cnd_") || N == "nanosleep" || N == "thrd_sleep" || once(N);
}

bool holdsPointer(const Type *T) {
  return T->isPointerTy() || any_of(T->subtypes(), [](const Type *S) { return holdsPointer(S); });
}

struct Analysis {
  Module &M;
  const DataLayout &DL;
  std::function<std::string(const Instruction *)> where;
  int mutant = 0;

  std::vector<Object> Objs;
  DenseMap<const Value *, int> ObjOf;
  std::map<std::string, int> UnknownOf;
  std::unordered_map<const Value *, Pts> P; // node-based: pts() references stay valid
  std::unordered_map<const Constant *, Pts> ConstP;
  DenseMap<const Function *, Pts> Ret;
  std::string giveUp; // set if the module as a whole is beyond the analysis
  bool changed = false;
  bool settled = false; // the rest has converged: integers still without pointees become unknown
  int excObj; // all exception objects
  int catObj; // libstdc++'s error categories (category): no contents, so no call targets
  Pts ThreadRets; // what pthread entries return or pass to pthread_exit
  Pts ThrowDtors; // destructors of exceptions, which runsThrowDtors functions may run
  Pts KeyDtors, KeyVals; // of all thread-specific keys: destructors, values
  TargetLibraryInfoImpl TLII;
  std::unique_ptr<Module> LibM; // declarations for LLVM's library model
  DenseMap<const Function *, std::optional<MemoryEffects>> LibME;

  Analysis(Module &M, std::function<std::string(const Instruction *)> where)
      : M(M), DL(M.getDataLayout()), where(where), TLII(M.getTargetTriple()),
        LibM(std::make_unique<Module>("adbg-libfuncs", M.getContext())) {
    LibM->setTargetTriple(M.getTargetTriple());
    LibM->setDataLayout(M.getDataLayout());
    if (const char *s = getenv("ADBG_ANALYSIS_MUTANT")) mutant = atoi(s);
    excObj = newObj(Object::Heap, nullptr);
    catObj = newObj(Object::Global, nullptr);
  }

  int newObj(Object::Kind k, const Value *v) {
    Objs.push_back({k, v, "", {}, "", true});
    return Objs.size() - 1;
  }
  int obj(Object::Kind k, const Value *v) {
    auto [it, fresh] = ObjOf.try_emplace(v, 0);
    if (fresh) it->second = newObj(k, v);
    return it->second;
  }
  int unknown(const std::string &why) {
    auto [it, fresh] = UnknownOf.try_emplace(why, 0);
    if (fresh) {
      it->second = newObj(Object::Unknown, nullptr);
      Objs[it->second].why = why;
    }
    return it->second;
  }
  Pts unknownPts(const std::string &why) { return {{unknown(why), 0}}; }

  std::string name(int o) {
    const Object &x = Objs[o];
    switch (x.kind) {
    case Object::Global: return x.v ? x.v->getName().str() : "an error category";
    case Object::Func: return demangle(x.v->getName().str());
    case Object::Stack: {
      auto *A = cast<AllocaInst>(x.v);
      StringRef N = A->getName();
      return (N.empty() ? "a local" : N.str()) + " in " + demangle(A->getFunction()->getName().str());
    }
    case Object::Heap: return x.v ? "heap object allocated at " + where(cast<Instruction>(x.v)) : "an exception";
    case Object::Unknown: return x.why;
    }
    return "?";
  }

  static Pts shift(const Pts &p, int64_t d) {
    Pts r;
    for (Cell c : p) r.insert({c.obj, c.off == Any || d == Any ? Any : c.off + d});
    return r;
  }
  static void merge(Pts &d, const Pts &s) { d.insert(s.begin(), s.end()); }

  // Adds p to d; true if d grew. Pointer arithmetic in a loop could make new
  // offsets without end. So an object with more than kMaxOffsets cells in d
  // gets one cell at an unknown offset instead.
  static constexpr int kMaxOffsets = 8;
  static bool insert(Pts &d, const Pts &p) {
    bool grew = false;
    if (&d == &p) return false;
    for (Cell c : p) {
      if (d.count({c.obj, Any}) || !d.insert(c).second) continue;
      grew = true;
      auto lo = d.lower_bound({c.obj, Any}), hi = d.lower_bound({c.obj + 1, Any});
      if (c.off == Any || std::distance(lo, hi) > kMaxOffsets) {
        d.erase(lo, hi);
        d.insert({c.obj, Any});
      }
    }
    return grew;
  }

  void add(const Value *V, const Pts &p) {
    if (!p.empty()) changed |= insert(P[V], p);
  }

  Pts constPts(const Constant *C) {
    if (auto *F = dyn_cast<Function>(C)) return {{obj(Object::Func, F), 0}};
    if (auto *G = dyn_cast<GlobalVariable>(C)) return {{obj(Object::Global, G), 0}};
    if (auto *GA = dyn_cast<GlobalAlias>(C)) return constPts(GA->getAliasee());
    if (isa<ConstantData>(C) || isa<BlockAddress>(C)) return {};
    if (auto *CE = dyn_cast<ConstantExpr>(C)) {
      if (auto *G = dyn_cast<GEPOperator>(CE)) {
        APInt Off(DL.getIndexTypeSizeInBits(G->getType()), 0);
        return shift(constPts(cast<Constant>(G->getPointerOperand())), G->accumulateConstantOffset(DL, Off) ? Off.getSExtValue() : Any);
      }
      if (CE->getOpcode() == Instruction::IntToPtr && isa<ConstantInt>(CE->getOperand(0)))
        return cast<ConstantInt>(CE->getOperand(0))->isZero() ? Pts{} : unknownPts("a constant integer used as a pointer");
      if (CE->isCast()) return constPts(CE->getOperand(0));
    }
    Pts r;
    for (const Use &U : C->operands()) merge(r, shift(constPts(cast<Constant>(U.get())), Any));
    return r;
  }

  const Pts &pts(const Value *V) {
    static const Pts None;
    if (auto *C = dyn_cast<Constant>(V)) {
      auto it = ConstP.find(C);
      return it != ConstP.end() ? it->second : ConstP.emplace(C, constPts(C)).first->second;
    }
    auto it = P.find(V);
    return it == P.end() ? None : it->second;
  }

  // What a load of `bytes` bytes at c may yield.
  Pts load(Cell c, uint64_t bytes) {
    Object &o = Objs[c.obj];
    if (o.kind == Object::Unknown) return {c};
    Pts r;
    for (auto &[off, e] : o.mem)
      if (off == Any || c.off == Any || (off < c.off + (int64_t)bytes && off + (int64_t)e.first > c.off))
        merge(r, e.second);
    return r;
  }

  void store(Cell c, uint64_t bytes, const Pts &p) {
    Object &o = Objs[c.obj];
    if (o.kind == Object::Unknown) return escape(p, o.why);
    if (o.kind == Object::Func || p.empty()) return;
    auto &e = o.mem[c.off];
    e.first = std::max(e.first, bytes);
    changed |= insert(e.second, p);
  }

  // Code the analysis cannot see may reach the objects p points to.
  void escape(const Pts &p, const std::string &why) {
    for (Cell c : p) {
      Object &o = Objs[c.obj];
      if (o.kind == Object::Unknown || !o.escaped.empty()) continue;
      o.escaped = why;
      changed = true;
    }
  }

  // Escaped objects may hold anything, and what they point to escapes too.
  void spreadEscapes() {
    for (size_t i = 0; i < Objs.size(); ++i) {
      if (Objs[i].escaped.empty() || Objs[i].kind == Object::Unknown) continue;
      std::string why = Objs[i].escaped;
      if (Objs[i].kind == Object::Func) {
        for (const Argument &A : cast<Function>(Objs[i].v)->args()) add(&A, unknownPts(why));
        continue;
      }
      store({(int)i, Any}, 1, unknownPts(why));
      Pts all = load({(int)i, Any}, 1);
      escape(all, why);
    }
  }

  // Copies `bytes` bytes (0: unknown) from src to dst.
  void copy(const Value *Dst, const Value *Src, const Value *Len) {
    auto *CI = dyn_cast<ConstantInt>(Len);
    uint64_t n = CI ? CI->getZExtValue() : 0;
    for (Cell s : pts(Src)) {
      Object &so = Objs[s.obj];
      std::vector<std::pair<int64_t, std::pair<uint64_t, Pts>>> parts;
      if (so.kind == Object::Unknown) parts.push_back({Any, {1, {s}}});
      else
        for (auto &[off, e] : so.mem)
          if (off == Any || s.off == Any || !n || (off < s.off + (int64_t)n && off + (int64_t)e.first > s.off))
            parts.push_back({off, e});
      for (Cell d : pts(Dst))
        for (auto &[off, e] : parts) {
          bool exact = n && off != Any && s.off != Any && d.off != Any && off >= s.off;
          store({d.obj, exact ? d.off + off - s.off : Any}, e.first, e.second);
        }
    }
  }

  std::vector<const Function *> targets(const CallBase &CB, int *unknownTarget = nullptr) {
    const Value *C = CB.getCalledOperand()->stripPointerCasts();
    if (auto *F = dyn_cast<Function>(C)) return {F};
    std::vector<const Function *> r;
    if (mutant == 4) return r;
    for (Cell c : pts(C)) {
      if (Objs[c.obj].kind == Object::Func) r.push_back(cast<Function>(Objs[c.obj].v));
      else if (Objs[c.obj].kind == Object::Unknown && unknownTarget) *unknownTarget = c.obj;
    }
    return r;
  }

  // Threads spawn call CB may start, binding their argument: per thread,
  // the entries it runs one after another. Sets hidden if there may be others.
  std::vector<std::set<const Function *>> spawned(const CallBase &CB, bool *hidden = nullptr) {
    std::vector<std::set<const Function *>> r;
    // Binds the argument of the functions f may be, and adds them to run.
    auto entries = [&](const Pts &f, const Pts &arg, std::set<const Function *> &run) {
      for (Cell c : f) {
        auto *E = Objs[c.obj].kind == Object::Func ? cast<Function>(Objs[c.obj].v) : nullptr;
        if (hidden && (E ? E->isDeclaration() && !noEffect(E->getName()) : Objs[c.obj].kind == Object::Unknown)) *hidden = true;
        if (!E) continue;
        run.insert(E);
        if (E->arg_size()) add(E->getArg(0), arg);
      }
    };
    for (const Function *F : targets(CB)) {
      StringRef N = F->getName();
      if (!F->isDeclaration() || !starts(N)) continue;
      if (N == "pthread_create" || N == "thrd_create") {
        unsigned a = N == "pthread_create" ? 2 : 1; // the entry, then its argument
        std::set<const Function *> es;
        entries(pts(CB.getArgOperand(a)), pts(CB.getArgOperand(a + 1)), es);
        for (const Function *E : es) {
          r.push_back({E});
          changed |= insert(ThreadRets, Ret.lookup(E));
        }
        continue;
      }
      // std::thread runs the virtual _M_run of the state its unique_ptr
      // argument owns, then deletes the state. So every function of the
      // state's vtable is taken as an entry. libstdc++ allocates the state in
      // the function that calls _M_start_thread. Pointers merged in shared
      // helpers (unique_ptr<_State>) may offer other states too. The states
      // allocated in that function are then the ones it passes.
      Pts states;
      for (Cell u : pts(CB.getArgOperand(1))) merge(states, load(u, 8));
      Pts here;
      for (Cell s : states)
        if (auto *A = dyn_cast_or_null<Instruction>(Objs[s.obj].v); A && A->getFunction() == CB.getFunction())
          here.insert(s);
      for (Cell s : here.empty() ? states : here) {
        std::set<const Function *> run;
        for (Cell vp : load(s, 8)) entries(load({vp.obj, Any}, 8), {s}, run);
        if (!run.empty()) r.push_back(run);
      }
    }
    return r;
  }
  // Functions registered by external function N, called at CB, to run when the
  // calling thread ends: destructors of thread_locals and of thread-specific
  // values. Their argument is CB's second.
  Pts atExit(const CallBase &CB, StringRef N) {
    return N == "__cxa_thread_atexit" ? pts(CB.getArgOperand(0)) : setsKey(N) ? KeyDtors : Pts();
  }
  // Functions that external function N, called at CB, runs or registers.
  // libstdc++'s __once_proxy runs the function std::call_once stored in
  // __once_call.
  Pts runs(const CallBase &CB, StringRef N) {
    if (runsThrowDtors(N)) return ThrowDtors;
    if (!once(N) || CB.arg_size() != 2) return atExit(CB, N);
    Pts r;
    for (Cell c : pts(CB.getArgOperand(1))) {
      auto *I = Objs[c.obj].kind == Object::Func ? cast<Function>(Objs[c.obj].v) : nullptr;
      if (!I || I->getName() != "__once_proxy") r.insert(c);
      else if (auto *V = M.getNamedGlobal("_ZSt11__once_call")) merge(r, load({obj(Object::Global, V), 0}, 8));
    }
    return r;
  }
  // LLVM's model of the C library: the attributes -O1 gives the declaration.
  // It does not apply if the caller turned the builtin off. errno
  // (thread-local) and memory the module cannot reach are not the test's.
  std::optional<MemoryEffects> libEffects(const CallBase &CB, const Function *F) {
    const Function *C = CB.getFunction();
    if (C->hasFnAttribute("no-builtins") || C->hasFnAttribute(("no-builtin-" + F->getName()).str())) return {};
    auto [it, fresh] = LibME.try_emplace(F);
    if (fresh) {
      Function *G = Function::Create(F->getFunctionType(), GlobalValue::ExternalLinkage, F->getName(), *LibM);
      TargetLibraryInfo TLI(TLII);
      LibFunc LF;
      if (TLI.getLibFunc(*G, LF) && inferNonMandatoryLibFuncAttrs(*G, TLI)) it->second = argsOnly(G->getMemoryEffects());
    }
    return it->second;
  }
  // Effects that are none, or on what the arguments point to, once errno
  // and memory the module cannot reach are set aside.
  static std::optional<MemoryEffects> argsOnly(MemoryEffects ME) {
    ME = ME.getWithoutLoc(IRMemLocation::ErrnoMem).getWithoutLoc(IRMemLocation::InaccessibleMem);
    if (ME.doesNotAccessMemory() || ME.onlyAccessesArgPointees()) return ME;
    return {};
  }
  static std::optional<MemoryEffects> intrinsicEffects(const Function *F) {
    switch (F->getIntrinsicID()) {
    case Intrinsic::lifetime_start:
    case Intrinsic::lifetime_end:
    case Intrinsic::stacksave:
    case Intrinsic::stackrestore:
    case Intrinsic::prefetch:
      return MemoryEffects::none();
    default:
      // Hints and fences (fences are instrumented as such) touch no memory.
      if (named(F->getName(), {"llvm.x86.sse2.pause", "llvm.x86.sse2.mfence", "llvm.x86.sse2.lfence", "llvm.x86.sse.sfence"})) return MemoryEffects::none();
      return argsOnly(F->getMemoryEffects());
    }
  }
  // Binds the first argument of the function c may be.
  void bind(Cell c, const Pts &arg) {
    if (Objs[c.obj].kind != Object::Func) return;
    if (auto *F = cast<Function>(Objs[c.obj].v); F->arg_size()) add(F->getArg(0), arg);
  }

  void unknownCall(const CallBase &CB, const std::string &what) {
    std::string why = what + " at " + where(&CB);
    if (!CB.getType()->isVoidTy()) add(&CB, unknownPts(why));
    for (const Use &A : CB.args()) escape(pts(A.get()), why);
  }

  void intrinsic(const CallBase &CB, const Function *F) {
    switch (F->getIntrinsicID()) {
    case Intrinsic::memcpy:
    case Intrinsic::memmove:
    case Intrinsic::memcpy_inline:
      if (mutant != 3) copy(CB.getArgOperand(0), CB.getArgOperand(1), CB.getArgOperand(2));
      return;
    case Intrinsic::threadlocal_address:
    case Intrinsic::launder_invariant_group:
    case Intrinsic::strip_invariant_group:
    case Intrinsic::ptrmask:
      return add(&CB, pts(CB.getArgOperand(0)));
    case Intrinsic::vastart:
    case Intrinsic::vacopy:
      if (giveUp.empty()) giveUp = "variadic function " + demangle(CB.getFunction()->getName().str());
      return;
    default:
      break;
    }
    // Others create pointers only by returning them or writing memory
    // (memset writes bytes).
    auto ME = intrinsicEffects(F);
    if (holdsPointer(CB.getType()) || !ME || (isModSet(ME->getModRef()) && !isa<MemSetInst>(CB)))
      unknownCall(CB, "intrinsic " + F->getName().str());
  }

  void call(const CallBase &CB) {
    const Value *Callee = CB.getCalledOperand()->stripPointerCasts();
    if (auto *IA = dyn_cast<InlineAsm>(Callee)) {
      StringRef S = IA->getAsmString();
      if (!S.trim().empty() && !S.contains("mfence") && !S.contains("lock") && giveUp.empty())
        giveUp = "inline assembly at " + where(&CB);
      if (!CB.getType()->isVoidTy()) // it may return its inputs
        for (const Use &A : CB.args()) add(&CB, pts(A.get()));
      return;
    }
    int unknownTarget = -1;
    for (const Function *F : targets(CB, &unknownTarget)) {
      if (!F->isDeclaration()) {
        for (unsigned i = 0; i < CB.arg_size(); ++i) {
          if (i < F->arg_size()) add(F->getArg(i), pts(CB.getArgOperand(i)));
          else if (F->isVarArg()) escape(pts(CB.getArgOperand(i)), "passed to variadic function " + demangle(F->getName().str()));
        }
        if (!CB.getType()->isVoidTy()) add(&CB, Ret.lookup(F));
        continue;
      }
      if (F->isIntrinsic()) {
        intrinsic(CB, F);
        continue;
      }
      StringRef N = F->getName();
      if (allocates(N)) add(&CB, {{N == "__cxa_allocate_exception" ? excObj : obj(Object::Heap, &CB), 0}});
      else if (category(N)) add(&CB, {{catObj, 0}});
      else if (copiesError(N) && CB.arg_size() == 2)
        copy(CB.getArgOperand(0), CB.getArgOperand(1), ConstantInt::get(Type::getInt64Ty(M.getContext()), 16));
      else if (N == "realloc") {
        Cell h{obj(Object::Heap, &CB), 0};
        add(&CB, {h});
        for (Cell c : pts(CB.getArgOperand(0))) store(h, 1, load({c.obj, Any}, 1));
      } else if (N == "__cxa_begin_catch" || N == "memchr" || N == "strchr") {
        add(&CB, shift(pts(CB.getArgOperand(0)), Any));
        // A handler for a pointer type gets the thrown pointer itself.
        if (N == "__cxa_begin_catch")
          for (Cell c : pts(CB.getArgOperand(0))) add(&CB, load({c.obj, Any}, 8));
      }
      else if (starts(N)) spawned(CB);
      else if (N == "pthread_exit") changed |= insert(ThreadRets, pts(CB.getArgOperand(0)));
      else if (N == "pthread_join" && CB.arg_size() == 2)
        for (Cell c : pts(CB.getArgOperand(1))) store(c, 8, ThreadRets);
      else if (makesKey(N)) changed |= insert(KeyDtors, pts(CB.getArgOperand(1)));
      else if (getsKey(N)) add(&CB, KeyVals);
      else if (N == "__cxa_thread_atexit" || setsKey(N)) {
        if (setsKey(N)) changed |= insert(KeyVals, pts(CB.getArgOperand(1)));
        for (Cell c : atExit(CB, N)) bind(c, pts(CB.getArgOperand(1)));
      } else if (auto C = atomicCopies(N); !C.empty() && CB.arg_size() > 3) {
        for (auto [d, s] : C) copy(CB.getArgOperand(d), CB.getArgOperand(s), CB.getArgOperand(0));
      } else if ((N == "__cxa_throw" || N == "__cxa_init_primary_exception") && CB.arg_size() == 3) {
        changed |= insert(ThrowDtors, pts(CB.getArgOperand(2)));
        if (CB.getType()->isPointerTy()) add(&CB, {{excObj, Any}}); // the exception's header
      }
      else if (N == "_ZNSt13__future_base12_Result_baseC2Ev" && CB.arg_size() == 1) {
        if (auto *V = M.getNamedGlobal("_ZTVNSt13__future_base12_Result_baseE"))
          for (Cell c : pts(CB.getArgOperand(0))) store(c, 8, {{obj(Object::Global, V), 16}});
      } else if (N == "_ZSt17current_exceptionv" && CB.arg_size() == 1) {
        for (Cell c : pts(CB.getArgOperand(0))) store(c, 8, {{excObj, 0}});
      } else if (N.starts_with("_ZNSt15__exception_ptr13exception_ptrC") && CB.arg_size() == 2) {
        for (Cell c : pts(CB.getArgOperand(0))) store(c, 8, pts(CB.getArgOperand(1)));
      } else if (runsThrowDtors(N)) {
        for (Cell c : ThrowDtors) bind(c, {{excObj, Any}});
      } else if (auto ME = libEffects(CB, F); (ME && ME->onlyReadsMemory()) || N == "__adbg_register_test" ||
               noEffect(N) || readsArgs(CB, N) || locks(N) || exceptionPtr(N) || errorDtor(N) || errorCtor(N) ||
               bytesOnly(N)) {
        if (holdsPointer(CB.getType())) unknownCall(CB, "call to " + demangle(N.str()));
      } else unknownCall(CB, "call to " + demangle(N.str()));
    }
    if (unknownTarget >= 0) unknownCall(CB, "call through " + Objs[unknownTarget].why);
  }

  void step(const Instruction &I) {
    if (auto *A = dyn_cast<AllocaInst>(&I)) return add(&I, {{obj(Object::Stack, A), 0}});
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      APInt Off(DL.getIndexTypeSizeInBits(G->getType()), 0);
      bool ok = G->accumulateConstantOffset(DL, Off);
      add(&I, shift(pts(G->getPointerOperand()), ok ? Off.getSExtValue() : Any));
      for (const Use &Idx : G->indices()) add(&I, shift(pts(Idx.get()), Any));
      return;
    }
    if (auto *C = dyn_cast<CastInst>(&I)) {
      Pts p = pts(C->getOperand(0));
      if (isa<IntToPtrInst>(C) && p.empty() && settled && !isa<ConstantInt>(C->getOperand(0)))
        p = unknownPts("an integer converted to a pointer at " + where(&I));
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
      for (Cell c : pts(L->getPointerOperand())) add(&I, load(c, DL.getTypeStoreSize(L->getType())));
      return;
    }
    if (auto *S = dyn_cast<StoreInst>(&I)) {
      if (mutant == 1 && isa<LoadInst>(S->getPointerOperand())) return;
      Pts v = pts(S->getValueOperand());
      for (Cell c : pts(S->getPointerOperand())) store(c, DL.getTypeStoreSize(S->getValueOperand()->getType()), v);
      return;
    }
    if (auto *R = dyn_cast<AtomicRMWInst>(&I)) {
      uint64_t n = DL.getTypeStoreSize(R->getType());
      Pts v = pts(R->getValOperand());
      for (Cell c : pts(R->getPointerOperand())) {
        add(&I, load(c, n));
        store(c, n, v);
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
    if (isa<LandingPadInst>(&I)) return add(&I, {{excObj, Any}});
    if (isa<VAArgInst>(&I)) {
      if (giveUp.empty()) giveUp = "variadic function " + demangle(I.getFunction()->getName().str());
      return;
    }
    if (isa<CmpInst>(&I) || I.getType()->isVoidTy()) return;
    bool keep = isa<ExtractValueInst>(&I) || isa<InsertValueInst>(&I) || isa<ExtractElementInst>(&I) ||
                isa<InsertElementInst>(&I) || isa<ShuffleVectorInst>(&I) || isa<FreezeInst>(&I);
    for (const Use &U : I.operands()) add(&I, keep ? pts(U.get()) : shift(pts(U.get()), Any));
  }

  void initGlobal(int o, const Constant *C, int64_t off) {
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

  void solve() {
    for (GlobalVariable &G : M.globals()) {
      int o = obj(Object::Global, &G);
      if (G.hasInitializer()) initGlobal(o, G.getInitializer(), 0);
      // Vtables of libstdc++ classes whose virtual functions have no effect
      // here or are pure: std::thread::_State,
      // std::__future_base::_Result_base, the standard exceptions, and the
      // ABI's type_info classes. They give no call targets.
      // type_info objects and their names are constant. Only the ABI reads
      // them.
      // std::call_once keeps its callable and its caller in libstdc++
      // thread_locals. Only __once_proxy (onceRuns) and the caller read them.
      else if (!named(G.getName(), {"_ZTVNSt6thread6_StateE", "_ZTVNSt13__future_base12_Result_baseE",
                                    "_ZSt15__once_callable", "_ZSt11__once_call", "_ZTVSt9exception",
                                    "_ZTVSt9bad_alloc", "_ZTVSt20bad_array_new_length", "_ZTVSt11logic_error",
                                    "_ZTVSt12length_error", "_ZTVSt12out_of_range", "_ZTVSt16invalid_argument",
                                    "_ZTVSt12future_error", "_ZTVSt13runtime_error", "_ZTVSt11range_error",
                                    "_ZTVSt14overflow_error", "_ZTVSt12system_error"}) &&
               !G.getName().starts_with("_ZTVN10__cxxabiv1") && !G.getName().starts_with("_ZTI") &&
               !G.getName().starts_with("_ZTS"))
        escape({{o, 0}}, "external variable " + G.getName().str());
    }
    size_t insts = 0;
    for (const Function &F : M) insts += F.getInstructionCount();
    for (bool first = true; first || changed || !settled; first = false) {
      if (!first && !changed) settled = true;
      changed = false;
      for (const Function &F : M)
        for (const Instruction &I : instructions(F)) step(I);
      spreadEscapes();
      // Imprecision feeds on itself (one function's pointers merged for all
      // its callers): past this the analysis would cost more than it saves.
      size_t cells = 0;
      for (auto &[v, p] : P) cells += p.size();
      if (cells > 20 * insts + 100000) {
        giveUp = "the program is too large for the pointer analysis";
        return;
      }
    }
    for (Object &o : Objs)
      if (o.kind == Object::Stack) o.shared = !o.escaped.empty() || PointerMayBeCaptured(o.v, true);
  }

  // --- effects ---

  std::set<int> objs(const Value *Ptr) {
    std::set<int> r;
    for (Cell c : pts(Ptr))
      if (Objs[c.obj].shared && Objs[c.obj].kind != Object::Func) r.insert(c.obj);
    return r;
  }

  // Effects of I itself, without those of the functions it calls.
  Effects local(const Instruction &I) {
    Effects e;
    auto rd = [&](const Value *P) { auto s = objs(P); e.rd.insert(s.begin(), s.end()); };
    auto wr = [&](const Value *P) { auto s = objs(P); e.wr.insert(s.begin(), s.end()); };
    auto unk = [&](int u) {
      e.unknown = u;
      e.rd.insert(u);
      e.wr.insert(u);
    };
    if (auto *L = dyn_cast<LoadInst>(&I)) rd(L->getPointerOperand());
    else if (auto *S = dyn_cast<StoreInst>(&I)) {
      wr(S->getPointerOperand());
    } else if (auto *R = dyn_cast<AtomicRMWInst>(&I)) rd(R->getPointerOperand()), wr(R->getPointerOperand());
    else if (auto *X = dyn_cast<AtomicCmpXchgInst>(&I)) rd(X->getPointerOperand()), wr(X->getPointerOperand());
    else if (auto *CB = dyn_cast<CallBase>(&I)) {
      auto args = [&](MemoryEffects ME) {
        for (const Use &A : CB->args())
          if (A->getType()->isPointerTy()) {
            if (isRefSet(ME.getModRef(IRMemLocation::ArgMem))) rd(A.get());
            if (isModSet(ME.getModRef(IRMemLocation::ArgMem))) wr(A.get());
          }
      };
      int unknownTarget = -1;
      for (const Function *F : targets(*CB, &unknownTarget)) {
        if (!F->isDeclaration()) continue;
        StringRef N = F->getName();
        if (auto *MT = dyn_cast<MemTransferInst>(&I)) rd(MT->getRawSource()), wr(MT->getRawDest());
        else if (auto *MS = dyn_cast<MemSetInst>(&I)) wr(MS->getRawDest());
        else if (F->isIntrinsic()) {
          if (auto ME = intrinsicEffects(F)) args(*ME);
          else unk(unknown("intrinsic " + F->getName().str() + " at " + where(&I)));
        } else if (starts(N) || makesKey(N)) {
          e.spawn |= starts(N);
          wr(CB->getArgOperand(0));
        } else if (locks(N) || !atomicCopies(N).empty() || exceptionPtr(N)) {
          for (const Use &A : CB->args())
            if (A->getType()->isPointerTy()) rd(A.get()), wr(A.get());
          if (exceptionPtr(N)) e.rd.insert(excObj), e.wr.insert(excObj);
        } else if (joins(N) && CB->arg_size() == 2) {
          wr(CB->getArgOperand(1));
        } else if (N == "_ZNSt13__future_base12_Result_baseC2Ev" && CB->arg_size() == 1) {
          wr(CB->getArgOperand(0)); // its vtable pointer
        } else if ((copiesError(N) || errorCtor(N)) && CB->arg_size() == 2) {
          rd(CB->getArgOperand(1)), wr(CB->getArgOperand(0));
        } else if (errorDtor(N) && CB->arg_size() == 1) {
          rd(CB->getArgOperand(0)), wr(CB->getArgOperand(0));
        } else if (bytesOnly(N)) {
          for (const Use &A : CB->args())
            if (A->getType()->isPointerTy()) rd(A.get()), wr(A.get());
        } else if (readsArgs(*CB, N) || N == "realloc") {
          for (const Use &A : CB->args())
            if (A->getType()->isPointerTy()) rd(A.get());
        } else if (auto ME = libEffects(*CB, F)) args(*ME);
        else if (!noEffect(N) && !allocates(N) && !category(N) && N != "__adbg_register_test")
          unk(unknown("call to " + demangle(N.str()) + " at " + where(&I)));
        for (Cell c : runs(*CB, N))
          if (Objs[c.obj].kind == Object::Unknown) unk(c.obj);
          else if (auto *D = dyn_cast_or_null<Function>(Objs[c.obj].v); D && D->isDeclaration() && !noEffect(D->getName()))
            unk(unknown("call to " + demangle(D->getName().str()) + " through the one at " + where(&I)));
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
      if (Objs[c.obj].kind == Object::Func)
        if (auto *F = cast<Function>(Objs[c.obj].v); !F->isDeclaration()) r.push_back(F);
  }

  std::vector<const Function *> callees(const Instruction &I) {
    std::vector<const Function *> r;
    if (auto *CB = dyn_cast<CallBase>(&I))
      if (!isa<InlineAsm>(CB->getCalledOperand()))
        for (const Function *F : targets(*CB)) {
          if (!F->isDeclaration()) r.push_back(F);
          else defined(runs(*CB, F->getName()), r);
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
    for (const Function &F : M) {
      int o = ObjOf.lookup(&F);
      if (ObjOf.count(&F) && !Objs[o].escaped.empty()) {
        Effects &c = Cont[&F];
        c.unknown = unknown("called back by " + Objs[o].escaped);
        c.rd.insert(c.unknown);
        c.wr.insert(c.unknown);
      }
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
          for (const Function *C : targets(*CB))
            if (C->isDeclaration()) defined(atExit(*CB, C->getName()), ds);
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
  std::map<const Function *, std::set<const Function *>> Reach;  // functions an entry runs, through calls
  std::map<const Function *, std::set<const Function *>> Spawns; // entries a function's spawn calls start
  std::vector<std::set<const Function *>> Runs;                  // entries one thread runs in turn

  void threads() {
    for (const Function &F : M) {
      if (F.getName() == "main" && !F.isDeclaration()) roots.push_back(&F);
      for (const Instruction &I : instructions(F))
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          const Function *C = CB->getCalledFunction();
          if (C && C->getName() == "__adbg_register_test" && CB->arg_size() == 2)
            for (Cell c : pts(CB->getArgOperand(1)))
              if (Objs[c.obj].kind == Object::Func) roots.push_back(cast<Function>(Objs[c.obj].v));
          bool hidden = false;
          for (auto &run : spawned(*CB, &hidden)) {
            Spawns[&F].insert(run.begin(), run.end());
            Runs.push_back(run);
          }
          if (hidden && giveUp.empty()) giveUp = "a thread with an unknown entry starts at " + where(&I);
        }
    }
  }

  // Per function, the effects of what runs after a join in it.
  std::map<const Function *, Effects> AfterJoin;
  void joined() {
    for (const Function &F : M)
      for (const Instruction &I : instructions(F)) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB || none_of(targets(*CB), [](const Function *C) { return C->isDeclaration() && joins(C->getName()); })) continue;
        Effects &e = AfterJoin[&F];
        e.add(Local[&I]); // pthread_join stores the thread's result
        e.add(after(&I));
        e.add(Cont[&F]);
      }
  }

  const std::set<const Function *> &reach(const Function *E) {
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
        if (Objs[w].kind == Object::Unknown) {
          if (!o.rd.empty() && why.empty()) why = Objs[w].why;
        } else if (o.rd.count(w))
          return "writes " + name(w) + ", which " + demangle(E2->getName().str()) + " reads";
      }
      for (int r : o.rd)
        if (Objs[r].kind == Object::Unknown && !a.wr.empty() && why.empty()) why = Objs[r].why;
    }
    return "";
  }

  ReadVerdict verdict(const Instruction &I) {
    if (!giveUp.empty()) return {Verdict::Unknown, giveUp};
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
    if (a.unknown >= 0) return {Verdict::Unknown, Objs[a.unknown].why};
    if (!reached) return {Verdict::Unknown, "not reached from a test function"};
    if (!why.empty()) return {Verdict::Unknown, why};
    return {Verdict::Prune, ""};
  }
};

} // namespace

DenseMap<const Instruction *, ReadVerdict>
analysePromises(Module &M, std::function<std::string(const Instruction *)> where) {
  Analysis A(M, where);
  A.solve();
  if (A.giveUp.empty()) {
    A.summarise();
    A.threads();
    A.continuations();
    if (A.mutant != 9) A.joined();
  }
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
