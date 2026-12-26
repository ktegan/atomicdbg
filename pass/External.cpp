#include "External.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Transforms/Utils/BuildLibCalls.h"
#include <linux/futex.h>
#include <sys/syscall.h>

using namespace llvm;

namespace adbg {

bool isOneOf(StringRef N, std::initializer_list<const char *> L) {
  return is_contained(L, N);
}

bool holdsPointer(const Type *T) {
  return T->isPointerTy() || any_of(T->subtypes(), [](const Type *S) { return holdsPointer(S); });
}

static bool isDelete(StringRef N) { return N.starts_with("_ZdlPv") || N.starts_with("_ZdaPv"); }
static bool isFree(StringRef N) { return N == "free" || isDelete(N); }

// Functions with a kind of their own in Externals::library are not listed.
// __cxa_atexit is: what it registers runs at process exit, after the tests.
bool Externals::noEffect(StringRef N) {
  return N.starts_with("__adbg_") || isFree(N) || (N.starts_with("_ZSt") && N.contains("__throw_")) ||
         isOneOf(N, {"putchar", "abort", "_exit", "__assert_fail", "_ZSt9terminatev",
                     "_ZSt21__glibcxx_assert_failPKciS0_S0_", "_ZNSt6thread6_StateD2Ev",
                     "_ZNSt13__future_base12_Result_baseD2Ev", "_ZNSt6thread6detachEv", "gettid",
                     "pthread_self", "pthread_detach", "pthread_equal", "pthread_key_delete", "thrd_current", "thrd_equal", "thrd_exit", "thrd_detach",
                     "thrd_yield", "tss_delete", "sched_yield", "usleep", "sleep", "rand", "__cxa_rethrow",
                     "__cxa_free_exception", "__cxa_get_exception_ptr", "__cxa_current_exception_type",
                     "__cxa_pure_virtual", "__cxa_deleted_virtual", "__cxa_bad_cast", "__cxa_bad_typeid",
                     "__cxa_throw_bad_array_new_length", "__cxa_call_terminate", "__cxa_atexit"});
}

// Vtables of libstdc++ classes whose virtual functions have no effect here or
// are pure: std::thread::_State, std::__future_base::_Result_base, the
// standard exceptions, and the ABI's type_info classes. They give no call
// targets. type_info objects and their names are constant. Only the ABI reads
// them. std::call_once keeps its callable and its caller in libstdc++
// thread_locals. Only __once_proxy (PointsTo::runs) and the caller read them.
bool Externals::opaqueVariable(StringRef N) {
  return N.starts_with("_ZTVN10__cxxabiv1") || N.starts_with("_ZTI") || N.starts_with("_ZTS") ||
         isOneOf(N, {"_ZTVNSt6thread6_StateE", "_ZTVNSt13__future_base12_Result_baseE", "_ZSt15__once_callable",
                     "_ZSt11__once_call", "_ZTVSt9exception", "_ZTVSt9bad_alloc", "_ZTVSt20bad_array_new_length",
                     "_ZTVSt11logic_error", "_ZTVSt12length_error", "_ZTVSt12out_of_range",
                     "_ZTVSt16invalid_argument", "_ZTVSt12future_error", "_ZTVSt13runtime_error",
                     "_ZTVSt11range_error", "_ZTVSt14overflow_error", "_ZTVSt12system_error"});
}

// Destructors of the standard exceptions of opaqueVariable: they
// release the exception's library-owned string.
bool Externals::errorDtor(StringRef N) {
  for (StringRef C : {"St9exception", "St9bad_alloc", "St20bad_array_new_length", "St11logic_error", "St12length_error",
                      "St12out_of_range", "St16invalid_argument", "St12future_error", "St13runtime_error",
                      "St11range_error", "St14overflow_error", "St12system_error"})
    for (StringRef D : {"D0Ev", "D1Ev", "D2Ev"})
      if (N == ("_ZN" + C + D).str()) return true;
  return false;
}

namespace {

bool allocates(StringRef N) {
  return N.starts_with("_Znwm") || N.starts_with("_Znam") || isOneOf(N, {"malloc", "calloc", "aligned_alloc"});
}
bool startsThread(StringRef N) {
  return N == "pthread_create" || N == "thrd_create" || N.starts_with("_ZNSt6thread15_M_start_thread");
}
bool joinsThread(StringRef N) { return isOneOf(N, {"pthread_join", "thrd_join", "_ZNSt6thread4joinEv"}); }
bool runsOnce(StringRef N) { return N == "pthread_once" || N == "call_once"; }

// The FILE argument of fputs and fprintf, as a bit: the library's own object.
uint64_t streamArg(StringRef N) { return N == "fputs" ? 2 : N == "fprintf" ? 1 : 0; }
// The number of a syscall() call: the host's, which the tests are built for.
// -1: not constant, or another function.
int64_t syscallNumber(const CallBase &CB, StringRef N) {
  auto *Nr = N == "syscall" ? dyn_cast<ConstantInt>(CB.getArgOperand(0)) : nullptr;
  return Nr ? Nr->getSExtValue() : -1;
}
// The futex2 calls, the same on all architectures.
enum : int64_t { FutexWaitv = 449, FutexWake = 454, FutexWait = 455, FutexRequeue = 456 };
// Futex calls (std::future, std::atomic::wait), which the runtime replaces.
bool futexCall(const CallBase &CB, StringRef N) {
  if (N.starts_with("_ZNSt28__atomic_futex_unsigned_base")) return true;
  int64_t Nr = syscallNumber(CB, N);
  return Nr == SYS_futex || is_contained({FutexWaitv, FutexWake, FutexWait, FutexRequeue}, Nr);
}
// Those that only read the futex words that their arguments point to. Others
// change one, or find them through an array.
bool futexReads(const CallBase &CB, StringRef N) {
  if (!futexCall(CB, N)) return false;
  if (int64_t Nr = syscallNumber(CB, N); Nr == FutexWake || Nr == FutexWait) return true;
  else if (Nr == FutexWaitv || Nr == FutexRequeue) return false;
  if (N == "syscall") {
    auto *Op = CB.arg_size() >= 3 ? dyn_cast<ConstantInt>(CB.getArgOperand(2)) : nullptr;
    if (!Op) return false;
    int64_t cmd = Op->getSExtValue() & FUTEX_CMD_MASK;
    return cmd == FUTEX_WAIT || cmd == FUTEX_WAKE || cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ||
           cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  }
  return true;
}
// Only read what their pointer arguments point to: puts, fputs, and printf
// and fprintf with a constant format without %n.
bool readsArgs(const CallBase &CB, StringRef N) {
  if (N == "puts" || N == "fputs") return true;
  if (N != "printf" && N != "fprintf") return false;
  unsigned format = N == "fprintf"; // the argument with the format
  StringRef S;
  if (format >= CB.arg_size() || !getConstantStringInfo(CB.getArgOperand(format), S)) return false;
  for (size_t i = S.find('%'); i != StringRef::npos; i = S.find('%', i + 1)) {
    i = S.find_first_of("diouxXeEfFgGaAcspnm%", i + 1); // the conversion
    if (i == StringRef::npos || S[i] == 'n') return false;
  }
  return true;
}
// std::exception_ptr's functions in libstdc++. They read and write the
// exception_ptr and the exception's reference count; the last release runs
// the exception's destructor (External::RunsDtors).
bool exceptionPtr(StringRef N) {
  return isOneOf(N, {"_ZSt17current_exceptionv", "_ZNSt15__exception_ptr13exception_ptrC1EPv",
                     "_ZNSt15__exception_ptr13exception_ptrC2EPv", "_ZNSt15__exception_ptr13exception_ptr9_M_addrefEv",
                     "_ZNSt15__exception_ptr13exception_ptr10_M_releaseEv",
                     "_ZSt17rethrow_exceptionNSt15__exception_ptr13exception_ptrE", "__cxa_init_primary_exception"});
}
// libstdc++'s error categories: static objects whose virtual functions only
// read their arguments and return library data (strings, categories).
bool category(StringRef N) {
  return isOneOf(N, {"_ZNSt3_V215system_categoryEv", "_ZNSt3_V216generic_categoryEv", "_ZSt15system_categoryv",
                     "_ZSt16generic_categoryv", "_ZSt15future_categoryv", "_ZSt17iostream_categoryv"});
}
// Copy constructors of std::logic_error and std::runtime_error: the vtable
// pointer and a reference-counted string, whose count is the library's. The
// copy's vtable is libstdc++'s (what() and the destructor: no effect here).
bool copiesError(StringRef N) {
  return isOneOf(N, {"_ZNSt11logic_errorC1ERKS_", "_ZNSt11logic_errorC2ERKS_", "_ZNSt13runtime_errorC1ERKS_",
                     "_ZNSt13runtime_errorC2ERKS_"});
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
// std::string's in-place replace: reads and writes only bytes behind its
// pointer arguments, and stores no pointers.
bool bytesOnly(StringRef N) { return N == "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE15_M_replace_coldEPcmPKcmm"; }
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
// Read and write what their pointer arguments point to (locks, the flag of
// pthread_once, nanosleep's remaining time).
bool locks(StringRef N) {
  return N.starts_with("pthread_mutex_") || N.starts_with("pthread_cond_") || N.starts_with("pthread_rwlock_") ||
         N.starts_with("pthread_spin_") || N.starts_with("sem_") || N.starts_with("__cxa_guard_") ||
         N.starts_with("mtx_") || N.starts_with("cnd_") ||
         isOneOf(N, {"nanosleep", "clock_nanosleep", "thrd_sleep"}) || runsOnce(N);
}

// Classes and functions of libstdc++ that synchronize through the pthread
// functions, which the runtime replaces.
bool synchronizes(StringRef N) {
  if (!N.consume_front("_ZNSt") && !N.consume_front("_ZNKSt") && !N.consume_front("_ZSt")) return false;
  return N.starts_with("18condition_variable") || N.starts_with("22condition_variable") || N.starts_with("6thread") ||
         N.starts_with("11this_thread") || N.starts_with("10_Sp_locker") || N.starts_with("13__future_base") ||
         N.starts_with("25notify_all_at_thread_exit");
}

// The memory that functions of <string.h> access.
std::vector<External::Access> stringAccesses(StringRef N) {
  using A = External::Access;
  if (N == "strlen" || N == "strdup") return {{0, false, A::String}};
  if (N == "strnlen" || N == "strndup") return {{0, false, A::String, 1}};
  if (N == "strcmp") return {{0, false, A::String}, {1, false, A::String}};
  if (N == "strncmp") return {{0, false, A::String, 2}, {1, false, A::String, 2}};
  if (N == "memcmp" || N == "bcmp") return {{0, false, A::Bytes, 2}, {1, false, A::Bytes, 2}};
  if (N == "memchr") return {{0, false, A::UpToResult, 2}};
  if (N == "strchr") return {{0, false, A::UpToResult}};
  if (N == "strrchr") return {{0, false, A::String}};
  if (N == "strcpy" || N == "stpcpy") return {{1, false, A::String}, {0, true, A::String, -1, 1}};
  if (N == "strncpy" || N == "stpncpy") return {{1, false, A::String, 2}, {0, true, A::Bytes, 2}};
  if (N == "memcpy" || N == "memmove" || N == "mempcpy") return {{1, false, A::Bytes, 2}, {0, true, A::Bytes, 2}};
  if (N == "memset") return {{0, true, A::Bytes, 2}};
  return {};
}

// The pointer arguments of CB, as bits.
uint64_t pointerArgs(const CallBase &CB) {
  uint64_t r = 0;
  for (unsigned i = 0; i < CB.arg_size() && i < 64; ++i)
    if (CB.getArgOperand(i)->getType()->isPointerTy()) r |= 1ull << i;
  return r;
}

// ME if it is none, or on what the arguments point to, once errno
// (thread-local) and memory the module cannot reach are set aside.
std::optional<MemoryEffects> argsOnly(MemoryEffects ME) {
  ME = ME.getWithoutLoc(IRMemLocation::ErrnoMem).getWithoutLoc(IRMemLocation::InaccessibleMem);
  if (ME.doesNotAccessMemory() || ME.onlyAccessesArgPointees()) return ME;
  return {};
}

void setEffects(External &X, const CallBase &CB, std::optional<MemoryEffects> ME) {
  X.effectsKnown = ME.has_value();
  if (!ME) return;
  ModRefInfo MR = ME->getModRef(IRMemLocation::ArgMem);
  if (isRefSet(MR)) X.reads = pointerArgs(CB);
  if (isModSet(MR)) X.writes = pointerArgs(CB);
}

} // namespace

Externals::Externals(Module &M)
    : TLII(M.getTargetTriple()), LibM(std::make_unique<Module>("adbg-libfuncs", M.getContext())) {
  LibM->setTargetTriple(M.getTargetTriple());
  LibM->setDataLayout(M.getDataLayout());
}

// LLVM's model of the C library: the attributes -O1 gives the declaration.
// It does not apply if the caller turned the builtin off.
std::optional<MemoryEffects> Externals::libEffects(const CallBase &CB, const Function &F) {
  const Function *C = CB.getFunction();
  if (C->hasFnAttribute("no-builtins") || C->hasFnAttribute(("no-builtin-" + F.getName()).str())) return {};
  auto [it, fresh] = LibME.try_emplace(&F);
  if (fresh) {
    Function *G = Function::Create(F.getFunctionType(), GlobalValue::ExternalLinkage, F.getName(), *LibM);
    TargetLibraryInfo TLI(TLII);
    LibFunc LF;
    if (TLI.getLibFunc(*G, LF) && inferNonMandatoryLibFuncAttrs(*G, TLI)) it->second = argsOnly(G->getMemoryEffects());
  }
  return it->second;
}

void Externals::intrinsic(External &X, const CallBase &CB, const Function &F) {
  X.what = "intrinsic " + F.getName().str();
  auto ME = argsOnly(F.getMemoryEffects());
  switch (F.getIntrinsicID()) {
  case Intrinsic::memcpy:
  case Intrinsic::memmove:
  case Intrinsic::memcpy_inline: // the pass replaces these
    X.visible = true;
    X.kind = External::Copies;
    X.copies = {{0, 1}}, X.length = 2;
    X.writes = 1, X.reads = 2;
    return;
  case Intrinsic::memset:
  case Intrinsic::memset_inline: // writes bytes, no pointers
    X.visible = true;
    X.kind = External::None;
    X.writes = 1;
    return;
  case Intrinsic::threadlocal_address:
  case Intrinsic::launder_invariant_group:
  case Intrinsic::strip_invariant_group:
    X.kind = External::ReturnsArg;
    break;
  case Intrinsic::ptrmask:
    X.kind = External::ReturnsInto;
    break;
  case Intrinsic::vastart:
  case Intrinsic::vacopy:
    X.kind = External::VarArgs;
    break;
  case Intrinsic::lifetime_start:
  case Intrinsic::lifetime_end:
  case Intrinsic::stacksave:
  case Intrinsic::stackrestore:
  case Intrinsic::prefetch:
    ME = MemoryEffects::none();
    break;
  default:
    StringRef N = F.getName();
    if (N == "llvm.x86.sse2.mfence") X.sync = External::Fence;
    if (N == "llvm.x86.sse.sfence") X.sync = External::StoreFence;
    if (X.sync || N == "llvm.x86.sse2.pause" || N == "llvm.x86.sse2.lfence") ME = MemoryEffects::none();
  }
  setEffects(X, CB, ME);
  // The kinds with a meaning of their own concern the caller's stack frame.
  X.visible = X.kind != External::Unknown || (X.effectsKnown && !X.reads && !X.writes);
  if (X.kind == External::Unknown && X.effectsKnown && !X.writes) X.kind = External::None;
}

void Externals::library(External &X, const CallBase &CB, const Function &F) {
  StringRef N = F.getName();
  unsigned n = CB.arg_size();
  uint64_t all = pointerArgs(CB);
  X.what = "call to " + demangle(N.str());

  X.accesses = stringAccesses(N);
  X.replaced = locks(N) || synchronizes(N) || futexCall(CB, N) || startsThread(N) || joinsThread(N);
  X.visible = !X.accesses.empty() || noEffect(N) || X.replaced || exceptionPtr(N) || category(N);
  X.frees = isFree(N) || N == "realloc", X.deletes = isDelete(N);

  if (exceptionPtr(N)) X.exception = true, X.reads = X.writes = all;

  if (allocates(N)) {
    X.kind = External::Allocates;
    if (N == "calloc") X.sizeArgs = {0, 1};
    else X.sizeArgs = {N == "aligned_alloc" ? 1u : 0u};
  } else if (N == "__cxa_allocate_exception") X.kind = External::NewException, X.sizeArgs = {0};
  else if (category(N)) X.kind = External::ErrorCategory;
  else if (copiesError(N) && n == 2) {
    X.kind = External::Copies;
    X.copies = {{0, 1}};
    X.reads = 2, X.writes = 1;
  } else if (N == "realloc") X.kind = External::Reallocates, X.reads = all, X.sizeArgs = {1};
  else if (N == "__cxa_begin_catch") X.kind = External::Catches;
  else if (N == "memchr" || N == "strchr" || N == "strrchr") {
    X.kind = External::ReturnsInto;
    setEffects(X, CB, libEffects(CB, F));
  } else if (startsThread(N)) X.kind = External::StartsThread, X.writes = 1;
  else if (N == "pthread_exit") X.kind = External::EndsThread;
  else if (joinsThread(N)) {
    X.kind = External::JoinsThread;
    if (n == 2) X.writes = 2;
  } else if (runsOnce(N) && n == 2) X.kind = External::RunsOnce, X.reads = X.writes = all;
  else if (N == "pthread_key_create" || N == "tss_create") X.kind = External::MakesKey, X.writes = 1;
  else if (N == "pthread_getspecific" || N == "tss_get") X.kind = External::GetsKey;
  else if (N == "pthread_setspecific" || N == "tss_set") X.kind = External::SetsKey;
  else if (N == "__cxa_thread_atexit") X.kind = External::AtThreadExit;
  else if (auto C = atomicCopies(N); !C.empty() && n > 3) {
    X.kind = External::Copies;
    X.copies = C, X.length = 0;
    X.reads = X.writes = all;
    X.visible = true; // the pass replaces them
  } else if ((N == "__cxa_throw" || N == "__cxa_init_primary_exception") && n == 3) X.kind = External::Throws;
  else if (N == "_ZNSt13__future_base12_Result_baseC2Ev") X.kind = External::MakesResultBase, X.writes = 1;
  else if (N == "_ZSt17current_exceptionv" && n == 1) X.kind = External::CurrentException;
  else if (N.starts_with("_ZNSt15__exception_ptr13exception_ptrC") && n == 2) X.kind = External::WrapsException;
  else if (N == "__cxa_end_catch" || N == "_ZNSt15__exception_ptr13exception_ptr10_M_releaseEv") X.kind = External::RunsDtors;
  else if (X.exception || noEffect(N)) X.kind = External::None;
  else if (locks(N) || errorDtor(N) || bytesOnly(N)) X.kind = External::None, X.reads = X.writes = all;
  else if (errorCtor(N) && n == 2) X.kind = External::None, X.reads = 2, X.writes = 1;
  else if (futexReads(CB, N)) X.kind = External::None, X.reads = all;
  else if (readsArgs(CB, N)) X.kind = External::None, X.reads = all & ~streamArg(N);
  else {
    // What it writes may be pointers.
    setEffects(X, CB, libEffects(CB, F));
    if (X.effectsKnown && !X.writes) X.kind = External::None;
  }
  // The other kinds concern the library's own objects, or functions that the
  // runtime replaces.
  X.visible |= X.kind != External::Unknown && X.kind != External::None && X.kind != External::Copies;
}

// The text of inline assembly without comments, as statements.
static std::vector<std::string> statements(StringRef Text) {
  std::string S;
  for (size_t i = 0; i < Text.size(); ++i) {
    StringRef Rest = Text.substr(i);
    if (Rest.starts_with("/*")) i = std::min(Text.find("*/", i + 2), Text.size() - 2) + 1;
    else if (Rest.starts_with("#") || Rest.starts_with("//")) i = std::min(Text.find('\n', i), Text.size()) - 1;
    else S += Text[i] == '\t' ? ' ' : Text[i];
  }
  std::vector<std::string> r;
  SmallVector<StringRef> Parts;
  SplitString(S, Parts, ";\n");
  for (StringRef P : Parts)
    if (P = P.trim(); !P.empty()) r.push_back(P.lower());
  return r;
}

External Externals::inlineAsm(const CallBase &CB) {
  External X;
  X.what = "inline assembly";
  X.kind = External::None;
  auto *IA = cast<InlineAsm>(CB.getCalledOperand());
  // Assembly must declare that it accesses memory, except in a naked function.
  const uint64_t pointers = pointerArgs(CB);
  const bool memory = pointers || CB.getFunction()->hasFnAttribute(Attribute::Naked) || StringRef(IA->getConstraintString()).contains("~{memory}");
  bool lock = false; // the statement before was a lock prefix
  for (const std::string &St : statements(IA->getAsmString())) {
    StringRef S = St;
    bool locked = lock || S.starts_with("lock ");
    if ((lock = S == "lock")) continue;
    // A locked instruction is a full fence. It may work on a dummy at the top
    // of the stack.
    bool dummy = locked && !pointers && S.contains("sp)");
    bool fence = isOneOf(S, {"mfence", "dmb ish", "dmb sy"});
    if (locked || fence) X.sync = External::Fence;
    else if (S == "sfence" && !X.sync) X.sync = External::StoreFence;
    if (fence || dummy || !memory || isOneOf(S, {"sfence", "lfence", "pause", "yield", "nop", "rep", "rep nop"})) continue;
    X.effectsKnown = false;
    X.kind = External::Unknown;
  }
  X.visible = X.effectsKnown;
  return X;
}

External Externals::classify(const CallBase &CB, const Function &F) {
  External X;
  if (F.isIntrinsic()) intrinsic(X, CB, F);
  else library(X, CB, F);
  if (X.kind == External::None && holdsPointer(CB.getType())) X.kind = External::Unknown;
  return X;
}

} // namespace adbg
