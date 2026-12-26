// What calls to functions outside the module do, and inline assembly. The
// instrumentation tells the runtime about it, and the promise analysis
// follows it.
#pragma once

#include "llvm/ADT/DenseMap.h"
#include "llvm/Analysis/TargetLibraryInfo.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/ModRef.h"
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace adbg {

// Whether T is or contains a pointer.
bool holdsPointer(const llvm::Type *T);
// Whether N is in L.
bool isOneOf(llvm::StringRef N, std::initializer_list<const char *> L);

// One call. Its effects count only accesses to the test's memory.
struct External {
  // ---------------------------------------------------------------- pointers
  enum Kind {
    Unknown,          // may return or store any pointer it can reach
    None,             // returns and stores no pointers
    ReturnsArg,       // returns its first argument
    ReturnsInto,      // returns a pointer into its first argument's object
    Copies,           // copies memory: see copies
    Allocates,        // returns a new object
    Reallocates,      // returns a new object with the contents of its first argument's
    ErrorCategory,    // returns one of libstdc++'s error categories
    NewException,     // returns a new exception object
    Throws,           // throws, or makes an exception_ptr of, its first argument; the third is the destructor
    Catches,          // returns the exception, or the pointer that was thrown
    RunsDtors,        // may release the last reference to an exception
    CurrentException, // makes an exception_ptr
    WrapsException,   // makes an exception_ptr of its second argument
    MakesResultBase,  // constructs std::__future_base::_Result_base
    StartsThread,
    EndsThread,       // its first argument is the thread's result
    JoinsThread,      // stores the result through its second argument, if it has one
    RunsOnce,         // runs its second argument
    MakesKey,         // of thread-specific values; its second argument is the destructor
    GetsKey,
    SetsKey,
    AtThreadExit,     // registers a thread_local's destructor
    VarArgs,          // va_start and va_copy
  } kind = Unknown;
  // Copies: destination and source arguments; the argument with the length
  // in bytes, or -1 for fixedLength.
  std::vector<std::pair<unsigned, unsigned>> copies;
  int length = -1;
  static constexpr uint64_t fixedLength = 16;

  // ---------------------------------------------------------------- memory
  bool effectsKnown = true;       // if not, it may read and write anything
  uint64_t reads = 0, writes = 0; // bit i: the memory pointer argument i points to
  bool exception = false;         // reads and writes an exception object

  // ---------------------------------------------------------------- what the runtime must know
  // Whether the runtime learns what the call does. Either the pass reports it
  // (accesses, sizeArgs, frees, sync), or the runtime replaces the function
  // (runtime/interpose.h).
  bool visible = false;
  // The runtime replaces the function, which synchronizes or waits.
  bool replaced = false;
  // Memory that the call accesses through a pointer argument.
  struct Access {
    unsigned arg;
    bool write;
    enum Extent {
      Bytes,      // as many bytes as argument lengthArg says
      String,     // a string and its terminator
      UpToResult, // up to the byte the result points to; if null, all it searched
    } extent;
    int lengthArg = -1; // the argument with the length or its limit; -1: no limit
    int source = -1;    // String: the argument whose string sets the length, if not arg
  };
  std::vector<Access> accesses;
  std::vector<unsigned> sizeArgs; // of the block it allocates: the product of these arguments
  bool frees = false;             // its first argument
  bool deletes = false;           // the same, as operator delete
  enum Sync { NoSync, Fence, StoreFence } sync = NoSync; // Fence: seq_cst

  std::string what; // names the function
};

// The one place that knows external functions. Each is unknown code unless
// modelled here by name, or by LLVM's model of the C library.
class Externals {
  llvm::TargetLibraryInfoImpl TLII;
  std::unique_ptr<llvm::Module> LibM; // declarations for LLVM's library model
  llvm::DenseMap<const llvm::Function *, std::optional<llvm::MemoryEffects>> LibME;

  std::optional<llvm::MemoryEffects> libEffects(const llvm::CallBase &CB, const llvm::Function &F);
  void intrinsic(External &X, const llvm::CallBase &CB, const llvm::Function &F);
  void library(External &X, const llvm::CallBase &CB, const llvm::Function &F);

public:
  explicit Externals(llvm::Module &M);
  // The call CB, if it calls the declaration F.
  External classify(const llvm::CallBase &CB, const llvm::Function &F);
  // The inline assembly CB: a fence, a hint, or unknown code.
  static External inlineAsm(const llvm::CallBase &CB);

  // Whether the function has no effect on the test's memory. Also for functions
  // that only other external code calls.
  static bool noEffect(llvm::StringRef N);
  // Destructor of a standard exception: only that exception's memory.
  static bool errorDtor(llvm::StringRef N);
  // External variables that hold no pointers the test's code could follow.
  static bool opaqueVariable(llvm::StringRef N);
};

} // namespace adbg
