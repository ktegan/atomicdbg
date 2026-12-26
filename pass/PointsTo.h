// Which memory pointers may point to, for the promise analysis.
//
// Inclusion-based (Andersen), context-insensitive and field-sensitive by byte
// offset. The abstract objects are globals, stack slots, allocation sites and
// functions.
//
// A pointer that comes from outside may point to any object that the outside
// has seen. That is what calls return that External.h does not know, external
// variables, integers turned into pointers, and so on: see UnknownOf.
// Some code makes the analysis give up on the whole module: see giveUp.
#pragma once

#include "External.h"
#include "llvm/IR/Instructions.h"
#include <map>
#include <set>
#include <unordered_map>

namespace adbg {

constexpr int64_t AnyOffset = INT64_MIN; // an unknown offset into the object

struct Cell {
  int obj;
  int64_t off;
  bool operator<(const Cell &o) const { return obj != o.obj ? obj < o.obj : off < o.off; }
};
using Pts = std::set<Cell>;

// Bytes of an object, and what the pointers in them may point to.
struct Content {
  uint64_t bytes = 0;
  Pts pointers;
};

struct Object {
  enum Kind { Global, Stack, Heap, Func, Unknown } kind;
  // Global, alloca, allocating call or function. Null for exceptions, error
  // categories and unknown objects.
  const llvm::Value *v;
  std::string why = {};                 // Unknown: what the analysis could not follow
  std::map<int64_t, Content> mem = {};  // by offset
  std::string escaped = {};             // reason, if code the analysis cannot see may reach it
  bool copied = false;                  // passed by value: a callee's copy may be captured
  bool shared = true;                   // false for stack slots whose address is never captured
};

using Functions = std::set<const llvm::Function *>;

class PointsTo {
public:
  explicit PointsTo(llvm::Module &M);

  // Why the module as a whole is beyond the analysis; empty if it is not.
  const std::string &gaveUp() const { return GaveUp; }
  // Marks it so, unless it is already.
  void giveUp(const std::string &why) {
    if (GaveUp.empty()) GaveUp = why;
  }

  // What V may point to.
  const Pts &pts(const llvm::Value *V);
  const Object &object(int o) const { return Objs[o]; }
  std::string name(int o); // for people
  // The unknown object with this reason.
  int unknown(const std::string &why);
  // The object that stands for all exceptions.
  int exceptions() const { return excObj; }
  // The function that is object o, or null.
  const llvm::Function *function(int o) const {
    return Objs[o].kind == Object::Func ? llvm::cast<llvm::Function>(Objs[o].v) : nullptr;
  }
  // Why code the analysis cannot see may call F; empty if it cannot.
  std::string calledBack(const llvm::Function &F) const;

  // What the call CB of the external function F does.
  const External &external(const llvm::CallBase &CB, const llvm::Function &F) {
    auto [it, fresh] = Calls.try_emplace({&CB, &F});
    if (fresh) it->second = Ext.classify(CB, F);
    return it->second;
  }
  // Functions CB may call, and an unknown object it may call.
  std::vector<const llvm::Function *> targets(const llvm::CallBase &CB, int *unknownTarget = nullptr);
  // Threads spawn call CB may start, binding their argument: per thread,
  // the entries it runs one after another. Sets hidden if there may be others.
  std::vector<Functions> spawned(const llvm::CallBase &CB, bool *hidden = nullptr);
  // Functions registered by CB, an external call of kind k, to run when the
  // calling thread ends: destructors of thread_locals and of thread-specific
  // values. Their argument is CB's second.
  Pts atExit(const llvm::CallBase &CB, External::Kind k);
  // Functions that CB, an external call of kind k, runs or registers.
  Pts runs(const llvm::CallBase &CB, External::Kind k);

private:
  std::vector<Functions> stdThreadEntries(const llvm::CallBase &CB, bool *hidden);
  void addEntries(const Pts &f, const Pts &arg, Functions &run, bool *hidden);

  llvm::Module &M;
  const llvm::DataLayout &DL;
  std::string GaveUp;
  Externals Ext;
  std::map<std::pair<const llvm::CallBase *, const llvm::Function *>, External> Calls;

  std::vector<Object> Objs;
  llvm::DenseMap<const llvm::Value *, int> ObjOf;
  std::map<std::string, int> UnknownOf;
  std::unordered_map<const llvm::Value *, Pts> P; // node-based: pts() references stay valid
  std::unordered_map<const llvm::Constant *, Pts> ConstP;
  llvm::DenseMap<const llvm::Function *, Pts> Ret;
  bool changed = false;
  bool settled = false;  // the rest has converged: integers still without pointees become unknown
  int excObj;            // all exception objects
  int catObj;            // libstdc++'s error categories: no contents, so no call targets
  Pts ThreadRets;        // what pthread entries return or pass to pthread_exit
  Pts ThrowDtors;        // destructors of exceptions
  Pts KeyDtors, KeyVals; // of all thread-specific keys: destructors, values

  void solve();
  int newObj(Object::Kind k, const llvm::Value *v);
  int obj(Object::Kind k, const llvm::Value *v);
  Pts unknownPts(const std::string &why) { return {{unknown(why), 0}}; }
  void add(const llvm::Value *V, const Pts &p);
  Pts constPts(const llvm::Constant *C);
  Pts load(Cell c, uint64_t bytes);
  void store(Cell c, uint64_t bytes, const Pts &p);
  void escape(const Pts &p, const std::string &why);
  void spreadEscapes();
  void copy(const llvm::Value *Dst, const llvm::Value *Src, uint64_t n);
  void bind(Cell c, const Pts &arg);
  void unknownCall(const llvm::CallBase &CB, const std::string &what);
  void externalCall(const llvm::CallBase &CB, const llvm::Function &F);
  void call(const llvm::CallBase &CB);
  void step(const llvm::Instruction &I);
  void initGlobals();
  void initGlobal(int o, const llvm::Constant *C, int64_t off);
};

} // namespace adbg
