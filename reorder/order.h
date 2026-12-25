// The order of a function's memory operations: which pairs C++ keeps in
// program order. Independent of clang.
//
// Take two operations x and y with a path from x to y. They are ordered if
// one of these rules holds on every such path:
//   same location     operations on the same object keep their order
//   acquire           nothing after an acquire operation moves above it
//   release           nothing before a release operation moves below it
//   seq_cst pair      two seq_cst operations keep their order
//   release fence     earlier operations stay before later atomic stores
//   acquire fence     earlier atomic loads stay before later operations
//   seq_cst fence     atomic operations on both sides stay on their side
// Every other pair may be swapped. In a loop, an operation can also pair
// with one on the next iteration.
//
// A read-modify-write is a load, then a store. Acquire is a rule about its
// load and release one about its store. So a pair can be ordered in part: a
// later store may become visible before the store of an acquire exchange.
//
// The rules do not chain. In
//   x.store(1, relaxed); y.store(1, release); y.store(2, relaxed);
// both stores to x and y=1, and both stores to y, are ordered. But a thread
// that reads y=2 may still miss x=1.
#pragma once
#include <string>
#include <utility>
#include <vector>

enum class Kind { Load, Store, Rmw, Fence, Read, Write }; // Read and Write: plain
const char *name(Kind k);

struct Op {
  int line = 0, col = 0;
  Kind kind = Kind::Read;
  std::string order;  // atomics and fences
  std::string loc;    // object, as written
  int object = -1;    // equal numbers: the same object; -1: not known
  std::string what;   // method or construct, e.g. fetch_add, memcpy, =
  std::string text;   // source of the whole expression
  std::string inlinedFrom; // the function, "" if none
  bool atomic = false, implicitOrder = false;
  bool acq = false, rel = false, sc = false; // acq: of the load, rel: of the store
  // The operands around it whose order C++ leaves open, outermost first, as
  // (expression, which operand).
  std::vector<std::pair<int, int>> operands;
  bool fence() const { return kind == Kind::Fence; }
  bool loads() const { return kind == Kind::Load || kind == Kind::Rmw || kind == Kind::Read; }
  bool stores() const { return kind == Kind::Store || kind == Kind::Rmw || kind == Kind::Write; }
  bool sameObject(const Op &o) const { return object >= 0 && object == o.object; }
  // Whether they are in different operands of one expression, in either order.
  bool unsequenced(const Op &o) const;
};

struct Func {
  std::string name, file;
  int line0 = 0, line1 = 0;
  std::vector<Op> ops;
  // Flow graph: node -> op (-1 for join points) and successors. An op has
  // several nodes if it runs both normally and when an exception unwinds.
  std::vector<int> nodeOp;
  std::vector<std::vector<int>> succ;
};

// The relation of an operation x to an operation y.
struct Rel {
  enum Part { Whole, Load, Store };
  // A part of x and one of y (Whole if the operation is not a read-modify-write).
  struct Pair {
    Part x, y;
    std::string why; // the rule that keeps y after x, "" if they may be swapped
  };
  bool reach = false;       // some path runs from x to y
  std::vector<Pair> parts;  // if reach
  std::vector<bool> passed; // ops on every path from x to y
  bool fixed() const;       // all parts are ordered
  bool partly() const;      // some are
};
using Analysis = std::vector<std::vector<Rel>>;

// The relation of each operation to each other one, and to itself in the next
// iteration of a loop: A[x][y].
Analysis analyze(const Func &F);
// Whether an operation on every path from x to y is ordered with both, so that
// an ordered pair x, y need not be listed.
bool implied(const Analysis &A, int x, int y);
// Pitfalls worth pointing out: a plain or relaxed operation that may cross a
// release or acquire operation in the direction those orders do not prevent.
std::vector<std::string> notes(const Func &F, const Analysis &A);
