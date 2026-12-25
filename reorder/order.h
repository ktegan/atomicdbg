// The order of a function's memory operations: which pairs C++ keeps in
// program order. Independent of clang.
//
// Take two operations x and y with a path from x to y. They are ordered if
// every such path keeps y after x through a chain of these rules:
//   same location     operations on the same object keep their order
//   acquire           nothing after an acquire operation moves above it
//   release           nothing before a release operation moves below it
//   seq_cst pair      two seq_cst operations keep their order
//   release fence     earlier operations stay before later atomic stores
//   acquire fence     earlier atomic loads stay before later operations
//   seq_cst fence     atomic operations on both sides stay on their side
// Every other pair may be swapped. In a loop, an operation can also pair
// with one on the next iteration.
#pragma once
#include <string>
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
  bool acq = false, rel = false, sc = false;
  bool mayFail = false; // compare_exchange: may store nothing
  bool fence() const { return kind == Kind::Fence; }
  bool loads() const { return kind == Kind::Load || kind == Kind::Rmw || kind == Kind::Read; }
  bool stores() const { return kind == Kind::Store || kind == Kind::Rmw || kind == Kind::Write; }
  bool sameObject(const Op &o) const { return object >= 0 && object == o.object; }
};

struct Func {
  std::string name, file;
  int line0 = 0, line1 = 0;
  std::vector<Op> ops;
  // Flow graph: node -> op (-1 for join points) and successors.
  std::vector<int> nodeOp;
  std::vector<std::vector<int>> succ;
};

// The relation of an operation x to an operation y.
struct Rel {
  bool reach = false;   // some path runs from x to y
  bool fixed = false;   // on every such path, y stays after x
  int via = -1;         // op before y on the constraint chain (x itself: direct)
  std::string why;      // rule between `via` and y
  bool sameLocation = false; // that rule is "same location"
  std::vector<bool> passed;  // ops on every path from x to y
};
using Analysis = std::vector<std::vector<Rel>>;

// The relation of each operation to each other one, and to itself in the next
// iteration of a loop: A[x][y].
Analysis analyze(const Func &F);
// Whether x and y keep their order through an operation on every path between
// them, so that the pair need not be listed.
bool implied(const Analysis &A, int x, int y);
// Pitfalls worth pointing out: a plain or relaxed operation that may cross a
// release or acquire operation in the direction those orders do not prevent.
std::vector<std::string> notes(const Func &F, const Analysis &A);
