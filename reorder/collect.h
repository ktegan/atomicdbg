// Finds a source file's memory operations: per function the atomic
// operations, fences and plain accesses to possibly shared memory. The clang
// CFG links them into a flow graph with branches, loops, destructors and
// exception handlers. The bodies of called functions are inlined.
//
// Approximations:
//  * Locations are identified by declaration (variable or member path). Two
//    different pointers are assumed not to alias.
//  * Data flow through local variables is flow-insensitive.
//  * Dependencies are not used. C++ keeps them only for memory_order_consume.
//  * Calls are inlined up to three levels deep, when their body is available.
#pragma once
#include "order.h"

// A place in the source where an operation gets its memory order.
struct Site {
  std::string file, text;
  std::string order;  // "unknown" if it is not a constant
  std::string prefix; // what comes before the order's name, such as "std::memory_order_"
  Kind kind = Kind::Load;
  int line = 0;
  int callLine = 0, callCol = 0;   // where the operation is; coverage from the runtime uses the same place
  unsigned offset = 0, length = 0;
  bool implicit = false;           // no order is written: seq_cst
  bool editable = false;           // the order is written here by name: at offset, with length
  // Offsets in the file, or -1 if there is none. A macro has none.
  int begin = -1, end = -1;        // the operation
  int before = -1, after = -1;     // where a statement can go that runs right before or after its statement
  bool hasValue = false;           // the operation is no void expression
};

struct CollectOptions {
  std::string func;       // only functions whose name contains this
  bool allPlain = false;  // also plain accesses to members of *this
  bool inlineCalls = true;
};
struct Collected {
  std::vector<Func> funcs; // by file and line
  std::vector<Site> sites;
};
// Parses the file with the compiler arguments. False if it does not compile;
// clang has then printed why.
bool collect(const std::string &file, const std::vector<std::string> &args, const CollectOptions &opt, Collected &out);
