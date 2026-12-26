// Text and JSON output of adbg-reorder.
#pragma once
#include "collect.h"

#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

using Query = std::pair<int, int>; // two source lines

// A table per function of what each operation may move past. Then for each
// query, whether the operations on its lines keep their order, and why.
void printText(const std::vector<Func> &funcs, const std::vector<Query> &queries, llvm::raw_ostream &os);
// The same as JSON (docs/json-format.md), without queries.
llvm::json::Value toJson(const std::vector<Func> &funcs);
// The places where memory orders are chosen, for adbg weaken and strengthen.
llvm::json::Value sitesJson(const std::vector<Site> &sites);
