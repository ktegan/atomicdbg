// adbg-reorder: which memory operations of each function the C++ memory model
// lets the compiler or CPU reorder (print.h), and for `adbg weaken` where a
// file chooses memory orders.

#include "print.h"

static int usage(const std::string &problem) {
  llvm::errs() << "adbg-reorder: " << problem
               << "\nusage: adbg-reorder [--json|--sites] [--json-out OUT] [--func NAME] [--query LINE,LINE] "
                  "[--all-plain] [--no-inline] FILE -- CLANG_ARGS\n";
  return 2;
}

int main(int argc, const char **argv) {
  std::string file, jsonOut;
  bool json = false, sites = false;
  CollectOptions opt;
  std::vector<Query> queries;
  int i = 1;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--") { ++i; break; }
    if (a == "--json") json = true;
    else if (a == "--sites") sites = true;
    else if (a == "--all-plain") opt.allPlain = true;
    else if (a == "--no-inline") opt.inlineCalls = false;
    else if (a == "--func" && i + 1 < argc) opt.func = argv[++i];
    else if (a == "--json-out" && i + 1 < argc) jsonOut = argv[++i];
    else if (a == "--query" && i + 1 < argc) {
      int x = 0, y = 0, end = 0;
      const char *q = argv[++i];
      if (sscanf(q, "%d,%d%n", &x, &y, &end) != 2 || q[end]) return usage(std::string("--query takes two line numbers, not ") + q);
      queries.push_back({x, y});
    } else if (file.empty() && a[0] != '-') file = a;
    else return usage("unknown option " + a);
  }
  if (file.empty()) return usage("no input file");
  Collected found;
  if (!collect(file, {argv + i, argv + argc}, opt, found)) return 1;
  if (!opt.func.empty() && found.funcs.empty()) {
    llvm::errs() << "adbg-reorder: no function with atomic operations has " << opt.func << " in its name\n";
    return 2;
  }
  if (sites) llvm::outs() << sitesJson(found.sites) << "\n";
  else if (json) llvm::outs() << toJson(found.funcs) << "\n";
  else printText(found.funcs, queries, llvm::outs());
  if (!jsonOut.empty()) {
    std::error_code ec;
    llvm::raw_fd_ostream f(jsonOut, ec);
    if (ec) return usage("cannot write " + jsonOut + ": " + ec.message());
    f << toJson(found.funcs) << "\n";
  }
  return 0;
}
