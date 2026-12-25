#include "print.h"

#include "llvm/Support/Format.h"

namespace {

std::string opLabel(const Op &o) {
  std::string s = name(o.kind);
  if (o.atomic || o.fence()) s += " " + o.order;
  if (!o.what.empty() && o.what != name(o.kind) && o.what != "read") s += " (" + o.what + ")";
  if (!o.loc.empty()) s += "  " + o.loc;
  if (o.implicitOrder) s += "  [implicit seq_cst]";
  if (!o.inlinedFrom.empty()) s += "  [in " + o.inlinedFrom + "]";
  return s;
}

std::string baseName(const std::string &f) { auto p = f.rfind('/'); return p == std::string::npos ? f : f.substr(p + 1); }

// Prints the rules that keep y after x, one line per step.
void chain(const Func &F, const Analysis &A, int x, int y, int depth, llvm::raw_ostream &os) {
  const Rel &r = A[x][y];
  if (r.via != x && depth < (int)A.size() && A[x][r.via].fixed) chain(F, A, x, r.via, depth + 1, os);
  os << "      line " << F.ops[r.via].line << " -> line " << F.ops[y].line << ": " << r.why << "\n";
}

void explain(const Func &F, const Analysis &A, int la, int lb, llvm::raw_ostream &os) {
  int a = -1, b = -1;
  for (size_t i = 0; i < F.ops.size(); ++i) {
    if (F.ops[i].fence()) continue;
    if (F.ops[i].line == la && a < 0) a = i;
    else if (F.ops[i].line == lb && b < 0) b = i;
  }
  if (la == lb && b < 0) b = a; // the operation against itself in a later iteration
  if (a < 0 || b < 0) {
    os << "  query: no memory operation on line " << (a < 0 ? la : lb) << "\n";
    return;
  }
  if (!A[a][b].reach) std::swap(a, b);
  const Op &x = F.ops[a], &y = F.ops[b];
  os << "  query: line " << x.line << " (" << opLabel(x) << ") vs line " << y.line << " (" << opLabel(y) << ")\n";
  if (!A[a][b].reach && a == b) os << "    a single operation, not in a loop: there is nothing to reorder it with.\n";
  else if (!A[a][b].reach) os << "    never both executed in one pass (different branches).\n";
  else if (!A[a][b].fixed) os << "    CAN be reordered: no rule orders them, directly or through other operations.\n";
  else {
    os << "    always in program order, because:\n";
    chain(F, A, a, b, 0, os);
  }
}

} // namespace

void printText(const std::vector<Func> &funcs, const std::vector<Query> &queries, llvm::raw_ostream &os) {
  for (const Func &F : funcs) {
    Analysis A = analyze(F);
    os << F.name << "  (" << baseName(F.file) << ":" << F.line0 << "-" << F.line1 << ")\n";
    os << "    #  line  operation" << std::string(52, ' ') << "can move past\n";
    for (size_t i = 0; i < F.ops.size(); ++i) {
      const Op &o = F.ops[i];
      std::string label = opLabel(o);
      if (label.size() > 60) label = label.substr(0, 57) + "...";
      std::string moves;
      if (o.fence()) moves = "(fence)";
      else {
        for (size_t j = 0; j < F.ops.size(); ++j) {
          if (j == i || F.ops[j].fence()) continue;
          if (A[j][i].reach && !A[j][i].fixed) moves += " ^" + std::to_string(j + 1);
          if (A[i][j].reach && !A[i][j].fixed) moves += " v" + std::to_string(j + 1);
        }
        moves = moves.empty() ? "-" : moves.substr(1);
      }
      os << llvm::format("  %3d  %4d  %-60s %s\n", (int)i + 1, o.line, label.c_str(), moves.c_str());
    }
    for (const std::string &n : notes(F, A)) os << "  note: " << n << "\n";
    for (auto [la, lb] : queries) explain(F, A, la, lb, os);
    os << "\n";
  }
  if (!funcs.empty())
    os << "^N / vN: the operation can be reordered above / below operation N (in a loop, also N of the\n"
          "previous / next iteration). Operations in different branches are not compared.\n";
}

llvm::json::Value toJson(const std::vector<Func> &funcs) {
  llvm::json::Array out;
  for (const Func &F : funcs) {
    Analysis A = analyze(F);
    llvm::json::Array ops, edges, swaps, ns;
    for (size_t k = 0; k < F.ops.size(); ++k) {
      const Op &o = F.ops[k];
      llvm::json::Object j{{"id", (int)k}, {"line", o.line}, {"col", o.col}, {"kind", name(o.kind)},
                           {"order", o.order}, {"loc", o.loc}, {"what", o.what}, {"text", o.text},
                           {"atomic", o.atomic}, {"implicit_order", o.implicitOrder}, {"label", opLabel(o)}};
      if (!o.inlinedFrom.empty()) j["inlined_from"] = o.inlinedFrom;
      ops.push_back(std::move(j));
    }
    for (size_t a = 0; a < F.ops.size(); ++a)
      for (size_t b = 0; b < F.ops.size(); ++b) {
        const Rel &r = A[a][b];
        if (!r.reach || a == b) continue;
        if (!r.fixed) swaps.push_back(llvm::json::Array{(int)a, (int)b});
        else if (!implied(A, a, b)) edges.push_back(llvm::json::Object{{"from", (int)a}, {"to", (int)b}, {"reason", r.via == (int)a ? r.why : "through line " + std::to_string(F.ops[r.via].line) + ": " + r.why}});
      }
    for (auto &n : notes(F, A)) ns.push_back(n);
    out.push_back(llvm::json::Object{{"name", F.name}, {"file", F.file}, {"line_start", F.line0},
                                       {"line_end", F.line1}, {"ops", std::move(ops)},
                                       {"must_precede", std::move(edges)}, {"may_swap", std::move(swaps)},
                                       {"notes", std::move(ns)}});
  }
  return llvm::json::Object{{"tool", "atomicdbg"}, {"kind", "reorder"}, {"version", 1}, {"functions", std::move(out)}};
}

llvm::json::Value sitesJson(const std::vector<Site> &sites) {
  llvm::json::Array a;
  for (const Site &s : sites)
    a.push_back(llvm::json::Object{{"file", s.file}, {"line", s.line}, {"offset", (int64_t)s.offset},
                                   {"length", (int64_t)s.length}, {"kind", name(s.kind)}, {"order", s.order}, {"prefix", s.prefix},
                                   {"implicit", s.implicit}, {"editable", s.editable}, {"text", s.text},
                                   {"call_line", s.callLine}, {"call_col", s.callCol}});
  return llvm::json::Object{{"sites", std::move(a)}};
}
