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

// Prints which rule orders each part of x and y, one line per part.
void rules(const Op &x, const Op &y, const Rel &r, llvm::raw_ostream &os) {
  auto line = [](Rel::Part part, const Op &o) {
    return std::string(part == Rel::Load ? "load of " : part == Rel::Store ? "store of " : "") + "line " + std::to_string(o.line);
  };
  for (const Rel::Pair &p : r.parts)
    os << "      " << line(p.x, x) << (p.why.empty() ? " <-> " : " -> ") << line(p.y, y) << ": "
       << (p.why.empty() ? "no rule orders them" : p.why) << "\n";
}

void explainPair(const Func &F, const Analysis &A, size_t a, size_t b, llvm::raw_ostream &os) {
  if (!A[a][b].reach) std::swap(a, b);
  const Op &x = F.ops[a], &y = F.ops[b];
  os << "  query: line " << x.line << " (" << opLabel(x) << ") vs line " << y.line << " (" << opLabel(y) << ")\n";
  if (!A[a][b].reach && a == b) os << "    a single operation, not in a loop: there is nothing to reorder it with.\n";
  else if (!A[a][b].reach) os << "    never both executed in one pass (different branches).\n";
  else if (A[a][b].fixed()) {
    os << "    always in program order, because:\n";
    rules(x, y, A[a][b], os);
  } else if (A[a][b].partly()) {
    os << "    partly in program order (an rmw is a load, then a store):\n";
    rules(x, y, A[a][b], os);
  } else os << "    CAN be reordered: no rule orders them.\n";
}

// Answers a query for each operation on line la with each one on line lb.
void explain(const Func &F, const Analysis &A, int la, int lb, llvm::raw_ostream &os) {
  auto on = [&](int line) {
    std::vector<size_t> found;
    bool fence = false;
    for (size_t i = 0; i < F.ops.size(); ++i) {
      if (F.ops[i].line != line) continue;
      if (F.ops[i].fence()) fence = true;
      else found.push_back(i);
    }
    if (found.empty())
      os << "  query: no memory operation on line " << line << (fence ? ", only a fence: ask about the operations around it" : "") << "\n";
    return found;
  };
  std::vector<size_t> as = on(la), bs = la == lb ? as : on(lb);
  for (size_t a : as)
    for (size_t b : bs)
      if (la != lb || a < b || as.size() == 1) explainPair(F, A, a, b, os); // one alone: against itself in a later iteration
}

} // namespace

void printText(const std::vector<Func> &funcs, const std::vector<Query> &queries, llvm::raw_ostream &os) {
  bool anyPart = false;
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
          auto list = [&](const Rel &r, const char *arrow) {
            if (!r.reach || r.fixed()) return;
            moves += arrow + std::to_string(j + 1) + (r.partly() ? "*" : "");
            anyPart |= r.partly();
          };
          list(A[j][i], " ^");
          list(A[i][j], " v");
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
  if (anyPart) os << "*: only for one part of an rmw, its load or its store. --query shows which.\n";
}

llvm::json::Value toJson(const std::vector<Func> &funcs) {
  llvm::json::Array out;
  for (const Func &F : funcs) {
    Analysis A = analyze(F);
    llvm::json::Array ops, edges, swaps, partSwaps, ns;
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
        if (r.partly()) partSwaps.push_back(llvm::json::Array{(int)a, (int)b});
        else if (!r.fixed()) swaps.push_back(llvm::json::Array{(int)a, (int)b});
        else if (!implied(A, a, b)) edges.push_back(llvm::json::Object{{"from", (int)a}, {"to", (int)b}, {"reason", r.parts[0].why}});
      }
    for (auto &n : notes(F, A)) ns.push_back(n);
    out.push_back(llvm::json::Object{{"name", F.name}, {"file", F.file}, {"line_start", F.line0},
                                       {"line_end", F.line1}, {"ops", std::move(ops)},
                                       {"must_precede", std::move(edges)}, {"may_swap", std::move(swaps)},
                                       {"may_swap_part", std::move(partSwaps)},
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
                                   {"call_line", s.callLine}, {"call_col", s.callCol}, {"begin", s.begin}, {"end", s.end},
                                   {"before", s.before}, {"after", s.after}, {"has_value", s.hasValue}});
  return llvm::json::Object{{"sites", std::move(a)}};
}
