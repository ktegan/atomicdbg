#include "order.h"

#include <algorithm>

const char *name(Kind k) {
  static const char *const names[] = {"load", "store", "rmw", "fence", "read", "write"};
  return names[(int)k];
}

bool Op::unsequenced(const Op &o) const {
  for (size_t i = 0; i < operands.size() && i < o.operands.size(); ++i)
    if (operands[i] != o.operands[i]) return operands[i].first == o.operands[i].first;
  return false;
}

bool Rel::fixed() const {
  return reach && std::all_of(parts.begin(), parts.end(), [](const Pair &p) { return !p.why.empty(); });
}
bool Rel::partly() const {
  return !fixed() && std::any_of(parts.begin(), parts.end(), [](const Pair &p) { return !p.why.empty(); });
}

namespace {

// What holds on every path from operation x to a program point.
struct State {
  bool unreached = true;
  std::vector<bool> passed; // operations on every path
  // A fence of each kind that every path passes, -1 if there is none.
  int acquire = -1, release = -1, seqCst = -1;
};

void meet(State &a, const State &b) {
  if (b.unreached) return;
  if (a.unreached) { a = b; return; }
  for (size_t i = 0; i < a.passed.size(); ++i) a.passed[i] = a.passed[i] && b.passed[i];
  if (b.acquire < 0) a.acquire = -1;
  if (b.release < 0) a.release = -1;
  if (b.seqCst < 0) a.seqCst = -1;
}

bool same(const State &a, const State &b) {
  return a.unreached == b.unreached && a.passed == b.passed && (a.acquire < 0) == (b.acquire < 0) &&
         (a.release < 0) == (b.release < 0) && (a.seqCst < 0) == (b.seqCst < 0);
}

std::string lineOf(const Op &o) { return "line " + std::to_string(o.line); }

// One operation, or one part of a read-modify-write.
struct Access {
  const Op &op;
  Rel::Part part;
  bool loads() const { return part != Rel::Store && op.loads(); }
  bool stores() const { return part != Rel::Load && op.stores(); }
  bool acq() const { return op.atomic && op.acq && loads(); }
  bool rel() const { return op.atomic && op.rel && stores(); }
};

std::vector<Rel::Part> partsOf(const Op &o) {
  return o.kind == Kind::Rmw ? std::vector{Rel::Load, Rel::Store} : std::vector{Rel::Whole};
}

// The rule that keeps Y after X, given the facts `s` at Y; "" if there is none.
std::string rule(const Func &F, Access X, Access Y, const State &s) {
  if (X.op.unsequenced(Y.op)) return "";
  auto fence = [&](int f) { return f >= 0 && !F.ops[f].unsequenced(Y.op); };
  auto fenceAt = [&](int f) { return F.ops[f].order + " fence at " + lineOf(F.ops[f]); };
  if (X.acq()) return lineOf(X.op) + " is an " + X.op.order + " " + name(X.op.kind) + ": later operations cannot move above it";
  if (Y.rel()) return lineOf(Y.op) + " is a " + Y.op.order + " " + name(Y.op.kind) + ": earlier operations cannot move below it";
  if (fence(s.acquire) && X.op.atomic && X.loads()) return fenceAt(s.acquire) + ": earlier atomic loads stay before later operations";
  if (fence(s.release) && Y.op.atomic && Y.stores()) return fenceAt(s.release) + ": earlier operations stay before later atomic stores";
  if (fence(s.seqCst) && X.op.atomic && Y.op.atomic) return fenceAt(s.seqCst) + " keeps atomic operations on their side";
  if (X.op.sameObject(Y.op) && (X.op.atomic || X.stores() || Y.stores())) return "same location " + X.op.loc;
  if (X.op.atomic && Y.op.atomic && X.op.sc && Y.op.sc) return "both are seq_cst";
  return "";
}

// Passes operation `v` with x's facts `s`.
void transfer(const Func &F, int x, int v, State &s) {
  if (v < 0) return;
  const Op &V = F.ops[v];
  s.passed[v] = true;
  if (!V.fence() || V.unsequenced(F.ops[x])) return;
  if (V.acq && s.acquire < 0) s.acquire = v;
  if (V.rel && s.release < 0) s.release = v;
  if (V.sc && s.seqCst < 0) s.seqCst = v;
}

} // namespace

// For each op x, a forward data flow over the graph. Facts meet (and) where
// paths join. Loops run until nothing changes.
Analysis analyze(const Func &F) {
  size_t n = F.ops.size(), N = F.nodeOp.size();
  Analysis R(n, std::vector<Rel>(n));
  std::vector<std::vector<int>> nodesOf(n);
  for (size_t v = 0; v < N; ++v)
    if (F.nodeOp[v] >= 0) nodesOf[F.nodeOp[v]].push_back(v);
  for (size_t x = 0; x < n; ++x) {
    if (F.ops[x].fence()) continue;
    State start;
    start.unreached = false;
    start.passed.assign(n, false);
    std::vector<State> in(N);
    std::vector<int> work;
    auto send = [&](int v, const State &s) {
      State m = in[v];
      meet(m, s);
      if (!same(m, in[v])) { in[v] = std::move(m); work.push_back(v); }
    };
    for (int u : nodesOf[x])
      for (int v : F.succ[u]) send(v, start);
    while (!work.empty()) {
      int v = work.back();
      work.pop_back();
      State s = in[v];
      transfer(F, x, F.nodeOp[v], s);
      for (int w : F.succ[v]) send(w, s);
    }
    for (size_t y = 0; y < n; ++y) { // y == x: x in the next loop iteration
      State s;
      for (int v : nodesOf[y]) meet(s, in[v]);
      if (F.ops[y].fence() || s.unreached) continue;
      Rel &r = R[x][y];
      r.reach = true;
      r.passed = s.passed;
      for (Rel::Part px : partsOf(F.ops[x]))
        for (Rel::Part py : partsOf(F.ops[y])) r.parts.push_back({px, py, rule(F, {F.ops[x], px}, {F.ops[y], py}, s)});
    }
  }
  return R;
}

bool implied(const Analysis &A, int x, int y) {
  for (size_t c = 0; c < A.size(); ++c)
    if ((int)c != x && (int)c != y && A[x][y].passed[c] && A[x][c].fixed() && A[c][y].fixed()) return true;
  return false;
}

std::vector<std::string> notes(const Func &F, const Analysis &A) {
  std::vector<std::string> out;
  for (size_t a = 0; a < A.size(); ++a)
    for (size_t b = 0; b < A.size(); ++b) {
      if (a == b || !A[a][b].reach || A[a][b].fixed() || A[a][b].partly()) continue;
      const Op &x = F.ops[a], &y = F.ops[b];
      std::string lx = lineOf(x), ly = lineOf(y);
      if (x.atomic && x.rel && !x.acq && y.stores())
        out.push_back(ly + " (" + name(y.kind) + " " + y.loc + ") can become visible before the " + x.order + " store on " + lx +
                      " (" + x.loc + "). A release store only keeps EARLIER operations before it; use a release fence "
                      "before " + ly + " if readers must see " + lx + " first.");
      else if (y.atomic && y.acq && !y.rel && x.loads())
        out.push_back(lx + " (" + name(x.kind) + " " + x.loc + ") can be satisfied after the " + y.order + " load on " + ly +
                      " (" + y.loc + "). An acquire load only keeps LATER operations after it; use an acquire fence "
                      "before " + ly + " if it must validate what " + lx + " read.");
      else if (x.atomic && y.atomic && x.stores() && y.loads() && !y.stores() && !x.sameObject(y))
        out.push_back(lx + " (" + x.order + " store " + x.loc + ") and " + ly + " (" + y.order + " load " + y.loc +
                      ") can be reordered (store buffering); only seq_cst on both, or a seq_cst fence between, prevents it.");
    }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}
