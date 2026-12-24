#include "order.h"

#include <algorithm>

const char *name(Kind k) {
  static const char *const names[] = {"load", "store", "rmw", "fence", "read", "write"};
  return names[(int)k];
}

namespace {

// What holds on every path from a source op x to a program point.
struct State {
  bool top = true;          // not reached (yet)
  std::vector<bool> K;      // ops ordered after x (x included)
  std::vector<bool> on;     // ops passed
  int every = -1, everyF = -1; // acquire op (or atomic load + acquire fence): orders everything after
  int relF = -1;            // release fence: orders later atomic stores
  int scVia = -1, scF = -1; // atomic op + seq_cst fence: orders later atomic ops
};

void meet(State &a, const State &b) {
  if (b.top) return;
  if (a.top) { a = b; return; }
  for (size_t i = 0; i < a.K.size(); ++i) {
    a.K[i] = a.K[i] && b.K[i];
    a.on[i] = a.on[i] && b.on[i];
  }
  if (b.every < 0) a.every = -1;
  if (b.relF < 0) a.relF = -1;
  if (b.scVia < 0) a.scVia = -1;
}

bool same(const State &a, const State &b) {
  return a.top == b.top && a.K == b.K && a.on == b.on && (a.every < 0) == (b.every < 0) &&
         (a.relF < 0) == (b.relF < 0) && (a.scVia < 0) == (b.scVia < 0);
}

std::string L(const Op &o) { return "line " + std::to_string(o.line); }

// Is y ordered after x, given the facts `s` at y? Sets via and why.
bool ordered(const Func &F, int x, int y, const State &s, Rel &r) {
  const Op &Y = F.ops[y];
  if (s.every >= 0) {
    const Op &C = F.ops[s.every];
    r.via = s.every;
    r.why = s.everyF < 0 ? L(C) + " is an " + C.order + " " + name(C.kind) + ": later operations cannot move above it"
                         : F.ops[s.everyF].order + " fence at " + L(F.ops[s.everyF]) + ": earlier atomic loads stay before later operations";
    return true;
  }
  if (Y.atomic && Y.rel) {
    r.via = x;
    r.why = L(Y) + " is a " + Y.order + " " + name(Y.kind) + ": earlier operations cannot move below it";
    return true;
  }
  if (s.relF >= 0 && Y.atomic && Y.stores() && !Y.mayFail) {
    r.via = x;
    r.why = F.ops[s.relF].order + " fence at " + L(F.ops[s.relF]) + ": earlier operations stay before later atomic stores";
    return true;
  }
  if (s.scVia >= 0 && Y.atomic) {
    r.via = s.scVia;
    r.why = "seq_cst fence at " + L(F.ops[s.scF]) + " keeps atomic operations on their side";
    return true;
  }
  auto direct = [&](int c) {
    const Op &C = F.ops[c];
    if (C.sameObject(Y) && (C.atomic || C.stores() || Y.stores())) r.why = "same location " + C.loc;
    else if (C.sc && Y.sc && C.atomic && Y.atomic) r.why = "both are seq_cst";
    if (r.why.empty()) return false;
    r.via = c;
    return true;
  };
  if (direct(x)) return true;
  for (int c = F.ops.size() - 1; c >= 0; --c)
    if (c != x && s.K[c] && direct(c)) return true;
  return false;
}

// Passes node `v` with x's facts `s`.
void transfer(const Func &F, int x, int v, State &s) {
  int y = F.nodeOp[v];
  if (y < 0) return;
  const Op &Y = F.ops[y];
  s.on[y] = true;
  if (Y.fence()) {
    if (Y.rel && s.relF < 0) s.relF = y;
    for (size_t c = 0; c < F.ops.size(); ++c) {
      if (!s.K[c] || !F.ops[c].atomic) continue;
      if (Y.acq && F.ops[c].loads() && s.every < 0) { s.every = c; s.everyF = y; }
      if (Y.sc && s.scVia < 0) { s.scVia = c; s.scF = y; }
    }
    return;
  }
  Rel r;
  if (y == x || ordered(F, x, y, s, r)) {
    // A load may read a same-location store of this thread before others
    // see that store, so it orders nothing else after the store.
    const Op &V = F.ops[r.via < 0 ? x : r.via];
    if (y != x && r.why.starts_with("same location") && V.stores() && !V.loads() && Y.loads() && !Y.stores()) return;
    s.K[y] = true;
    if (Y.atomic && Y.acq && s.every < 0) { s.every = y; s.everyF = -1; }
  }
}

} // namespace

// For each op x, a forward data flow over the graph. Facts meet (and) where
// paths join. Loops run until nothing changes.
Analysis analyze(const Func &F) {
  size_t n = F.ops.size(), N = F.nodeOp.size();
  Analysis R(n, std::vector<Rel>(n));
  std::vector<int> nodeOf(n);
  for (size_t v = 0; v < N; ++v)
    if (F.nodeOp[v] >= 0) nodeOf[F.nodeOp[v]] = v;
  for (size_t x = 0; x < n; ++x) {
    if (F.ops[x].fence()) continue;
    State start;
    start.top = false;
    start.K.assign(n, false);
    start.on.assign(n, false);
    start.K[x] = true;
    if (F.ops[x].atomic && F.ops[x].acq) start.every = x;
    std::vector<State> in(N);
    std::vector<int> work;
    auto send = [&](int v, const State &s) {
      State m = in[v];
      meet(m, s);
      if (!same(m, in[v])) { in[v] = std::move(m); work.push_back(v); }
    };
    for (int v : F.succ[nodeOf[x]]) send(v, start);
    while (!work.empty()) {
      int v = work.back();
      work.pop_back();
      State s = in[v];
      transfer(F, x, v, s);
      for (int w : F.succ[v]) send(w, s);
    }
    for (size_t y = 0; y < n; ++y) { // y == x: x in the next loop iteration
      const State &s = in[nodeOf[y]];
      if (F.ops[y].fence() || s.top) continue;
      Rel &r = R[x][y];
      r.reach = true;
      r.on = s.on;
      if (!(r.fixed = ordered(F, x, y, s, r))) { r.via = -1; r.why.clear(); }
    }
  }
  return R;
}

bool implied(const Analysis &A, int x, int y) {
  for (size_t c = 0; c < A.size(); ++c)
    if ((int)c != x && (int)c != y && A[x][y].on[c] && A[x][c].fixed && A[c][y].fixed) return true;
  return false;
}

std::vector<std::string> notes(const Func &F, const Analysis &A) {
  std::vector<std::string> out;
  for (size_t a = 0; a < A.size(); ++a)
    for (size_t b = 0; b < A.size(); ++b) {
      if (a == b || !A[a][b].reach || A[a][b].fixed) continue;
      const Op &x = F.ops[a], &y = F.ops[b];
      std::string lx = L(x), ly = L(y);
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
