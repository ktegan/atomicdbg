#include "order.h"

#include "execution.h"

#include <algorithm>
#include <climits>
#include <map>
#include <unordered_map>

namespace adbg {

using Edges = std::vector<std::vector<int>>; // by node: the nodes that come after it

static bool cyclic(const Edges &adj) {
  std::vector<uint8_t> color(adj.size());
  std::vector<std::pair<int, size_t>> stack;
  for (size_t r = 0; r < adj.size(); ++r) {
    if (color[r]) continue;
    stack.push_back({r, 0});
    color[r] = 1;
    while (!stack.empty()) {
      auto &[v, k] = stack.back();
      if (k == adj[v].size()) { color[v] = 2; stack.pop_back(); continue; }
      int w = adj[v][k++];
      if (color[w] == 1) return true;
      if (!color[w]) { color[w] = 1; stack.push_back({w, 0}); }
    }
  }
  return false;
}

// Each write's position in L.mo.
static std::unordered_map<int, int> positions(const Loc &L) {
  std::unordered_map<int, int> r;
  for (size_t i = 0; i < L.mo.size(); ++i) r[L.mo[i]] = i;
  return r;
}

// ---------------------------------------------------------------- seq_cst
//
// C++20 [atomics.order] requires a single total order S over seq_cst
// operations and fences. S must be consistent with
//  * "strongly happens before" between seq_cst operations, and
//  * coherence order between operations A and B on one object. A seq_cst fence
//    X that happens before A can stand in for A. A seq_cst fence Y that B
//    happens before can stand in for B.
// The second rule is too strong if A and B see each other only through a write
// that is not seq_cst: x86 breaks it (LWG 3941). So, as in RC11 (Lahav et al.,
// PLDI 2017), it then holds only between two fences. Otherwise A must happen
// before B, or B must write after A's write or after the write that A read.
// Such an S exists iff these constraints are acyclic. The graph below has a
// node per operation, and only seq_cst ones get real edges. Helper nodes keep
// it small. There is one set for each of the two rules:
//  * Src(A) -> V(k) -> V(k+1) -> ... -> Dst(B): within an object, coherence is
//    a strict weak order by mo position. The V nodes chain its levels.
//  * A seq_cst fence X with X hb A feeds Src(A). Dst(B) feeds a fence Y with B
//    hb Y. Only the nearest fence per thread is linked; sb covers the rest.

// a happens before b
static bool hbOp(const AOp &a, const AOp &b) {
  return a.tid == b.tid ? a.ev < b.ev : b.post.c[a.tid] >= a.pre.c[a.tid];
}

struct ScGraph {
  const int n = Ops.size();
  Edges adj;
  std::vector<int> sc[kMaxThreads], fences[kMaxThreads]; // seq_cst operations, and the fences among them
  enum Rule { Any, BetweenFences };
  int src(Rule r, int i) const { return (1 + 2 * r) * n + i; }
  int dst(Rule r, int i) const { return (2 + 2 * r) * n + i; }
  bool twoFences = false; // in different threads

  ScGraph() {
    for (int i = 0; i < n; ++i) {
      if (Ops[i].sc) sc[Ops[i].tid].push_back(i);
      if (Ops[i].sc && Ops[i].fence) fences[Ops[i].tid].push_back(i);
    }
    twoFences = std::count_if(fences, fences + nthreads, [](auto &f) { return !f.empty(); }) > 1;
    adj.resize((twoFences ? 5 : 3) * n);
  }
  void addHappensBefore();
  void addCoherence(Rule);
  void addHappensBeforeOnObject();
  void addAccessesAndFences(Rule);
};

// Strongly happens before: A sb D, or A sb B hb C sb D. The latest A of each
// other thread suffices.
void ScGraph::addHappensBefore() {
  for (int t = 0; t < nthreads; ++t)
    for (size_t k = 0; k < sc[t].size(); ++k) {
      const AOp &d = Ops[sc[t][k]];
      if (k) adj[sc[t][k - 1]].push_back(sc[t][k]);
      for (int u = 0; u < nthreads; ++u) {
        if (u == t) continue;
        auto it = std::partition_point(sc[u].begin(), sc[u].end(), [&](int a) { return Ops[a].post.c[u] <= d.pre.c[u]; });
        if (it != sc[u].begin()) adj[*(it - 1)].push_back(sc[t][k]);
      }
    }
}

// Coherence order: a write (or RMW) at mo position p has key 2p, and a read of
// it has key 2p+1. A is coherence-ordered before B iff key(A) < key(B).
void ScGraph::addCoherence(Rule rule) {
  for (Loc *L : AllLocs) {
    std::vector<int> ops; // without loads of open promises
    for (int i : L->ops)
      if (Ops[i].rw >= 0 || Ops[i].ww >= 0) ops.push_back(i);
    if (ops.empty()) continue;
    auto mpos = positions(*L);
    std::vector<int> key, levels;
    for (int i : ops) {
      const AOp &o = Ops[i];
      key.push_back(o.ww >= 0 ? 2 * mpos[o.ww] : 2 * mpos[o.rw] + 1);
      levels.push_back(key.back());
    }
    std::sort(levels.begin(), levels.end());
    levels.erase(std::unique(levels.begin(), levels.end()), levels.end());
    int v0 = adj.size();
    adj.resize(v0 + levels.size());
    for (size_t g = 0; g + 1 < levels.size(); ++g) adj[v0 + g].push_back(v0 + g + 1);
    for (size_t k = 0; k < ops.size(); ++k) {
      size_t g = std::lower_bound(levels.begin(), levels.end(), key[k]) - levels.begin();
      if (rule == BetweenFences || Ops[ops[k]].ww >= 0) adj[v0 + g].push_back(dst(rule, ops[k]));
      if (g + 1 < levels.size()) adj[src(rule, ops[k])].push_back(v0 + g + 1);
    }
  }
}

// A happens before the read B, in another thread and on the same object. If B
// writes, addCoherence has the edge. A chain of nodes for each thread carries
// the order of its operations on the object.
void ScGraph::addHappensBeforeOnObject() {
  for (Loc *L : AllLocs) {
    std::vector<std::pair<int, int>> chain[kMaxThreads]; // operation, node
    for (int i : L->ops) {
      auto &c = chain[Ops[i].tid];
      adj.emplace_back();
      const int v = adj.size() - 1;
      adj[src(Any, i)].push_back(v);
      if (!c.empty()) adj[c.back().second].push_back(v);
      c.push_back({i, v});
    }
    for (int i : L->ops) {
      if (Ops[i].ww >= 0) continue;
      for (int u = 0; u < nthreads; ++u) {
        if (u == Ops[i].tid) continue;
        auto it = std::partition_point(chain[u].begin(), chain[u].end(), [&](auto &a) { return hbOp(Ops[a.first], Ops[i]); });
        if (it != chain[u].begin()) adj[std::prev(it)->second].push_back(dst(Any, i));
      }
    }
  }
}

// Links each access's helper nodes to the access itself if it is seq_cst, and
// to the fences around it.
void ScGraph::addAccessesAndFences(Rule rule) {
  for (int i = 0; i < n; ++i) {
    const AOp &o = Ops[i];
    if (o.fence) continue;
    if (o.sc && rule == Any) { adj[i].push_back(src(rule, i)); adj[dst(rule, i)].push_back(i); }
    for (int u = 0; u < nthreads; ++u) {
      auto &f = fences[u];
      auto x = std::partition_point(f.begin(), f.end(), [&](int j) { return hbOp(Ops[j], o); });
      if (x != f.begin()) adj[*(x - 1)].push_back(src(rule, i));
      auto y = std::partition_point(f.begin(), f.end(), [&](int j) { return !hbOp(o, Ops[j]); });
      if (y != f.end()) adj[dst(rule, i)].push_back(*y);
    }
  }
}

static bool scCyclic() {
  ScGraph g;
  g.addHappensBefore();
  g.addHappensBeforeOnObject();
  for (auto rule : {ScGraph::Any, ScGraph::BetweenFences}) {
    if (rule == ScGraph::BetweenFences && !g.twoFences) break;
    g.addCoherence(rule);
    g.addAccessesAndFences(rule);
  }
  return cyclic(g.adj);
}

// ---------------------------------------------------------------- --model mca
//
// The compiler may reorder operations as far as their memory orders allow.
// Multi-copy-atomic hardware (x86, AArch64, RISC-V) then makes each write
// visible to all other threads at once. Such hardware may also reorder within
// a thread, but the compiler may make those reorderings too. So an execution
// is possible iff one order of all operations fits
//  * what the compiler must keep in program order (below);
//  * happens-before between threads;
//  * reads-from between threads (a thread may read its own write early);
//  * modification order;
//  * from-reads: a read comes before the writes after the one it read.
// The compiler must keep these in program order:
//  * an acquire load or RMW, then anything;
//  * anything, then a release store or RMW;
//  * a read, an acquire fence, then anything;
//  * anything, a release fence, then a write;
//  * anything, a seq_cst fence, then anything;
//  * two seq_cst operations;
//  * two operations on one location, except a write and a later read: the
//    thread may read its own write early.
// Locks, semaphores, and the start, end and join of threads count as acquire
// and release operations here. A look at a lock or semaphore that does not take
// it (EvPoll) counts as a relaxed load. The operations on one object keep the
// order they had in the execution, except looks between two changes, and a
// change that the same thread then reads.
// Some RMWs run as a load-exclusive/store-exclusive pair: LDAXR/STLXR on
// AArch64 without LSE atomics, and LR/SC for compare-exchange on RISC-V. The
// read and the write of a pair are placed separately. Acquire orders what
// follows the read, and release what precedes the write. Nothing orders later
// operations after the write. Single-instruction RMWs (x86 locked
// instructions, RISC-V AMOs) are one point.
struct McaGraph {
  const int n = Ops.size();
  Edges adj = Edges(n);
  std::vector<int> byThread[kMaxThreads]; // operations
  std::vector<int> syncs[kMaxThreads];    // indices into SyncOps
  std::vector<int> syncNode;              // by index
  std::vector<int> syncWrite;             // by index: the node of its write
  std::vector<int> writeNode = std::vector<int>(n); // by operation: the node of its write

  McaGraph() {
    for (int i = 0; i < n; ++i) {
      byThread[Ops[i].tid].push_back(i);
      bool pair = S->events[Ops[i].ev].pair;
      writeNode[i] = pair ? node() : i;
      if (pair) adj[i].push_back(writeNode[i]);
    }
    for (const SyncOp &o : SyncOps) {
      syncs[o.tid].push_back(syncNode.size());
      syncNode.push_back(node());
      bool pair = S->events[o.ev].kind == EvLock && O.rmwPairs != RmwPairsNone; // taking it is a compare-exchange
      syncWrite.push_back(pair ? node() : syncNode.back());
      if (pair) adj[syncNode.back()].push_back(syncWrite.back());
    }
  }
  int node() {
    adj.emplace_back();
    return (int)adj.size() - 1;
  }
  // A chain of nodes carries order forward linearly. It is named by its last
  // node, or -1. feed: what takes from it later comes after src.
  void feed(int &chain, int src) {
    int c = node();
    if (chain >= 0) adj[chain].push_back(c);
    adj[src].push_back(c);
    chain = c;
  }
  void take(int chain, int dst) {
    if (chain >= 0) adj[chain].push_back(dst);
  }
  void addProgramOrder();
  void addHappensBefore();
  void addCommunication();
  void addObjectOrder();
};

// What the compiler must keep.
void McaGraph::addProgramOrder() {
  for (int t = 0; t < nthreads; ++t) {
    int afterAcq = -1, reads = -1, beforeRel = -1, afterRelFence = -1, sc = -1;
    struct Last { int node; Span span; bool write; };
    std::unordered_map<Loc *, std::vector<Last>> last; // accesses that no later one covers
    auto sync = syncs[t].begin();
    auto addSyncs = [&](int until) { // events
      for (; sync != syncs[t].end() && SyncOps[*sync].ev < until; ++sync) {
        const int s = syncNode[*sync];
        take(afterAcq, s);
        if (S->events[SyncOps[*sync].ev].kind == EvPoll) feed(reads, s);
        else if (SyncOps[*sync].acquire) feed(afterAcq, s);
        else take(beforeRel, s);
        feed(beforeRel, syncWrite[*sync]);
      }
    };
    for (int i : byThread[t]) {
      const AOp &o = Ops[i];
      addSyncs(o.ev);
      bool acq = isAcq(o.order), rel = isRel(o.order);
      if (o.sc) {
        if (sc >= 0) adj[sc].push_back(i);
        sc = writeNode[i];
      }
      if (o.fence) {
        if (o.sc) { take(beforeRel, i); feed(afterAcq, i); continue; }
        if (acq) { take(reads, i); feed(afterAcq, i); }
        if (rel) {
          int f = acq ? node() : i;
          take(beforeRel, f);
          feed(afterRelFence, f);
        }
        continue;
      }
      bool r = o.kind != EvStore, w = o.kind == EvStore || o.kind == EvRmw;
      take(afterAcq, i);
      if (w && rel) take(beforeRel, writeNode[i]);
      if (w) take(afterRelFence, writeNode[i]);
      if (r && acq) feed(afterAcq, i);
      if (r) feed(reads, i);
      feed(beforeRel, writeNode[i]);
      auto &before = last[o.L];
      const bool early = r && (!w || writeNode[i] != i); // the read is a node of its own
      for (const Last &l : before)
        if (l.span.meets(o.span) && !(l.write && early)) adj[l.node].push_back(i);
      std::erase_if(before, [&](const Last &l) { return o.span.covers(l.span); });
      before.push_back({writeNode[i], o.span, w});
    }
    addSyncs(INT_MAX);
  }
}

// Happens-before from thread u goes through a chain of nodes H(u, k).
// Operations of u with clock k feed H(u, k), which reaches H(u, k+1) and so
// on. An operation of another thread that knows clock k of u takes from
// H(u, k).
void McaGraph::addHappensBefore() {
  for (int u = 0; u < nthreads; ++u) {
    std::map<uint32_t, int> h;
    for (int i : byThread[u])
      if (!Ops[i].fence) h.emplace(Ops[i].pre.c[u], -1);
    for (int i : syncs[u]) h.emplace(SyncOps[i].vc.c[u], -1);
    int prev = -1;
    for (auto &[k, x] : h) {
      x = node();
      if (prev >= 0) adj[prev].push_back(x);
      prev = x;
    }
    for (int i : byThread[u])
      if (!Ops[i].fence) adj[writeNode[i]].push_back(h[Ops[i].pre.c[u]]);
    for (int i : syncs[u]) adj[syncWrite[i]].push_back(h[SyncOps[i].vc.c[u]]);
    auto takeKnown = [&](uint32_t clock, int dst) {
      auto it = h.upper_bound(clock);
      if (it != h.begin()) adj[std::prev(it)->second].push_back(dst);
    };
    for (int i = 0; i < n; ++i)
      if (Ops[i].tid != u && !Ops[i].fence) takeKnown(Ops[i].post.c[u], i);
    for (size_t i = 0; i < SyncOps.size(); ++i)
      if (SyncOps[i].tid != u && (SyncOps[i].acquire || S->events[SyncOps[i].ev].kind == EvPoll)) takeKnown(SyncOps[i].vc.c[u], syncNode[i]);
  }
}

// Reads-from between threads, modification order and from-reads.
void McaGraph::addCommunication() {
  std::vector<int> opOf(W.size(), -1), frTo(W.size(), -1);
  for (int i = 0; i < n; ++i)
    if (Ops[i].ww >= 0) opOf[Ops[i].ww] = i;
  for (Loc *L : AllLocs) {
    int next = -1; // first operation writing after mo position p
    for (int p = L->mo.size() - 1; p >= 0; --p) {
      int w = L->mo[p];
      frTo[w] = next;
      if (opOf[w] >= 0) {
        if (next >= 0) adj[writeNode[opOf[w]]].push_back(writeNode[next]);
        next = opOf[w];
      }
    }
  }
  for (int i = 0; i < n; ++i) {
    const AOp &o = Ops[i];
    if (o.rw < 0) continue; // a promise not kept yet
    int w = opOf[o.rw], f = frTo[o.ww >= 0 ? o.ww : o.rw];
    if (w >= 0 && Ops[w].tid != o.tid) adj[writeNode[w]].push_back(i);
    if (f >= 0) adj[i].push_back(writeNode[f]);
  }
}

// The operations on each lock or semaphore.
void McaGraph::addObjectOrder() {
  struct Object { int write = -1, tid = -1; std::vector<int> looks; }; // the last change, its thread, and the looks since
  std::unordered_map<uintptr_t, Object> objects;
  for (size_t i = 0; i < SyncOps.size(); ++i) {
    const Event &e = S->events[SyncOps[i].ev];
    if (e.kind != EvLock && e.kind != EvUnlock && e.kind != EvPoll) continue;
    Object &o = objects[e.addr];
    const bool look = e.kind == EvPoll;
    if (o.write >= 0) {
      if (o.tid != SyncOps[i].tid) adj[o.write].push_back(syncNode[i]);
      else if (!look) adj[o.write].push_back(syncWrite[i]);
    }
    if (look) { o.looks.push_back(syncNode[i]); continue; }
    for (int l : o.looks) adj[l].push_back(syncWrite[i]);
    o = {syncWrite[i], SyncOps[i].tid, {}};
  }
}

static bool mcaCyclic() {
  McaGraph g;
  g.addProgramOrder();
  g.addHappensBefore();
  g.addCommunication();
  g.addObjectOrder();
  return cyclic(g.adj);
}

// C++20 [intro.races] coherence (write-write, write-read, read-write and
// read-read) and RMW atomicity over the atomic operations so far. Keys are as
// in ScGraph::addCoherence: 2p for a write at mo position p, and 2p+1 for a read of it. If
// operation A happens before B, A's last key must be at most B's first key.
// Reads of one write share a key.
static bool incoherent() {
  for (Loc *L : AllLocs) {
    auto mpos = positions(*L);
    auto lastKey = [&](const AOp &o) { return o.ww >= 0 ? 2 * mpos[o.ww] : 2 * mpos[o.rw] + 1; };
    std::vector<int> ops[kMaxThreads], last[kMaxThreads]; // per thread: ops, prefix max of last keys
    for (int i : L->ops) {
      const AOp &o = Ops[i];
      if (o.rw < 0 && o.ww < 0) continue;
      if (o.rw >= 0 && o.ww >= 0 && mpos[o.ww] != mpos[o.rw] + 1) return true;
      int k = lastKey(o);
      ops[o.tid].push_back(i);
      last[o.tid].push_back(last[o.tid].empty() ? k : std::max(k, last[o.tid].back()));
    }
    for (int t = 0; t < nthreads; ++t)
      for (int b : ops[t]) {
        const AOp &o = Ops[b];
        int first = o.rw >= 0 ? 2 * mpos[o.rw] + 1 : 2 * mpos[o.ww];
        for (int u = 0; u < nthreads; ++u) {
          auto it = std::partition_point(ops[u].begin(), ops[u].end(), [&](int a) { return a != b && hbOp(Ops[a], o); });
          if (it == ops[u].begin() || last[u][it - ops[u].begin() - 1] <= first) continue;
          if (std::any_of(ops[u].begin(), it, [&](int a) { return lastKey(Ops[a]) > first && Ops[a].span.meets(o.span); })) return true;
        }
      }
  }
  return false;
}

static bool anySc, anyScFence;
static bool scChanged, mcaChanged;

void ordersChanged(bool sc) { mcaChanged = true, scChanged |= sc; }

void checkOrders(const AOp &o, bool kept) {
  anySc |= o.sc;
  anyScFence |= o.sc && o.fence;
  if (anySc && (o.sc || anyScFence || scChanged || kept) && scCyclic()) discard("no seq_cst total order is consistent with this execution");
  scChanged = false;
  if (O.mca) {
    // Only a read of an older write or a write placed before a newer one
    // can close a cycle; the other edges follow execution order.
    bool back = o.L && (o.ww >= 0 ? o.L->mo.back() != o.ww : o.rw >= 0 && o.L->mo.back() != o.rw);
    if ((back || mcaChanged || kept) && mcaCyclic()) discard("no single order of writes, as multi-copy-atomic hardware has, fits this execution");
    mcaChanged = false;
  }
  if (kept && incoherent()) discard("the promised writes break coherence");
}

} // namespace adbg
