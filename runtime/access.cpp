// Plain, racy-scope and non-temporal accesses, data races, and the --hb query.
#include "access.h"

#include "execution.h"
#include "promise.h"
#include "sched.h"
#include "snapshot.h"
#include "symbols.h"

#include <algorithm>
#include <cstring>

namespace adbg {

// Per-byte race detection state: the last plain write, and the last plain
// read, atomic write and atomic read of each thread that accessed the byte.
enum AccKind : uint8_t { AccRead, AccAtomicWrite, AccAtomicRead };
struct Shadow {
  int8_t wtid = -1;
  uint32_t tmask = 0;
  uint32_t wclk = 0;
  int32_t wev = 0;     // S->nevents at the access
  const char *wsrc = nullptr;
  struct Acc { uint8_t tid, kind; uint32_t clk; int32_t ev; const char *src; };
  std::vector<Acc> acc;
};
static std::unordered_map<uintptr_t, Shadow> Sh;

// ---------------------------------------------------------------- happens-before query
HbSpec hbA, hbB;
static std::unordered_map<const char *, uint8_t> hbRole;
static std::vector<std::pair<int, uint32_t>> hbAs; // (tid, clock) of A events this execution

HbSpec parseSpec(const std::string &s) {
  HbSpec h;
  auto c = s.rfind(':');
  if (c == std::string::npos) { h.line = atoi(s.c_str()); return h; }
  h.file = s.substr(0, c);
  h.line = atoi(s.c_str() + c + 1);
  return h;
}

static bool matches(const HbSpec &h, const char *src) {
  if (h.line < 0 || !src) return false;
  std::string s = src;
  auto c2 = s.rfind(':');
  if (c2 == std::string::npos) return false;
  auto c1 = s.rfind(':', c2 - 1);
  if (c1 == std::string::npos) return false;
  if (atoi(s.c_str() + c1 + 1) != h.line) return false;
  std::string f = s.substr(0, c1);
  // The spec names whole trailing path components: b.h matches dir/b.h, not ab.h.
  size_t n = h.file.size();
  return h.file.empty() || f == h.file ||
         (f.size() > n && f.compare(f.size() - n, n, h.file) == 0 && f[f.size() - n - 1] == '/');
}

static uint8_t role(const char *src) {
  if (hbA.line < 0) return 0;
  auto it = hbRole.find(src);
  if (it != hbRole.end()) return it->second;
  uint8_t r = (matches(hbA, src) ? 1 : 0) | (matches(hbB, src) ? 2 : 0);
  hbRole[src] = r;
  return r;
}

void hbPre(const char *src) {
  if (role(src) & 1) hbAs.push_back({self->id, self->vc.c[self->id]});
}

void hbPost(const char *src) {
  if (!(role(src) & 2)) return;
  __atomic_fetch_add(&S->hbChecks, 1, __ATOMIC_RELAXED);
  size_t n = hbAs.size() - (role(src) & 1); // an event does not happen before itself
  for (size_t i = 0; i < n; ++i)
    if (self->vc.c[hbAs[i].first] >= hbAs[i].second) return;
  finish(StHb, src, "%s ran without any %s happening before it", shortSrc(src).c_str(), O.hbA.c_str());
}

// ---------------------------------------------------------------- race detection
// Checks [a, a+n) for conflicting accesses not ordered by happens-before.
// `atomicKind` covers atomics and racy-scope accesses: these never race with
// each other, only with plain accesses. Returns true if another thread has
// touched these bytes before.
bool access(uintptr_t a, uint64_t n, bool write, bool atomicKind, const char *src) {
  Thread &t = *self;
  uint32_t ep = t.vc.c[t.id];
  bool shared = false;
  int ev = -1;
  // With promises open, the race counts once they are kept; the thread goes on.
  auto race = [&](int u, uint32_t clk, int oev, const char *osrc, const char *what) {
    S->raceTid = u;
    S->raceSrc = osrc;
    if (int k = ignoreSpec(StRace, src); k >= 0) return countIgnored(k); // not reported; the thread goes on
    snprintf(S->raceWhat, sizeof S->raceWhat, "%s", what);
    if (ev < 0) ev = logEv(write ? EvWrite : EvRead, Relaxed, nullptr, a, n, 0, src);
    S->failEvent = ev;
    char msg[512];
    snprintf(msg, sizeof msg, "data race on %s: T%d %s %s at %s conflicts with %s by T%d at %s; neither happens before the other",
             symbolize(a).c_str(), t.id, atomicKind ? "atomic" : "plain", write ? "write" : "read",
             shortSrc(src).c_str(), what, u, shortSrc(osrc).c_str());
    if (Promises.empty()) finish(StRace, src, "%s", msg);
    deferFailure(StRace, src, msg, clk, oev);
  };
  static const char *what[] = {"a plain read", "an atomic write", "an atomic read"};
  for (uintptr_t b = a; b < a + n; ++b) {
    Shadow &s = Sh[b];
    s.tmask |= 1u << t.id;
    if (s.tmask & ~(1u << t.id)) shared = true;
    if (s.wtid >= 0 && s.wtid != t.id && t.vc.c[s.wtid] < s.wclk) race(s.wtid, s.wclk, s.wev, s.wsrc, "a plain write");
    for (const Shadow::Acc &x : s.acc) {
      bool conflict = x.kind == AccRead ? write : x.kind == AccAtomicWrite ? !atomicKind : !atomicKind && write;
      if (x.tid != t.id && conflict && x.clk > t.vc.c[x.tid]) race(x.tid, x.clk, x.ev, x.src, what[x.kind]);
    }
    if (write && !atomicKind) { s.wtid = t.id; s.wclk = ep; s.wev = S->nevents; s.wsrc = src; continue; }
    uint8_t kind = !atomicKind ? AccRead : write ? AccAtomicWrite : AccAtomicRead;
    auto it = std::find_if(s.acc.begin(), s.acc.end(), [&](auto &x) { return x.tid == t.id && x.kind == kind; });
    if (it == s.acc.end()) s.acc.push_back({(uint8_t)t.id, kind, ep, (int32_t)S->nevents, src});
    else { it->clk = ep; it->ev = S->nevents; it->src = src; }
  }
  return shared;
}

void eraseRange(uintptr_t a, uint64_t n) {
  if (n > Sh.size()) {
    for (auto it = Sh.begin(); it != Sh.end();) it = it->first - a < n ? Sh.erase(it) : std::next(it);
  } else {
    for (uintptr_t b = a; b < a + n; ++b) Sh.erase(b);
  }
  eraseLocs(a, n);
}

// ---------------------------------------------------------------- racy scopes
void racyRead(uintptr_t a, uint64_t n, uint8_t *out, const char *src) {
  for (uintptr_t b = a; b < a + n;) {
    sched(false);
    Loc &L = racyUnit(b, src);
    access(b, std::min<uint64_t>(L.addr + L.size, a + n) - b, false, true, src);
    auto c = candidates(L, src);
    int w = c[choose(c.size(), ChRead)];
    int ev = logEv(EvLoad, Relaxed, &L, L.addr, L.size, W[w].val, src);
    S->events[ev].racy = 1;
    applyRead(L, w, Relaxed, ev, src);
    opDone();
    uint64_t v = W[w].val;
    for (; b < a + n && b < L.addr + L.size; ++b) out[b - a] = (uint8_t)(v >> (8 * (b - L.addr)));
  }
}

// Writes bytes [b, e) of racy unit L; returns the write. `last`: the write
// goes last in modification order.
static int racyStore(Loc &L, uintptr_t b, uintptr_t e, const uint8_t *in, const char *src, bool last) {
  access(b, e - b, true, true, src);
  // The other bytes of a partly written unit keep their newest values,
  // so the write goes last in modification order.
  last |= b != L.addr || e != L.addr + L.size;
  uint64_t v = W[L.mo.back()].val;
  for (uintptr_t x = b; x < e; ++x) {
    int sh = 8 * (x - L.addr);
    v = (v & ~(0xffull << sh)) | ((uint64_t)in[x - b] << sh);
  }
  int ev = logEv(EvStore, Relaxed, &L, L.addr, L.size, v, src);
  S->events[ev].racy = 1;
  return insertWrite(L, v, Relaxed, ev, -1, last);
}

// `string`: a memcpy or memset, which may run as a fast-string instruction
// (strRepeat).
void racyWrite(uintptr_t a, uint64_t n, const uint8_t *in, const char *src, bool string) {
  string &= !O.ntPlain;
  Thread &t = *self;
  for (uintptr_t b = a; b < a + n;) {
    t.strOpen = string && b != a; // the first point ends an earlier operation's window
    sched(false);
    Loc &L = racyUnit(b, src);
    uintptr_t e = std::min<uint64_t>(L.addr + L.size, a + n);
    int w = racyStore(L, b, e, in + (b - a), src, false);
    if (string) {
      Thread::StrUnit u{&L, b, e, {}, src, w};
      memcpy(u.bytes, in + (b - a), e - b);
      t.str.push_back(u);
    }
    b = e;
    opDone();
  }
  t.strOpen = false;
}

// A fast-string instruction (REP MOVS, REP STOS) may store a byte again after
// another processor's store to it, until the instruction ends (Rattle's x86
// hardware notes, entry 6). So a unit may be stored again if another thread
// wrote it after this thread's write. That can happen at each scheduling point
// during a string operation, and at the thread's first one after it.
void strRepeat() {
  Thread &t = *self;
  for (auto &u : t.str) {
    Loc &L = *u.L;
    bool later = false;
    for (int i = (int)L.mo.size() - 1; i >= 0 && L.mo[i] != u.w; --i) later |= W[L.mo[i]].tid != t.id;
    if (!later || !choose(2, ChStr)) continue;
    opStart();
    u.w = racyStore(L, u.b, u.e, u.bytes, u.src, true);
    opDone();
  }
  if (!t.strOpen) t.str.clear();
}

// ---------------------------------------------------------------- non-temporal stores
// x86 orders non-temporal stores (MOVNT*) only by SFENCE, MFENCE and locked
// instructions. It keeps their order only against accesses to the same bytes
// (SDM 3A §11.2.2, APM 2 Table 7-4). So a thread's non-temporal store may be
// performed at any later point, up to the first of these:
//  * the thread's next fence, RMW, seq_cst store or synchronisation call;
//  * its next access to those bytes;
//  * its end.
// The non-x86 hardware models order them as plain stores (O.ntPlain).
static void ntPerform(size_t i) {
  Thread &t = *self;
  auto hits = [](const Thread::NtStore &x, uintptr_t a, uint64_t n) { return x.a < a + n && a < x.a + x.bytes.size(); };
  for (size_t j = 0; j < i; ++j)
    if (hits(t.nt[j], t.nt[i].a, t.nt[i].bytes.size())) { // first the older ones to the same bytes, all before i
      size_t n = t.nt.size();
      ntPerform(j);
      return ntPerform(i - (n - t.nt.size()));
    }
  Thread::NtStore x = std::move(t.nt[i]);
  t.nt.erase(t.nt.begin() + i);
  int racy = t.racy;
  t.racy = x.racy;
  if (x.racy) racyWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
  else plainWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
  t.racy = racy;
}

void ntDrain() {
  while (!self->nt.empty()) ntPerform(choose(self->nt.size(), ChNt));
}

// Called before the thread accesses [a, a+n); n = 0 means no bytes. Its stores
// to those bytes land, and any others may.
void ntBefore(uintptr_t a, uint64_t n, uintptr_t a2, uint64_t n2) {
  Thread &t = *self;
  for (size_t i = 0; i < t.nt.size();) {
    const auto &x = t.nt[i];
    uintptr_t e = x.a + x.bytes.size();
    if ((x.a < a + n && a < e) || (x.a < a2 + n2 && a2 < e)) ntPerform(i), i = 0; // may perform older ones too
    else ++i;
  }
  for (uint32_t k; !t.nt.empty() && (k = choose(t.nt.size() + 1, ChNt));) ntPerform(k - 1);
}

void plainRead(uintptr_t a, uint64_t n, void *out, const char *src) {
  hbPre(src);
  bool shared = access(a, n, false, false, src);
  memmove(out, (void *)a, n);
  if (shared || role(src) || !O.graphs.empty()) { // --graphs: every access, for an external race check
    uint64_t v = 0;
    memcpy(&v, out, std::min<uint64_t>(n, 8));
    logEv(EvRead, Relaxed, nullptr, a, n, v, src);
  }
  hbPost(src);
}

void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src) {
  hbPre(src);
  bool shared = access(a, n, true, false, src);
  memmove((void *)a, in, n);
  int ev = -1;
  if (shared || role(src) || !O.graphs.empty()) { // --graphs: every access, for an external race check
    uint64_t v = 0;
    memcpy(&v, in, std::min<uint64_t>(n, 8));
    ev = logEv(EvWrite, Relaxed, nullptr, a, n, v, src);
  }
  plainWriteLocs(a, n, ev);
  hbPost(src);
}

} // namespace adbg
