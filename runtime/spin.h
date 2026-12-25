// Recognises threads that only spin.
#pragma once
#include "hash.h"
#include "options.h"

#include <algorithm>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace adbg {

constexpr int kIdleRounds = 2;      // idle rounds before a livelock is reported
constexpr int kMaxContinued = 8;    // with --bound -1, continued spins in a row
constexpr int kContinuedReads = 64; // spin reads one continue pays for
constexpr int kWritePasses = 4; // passes that write before a loop counts as spinning

// Recognises a thread that only waits for another thread's write: it rereads
// the newest value at the same place and has changed nothing in between, or
// has done so kWritePasses times in a row while changing something.
struct Spin {
  // Pure: its locals are unchanged too, so another iteration does nothing new.
  // Yield: they changed (a loop counter, say).
  enum Kind { None, Yield, Pure } kind = None;

  // The thread's own state at an operation. Thread::observe sets locals.
  // writes is a sum of hashes of what its writes changed: writing v over u at
  // a adds h(a, v) - h(a, u). So setting a guard and clearing it again leaves
  // the sum as it was.
  struct At {
    uint64_t locals = 0, writes = 0;
    bool operator==(const At &) const = default;
  } now;
  uint64_t earlier[8] = {}; // the last values of now.writes
  uint8_t nearlier = 0;

  struct Read {
    uint64_t val = 0;
    int w = 0;      // write read, -1: promised
    int passes = 0; // rereads in a row between which the thread changed something
    At at;
    uint64_t nstale = 0; // Spin::nstale after it
  };
  // The last read of each location at each source place, by both.
  std::unordered_map<uint64_t, Read> last;
  static uint64_t key(uintptr_t a, const char *src) { return mix(a, (uintptr_t)src); }
  std::unordered_map<uintptr_t, int> stale; // stale or promised reads in a row, by location
  uint64_t nstale = 0; // stale and promised reads of any location
  bool spinning = false; // the last read repeated an earlier one

  struct Retry { // spurious failures or wakeups in a row
    int n = 0;
    At at;
    void note(bool failed, const At &now) { n = failed ? n + 1 : 0, at = now; }
  };
  std::unordered_map<const void *, Retry> spurious; // by weak CAS site or object waited on

  uint64_t place = 0;          // of the last pure spin read, a key of last
  std::vector<uint64_t> idle;  // places spun on in idle rounds since the last progress
  int continued = 0;           // times in a row it was continued while spinning
  int freeReads = 0;           // spin reads left before it yields again
  uintptr_t writing = 0;       // location it spins on although it changes something on every pass

  void read(uintptr_t a, uint64_t val, const char *src, int w, bool isStale) {
    auto [it, first] = last.try_emplace(key(a, src));
    Read &r = it->second;
    bool again = !first && r.val == val && !isStale, wrote = r.at.writes != now.writes;
    int passes = again ? std::min(r.passes + wrote, kWritePasses) : 0;
    if (passes >= kWritePasses) writing = a;
    else if (writing == a) writing = 0;
    spinning = again && (!wrote || passes >= kWritePasses);
    if (spinning) {
      // Pure only without stale reads in between: after one, the loop still has newer values to see.
      if (!wrote && r.at.locals == now.locals && r.nstale == nstale) kind = Pure, place = key(a, src);
      else if (freeReads > 0) --freeReads;
      else kind = Yield;
    }
    nstale += isStale;
    stale[a] = isStale ? stale[a] + 1 : 0;
    r = {val, w, passes, now, nstale};
  }
  void readPromised(uintptr_t a, uint64_t val, const char *src) {
    spinning = false;
    ++stale[a];
    last[key(a, src)] = {val, -1, 0, now, ++nstale};
  }
  // Whether the thread may read another stale or promised value of a.
  bool mayReadStale(uintptr_t a) const {
    auto r = stale.find(a);
    return r == stale.end() || r->second < O.staleRepeat;
  }
  // Whether the thread would only repeat its last read there: it read write w
  // and has changed nothing since.
  bool wouldRepeat(uintptr_t a, const char *src, int w) const {
    auto r = last.find(key(a, src));
    return r != last.end() && r->second.at == now && r->second.w == w;
  }
  // The newest value of a changed from u to v. Returns whether that restores
  // an earlier state of the thread.
  bool wrote(uintptr_t a, uint64_t v, uint64_t u) {
    now.writes += mix(a, v) - mix(a, u);
    bool restored = std::count(std::begin(earlier), std::end(earlier), now.writes);
    earlier[nearlier++ % std::size(earlier)] = now.writes;
    return restored;
  }
  // An idle round lets the thread go round again. Returns whether it spun at
  // a place where it had not spun since the last progress.
  bool idleRound() {
    bool fresh = kind == Pure && std::find(idle.begin(), idle.end(), place) == idle.end();
    if (fresh) idle.push_back(place);
    kind = None;
    return fresh;
  }
  // Continued although it spins.
  void resume() { ++continued, kind = None, freeReads = kContinuedReads; }
  // Something changed, at address a if it was an atomic write. Loops that write
  // on every pass count their own changes and each other's as progress only for
  // the location they wait for.
  void changed(const Spin &by, uintptr_t a) {
    idle.clear();
    if (kind != Pure && writing && by.writing && writing != a) return;
    kind = None, continued = freeReads = 0;
  }
  // The budgets left, which the thread's events do not show.
  uint64_t hash() const {
    uint64_t h = writing;
    for (uint64_t p : idle) h += mix(p, 3);
    for (auto &[a, n] : stale)
      if (n) h += mix(a, n);
    for (auto &[k, r] : last)
      if (r.passes) h += mix(k, (uint64_t)r.passes << 32);
    for (auto &[site, r] : spurious)
      if (r.n) h += mix((uintptr_t)site, r.n + 100);
    return h;
  }
};

} // namespace adbg
