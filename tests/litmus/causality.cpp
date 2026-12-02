// Multi-copy atomicity and causality: IRIW, WRC, release sequences.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

// IRIW: two readers see two independent writes in opposite orders.
template <memory_order Ld>
void iriw(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0, r3 = 0, r4 = 0;
  thread wx([&] { x.store(1, memory_order_seq_cst); });
  thread wy([&] { y.store(1, memory_order_seq_cst); });
  thread ra([&] { r1 = x.load(Ld); r2 = y.load(Ld); });
  thread rb([&] { r3 = y.load(Ld); r4 = x.load(Ld); });
  wx.join(); wy.join(); ra.join(); rb.join();
  bool disagree = r1 == 1 && r2 == 0 && r3 == 1 && r4 == 0;
  if (allowed) ADBG_REACHABLE(disagree, "readers disagree");
  else ADBG_ASSERT(!disagree, "IRIW must be impossible with seq_cst");
}
ADBG_TEST(iriw_acquire) { iriw<memory_order_acquire>(true); }
ADBG_TEST(iriw_seq_cst) { iriw<memory_order_seq_cst>(false); }

// WRC: happens-before is transitive through a middle thread.
template <memory_order Rel, memory_order Acq>
void wrc(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0, r3 = 0;
  thread a([&] { x.store(1, memory_order_relaxed); });
  thread b([&] { r1 = x.load(Acq); if (r1) y.store(1, Rel); });
  thread c([&] { r2 = y.load(Acq); r3 = x.load(memory_order_relaxed); });
  a.join(); b.join(); c.join();
  bool bad = r1 == 1 && r2 == 1 && r3 == 0;
  if (allowed) ADBG_REACHABLE(bad, "causality violated");
  else ADBG_ASSERT(!bad, "WRC must hold with release/acquire");
}
ADBG_TEST(wrc_release_acquire) { wrc<memory_order_release, memory_order_acquire>(false); }
ADBG_TEST(wrc_relaxed) { wrc<memory_order_relaxed, memory_order_relaxed>(true); }

// Release sequence: a relaxed RMW in another thread continues the release.
int payload;
ADBG_TEST(release_sequence_rmw) {
  atomic<int> x{0};
  payload = 0;
  thread a([&] { payload = 42; x.store(1, memory_order_release); });
  thread b([&] { x.fetch_add(1, memory_order_relaxed); });
  thread c([&] { if (x.load(memory_order_acquire) == 2) ADBG_ASSERT(payload == 42, "payload"); });
  a.join(); b.join(); c.join();
}

// A plain relaxed store breaks the release sequence (C++20): data race.
// expect release_sequence_broken_by_store: data_race
ADBG_TEST(release_sequence_broken_by_store) {
  atomic<int> x{0};
  payload = 0;
  thread a([&] { payload = 42; x.store(1, memory_order_release); x.store(2, memory_order_relaxed); });
  thread c([&] { if (x.load(memory_order_acquire) == 2) ADBG_ASSERT(payload == 42, "payload"); });
  a.join(); c.join();
}
