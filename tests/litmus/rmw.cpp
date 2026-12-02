// Read-modify-writes and compare_exchange.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

// An RMW reads the write just before it in modification order, which need
// not be the newest write at the time it runs: here the fetch_add reads 0
// although T1's store of 1 was already visible through y.
ADBG_TEST(rmw_before_older_store) {
  atomic<int> x{0}, y{0};
  int a = -1, b = -1;
  thread t1([&] { x.store(1, memory_order_relaxed); y.store(1, memory_order_relaxed); });
  thread t2([&] { a = y.load(memory_order_relaxed); b = x.fetch_add(1, memory_order_relaxed); });
  t1.join(); t2.join();
  int fin = x.load(memory_order_relaxed);
  ADBG_REACHABLE(a == 1 && b == 0 && fin == 1, "fetch_add ordered before the store");
  ADBG_ASSERT(fin == 1 || fin == 2, "final value");
}

// Two RMWs never read the same write: no increment is lost.
ADBG_TEST(rmw_counter) {
  atomic<int> x{0};
  thread t1([&] { x.fetch_add(1, memory_order_relaxed); });
  thread t2([&] { x.fetch_add(1, memory_order_relaxed); });
  t1.join(); t2.join();
  ADBG_ASSERT(x.load() == 2, "lost increment");
}

// compare_exchange_weak may fail even when the value matches.
ADBG_TEST(cas_weak_spurious) {
  atomic<int> x{0};
  int e = 0;
  bool ok = x.compare_exchange_weak(e, 1);
  ADBG_REACHABLE(!ok && e == 0, "spurious failure");
  ADBG_REACHABLE(ok, "success");
}

// Code that assumes a single weak CAS succeeds is wrong.
// expect cas_weak_no_loop: assertion
ADBG_TEST(cas_weak_no_loop) {
  atomic<int> x{0};
  int e = 0;
  x.compare_exchange_weak(e, 1);
  ADBG_ASSERT(x.load() == 1, "weak CAS failed without a retry loop");
}

// In a retry loop it is fine.
ADBG_TEST(cas_weak_loop) {
  atomic<int> x{0};
  thread t([&] { int e = x.load(); while (!x.compare_exchange_weak(e, e + 1)) {} });
  int e = x.load();
  while (!x.compare_exchange_weak(e, e + 1)) {}
  t.join();
  ADBG_ASSERT(x.load() == 2, "lost increment");
}

// Ten threads, one after another, racing only with the main thread's
// reader. (Many concurrent threads are supported too, but the search grows
// exponentially with them.)
ADBG_TEST(ten_threads) {
  atomic<int> x{0};
  thread reader([&] { ADBG_ASSERT(x.load(memory_order_relaxed) <= 10, "count"); });
  for (int i = 0; i < 10; ++i) thread([&] { x.fetch_add(1, memory_order_relaxed); }).join();
  reader.join();
  ADBG_ASSERT(x.load() == 10, "lost increment");
}
