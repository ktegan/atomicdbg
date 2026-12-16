// Fixtures for the promise analysis (pass/PromiseAnalysis.cpp), run by tests/tools.py.
#include <atomicdbg.h>
#include <atomic>
#include <cstdio>
#include <thread>

using namespace std;
constexpr auto RLX = memory_order_relaxed;
constexpr auto ACQ = memory_order_acquire;
constexpr auto REL = memory_order_release;

// A seqlock read in a retry loop by the main thread: it writes nothing the
// writer reads, so its loads need no later writes' values.
ADBG_TEST(seqlock_reader) {
  atomic<unsigned> seq{0};
  atomic<int> a{0}, b{0};
  int ra, rb;
  thread w([&] {
    for (int v = 1; v <= 2; ++v) {
      unsigned s = seq.load(RLX);
      seq.store(s + 1, RLX);
      atomic_thread_fence(REL);
      a.store(v, RLX);
      b.store(v, RLX);
      seq.store(s + 2, REL);
    }
  });
  for (;;) {
    unsigned s0 = seq.load(ACQ);  // @reader
    if (s0 & 1) continue;
    ra = a.load(RLX);
    rb = b.load(RLX);
    atomic_thread_fence(ACQ);
    if (seq.load(RLX) == s0) break;
  }
  ADBG_ASSERT(ra == rb, "torn read");
  w.join();
}

// Load buffering: each thread's store after its load is read by the other.
ADBG_TEST(load_buffering) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread t([&] { r1 = x.load(RLX); y.store(1, RLX); });
  r2 = y.load(RLX);
  x.store(1, RLX);
  t.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "load buffering");
}

// The reader passes a pointer to a function the analysis does not know.
ADBG_TEST(unknown_call) {
  atomic<int> x{0};
  char buf[16];
  thread t([&] { x.store(1, RLX); });
  int r = x.load(RLX);
  snprintf(buf, sizeof buf, "%d", r);
  t.join();
}

// Each thread allocates an atomic of its own: the executions found must not
// depend on which thread allocated first (heap_in_main allocates in main).
ADBG_TEST(heap_in_threads) {
  atomic<int> x{0};
  int r = 0;
  thread a([&] { auto *p = new atomic<int>(0); p->store(1, RLX); x.store(1, RLX); delete p; });
  thread b([&] { auto *q = new atomic<int>(0); q->store(2, RLX); r = x.load(RLX); delete q; });
  a.join();
  b.join();
  ADBG_OBSERVE("r", r);
}

ADBG_TEST(heap_in_main) {
  atomic<int> x{0};
  int r = 0;
  auto *p = new atomic<int>(0), *q = new atomic<int>(0);
  thread a([&] { p->store(1, RLX); x.store(1, RLX); });
  thread b([&] { q->store(2, RLX); r = x.load(RLX); });
  a.join();
  b.join();
  delete p;
  delete q;
  ADBG_OBSERVE("r", r);
}
