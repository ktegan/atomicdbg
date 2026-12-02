// --model c++: load buffering, which RC11 forbids (coherence.cpp::lb_relaxed).
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;
#define RLX memory_order_relaxed

// args lb_cxx: --model c++
ADBG_TEST(lb_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(1, RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
  ADBG_REACHABLE(r1 == 0 && r2 == 0, "(0,0)");
}

// Release/acquire makes sb and rf part of happens-before, which is acyclic.
// args lb_acq_rel_cxx: --model c++
ADBG_TEST(lb_acq_rel_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(memory_order_acquire); y.store(1, memory_order_release); });
  thread b([&] { r2 = y.load(memory_order_acquire); x.store(1, memory_order_release); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering");
}

// Only one side synchronizes: (1,1) is allowed.
// args lb_one_acq_cxx: --model c++
ADBG_TEST(lb_one_acq_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(memory_order_acquire); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(1, memory_order_release); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

// A relaxed load followed by an acquire fence synchronizes with a release write.
// args lb_acq_fence_cxx: --model c++
ADBG_TEST(lb_acq_fence_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); atomic_thread_fence(memory_order_acquire); y.store(1, memory_order_release); });
  thread b([&] { r2 = y.load(memory_order_acquire); x.store(1, memory_order_release); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering");
}

// Values are not made up: each thread copies the other's value.
// args no_thin_air_cxx: --model c++
ADBG_TEST(no_thin_air_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(r1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  a.join(); b.join();
  ADBG_ASSERT(r1 == 0 && r2 == 0, "out of thin air");
}

// The failure needs a value from a later write: reported once that write runs.
// args lb_assert_cxx: --model c++
// expect lb_assert_cxx: assertion
ADBG_TEST(lb_assert_cxx) {
  atomic<int> x{0}, y{0};
  thread a([&] { int r1 = x.load(RLX); y.store(1, RLX); ADBG_ASSERT(r1 == 0, "read a later write"); });
  thread b([&] { x.store(y.load(RLX), RLX); });
  a.join(); b.join();
}

// The same test under RC11.
ADBG_TEST(lb_assert_rc11) {
  atomic<int> x{0}, y{0};
  thread a([&] { int r1 = x.load(RLX); y.store(1, RLX); ADBG_ASSERT(r1 == 0, "read a later write"); });
  thread b([&] { x.store(y.load(RLX), RLX); });
  a.join(); b.join();
}

// The promising thread reads x again before the write: coherence still holds.
// args lb_coherence_cxx: --model c++
ADBG_TEST(lb_coherence_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); r2 = x.load(RLX); y.store(1, RLX); });
  thread b([&] { if (y.load(RLX)) x.store(1, RLX); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 0), "reads of x went backwards");
}
