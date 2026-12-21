// Fixture for the promise analysis, alone in its file: other exceptions
// (all one object to the analysis) would hide a lost pointer.
#include <atomicdbg.h>
#include <atomic>
#include <thread>

using namespace std;
constexpr auto RLX = memory_order_relaxed;
static atomic<int> gx, gy;

// A handler for a pointer type receives the thrown pointer, through which it
// writes gy = a + 1.
ADBG_TEST(caught_pointer) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    int a = gx.load(RLX);
    try { throw &gy; } catch (atomic<int> *p) { p->store(a + 1, RLX); }
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}
