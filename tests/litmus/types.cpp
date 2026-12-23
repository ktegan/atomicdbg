// Atomic types beyond 1-8 byte lock-free scalars, and library types that use them.
#include <atomic>
#include <exception>
#include <memory>
#include <thread>
#include "atomicdbg.h"
using namespace std;

// Its constructor names its fields during static initialization.
static exception_ptr global_ep;

ADBG_TEST(global_exception_ptr_ok) {
  thread t([] { global_ep = make_exception_ptr(1); });
  t.join();
  ADBG_ASSERT(global_ep != nullptr, "set");
}

// libstdc++ unlocks atomic<shared_ptr> with a relaxed RMW: a real race on
// _M_ptr. Past it, a load may read a promised lock word and follow garbage
// into an internal error; that counts only if the promise is kept.
// args atomic_shared_ptr_past_race: --model c++ --ignore data_race
ADBG_TEST(atomic_shared_ptr_past_race) {
  auto p1 = make_shared<int>(1);
  auto p2 = make_shared<int>(2);
  atomic<shared_ptr<int>> a(p1);
  thread t([&] { auto s = a.load(); });
  a.store(p2);
  t.join();
}

ADBG_TEST(shared_ptr_ok) {
  auto p = make_shared<int>(42);
  thread t([q = p] { ADBG_ASSERT(*q == 42, "value"); });
  p.reset();
  t.join();
}

struct P16 { long a, b; };
struct P24 { long a, b, c; };

ADBG_TEST(atomic_struct16_ok) {
  atomic<P16> s{P16{0, 0}};
  int data = 0;
  thread t([&] { data = 1; s.store(P16{1, 1}, memory_order_release); });
  P16 v = s.load(memory_order_acquire);
  if (v.a) ADBG_ASSERT(data == 1 && v.b == 1, "stale");
  t.join();
}

// A relaxed store publishes nothing, whatever the size of the atomic.
// expect atomic_struct24_mp: data_race
ADBG_TEST(atomic_struct24_mp) {
  atomic<P24> s{P24{0, 0, 0}};
  int data = 0;
  thread t([&] { data = 1; s.store(P24{1, 1, 1}, memory_order_relaxed); });
  if (s.load(memory_order_acquire).a) ADBG_ASSERT(data == 1, "stale");
  t.join();
}

ADBG_TEST(atomic_struct24_stale) {
  atomic<P24> s{P24{0, 0, 0}};
  atomic<int> y{0};
  int r = -1;
  thread t([&] { s.store(P24{1, 1, 1}, memory_order_relaxed); y.store(1, memory_order_relaxed); });
  if (y.load(memory_order_relaxed)) r = s.load(memory_order_relaxed).a;
  t.join();
  ADBG_REACHABLE(r == 0, "stale after seeing y");
}

struct alignas(16) Wide { long a, b; };

// Each round constructs a 16-byte atomic over the last one's location.
ADBG_TEST(wide_atomic_reconstructed) {
  for (long i = 0; i < 3; ++i) {
    atomic<Wide> w{Wide{i, i}};
    Wide v = w.load();
    ADBG_ASSERT(v.a == i && v.b == i, "value of an earlier round");
  }
}

// expect half_float_add_unsupported: error
ADBG_TEST(half_float_add_unsupported) {
  static _Float16 f;
  __atomic_fetch_add(&f, (_Float16)2, __ATOMIC_RELAXED);
}
