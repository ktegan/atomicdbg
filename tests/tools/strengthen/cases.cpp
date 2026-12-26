// Code that works on x86 and fails on AArch64. tests/tools.py runs adbg strengthen on each test.
#include <atomic>
#include <atomicdbg.h>
#include <thread>

using namespace std;
#define RLX memory_order_relaxed

template <class A, class B> static void both(A a, B b) {
  thread t(a), u(b);
  t.join();
  u.join();
}

// Two stronger orders are enough.
ADBG_TEST(publish) {
  atomic<int> data{0}, flag{0};
  both([&] {
    data.store(1, RLX);
    flag.store(1, memory_order_relaxed);
  }, [&] {
    if (flag.load(memory_order_relaxed)) ADBG_ASSERT(data.load(RLX) == 1);
  });
}

// A seqlock reader checks the counter in a loop condition. Its fence must run on each pass.
ADBG_TEST(seqlock) {
  atomic<int> seq{0}, a{0}, b{0};
  both([&] {
    seq.store(1, memory_order_release); // odd: being written
    a.store(1, RLX);
    b.store(1, RLX);
    seq.store(2, memory_order_release);
  }, [&] {
    int s, x, y;
    do {
      while ((s = seq.load(memory_order_acquire)) & 1) {}
      x = a.load(RLX), y = b.load(RLX);
    } while (seq.load(memory_order_relaxed) != s);
    ADBG_ASSERT(x == y);
  });
}

// The acquire fence must go between two loads of one declaration.
ADBG_TEST(one_statement) {
  atomic<int> seq{0}, a{0};
  both([&] {
    seq.store(1, memory_order_relaxed);
    a.store(1, RLX);
  }, [&] {
    int x = a.load(RLX), s = seq.load(memory_order_relaxed);
    ADBG_ASSERT(s == 1 || x == 0);
  });
}

// The orders come from a macro, so only fences can help.
ADBG_TEST(macro_orders) {
  atomic<int> data{0}, flag{0};
  both([&] {
    data.store(1, RLX);
    flag.store(1, RLX);
  }, [&] {
    int ready = flag.load(RLX);
    if (ready) ADBG_ASSERT(data.load(RLX) == 1);
  });
}

// An exchange is a full barrier on x86 with any order.
ADBG_TEST(exchanges) {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  both([&] { x.exchange(1, memory_order_acq_rel); r = y.load(memory_order_acquire); },
       [&] { y.exchange(1, memory_order_acq_rel); s = x.load(memory_order_acquire); });
  ADBG_ASSERT(r || s);
}

ADBG_TEST(correct) {
  atomic<int> x{0};
  both([&] { x.fetch_add(1, memory_order_relaxed); }, [&] { x.fetch_add(1, memory_order_relaxed); });
  ADBG_ASSERT(x == 2);
}

// Fails on x86 too: the stores need seq_cst, which costs a barrier there.
ADBG_TEST(store_buffering) {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  both([&] { x.store(1, memory_order_release); r = y.load(memory_order_acquire); },
       [&] { y.store(1, memory_order_release); s = x.load(memory_order_acquire); });
  ADBG_ASSERT(r || s);
}

// The same with orders that cannot be changed: only fences can help.
#define ACQ memory_order_acquire
#define REL memory_order_release
ADBG_TEST(store_buffering_macros) {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  both([&] { x.store(1, REL); r = y.load(ACQ); },
       [&] { y.store(1, REL); s = x.load(ACQ); });
  ADBG_ASSERT(r || s);
}

// The order is in a macro with the operation, which is not changed.
#define PUBLISH(flag) flag.store(1, memory_order_relaxed)
ADBG_TEST(in_a_macro) {
  int data = 0;
  atomic<int> flag{0};
  both([&] {
    data = 1;
    PUBLISH(flag);
  }, [&] {
    if (flag.load(memory_order_acquire)) ADBG_ASSERT(data == 1);
  });
}

// No order helps: both threads may read 0.
ADBG_TEST(lost_update) {
  atomic<int> x{0};
  auto add = [&] { x.store(x.load(memory_order_relaxed) + 1, memory_order_relaxed); };
  both(add, add);
  ADBG_ASSERT(x == 2);
}
