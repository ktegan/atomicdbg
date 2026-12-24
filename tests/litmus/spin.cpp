// What counts as a spin loop, and as one that repeats itself.
#include "atomicdbg.h"
#include <atomic>
#include <memory>
#include <thread>
#include <vector>
using namespace std;

static int g;
static void bump() { ++g; }

// The loop's state is a global that a function changes.
// expect counts_in_a_global: assertion
// args counts_in_a_global: --bound -1
ADBG_TEST(counts_in_a_global) {
  atomic<bool> stop{false};
  g = 0;
  thread t([&] { while (!stop.load(memory_order_relaxed)) bump(); });
  stop.store(true, memory_order_relaxed);
  t.join();
  ADBG_ASSERT(g < 7);
}

// expect counts_on_the_heap: assertion
// args counts_on_the_heap: --bound -1
ADBG_TEST(counts_on_the_heap) {
  atomic<bool> stop{false};
  vector<int> v;
  thread t([&] { while (!stop.load(memory_order_relaxed)) v.push_back(1); });
  stop.store(true, memory_order_relaxed);
  t.join();
  ADBG_ASSERT(v.size() < 7);
}

// It gives up in the end, so this is no livelock.
struct Backoff {
  int n = 0;
  bool giveUp() { return ++n > 12; }
};
ADBG_TEST(gives_up) {
  atomic<int> x{0};
  Backoff b;
  thread t([&] { while (!x.load() && !b.giveUp()) {} });
  t.join();
}

// The same memory with the same contents on every pass: still a livelock.
// expect allocates_on_every_pass: livelock
ADBG_TEST(allocates_on_every_pass) {
  atomic<int> x{0};
  while (!x.load()) *make_unique<int>() = 5;
}

ADBG_TEST(polls_from_two_places) {
  atomic<int> x{0};
  thread t([&] { while (x.load() != 1 && x.load() != 2) {} });
  x.store(1);
  t.join();
}
