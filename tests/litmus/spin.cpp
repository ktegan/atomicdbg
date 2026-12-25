// What counts as a spin loop, and as one that repeats itself.
#include "atomicdbg.h"
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <pthread.h>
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

// Tests and threads start on a stack without leftovers, which could make equal
// passes of a spin loop look different.
[[gnu::always_inline]] static inline bool filled() {
  unsigned char b[256];
  unsigned char *volatile p = b;
  for (int i = 0; i < 256; ++i)
    if (p[i] != 0xAA) return false;
  return true;
}
static void *thread_filled(void *) { ADBG_ASSERT(filled()); return nullptr; }
ADBG_TEST(stack_filled) {
  ADBG_ASSERT(filled());
  pthread_t t;
  pthread_create(&t, nullptr, thread_filled, nullptr);
  pthread_join(t, nullptr);
}

// After a spurious failure the loop reads more before it tries the CAS again.
// expect rereads_before_the_retry: exhaustive
// args rereads_before_the_retry: --spurious 3 --bound -1
ADBG_TEST(rereads_before_the_retry) {
  atomic<int> head{0}, other[4] = {};
  int e = 0;
  while (!head.compare_exchange_weak(e, 1))
    for (auto &o : other) (void)o.load(), (void)o.load();
}

// The same after a spurious wakeup.
// expect rereads_before_the_wait: exhaustive
// args rereads_before_the_wait: --spurious 3 --bound -1
ADBG_TEST(rereads_before_the_wait) {
  atomic<int> other[4] = {};
  mutex m;
  condition_variable c;
  bool ready = false;
  thread t([&] { lock_guard g(m); ready = true; c.notify_one(); });
  unique_lock l(m);
  while (!ready) {
    for (auto &o : other) (void)o.load(), (void)o.load();
    c.wait(l);
  }
  l.unlock();
  t.join();
}

// A loop that does not try the CAS again still counts as spinning.
// expect no_retry: livelock
ADBG_TEST(no_retry) {
  atomic<int> head{0}, stop{0};
  int e = 0;
  if (!head.compare_exchange_weak(e, 1))
    while (!stop.load()) (void)head.load();
}
