// Plain-memory accesses the instrumentation must see.
#include <atomic>
#include <cstring>
#include <thread>
#include <immintrin.h>
#include "atomicdbg.h"
using namespace std;

static thread_local int tl_counter;
static atomic<int *> published{nullptr};

// Per-thread stats: the owner writes its thread_local, another thread reads it
// through a published pointer without synchronization.
// expect thread_local_published: data_race
ADBG_TEST(thread_local_published) {
  atomic<bool> done{false};
  thread a([&] { published.store(&tl_counter, memory_order_relaxed); tl_counter = 1; while (!done.load()) {} });
  int *p;
  while (!(p = published.load())) {}
  int t = *p;
  (void)t;
  done.store(true);
  a.join();
}

// expect race_strlen: data_race
ADBG_TEST(race_strlen) {
  char buf[16] = "hello";
  thread a([&] { buf[2] = 0; });
  size_t n = strlen(buf);
  (void)n;
  a.join();
}

// expect race_memcmp: data_race
ADBG_TEST(race_memcmp) {
  char x[16] = {}, y[16] = {};
  thread a([&] { x[5] = 1; });
  int c = memcmp(x, y, 16);
  (void)c;
  a.join();
}

// Store buffering with full fences on both sides: (0, 0) is impossible.
ADBG_TEST(sb_mfence) {
  atomic<int> x{0}, y{0};
  int r1 = -1, r2 = -1;
  thread a([&] { x.store(1, memory_order_relaxed); _mm_mfence(); r1 = y.load(memory_order_relaxed); });
  y.store(1, memory_order_relaxed);
  _mm_mfence();
  r2 = x.load(memory_order_relaxed);
  a.join();
  ADBG_ASSERT(!(r1 == 0 && r2 == 0), "(0, 0) despite mfence");
}
