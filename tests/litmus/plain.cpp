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

// glibc gives a later thread the stack (and static TLS) of one that has
// ended; neither happens before the other, but the memory is new.
struct TlsDtor {
  int v = 0;
  ~TlsDtor() {}
};
static thread_local TlsDtor tl_dtor;
static void touch_stack() {
  int x = 1;
  int *volatile p = &x;
  *p = 2;
  tl_dtor.v = *p;
}
ADBG_TEST(reused_stack) {
  thread t1([] { thread a(touch_stack); a.join(); });
  thread t2([] { thread b(touch_stack); b.join(); });
  t1.join();
  t2.join();
}

// libstdc++ frees exception objects without instrumentation. glibc may give
// that memory to another thread's allocation (std::thread's state), although
// the free does not happen before it. It is new memory all the same. (From
// validate/analysis_probes.py; the heap and thread_local use set glibc's arenas up.)
namespace reuse {
static atomic<int> X, *gp;
struct Holder {
  long pad[3];
  atomic<int> *q;
};
static Holder *hh;
struct AtExit {
  int on = 0;
  ~AtExit() {
    if (on) (void)hh->q->load(memory_order_relaxed);
  }
};
static thread_local AtExit atExit;
static int one = 1;
static int rd() { return X.exchange(0, memory_order_relaxed); }
static int (*rdp)() = rd;
} // namespace reuse
ADBG_TEST(reused_heap) {
  using namespace reuse;
  X.store(0, memory_order_relaxed);
  atomic<int> y{0};
  gp = &y;
  hh = new Holder{};
  hh->q = &y;
  thread tr([&] {
    int a = rdp();
    try {
      if (one) throw one;
    } catch (int) {
      gp->fetch_add(a + 1, memory_order_relaxed);
    }
  });
  thread tw([&] {
    thread in([&] {
      try {
        if (one) throw one;
      } catch (int) {
        atExit.on = 1;
      }
      X.store(1, memory_order_relaxed);
    });
    in.join();
  });
  tw.join();
  tr.join();
  delete hh;
}

// The use comes after the free, but nothing orders them.
// expect use_after_free: data_race
ADBG_TEST(use_after_free) {
  int *p = new int(1);
  std::atomic<int> freed{0};
  std::thread t([&] { delete p; freed.store(1, std::memory_order_relaxed); });
  if (freed.load(std::memory_order_relaxed)) *p = 2;
  t.join();
}

// The memory is a new object by then.
ADBG_TEST(reuse_after_free) {
  std::atomic<int *> p{nullptr};
  std::thread t([&] {
    delete new int(1);
    p.store(new int(2), std::memory_order_release);
  });
  if (int *q = p.load(std::memory_order_acquire)) *q = 3;
  t.join();
  delete p;
}
