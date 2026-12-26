// Tests for adbg binary. tests/tools.py checks the result of each.
//   // expect <test>: <part of the message>    the test fails
//   // no verdict <test>: <part of the message>
//   // outcomes <test>: <every value of ADBG_OBSERVE>
//   // not finished <test>: <why>             the search takes too long
// ARM64 or RISC-V before the name: only there.
#include <atomicdbg.h>
#include <chrono>
#include <condition_variable>
#include <cstring>
#ifdef __x86_64__
#include <emmintrin.h>
#endif
#include <memory>
#include <linux/futex.h>
#include <mutex>
#include <shared_mutex>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <vector>
using namespace std;

#define RLX memory_order_relaxed
#define REL memory_order_release
#define ACQ memory_order_acquire
#define SC memory_order_seq_cst

template <class A, class B> static void both(A a, B b) {
  thread t(a), u(b);
  t.join();
  u.join();
}

template <memory_order Store, memory_order Load> static void sb() {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  both([&] { x.store(1, Store); r = y.load(Load); }, [&] { y.store(1, Store); s = x.load(Load); });
  ADBG_OBSERVE("r", 10 * r + s);
}
// outcomes store_buffering: 0 1 10 11
// outcomes ARM64 store_buffering: 1 10 11
ADBG_TEST(store_buffering) { sb<REL, ACQ>(); }
// outcomes store_buffering_seq_cst: 1 10 11
ADBG_TEST(store_buffering_seq_cst) { sb<SC, SC>(); }

// The loop has no limit.
ADBG_TEST(message_passing) {
  atomic<int> flag{0};
  int data = 0;
  both([&] { data = 42; flag.store(1, REL); }, [&] {
    while (!flag.load(ACQ)) {}
    ADBG_ASSERT(data == 42);
  });
}

ADBG_TEST(cas_loops) {
  atomic<int> n{0};
  auto add = [&] { int v = n.load(RLX); while (!n.compare_exchange_weak(v, v + 1, RLX)) {} };
  thread a(add), b(add), c(add);
  a.join(); b.join(); c.join();
  ADBG_ASSERT(n == 3);
}

// expect broken_lock: assertion failed: n == 2
ADBG_TEST(broken_lock) {
  atomic<int> locked{0};
  volatile int n = 0;
  auto add = [&] {
    while (locked.load(ACQ)) {}
    locked.store(1, RLX);
    n = n + 1;
    locked.store(0, REL);
  };
  both(add, add);
  ADBG_ASSERT(n == 2);
}

// glibc's own code runs, down to the futex calls.
ADBG_TEST(mutexes) {
  mutex m;
  volatile int n = 0;
  auto add = [&] { lock_guard g(m); n = n + 1; };
  both(add, add);
  ADBG_ASSERT(n == 2);
}

ADBG_TEST(condition_variables) {
  mutex m;
  condition_variable c;
  bool ready = false;
  both([&] { { lock_guard g(m); ready = true; } c.notify_one(); }, [&] {
    unique_lock l(m);
    c.wait(l, [&] { return ready; });
  });
}

// expect lost_wakeup: deadlock
ADBG_TEST(lost_wakeup) {
  mutex m;
  condition_variable c;
  atomic<bool> ready{false};
  both([&] { ready = true; c.notify_one(); }, [&] {
    if (!ready) { unique_lock l(m); c.wait(l); }
  });
}

// The trace has a spurious wakeup.
// expect wakes_without_a_reason: assertion failed: word == 1
ADBG_TEST(wakes_without_a_reason) {
  atomic<int> word{0};
  thread t([&] { word = 1; syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0); });
  if (word == 0) syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, nullptr, nullptr, 0);
  ADBG_ASSERT(word == 1);
  t.join();
}

// expect spins_forever: livelock
ADBG_TEST(spins_forever) {
  atomic<int> f{0};
  both([&] { f = 1; }, [&] { while (f.load(RLX) != 2) {} });
}

// expect freed_too_early: use of freed memory
ADBG_TEST(freed_too_early) {
  atomic<int *> p{new int(1)};
  atomic<int> seen{0};
  both([&] { int *q = p.load(ACQ); if (q) seen = *q; }, [&] { delete p.exchange(nullptr); });
}

// expect freed_inside: which malloc did not return
ADBG_TEST(freed_inside) {
  char *volatile p = (char *)malloc(64);
  for (int i = 0; i < 64; ++i) p[i] = 5;
  free(p + 32);
  p = nullptr; // so that the call of free is no jump, and the trace shows its line
}

// expect freed_twice: double free
ADBG_TEST(freed_twice) {
  atomic<int *> p{new int(1)};
  both([&] { delete p.load(); }, [&] { delete p.load(); });
}

ADBG_TEST(shared_pointers) {
  auto p = make_shared<int>(7);
  both([q = p] { ADBG_ASSERT(*q == 7); }, [q = p]() mutable { q.reset(); });
  ADBG_ASSERT(p.use_count() == 1);
}

static thread_local int own = 5;
static thread_local unique_ptr<int> destroyed;
// not finished ARM64 thread_locals: it takes 90 seconds
ADBG_TEST(thread_locals) {
  auto f = [] { ADBG_ASSERT(own == 5); own = 6; destroyed = make_unique<int>(1); ADBG_ASSERT(own == 6); };
  own = 5;
  both(f, f);
  ADBG_ASSERT(own == 5 && !destroyed);
}

// Two stores into the two halves of a load of 16 bytes.
typedef long vec __attribute__((vector_size(16)));
typedef long unaligned __attribute__((vector_size(16), aligned(4), may_alias));
// outcomes torn_load: 0 1 10 11
alignas(16) static long halves[2];
ADBG_TEST(torn_load) {
  halves[0] = halves[1] = 0;
  long out[2];
  both([] { atomic_ref(halves[0]).store(1, RLX); }, [&] {
    thread t([] { atomic_ref(halves[1]).store(1, RLX); });
    *(unaligned *)out = *(volatile vec *)halves;
    t.join();
  });
  ADBG_OBSERVE("r", 10 * out[0] + out[1]);
}

// This one touches three words. 10 needs the last of them to be read first.
// outcomes torn_unaligned_load: 0 1 10 11
alignas(16) static int parts[6];
ADBG_TEST(torn_unaligned_load) {
  parts[1] = parts[2] = parts[4] = 0;
  int out[4];
  both([] { for (int i : {4, 2, 1}) atomic_ref(parts[i]).store(1, RLX); },
       [&] { *(unaligned *)out = *(volatile unaligned *)&parts[1]; });
  ADBG_OBSERVE("r", 10 * out[0] + out[3]);
}

// A load may take a part of its value from the store buffer and the rest from memory.
ADBG_TEST(forwarding) {
  union U { atomic<int> half[2]; atomic<long> whole; U() : whole(0) {} } u;
  long r = 0;
  both([&] { u.half[0].store(1, RLX); r = u.whole.load(RLX); }, [&] { u.half[1].store(1, RLX); });
  ADBG_ASSERT((r & 0xffffffff) == 1);
  ADBG_REACHABLE(r == 1, "only its own store");
  ADBG_REACHABLE(r >> 32 == 1, "both stores");
}

// The threads differ only in values that Python hashes alike.
// outcomes similar_values: -2 -1 7
ADBG_TEST(similar_values) {
  atomic<long> x{-1};
  both([&] { x.store(-2, RLX); }, [&] { x.store(7, RLX); });
  atomic<long> y{-1};
  long r = 0;
  both([&] { y.store(-2, RLX); y.store(7, RLX); }, [&] { r = y.load(RLX); });
  ADBG_OBSERVE("r", r);
}

ADBG_TEST(twenty_threads) {
  int n = 0;
  for (int i = 0; i < 20; ++i) thread([&] { ++n; }).join();
  ADBG_ASSERT(n == 20);
}

// outcomes results_in_order: 1 2
ADBG_TEST(results_in_order) {
  atomic<int> next{0};
  int a, b;
  both([&] { a = ++next; }, [&] { b = ++next; });
  ADBG_ASSERT(a + b == 3);
  ADBG_OBSERVE("r", a);
}

// expect crash: invalid memory access: address 0x10
ADBG_TEST(crash) {
  int *volatile p = (int *)16;
  *p = 1;
}

// no verdict clock_read: clock_gettime
ADBG_TEST(clock_read) { ADBG_ASSERT(chrono::steady_clock::now().time_since_epoch().count() > 0); }

#ifdef __x86_64__
// no verdict avx: vmovdqu
__attribute__((target("avx"), noinline)) static void copy(void *to, const void *from) {
  asm volatile("vmovdqu (%0), %%ymm0; vmovdqu %%ymm0, (%1)" ::"r"(from), "r"(to) : "memory", "xmm0");
}
ADBG_TEST(avx) {
  char a[32] = "a", b[32];
  copy(b, a);
  ADBG_ASSERT(!strcmp(a, b));
}

// no verdict streams: movnti
ADBG_TEST(streams) {
  static volatile int x;
  _mm_stream_si32((int *)&x, 1);
  ADBG_ASSERT(x == 1);
}
#endif

// x is written after the join of `a`, so `a` never sees it.
ADBG_TEST(written_after_join) {
  atomic<int> x{0};
  thread a([&] { ADBG_ASSERT(x.load(RLX) == 0); });
  thread b([&] { x.load(RLX); });
  a.join();
  x.store(1, RLX);
  b.join();
}

// What a thread logs counts, also if nothing joins it or the thread that started it.
// outcomes detached_twice: 0 1
ADBG_TEST(detached_twice) {
  static atomic<int> x;
  x = 0;
  thread([] {
    thread([] { ADBG_OBSERVE("r", x.fetch_add(1, RLX) ? 1 : 0); }).detach();
    if (x.fetch_add(1, RLX)) ADBG_REACHABLE(true, "last");
  }).detach();
}

// A thread can promise its last write only after more writes than the search follows.
// not finished ARM64 RISC-V many_writes: more than 40 writes ahead
ADBG_TEST(many_writes) {
  atomic<int> x{0};
  both([&] { for (int i = 1; i <= 45; ++i) x.store(i, RLX); }, [&] { ADBG_ASSERT(x.load(RLX) <= 45); });
}
