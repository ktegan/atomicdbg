// Racy scopes: plain accesses modelled as relaxed atomics in tearing units.
#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>
#include "atomicdbg.h"
using namespace std;

struct P { int a, b; };

// Different fields of one unit are different memory locations: a write to
// one never loses or reorders the other.
ADBG_TEST(racy_disjoint_fields) {
  P p{0, 0};
  thread t1([&] { adbg::RacyScope s; p.a = 1; });
  thread t2([&] { adbg::RacyScope s; p.b = 2; });
  t1.join();
  t2.join();
  ADBG_ASSERT(p.a == 1 && p.b == 2, "a disjoint field write was lost");
}

ADBG_TEST(racy_disjoint_fields_coherence) {
  P p{0, 0};
  int r1 = -1, r2 = -1;
  thread t1([&] { adbg::RacyScope s; p.a = 1; });
  thread t2([&] { adbg::RacyScope s; p.b = 2; });
  thread t3([&] { adbg::RacyScope s; r1 = p.b; r2 = p.b; });
  t1.join();
  t2.join();
  t3.join();
  ADBG_ASSERT(!(r1 == 2 && r2 == 0), "b went back from 2 to 0");
}

// A fast-string instruction (REP STOS, REP MOVS) may store a byte again after
// another thread's store to it. b reads the memset's 5, stores 2, and reads 5
// again. Only a repeated store gives that.
template <bool Copy>
void string_repeat(bool allowed) {
  static char buf[32], five[32];
  memset(five, 5, sizeof five);
  int a = 0, c = 0;
  thread s([] {
    adbg::RacyScope r;
    if (Copy) memcpy(buf, five, sizeof buf);
    else memset(buf, 5, sizeof buf);
  });
  thread b([&] {
    adbg::RacyScope r;
    a = buf[0];
    buf[0] = 2;
    c = buf[0];
  });
  s.join(); b.join();
  memset(buf, 0, sizeof buf);
  bool repeated = a == 5 && c == 5;
  if (allowed) ADBG_REACHABLE(repeated, "string store repeated");
  else ADBG_ASSERT(!repeated, "string store repeated");
}

ADBG_TEST(memset_repeat) { string_repeat<false>(true); }
ADBG_TEST(memcpy_repeat) { string_repeat<true>(true); }
// args memset_repeat_aarch64: --model aarch64
ADBG_TEST(memset_repeat_aarch64) { string_repeat<false>(false); }

// The same without a preemption bound. The repeated store is the first step of
// the operation after the memset: a load, or a join that commutes with others.
static void repeatsUnbounded(auto after) {
  alignas(8) static long g;
  atomic_ref r(g);
  r.store(0, memory_order_relaxed);
  long a, b;
  atomic<int> x{0};
  thread other([&] {
    x.load(memory_order_relaxed);
    a = r.exchange(3, memory_order_relaxed);
    b = r.exchange(4, memory_order_relaxed);
  });
  { adbg::RacyScope s; memset(&g, 1, sizeof g); }
  after(x);
  other.join();
  ADBG_REACHABLE(a && a == b, "string store repeated");
}
// args repeat_then_load: --bound -1
ADBG_TEST(repeat_then_load) { repeatsUnbounded([](auto &x) { x.load(memory_order_relaxed); }); }
// args repeat_after_wait: --bound -1
// The same, but the other thread also writes before the memset. A state where the
// first thread may still store again is not the one where it waits in the join.
ADBG_TEST(repeat_after_wait) {
  alignas(8) static long g;
  atomic_ref r(g);
  r.store(0, memory_order_relaxed);
  long a, b;
  thread other([&] {
    a = r.exchange(3, memory_order_relaxed);
    b = r.exchange(4, memory_order_relaxed);
  });
  { adbg::RacyScope s; memset(&g, 1, sizeof g); }
  other.join();
  ADBG_REACHABLE(!a && b == r.load(memory_order_relaxed), "stored again after both");
}
// args repeat_then_join: --bound -1
ADBG_TEST(repeat_then_join) { repeatsUnbounded([](auto &) {}); }

// Fields of one 8-byte unit are written and read in any order, unless fences
// order them. A later copy of both can also miss the first write.
struct alignas(8) Fields { int a, b; };

enum class Read { Fields, Copy };
template <Read How, bool Fences>
void fields(bool allowed) {
  Fields f{0, 0}, g{0, 0};
  thread t1([&] {
    adbg::RacyScope s;
    f.a = 1;
    if (Fences) atomic_thread_fence(memory_order_release);
    f.b = 1;
  });
  thread t2([&] {
    adbg::RacyScope s;
    if (How == Read::Copy) { memcpy(&g, &f, sizeof g); return; }
    g.b = f.b;
    if (Fences) atomic_thread_fence(memory_order_acquire);
    g.a = f.a;
  });
  t1.join(); t2.join();
  bool early = g.b == 1 && g.a == 0;
  if (allowed) ADBG_REACHABLE(early, "b is seen before a");
  else ADBG_ASSERT(!early, "b is seen before a");
}

ADBG_TEST(racy_fields_any_order) { fields<Read::Fields, false>(true); }
ADBG_TEST(racy_fields_fenced) { fields<Read::Fields, true>(false); }
ADBG_TEST(racy_fields_copied) { fields<Read::Copy, false>(true); }
// args racy_fields_sampled: --random 300
// expect racy_fields_sampled: cut_off
ADBG_TEST(racy_fields_sampled) { fields<Read::Fields, false>(true); }
// args racy_fields_mca: --model mca
ADBG_TEST(racy_fields_mca) { fields<Read::Fields, false>(true); }

// Racy reads of part of a larger atomic.
struct alignas(8) Halves { uint32_t lo, hi; };
union Entry {
  Entry() : whole(0) {}
  atomic<uint64_t> whole;
  Halves half;
};
constexpr uint64_t both(uint64_t v) { return v << 32 | v; }

// The read may return an older value, and orders nothing by itself.
ADBG_TEST(half_read_stale) {
  Entry e;
  atomic<int> flag{0};
  uint32_t v = 9;
  int f = 0;
  thread t1([&] { e.whole.store(both(1), memory_order_relaxed); flag.store(1, memory_order_relaxed); });
  thread t2([&] {
    f = flag.load(memory_order_relaxed);
    ADBG_RACY_SCOPE();
    v = e.half.lo;
  });
  t1.join(); t2.join();
  ADBG_ASSERT(v == 0 || v == 1, "a value never written");
  ADBG_REACHABLE(f == 1 && v == 0, "stale half");
  ADBG_REACHABLE(f == 1 && v == 1, "new half");
}

ADBG_TEST(half_read_ordered) {
  Entry e;
  atomic<int> flag{0};
  thread t1([&] { e.whole.store(both(1), memory_order_relaxed); flag.store(1, memory_order_release); });
  thread t2([&] {
    if (!flag.load(memory_order_acquire)) return;
    ADBG_RACY_SCOPE();
    ADBG_ASSERT(e.half.hi == 1, "stale half after acquire");
  });
  t1.join(); t2.join();
}

// An acquire fence after the read synchronizes with a release store of the whole.
ADBG_TEST(half_read_fence) {
  Entry e;
  int data = 0;
  thread t1([&] { data = 1; e.whole.store(both(1), memory_order_release); });
  thread t2([&] {
    uint32_t v;
    { ADBG_RACY_SCOPE(); v = e.half.hi; }
    atomic_thread_fence(memory_order_acquire);
    if (v) ADBG_ASSERT(data == 1, "data not visible");
  });
  t1.join(); t2.join();
}

// Reads of the same bytes, or of the whole, keep their order. Reads of
// different bytes do not.
template <bool SameHalf>
void half_then_half(bool allowed) {
  Entry e;
  uint32_t a = 0, b = 0;
  thread t1([&] { e.whole.store(both(1), memory_order_relaxed); });
  thread t2([&] {
    ADBG_RACY_SCOPE();
    uint32_t x = e.half.lo;
    uint32_t y = SameHalf ? e.half.lo : e.half.hi;
    a = x, b = y;
  });
  t1.join(); t2.join();
  if (allowed) ADBG_REACHABLE(a == 1 && b == 0, "halves of two values");
  else ADBG_ASSERT(!(a == 1 && b == 0), "the value went back");
}
ADBG_TEST(half_same_coherent) { half_then_half<true>(false); }
ADBG_TEST(half_other_torn) { half_then_half<false>(true); }
// args half_other_torn_mca: --model mca
ADBG_TEST(half_other_torn_mca) { half_then_half<false>(true); }
// args half_same_coherent_cxx: --model c++
ADBG_TEST(half_same_coherent_cxx) { half_then_half<true>(false); }

ADBG_TEST(half_then_whole) {
  Entry e;
  thread t1([&] { e.whole.fetch_add(both(1), memory_order_relaxed); });
  thread t2([&] {
    uint32_t v;
    { ADBG_RACY_SCOPE(); v = e.half.lo; }
    uint64_t w = e.whole.load(memory_order_relaxed);
    ADBG_ASSERT(!(v == 1 && w == 0), "the whole is older than the half");
  });
  t1.join(); t2.join();
}

// Load buffering through a half: only --model c++ allows it.
template <class Check> void half_lb(Check check) {
  Entry e;
  atomic<int> y{0};
  uint32_t a = 0;
  int b = 0;
  thread t1([&] { { ADBG_RACY_SCOPE(); a = e.half.hi; } y.store(1, memory_order_relaxed); });
  thread t2([&] { b = y.load(memory_order_relaxed); e.whole.store(both(1), memory_order_relaxed); });
  t1.join(); t2.join();
  check(a == 1 && b == 1);
}
ADBG_TEST(half_lb_rc11) { half_lb([](bool r) { ADBG_ASSERT(!r, "load buffering"); }); }
// args half_lb_cxx: --model c++
ADBG_TEST(half_lb_cxx) { half_lb([](bool r) { ADBG_REACHABLE(r, "load buffering"); }); }

// A racy copy of a 16-byte atomic may tear into granules.
struct alignas(16) Pair { uint64_t a, b; };
ADBG_TEST(wide_copy_torn) {
  atomic<Pair> p{Pair{0, 0}};
  Pair c{0, 0};
  thread t1([&] { p.store({1, 1}, memory_order_relaxed); });
  thread t2([&] { ADBG_RACY_SCOPE(); memcpy(&c, (void *)&p, sizeof c); });
  t1.join(); t2.join();
  ADBG_REACHABLE(c.a == 1 && c.b == 0, "torn");
  ADBG_REACHABLE(c.a == 0 && c.b == 1, "torn the other way");
}

// A racy access to a whole atomic is a relaxed one.
ADBG_TEST(whole_racy_write) {
  Entry e;
  uint64_t v = 9;
  thread t1([&] { ADBG_RACY_SCOPE(); memset((void *)&e, 1, sizeof e); });
  thread t2([&] { v = e.whole.load(memory_order_relaxed); });
  t1.join(); t2.join();
  ADBG_ASSERT(v == 0 || v == 0x0101010101010101, "a value never written");
}

// expect part_racy_write: error
ADBG_TEST(part_racy_write) {
  Entry e;
  thread t1([&] { ADBG_RACY_SCOPE(); e.half.lo = 1; });
  thread t2([&] { e.whole.load(memory_order_relaxed); e.whole.store(2, memory_order_relaxed); });
  t1.join(); t2.join();
}
