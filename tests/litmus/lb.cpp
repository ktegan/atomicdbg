// --model c++: load buffering, which RC11 forbids (coherence.cpp::lb_relaxed).
#include <atomic>
#include <mutex>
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

// One side synchronizes: b's load of y would happen before the store it reads.
// args lb_one_acq_cxx: --model c++
ADBG_TEST(lb_one_acq_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(memory_order_acquire); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(1, memory_order_release); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering");
}

// A release store is not promised, and neither is a store after a release
// fence. This is the promising semantics' rule, and hardware keeps the loads
// before a release. So the cycle needs a relaxed store.
// args lb_release_cxx: --model c++
ADBG_TEST(lb_release_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(1, memory_order_release); });
  thread b([&] { r2 = y.load(RLX); x.store(1, memory_order_release); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering through releases");
}

// A cycle of three threads. Here only one order of the threads finds it, and
// the execution stops for a certification when one thread is left to run.
// args lb_three_cxx: --model c++ --bound 0
ADBG_TEST(lb_three_cxx) {
  atomic<int> x{0}, y{0}, z{0};
  int r1 = 0, r2 = 0, r3 = 0;
  thread a([&] { r1 = x.load(); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); z.store(1); });
  thread c([&] { r3 = z.load(RLX); x.store(1); });
  a.join(); b.join(); c.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1 && r3 == 1, "(1,1,1)");
}

// args lb_one_release_cxx: --model c++
ADBG_TEST(lb_one_release_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(1, memory_order_release); });
  thread b([&] { r2 = y.load(RLX); x.store(1, RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

// args lb_release_fences_cxx: --model c++
ADBG_TEST(lb_release_fences_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  auto f = [] { atomic_thread_fence(memory_order_release); };
  thread a([&] { r1 = x.load(RLX); f(); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); f(); x.store(1, RLX); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering through release fences");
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

// Three threads, acq_rel fences: each fence synchronizes with the previous
// thread's, so the cycle would make happens-before cyclic. A fence that
// acquires late has already released through its thread's store.
// args lb3_fences_cxx: --model c++
ADBG_TEST(lb3_fences_cxx) {
  atomic<int> x{0}, y{0}, z{0};
  int r1 = 0, r2 = 0, r3 = 0;
  auto f = [] { atomic_thread_fence(memory_order_acq_rel); };
  thread a([&] { r1 = x.load(RLX); f(); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); f(); z.store(1, RLX); });
  thread c([&] { r3 = z.load(RLX); f(); x.store(1, RLX); });
  a.join(); b.join(); c.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1 && r3 == 1), "load buffering");
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "two of three");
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

// Each thread reads its location twice, so every promise is followed by a reread.
// args lb_reread_cxx: --model c++
ADBG_TEST(lb_reread_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, a2 = 0, b = 0, b2 = 0;
  thread t1([&] { a = x.load(RLX); a2 = x.load(RLX); y.store(1, RLX); });
  thread t2([&] { b = y.load(RLX); b2 = y.load(RLX); x.store(1, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(a && a2 && b && b2, "(1,1,1,1)");
  ADBG_ASSERT(!(a && !a2) && !(b && !b2), "reads went backwards");
}

// A reread after the promised load sees a newer write: the promised write goes before it.
// args lb_reread_newer_cxx: --model c++
ADBG_TEST(lb_reread_newer_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, a2 = 0, b = 0;
  thread t1([&] { a = x.load(RLX); a2 = x.load(RLX); y.store(1, RLX); });
  thread t2([&] { b = y.load(RLX); x.store(1, RLX); });
  thread t3([&] { x.store(2, RLX); });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(a == 1 && a2 == 2 && b == 1, "(1,2,1)");
  ADBG_ASSERT(a2 || !a, "reads of x went backwards");
}

// seq_cst loads with relaxed stores: the stores are not in the seq_cst order.
// args lb_sc_loads_cxx: --model c++
ADBG_TEST(lb_sc_loads_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0;
  thread t1([&] { a = x.load(); y.store(1, RLX); });
  thread t2([&] { b = y.load(); x.store(1, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(a && b, "(1,1)");
}

// args lb_sc_cxx: --model c++
ADBG_TEST(lb_sc_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0;
  thread t1([&] { a = x.load(); y.store(1); });
  thread t2([&] { b = y.load(); x.store(1); });
  t1.join(); t2.join();
  ADBG_ASSERT(!(a && b), "load buffering");
}

// Read-modify-writes read later writes.
// args lb_rmw_cxx: --model c++
ADBG_TEST(lb_rmw_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0;
  thread t1([&] { a = x.fetch_add(1, RLX); y.store(1, RLX); });
  thread t2([&] { b = y.fetch_add(1, RLX); x.store(1, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(a == 1 && b == 1, "(1,1)");
}

// A load then a CAS retry loop on the value it read, in each thread.
// args lb_cas_loop_cxx: --model c++
ADBG_TEST(lb_cas_loop_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0;
  thread t1([&] { a = x.load(RLX); while (!x.compare_exchange_weak(a, a + 10, RLX)) {} y.store(1, RLX); });
  thread t2([&] { b = y.load(RLX); while (!y.compare_exchange_weak(b, b + 10, RLX)) {} x.store(1, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(a == 1 && b == 1, "(1,1)");
}

// Two RMWs never read the same write.
// args rmw_atomic_cxx: --model c++
ADBG_TEST(rmw_atomic_cxx) {
  atomic<int> x{0};
  int a = 0, b = 0;
  thread t1([&] { a = x.fetch_add(1, RLX); });
  thread t2([&] { b = x.fetch_add(1, RLX); });
  t1.join(); t2.join();
  ADBG_ASSERT(a != b && x.load(RLX) == 2, "RMWs read the same write");
}

// Two reads in a row from later writes: the second promise comes after the
// first in modification order. The outcome needs two promises on x or two
// on y, whichever side the cycle is broken at.
// args lb_two_promises_cxx: --model c++
ADBG_TEST(lb_two_promises_cxx) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0, c = 0, d = 0;
  thread t1([&] { a = x.load(RLX); b = x.load(RLX); y.store(1, RLX); y.store(2, RLX); });
  thread t2([&] { c = y.load(RLX); d = y.load(RLX); x.store(1, RLX); x.store(2, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(a == 1 && b == 2 && c == 1 && d == 2, "(1,2,1,2)");
  ADBG_ASSERT(!(a == 2 && b == 1), "reads went backwards in modification order");
}

// Loads of atomics over 16 bytes never read later writes, so below the
// cycles are broken at x.
struct P32 { long a, b, c, d; };
struct P16 { long a, b; };

// A read after two promised reads of x in other threads reads the same
// later write.
// args lb_join_two_cxx: --model c++
ADBG_TEST(lb_join_two_cxx) {
  atomic<int> x{0}, f1{0}, f2{0};
  atomic<P32> y{P32{0, 0}};
  int a = 0, b = 0, c = 0, s = 0;
  thread t1([&] { a = x.load(RLX); f1.store(1, memory_order_release); });
  thread t2([&] { b = x.load(RLX); f2.store(1, memory_order_release); });
  thread t3([&] {
    if (f1.load(memory_order_acquire) && f2.load(memory_order_acquire)) c = x.load(RLX) + 10;
    y.store(P32{1, 1}, RLX);
  });
  thread t4([&] { s = y.load(RLX).a; x.store(1, RLX); });
  t1.join(); t2.join(); t3.join(); t4.join();
  ADBG_REACHABLE(a == 1 && b == 1 && c == 11 && s == 1, "(1,1,11,1)");
}

// A relaxed RMW reads a release store that came after its thread's store of
// y was read (the cycle's promise is at y: releases are not promised). An
// acquire load that reads the RMW's write synchronizes with the release
// store (release sequence), so reading d is no race.
// args lb_rmw_release_cxx: --model c++
ADBG_TEST(lb_rmw_release_cxx) {
  atomic<int> x{0};
  atomic<P16> y{P16{0, 0}};
  int a = 0, r = 0, d = 0, seen = 0;
  thread t1([&] { a = x.fetch_add(1, RLX); y.store(P16{1, 1}, RLX); });
  thread t2([&] { r = y.load(RLX).a; d = 42; x.store(1, memory_order_release); });
  thread t3([&] { if (x.load(memory_order_acquire) == 2) seen = d; });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(a == 1 && r == 1 && seen == 42, "(1,1) seen by an acquire load");
}

// The keeping thread hears through plain data under a mutex, after the
// reading thread has ended, that the read happened.
// args lb_through_mutex_cxx: --model c++
ADBG_TEST(lb_through_mutex_cxx) {
  atomic<int> x{0};
  atomic<P32> y{P32{0, 0}};
  mutex m;
  int r = 0, data = 0, t = 0, s = 0;
  thread a([&] { r = x.load(RLX); lock_guard g(m); data = 1; });
  thread v([&] { { lock_guard g(m); t = data; } y.store(P32{t, t}, RLX); });
  thread c([&] { s = y.load(RLX).a; x.store(1, RLX); });
  a.join(); v.join(); c.join();
  ADBG_REACHABLE(r == 1 && t == 1 && s == 1, "(1,1,1)");
}

// Three-thread load buffering with one release/acquire pair is allowed:
// unlike lb_one_acq_cxx, no read happens before the write it reads. The
// release is not promised: the cycle takes a promise at y or z.
// args lb3_one_acq_cxx: --model c++
ADBG_TEST(lb3_one_acq_cxx) {
  atomic<int> x{0};
  atomic<P16> y{P16{0, 0}}, z{P16{0, 0}};
  long r1 = 0, r2 = 0, r3 = 0;
  thread t1([&] { r1 = x.load(memory_order_acquire); y.store(P16{1, 1}, RLX); });
  thread t2([&] { r2 = y.load(RLX).a; z.store(P16{1, 1}, RLX); });
  thread t3([&] { r3 = z.load(RLX).a; x.store(1, memory_order_release); });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1 && r3 == 1, "(1,1,1)");
}

// As lb3_one_acq_cxx, with y and z too wide for promises. Only the release
// could then be promised, and releases are not. So the outcome is not reached,
// and the result says the search is not complete.
// args lb3_one_acq_wide_cxx: --model c++
// expect lb3_one_acq_wide_cxx: assertion
ADBG_TEST(lb3_one_acq_wide_cxx) {
  atomic<int> x{0};
  atomic<P32> y{P32{0, 0}}, z{P32{0, 0}};
  long r1 = 0, r2 = 0, r3 = 0;
  thread t1([&] { r1 = x.load(memory_order_acquire); y.store(P32{1, 1}, RLX); });
  thread t2([&] { r2 = y.load(RLX).a; z.store(P32{1, 1}, RLX); });
  thread t3([&] { r3 = z.load(RLX).a; x.store(1, memory_order_release); });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1 && r3 == 1, "(1,1,1)");
}

// An acquire load reads the RMW's write before the release store that the RMW
// read has executed. Every other write in the cycle copies a value read in it,
// so no thread running alone writes that value. Only a promise of the release
// would do, and releases are not promised.
// (With 16-byte y and z the search takes 10 minutes and gives the same.)
// args lb_rmw_release_early_cxx: --model c++
ADBG_TEST(lb_rmw_release_early_cxx) {
  atomic<int> x{0};
  atomic<P32> y{P32{0, 0}}, z{P32{0, 0}};
  long a = 0, s = 0, u = 0, d = 0, seen = 0;
  thread t1([&] { a = x.fetch_add(1, RLX); });
  thread t3([&] {
    s = x.load(memory_order_acquire);
    y.store(P32{s, s}, RLX);
    x.load(RLX); // lets T3 wait here: plain reads are not scheduling points
    if (s == 2) seen = d;
  });
  thread t4([&] { z.store(y.load(RLX), RLX); });
  thread t2([&] { u = z.load(RLX).a; d = 42; x.store(1, memory_order_release); });
  t1.join(); t3.join(); t4.join(); t2.join();
  ADBG_ASSERT(!(a == 1 && s == 2 && u == 2), "acquired before the store ran");
}

// The release store's thread writes y first. That write happens before the
// acquire load. The later relaxed load of y must see it, even though the load
// ran before the write.
// args lb_late_sync_coherence_cxx: --model c++
ADBG_TEST(lb_late_sync_coherence_cxx) {
  atomic<int> x{0}, y{0};
  atomic<P32> z{P32{0, 0}};
  long r1 = 0, s = -1, t = 0;
  thread t1([&] { r1 = x.load(memory_order_acquire); s = y.load(RLX); z.store(P32{1, 1}, RLX); });
  thread t2([&] { t = z.load(RLX).a; y.store(1, RLX); x.store(1, memory_order_release); });
  t1.join(); t2.join();
  ADBG_ASSERT(!(r1 == 1 && t == 1), "acquire load read a store whose earlier write was missed");
}

// Out of thin air: each store depends on the other thread's load. The value 42
// is written elsewhere only when f was not 0, so it cannot appear here. This
// is LB+datas. Arm and POWER forbid it, and so does [atomics.order] p8.
// args oota_data_cxx: --model c++
ADBG_TEST(oota_data_cxx) {
  atomic<int> x{0}, y{0}, f{0};
  int r1 = 0, r2 = 0, g = -1;
  thread t1([&] { r1 = x.load(RLX); y.store(r1, RLX); });
  thread t2([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  thread t3([&] { g = f.load(RLX); if (g) x.store(42, RLX); });
  thread t4([&] { f.store(1, RLX); });
  t1.join(); t2.join(); t3.join(); t4.join();
  ADBG_ASSERT(!(r1 == 42 && r2 == 42 && g == 0), "42 out of thin air");
}

// The same with control dependencies (LB+ctrls).
// args oota_ctrl_cxx: --model c++
ADBG_TEST(oota_ctrl_cxx) {
  atomic<int> x{0}, y{0}, f{0};
  int r1 = 0, r2 = 0, g = -1;
  thread t1([&] { r1 = x.load(RLX); if (r1) y.store(1, RLX); });
  thread t2([&] { r2 = y.load(RLX); if (r2) x.store(1, RLX); });
  thread t3([&] { g = f.load(RLX); if (g) x.store(1, RLX); });
  thread t4([&] { f.store(1, RLX); });
  t1.join(); t2.join(); t3.join(); t4.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1 && g == 0), "1 out of thin air");
}

// T1 reads x before T2 to T4 exist. T3 could write 42, but T2 writes it, and
// T2 can only copy it. So T2 cannot promise it.
// args oota_spawn_cxx: --model c++
ADBG_TEST(oota_spawn_cxx) {
  atomic<int> x{0}, y{0}, f{0}, s{0};
  int r1 = 0, r2 = 0, g = -1;
  thread t1([&] { r1 = x.load(RLX); s.store(1, RLX); y.store(r1, RLX); });
  int seen = s.load(RLX);
  thread t2([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  thread t3([&] { g = f.load(RLX); if (g) x.store(42, RLX); });
  thread t4([&] { f.store(1, RLX); });
  t1.join(); t2.join(); t3.join(); t4.join();
  ADBG_ASSERT(!(seen && r1 == 42 && r2 == 42 && g == 0), "42 out of thin air");
}

// One side without a dependency is plain load buffering (LB+po+data).
// args lb_po_data_cxx: --model c++
ADBG_TEST(lb_po_data_cxx) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread t1([&] { r1 = x.load(RLX); y.store(1, RLX); });
  thread t2([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

// The seq_cst order is checked before a failure held for a promise is
// reported: here F3 < x.exchange < z.load < F3 in S.
// args lb_sc_held_cxx: --model c++
ADBG_TEST(lb_sc_held_cxx) {
  atomic<int> x{0}, y{0}, z{0}, f{0};
  int a = 0, r = 0;
  thread t1([&] {
    a = x.exchange(2, memory_order_seq_cst);
    r = z.load(memory_order_seq_cst);
    y.store(1, RLX);
    ADBG_ASSERT(!(a == 1 && r == 0), "no seq_cst order");
  });
  thread t2([&] { if (f.load(memory_order_acquire) && y.load(RLX)) x.store(1, RLX); });
  thread t3([&] { z.store(1, RLX); atomic_thread_fence(memory_order_seq_cst); f.store(1, memory_order_release); });
  t1.join(); t2.join(); t3.join();
}

// A late synchronization makes z = 2 happen before T1's promised read of
// z, which then cannot read the older z = 1.
// args lb_late_sync_open_cxx: --model c++
ADBG_TEST(lb_late_sync_open_cxx) {
  atomic<int> x{0}, z{0};
  atomic<P32> y{P32{0, 0}}, u{P32{0, 0}};
  int a = 0, b = 0;
  thread t1([&] { a = x.load(memory_order_acquire); b = z.load(RLX); y.store(P32{1, 1}, RLX); });
  thread t3([&] { if (y.load(RLX).a) { u.store(P32{1, 1}, RLX); z.store(1, RLX); } });
  thread t2([&] { z.store(2, RLX); if (u.load(RLX).a) x.store(1, memory_order_release); });
  t1.join(); t3.join(); t2.join();
  int fz = z.load(RLX);
  ADBG_ASSERT(!(a == 1 && b == 1 && fz == 2), "read a write older than one that happens before");
}

// done's release is never promised to the acquire: r would run on and end
// before the detached thread reads a from r's stack.
// args lb_promised_release_cxx: --model c++
ADBG_TEST(lb_promised_release_cxx) {
  atomic<int> x{0}, y{0};
  int b = 0;
  thread r([&] {
    int a = x.load(RLX);
    atomic<int> done{0};
    thread([&] { y.store(a + 1, RLX); done.store(1, memory_order_release); }).detach();
    while (!done.load(memory_order_acquire)) {}
  });
  thread w([&] { b = y.load(RLX); x.store(1, RLX); });
  w.join(); r.join();
  ADBG_ASSERT(b == 0 || b == 1 || b == 2, "a value never written");
  ADBG_REACHABLE(b == 2, "load buffering");
}

// A CAS succeeds by reading a later write. An RMW had already read a visible
// write with the same expected value (x: 0, 1, 0, 5).
// args lb_cas_taken_cxx: --model c++
ADBG_TEST(lb_cas_taken_cxx) {
  atomic<int> x{0};
  atomic<P32> y{P32{0, 0}};
  int a = -1, s = 0;
  long r = 0;
  bool ok = false;
  thread t1([&] { a = x.fetch_add(1, RLX); });
  thread t2([&] { int e = 0; ok = x.compare_exchange_strong(e, 5, RLX); y.store(P32{1, 1}, RLX); });
  thread t3([&] { r = y.load(RLX).a; s = x.load(RLX); x.store(0, RLX); });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(a == 0 && ok && r == 1 && s == 1, "CAS reads a later 0");
}

// A weak CAS reading a later write of the expected value may fail spuriously.
// args lb_cas_weak_cxx: --model c++
ADBG_TEST(lb_cas_weak_cxx) {
  atomic<int> x{0};
  atomic<P32> y{P32{0, 0}};
  int e = 1;
  long s = 0;
  bool ok = true;
  thread t1([&] { ok = x.compare_exchange_weak(e, 5, RLX); y.store(P32{1, 1}, RLX); });
  thread t2([&] { s = y.load(RLX).a; x.store(1, RLX); });
  t1.join(); t2.join();
  ADBG_REACHABLE(!ok && e == 1 && s == 1, "spurious failure on a later write");
}

// A race found while a promise is open stops no thread: here the racing
// thread keeps the promise.
// args lb_race_cxx: --model c++
// expect lb_race_cxx: data_race
ADBG_TEST(lb_race_cxx) {
  atomic<int> x{0}, y{0};
  int data = 0, t = 0;
  thread a([&] { if (x.load(RLX)) data = 1; y.store(1, RLX); });
  thread b([&] { t = data; x.store(y.load(RLX), RLX); });
  a.join(); b.join();
}

// A real address dependency on both sides: b's load finds 1 only if a's load did.
// args lb_addr_cxx: --model c++
ADBG_TEST(lb_addr_cxx) {
  atomic<int> x{0}, y[2]{};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y[r1 & 1].store(1, RLX); });
  thread b([&] { r2 = y[1].load(RLX); x.store(r2, RLX); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "1 out of thin air");
}

// A fake one: the address is y[0] for every value of the load.
// args lb_fake_addr_cxx: --model c++
ADBG_TEST(lb_fake_addr_cxx) {
  atomic<int> x{0}, y[2]{};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y[r1 & 0].store(1, RLX); });
  thread b([&] { r2 = y[0].load(RLX); x.store(r2, RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

// A load whose address depends on the first load comes before the store.
// Hardware keeps the store after it (IMM, Podkopaev et al. 2019, example 3.5).
// C++ does not.
// args lb_addr_load_cxx: --model c++
ADBG_TEST(lb_addr_load_cxx) {
  atomic<int> x{0}, y{0}, z[2]{};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); z[r1 & 1].load(RLX); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

// T1 stores 1 to x twice, and T0's read of x is a promise that either store
// can keep. The outcome is allowed only if the second one keeps it: a read of
// the first comes before the second in the order of the seq_cst fences.
// expect lb_equal_stores_cxx: assertion
// args lb_equal_stores_cxx: --model c++ --bound -1
ADBG_TEST(lb_equal_stores_cxx) {
  std::atomic<int> x{0}, y{0}, y2{0}, z{0};
  int a, b;
  std::thread t1([&] {
    a = y2.load(std::memory_order_relaxed);
    x.store(1, std::memory_order_relaxed);
    x.store(1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    b = z.load(std::memory_order_relaxed);
  });
  std::thread t2([&] { y2.store(y.load(std::memory_order_relaxed), std::memory_order_relaxed); });
  z.store(1, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_seq_cst);
  int r1 = x.load(std::memory_order_relaxed);
  y.store(1, std::memory_order_relaxed);
  t1.join(), t2.join();
  ADBG_ASSERT(!(r1 == 1 && a == 1 && b == 0), "the second store keeps the promise");
}

// Racy loads read later writes too.
// args lb_racy_cxx: --model c++ --bound -1
// expect lb_racy_cxx: exhaustive
ADBG_TEST(lb_racy_cxx) {
  long x = 0, y = 0, a = 0, b = 0;
  thread t([&] { long v; { ADBG_RACY_SCOPE(); v = x; } b = v; { ADBG_RACY_SCOPE(); y = 1; } });
  { ADBG_RACY_SCOPE(); a = y; }
  { ADBG_RACY_SCOPE(); x = 1; }
  t.join();
  ADBG_REACHABLE(a == 1 && b == 1, "(1,1)");
}

// Reads that cannot take a later write's value, which is a limit of the
// search: of atomics over 16 bytes, of part of a racy unit, and of another
// size than the write.
// args lb_wide_cxx: --model c++ --bound -1
// expect lb_wide_cxx: bounded
ADBG_TEST(lb_wide_cxx) {
  atomic<P32> x{P32{0, 0}}, y{P32{0, 0}};
  thread t([&] { x.load(RLX); y.store(P32{1, 1}, RLX); });
  y.load(RLX);
  x.store(P32{1, 1}, RLX);
  t.join();
}

// args lb_part_of_unit_cxx: --model c++ --bound -1
ADBG_TEST(lb_part_of_unit_cxx) {
  alignas(8) int x[2] = {0, 0};
  alignas(8) atomic<int> y{0};
  int r = 0;
  thread t([&] { { ADBG_RACY_SCOPE(); r = x[0]; } y.store(1, memory_order_release); });
  x[1] = y.load(RLX);
  { ADBG_RACY_SCOPE(); x[0] = 1; }
  t.join();
  ADBG_REACHABLE(r == 1 && x[1] == 1, "load buffering");
}

// args lb_mixed_sizes_cxx: --model c++ --bound -1
// expect lb_mixed_sizes_cxx: bounded
ADBG_TEST(lb_mixed_sizes_cxx) {
  union alignas(8) U { atomic<int> half[2]; atomic<long> all; U() : all(0) {} } x;
  atomic<int> y{0};
  thread t([&] { y.load(RLX); x.half[0].store(1, RLX); });
  x.all.load(RLX);
  y.store(1, memory_order_release);
  t.join();
}
