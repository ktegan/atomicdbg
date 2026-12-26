// --model mca: the compiler may make any reordering the memory orders allow.
// The hardware shows each write to all other threads at once (x86, AArch64,
// RISC-V). POWER and ARMv7 do not, so they get --model c++.
#include <atomic>
#include <mutex>
#include <semaphore.h>
#include <thread>
#include "atomicdbg.h"
using namespace std;

constexpr auto RLX = memory_order_relaxed, ACQ = memory_order_acquire, REL = memory_order_release,
               SC = memory_order_seq_cst;

// IRIW: readers disagree on the order of two independent writes. With
// acquire loads neither the compiler nor the hardware can produce it; relaxed loads
// the compiler may swap.
template <memory_order Ld1, memory_order Ld2>
void iriw(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0, r3 = 0, r4 = 0;
  thread wx([&] { x.store(1, RLX); });
  thread wy([&] { y.store(1, RLX); });
  thread ra([&] { r1 = x.load(Ld1); r2 = y.load(Ld2); });
  thread rb([&] { r3 = y.load(Ld1); r4 = x.load(Ld2); });
  wx.join(); wy.join(); ra.join(); rb.join();
  bool disagree = r1 == 1 && r2 == 0 && r3 == 1 && r4 == 0;
  if (allowed) ADBG_REACHABLE(disagree, "readers disagree");
  else ADBG_ASSERT(!disagree, "readers disagree");
}
// args iriw_acq_mca: --model mca
ADBG_TEST(iriw_acq_mca) { iriw<ACQ, ACQ>(false); }
// args iriw_acq_rlx_mca: --model mca
ADBG_TEST(iriw_acq_rlx_mca) { iriw<ACQ, RLX>(false); }
// args iriw_rlx_mca: --model mca
ADBG_TEST(iriw_rlx_mca) { iriw<RLX, RLX>(true); }
// args iriw_acq_cxx: --model c++
ADBG_TEST(iriw_acq_cxx) { iriw<ACQ, ACQ>(true); }

// 2+2W: each thread's two writes end up last in opposite orders. Release
// keeps the first write before the second.
template <memory_order St>
void w2w2(bool allowed) {
  atomic<int> x{0}, y{0};
  thread a([&] { x.store(1, RLX); y.store(2, St); });
  thread b([&] { y.store(1, RLX); x.store(2, St); });
  a.join(); b.join();
  bool cyc = x.load(RLX) == 1 && y.load(RLX) == 1;
  if (allowed) ADBG_REACHABLE(cyc, "writes ordered in a cycle");
  else ADBG_ASSERT(!cyc, "writes ordered in a cycle");
}
// args w2w2_rel_mca: --model mca
ADBG_TEST(w2w2_rel_mca) { w2w2<REL>(false); }
// args w2w2_rlx_mca: --model mca
ADBG_TEST(w2w2_rlx_mca) { w2w2<RLX>(true); }
// args w2w2_rel_cxx: --model c++
ADBG_TEST(w2w2_rel_cxx) { w2w2<REL>(true); }

// Store buffering: a reordering of the compiler and of x86, so allowed even
// with release and acquire; seq_cst forbids it.
template <memory_order St, memory_order Ld>
void sb(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = 1, r2 = 1;
  thread a([&] { x.store(1, St); r1 = y.load(Ld); });
  thread b([&] { y.store(1, St); r2 = x.load(Ld); });
  a.join(); b.join();
  if (allowed) ADBG_REACHABLE(r1 == 0 && r2 == 0, "both read 0");
  else ADBG_ASSERT(!(r1 == 0 && r2 == 0), "both read 0");
}
// args sb_rel_acq_mca: --model mca
ADBG_TEST(sb_rel_acq_mca) { sb<REL, ACQ>(true); }
// args sb_sc_mca: --model mca
ADBG_TEST(sb_sc_mca) { sb<SC, SC>(false); }

// Message passing: the compiler may reorder relaxed accesses.
template <memory_order St, memory_order Ld>
void mp(bool allowed) {
  atomic<int> data{0}, flag{0};
  int r1 = 0, r2 = 0;
  thread a([&] { data.store(1, RLX); flag.store(1, St); });
  thread b([&] { r1 = flag.load(Ld); r2 = data.load(RLX); });
  a.join(); b.join();
  if (allowed) ADBG_REACHABLE(r1 == 1 && r2 == 0, "stale data");
  else ADBG_ASSERT(!(r1 == 1 && r2 == 0), "stale data");
}
// args mp_rlx_mca: --model mca
ADBG_TEST(mp_rlx_mca) { mp<RLX, RLX>(true); }
// args mp_rel_acq_mca: --model mca
ADBG_TEST(mp_rel_acq_mca) { mp<REL, ACQ>(false); }

// Load buffering: the compiler may move a relaxed load after an independent
// store; a value that flows through both threads stays out of thin air.
// args lb_po_mca: --model mca
ADBG_TEST(lb_po_mca) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(1, RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "both read 1");
}
// args lb_data_mca: --model mca
ADBG_TEST(lb_data_mca) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(RLX); y.store(r1, RLX); });
  thread b([&] { r2 = y.load(RLX); x.store(r2, RLX); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "value out of thin air");
}

// A release fence keeps earlier reads before later writes. An acquire fence
// keeps earlier reads before everything after it. An acq_rel fence does not
// order a write before a later read.
// args fences_mca: --model mca
ADBG_TEST(fences_mca) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0, r3 = 0, r4 = 0;
  thread wx([&] { x.store(1, RLX); });
  thread wy([&] { y.store(1, RLX); });
  thread ra([&] { r1 = x.load(RLX); atomic_thread_fence(ACQ); r2 = y.load(RLX); });
  thread rb([&] { r3 = y.load(RLX); atomic_thread_fence(ACQ); r4 = x.load(RLX); });
  wx.join(); wy.join(); ra.join(); rb.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 0 && r3 == 1 && r4 == 0), "readers disagree");
}
// args sb_acq_rel_fence_mca: --model mca
ADBG_TEST(sb_acq_rel_fence_mca) {
  atomic<int> x{0}, y{0};
  int r1 = 1, r2 = 1;
  thread a([&] { x.store(1, RLX); atomic_thread_fence(memory_order_acq_rel); r1 = y.load(RLX); });
  thread b([&] { y.store(1, RLX); atomic_thread_fence(memory_order_acq_rel); r2 = x.load(RLX); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 0 && r2 == 0, "both read 0");
}

// Hardware names map to mca or c++.
// args iriw_acq_x86: --model x86
ADBG_TEST(iriw_acq_x86) { iriw<ACQ, ACQ>(false); }
// args iriw_acq_aarch64: --model aarch64
ADBG_TEST(iriw_acq_aarch64) { iriw<ACQ, ACQ>(false); }
// args iriw_acq_arm64: --model arm64
ADBG_TEST(iriw_acq_arm64) { iriw<ACQ, ACQ>(false); }
// args iriw_acq_riscv: --model riscv
ADBG_TEST(iriw_acq_riscv) { iriw<ACQ, ACQ>(false); }
// args iriw_acq_power: --model power
ADBG_TEST(iriw_acq_power) { iriw<ACQ, ACQ>(true); }
// args iriw_acq_armv7: --model armv7
ADBG_TEST(iriw_acq_armv7) { iriw<ACQ, ACQ>(true); }

// An acq_rel RMW, then a relaxed store. AArch64 may run the RMW as an
// LDAXR/STLXR pair, and nothing orders the pair's write before the later
// store. RISC-V does so for compare-exchange (LR/SC) but not for fetch_add
// (one AMO). x86's locked instructions are full barriers.
template <bool Cas>
void rmw_then_store(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] {
    if (Cas) { int e = 0; x.compare_exchange_strong(e, 1, memory_order_acq_rel); }
    else x.fetch_add(1, memory_order_acq_rel);
    y.store(1, RLX);
  });
  thread b([&] { r1 = y.load(RLX); atomic_thread_fence(ACQ); r2 = x.load(RLX); });
  a.join(); b.join();
  if (allowed) ADBG_REACHABLE(r1 == 1 && r2 == 0, "store seen before the RMW");
  else ADBG_ASSERT(!(r1 == 1 && r2 == 0), "store seen before the RMW");
}
// args rmw_store_aarch64: --model aarch64
ADBG_TEST(rmw_store_aarch64) { rmw_then_store<false>(true); }
// args rmw_store_mca: --model mca
ADBG_TEST(rmw_store_mca) { rmw_then_store<false>(true); }
// args rmw_store_riscv: --model riscv
ADBG_TEST(rmw_store_riscv) { rmw_then_store<false>(false); }
// args cas_store_riscv: --model riscv
ADBG_TEST(cas_store_riscv) { rmw_then_store<true>(true); }
// args rmw_store_x86: --model x86
ADBG_TEST(rmw_store_x86) { rmw_then_store<false>(false); }
// args cas_store_x86: --model x86
ADBG_TEST(cas_store_x86) { rmw_then_store<true>(false); }

// Store buffering, where a thread reads its own store in between. It may do so
// before the other thread sees the store. An x86 locked instruction waits.
template <memory_order Load, class F> void sbOwn(bool allowed, F between) {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  thread v([&] { y.store(1, RLX); atomic_thread_fence(SC); s = x.load(RLX); });
  x.store(1, RLX);
  between(x);
  r = y.load(Load);
  v.join();
  if (allowed) ADBG_REACHABLE(r == 0 && s == 0, "store buffering");
  else ADBG_ASSERT(r == 1 || s == 1, "store buffering");
}
// args sb_own_acq_x86: --model x86
ADBG_TEST(sb_own_acq_x86) { sbOwn<RLX>(true, [](auto &x) { x.load(ACQ); }); }
// args sb_own_acq_aarch64: --model aarch64
ADBG_TEST(sb_own_acq_aarch64) { sbOwn<RLX>(true, [](auto &x) { x.load(ACQ); }); }
// args sb_own_sc_x86: --model x86
ADBG_TEST(sb_own_sc_x86) { sbOwn<SC>(true, [](auto &x) { x.load(SC); }); }
// args sb_own_rmw_x86: --model x86
ADBG_TEST(sb_own_rmw_x86) { sbOwn<RLX>(false, [](auto &x) { x.fetch_add(0, ACQ); }); }
// args sb_own_cas_riscv: --model riscv
ADBG_TEST(sb_own_cas_riscv) { sbOwn<RLX>(true, [](auto &x) { int e = 1; x.compare_exchange_strong(e, 1, ACQ, RLX); }); }

// Message passing, where the reader overwrites the flag and then reads its own
// store. AArch64 may do this second read early.
// args mp_own_aarch64: --model aarch64
ADBG_TEST(mp_own_aarch64) {
  atomic<int> x{0}, y{0};
  int a = 0, b = 0, c = 1;
  thread w([&] { x.store(1, RLX); y.store(1, REL); });
  thread r([&] { a = y.load(RLX); y.store(2, RLX); b = y.load(ACQ); c = x.load(RLX); });
  w.join(); r.join();
  ADBG_REACHABLE(a == 1 && b == 2 && c == 0, "the old value");
}

// The example of LWG 3941: x86 allows it, but the wording of C++20 does not.
static void lwg3941() {
  atomic<int> x{0}, y{0};
  int r[4];
  thread a([&] { x.store(1, REL); r[0] = x.load(SC); r[1] = y.load(SC); });
  thread b([&] { y.store(1, REL); r[2] = y.load(SC); r[3] = x.load(SC); });
  a.join(); b.join();
  ADBG_REACHABLE(r[0] && !r[1] && r[2] && !r[3], "each sees only its own store");
}
// args lwg3941_x86: --model x86
ADBG_TEST(lwg3941_x86) { lwg3941(); }
// args lwg3941_cxx: --model c++
ADBG_TEST(lwg3941_cxx) { lwg3941(); }
// args lwg3941_rc11: --model rc11
ADBG_TEST(lwg3941_rc11) { lwg3941(); }

// Store buffering, where the first thread's operations are ordered through
// another thread and back: by semaphores, by a join, or by a mutex. A lock of
// its own does not order them.
template <class F> void sbThrough(bool allowed, F between) {
  atomic<int> x{0}, y{0};
  int r = 0, s = 0;
  thread v([&] { y.store(1, RLX); atomic_thread_fence(SC); s = x.load(RLX); });
  x.store(1, RLX);
  bool ordered = between();
  r = y.load(RLX);
  v.join();
  if (allowed) ADBG_REACHABLE(ordered && r == 0 && s == 0, "store buffering");
  else ADBG_ASSERT(!ordered || r == 1 || s == 1, "store buffering");
}
// args sb_through_semaphores: --model mca
ADBG_TEST(sb_through_semaphores) {
  sbThrough(false, [] {
    sem_t a, b;
    sem_init(&a, 0, 0);
    sem_init(&b, 0, 0);
    thread u([&] { sem_wait(&a); sem_post(&b); });
    sem_post(&a);
    sem_wait(&b);
    u.join();
    return true;
  });
}
// args sb_through_join: --model mca
ADBG_TEST(sb_through_join) {
  sbThrough(false, [] { thread([] {}).join(); return true; });
}
// args sb_through_mutex: --model mca
ADBG_TEST(sb_through_mutex) {
  sbThrough(false, [] {
    static mutex m;
    static bool here, seen;
    here = seen = false;
    thread u([] { lock_guard l(m); seen = here; });
    m.lock(), here = true, m.unlock();
    m.lock();
    bool r = seen;
    m.unlock();
    u.detach();
    return r;
  });
}
// args sb_own_mutex: --model mca
ADBG_TEST(sb_own_mutex) {
  sbThrough(true, [] {
    mutex m;
    m.lock(), m.unlock();
    m.lock(), m.unlock();
    return true;
  });
}
