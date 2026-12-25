// Small programs with data that a lock or a flag protects, or almost protects. The comments are as in basic.cpp.
#include <atomicdbg.h>
#include <atomic>
#include <thread>
using namespace std;
#define RLX memory_order_relaxed
#define REL memory_order_release
#define ACQ memory_order_acquire
template <class A, class B> static void both(A a, B b) { thread t(a), u(b); t.join(); u.join(); }

// outcomes flag_acquire: -1 1
ADBG_TEST(flag_acquire) {  // data without a race
  atomic<int> f{0}; int d = 0, r = -1;
  both([&] { d = 1; f.store(1, REL); }, [&] { if (f.load(ACQ)) r = d; });
  ADBG_OBSERVE("r", r);
}

// outcomes flag_relaxed: -1 1
// outcomes ARM64 RISC-V flag_relaxed: -1 0 1
ADBG_TEST(flag_relaxed) {  // a race
  atomic<int> f{0}, d{0}; int r = -1;
  both([&] { d.store(1, RLX); f.store(1, REL); }, [&] { if (f.load(RLX)) r = d.load(RLX); });
  ADBG_OBSERVE("r", r);
}

// outcomes flag_store_relaxed: -1 1
// outcomes ARM64 RISC-V flag_store_relaxed: -1 0 1
ADBG_TEST(flag_store_relaxed) {
  atomic<int> f{0}, d{0}; int r = -1;
  both([&] { d.store(1, RLX); f.store(1, RLX); }, [&] { if (f.load(ACQ)) r = d.load(RLX); });
  ADBG_OBSERVE("r", r);
}

// outcomes flag_fences: -1 1
ADBG_TEST(flag_fences) {
  atomic<int> f{0}; int d = 0, r = -1;
  both([&] { d = 1; atomic_thread_fence(REL); f.store(1, RLX); }, [&] { if (f.load(RLX)) { atomic_thread_fence(ACQ); r = d; } });
  ADBG_OBSERVE("r", r);
}

// outcomes flag_release_fence: -1 1
// outcomes ARM64 RISC-V flag_release_fence: -1 0 1
ADBG_TEST(flag_release_fence) {
  atomic<int> f{0}; int d = 0, r = -1;
  both([&] { d = 1; atomic_thread_fence(REL); f.store(1, RLX); }, [&] { if (f.load(RLX)) r = d; });
  ADBG_OBSERVE("r", r);
}

// outcomes flag_late_data: -1 1
// outcomes ARM64 RISC-V flag_late_data: -1 0 1
ADBG_TEST(flag_late_data) {  // the fence does not cover what comes after it
  atomic<int> f{0}; int d = 0, r = -1;
  both([&] { atomic_thread_fence(REL); d = 1; f.store(1, RLX); }, [&] { if (f.load(RLX)) { atomic_thread_fence(ACQ); r = d; } });
  ADBG_OBSERVE("r", r);
}

// outcomes try_locks: 101 110 212 221
ADBG_TEST(try_locks) {  // each reads what the other wrote, or skips
  atomic<int> l{0}; int d = 0, r = 0, s = 0;
  both([&] { if (!l.exchange(1, ACQ)) { r = ++d; l.store(0, REL); } }, [&] { if (!l.exchange(1, ACQ)) { s = ++d; l.store(0, REL); } });
  ADBG_OBSERVE("r", 100 * d + 10 * r + s);
}

// outcomes try_lock_relaxed: 101 110 212 221
// outcomes ARM64 RISC-V try_lock_relaxed: 101 110 111 212 221
ADBG_TEST(try_lock_relaxed) {  // the lock does not order the data
  atomic<int> l{0}, d{0}; int r = 0, s = 0;
  auto f = [&](int &out) { if (!l.exchange(1, RLX)) { out = d.load(RLX) + 1; d.store(out, RLX); l.store(0, REL); } };
  both([&] { f(r); }, [&] { f(s); });
  ADBG_OBSERVE("r", 100 * d + 10 * r + s);
}

// outcomes ticket: -1 12
ADBG_TEST(ticket) {  // who comes second reads both words of the first
  atomic<int> n{0}, done{0}; int a = 0, b = 0, r = -1;
  auto f = [&] { if (n.fetch_add(1, RLX) == 0) { a = 1; b = 2; done.store(1, REL); } else if (done.load(ACQ)) r = 10 * a + b; };
  both(f, f);
  ADBG_OBSERVE("r", r);
}

// outcomes passed_on_by_rmw: -1 1
ADBG_TEST(passed_on_by_rmw) {  // a relaxed RMW between the release and the acquire
  atomic<int> f{0}; int d = 0, r = -1;
  thread t([&] { d = 1; f.store(1, REL); }), u([&] { f.fetch_add(1, RLX); }), v([&] { if (f.load(ACQ) == 2) r = d; });
  t.join(); u.join(); v.join();
  ADBG_OBSERVE("r", r);
}

// outcomes bytes_of_a_word: -97 2103
ADBG_TEST(bytes_of_a_word) {  // each byte has its own owner
  atomic<int> f{0}; alignas(8) char c[8] = {}; int r = -1;
  both([&] { c[1] = 1; f.store(1, REL); c[3] = 3; }, [&] { c[2] = 2; if (f.load(ACQ)) r = c[1] + 10 * c[2]; });
  ADBG_OBSERVE("r", 100 * r + c[3]);
}

// outcomes two_locks: 1 10 11
// outcomes RISC-V two_locks: 0 1 10 11
ADBG_TEST(two_locks) {
  atomic<int> l{0}, m{0}; int d = 0, e = 0, r = 0, s = 0;
  both([&] { if (!l.exchange(1, ACQ)) { d = 1; l.store(0, REL); } if (!m.exchange(1, ACQ)) { r = e; m.store(0, REL); } },
       [&] { if (!m.exchange(1, ACQ)) { e = 1; m.store(0, REL); } if (!l.exchange(1, ACQ)) { s = d; l.store(0, REL); } });
  ADBG_OBSERVE("r", 10 * r + s);
}

// outcomes early_store: 0 1 11
// outcomes ARM64 RISC-V early_store: 0 1 10 11
ADBG_TEST(early_store) {  // the store after the flag may come first
  atomic<int> f{0}, x{0}; int r = 0, s = 0;
  both([&] { f.store(1, REL); x.store(1, RLX); }, [&] { r = x.load(RLX); s = f.load(ACQ); });
  ADBG_OBSERVE("r", 10 * r + s);
}

// Each store of 16 bytes is two writes. The second time they change nothing.
// outcomes same_value_twice: 0 1 10 11
typedef long vec __attribute__((vector_size(16)));
alignas(16) static long halves[2];
ADBG_TEST(same_value_twice) {
  halves[0] = halves[1] = 0;
  long a = 0, b = 0;
  both([&] { *(volatile vec *)halves = vec{1, 1}; *(volatile vec *)halves = vec{1, 1}; }, [&] { a = ((volatile long *)halves)[0]; b = ((volatile long *)halves)[1]; });
  ADBG_OBSERVE("r", 10 * a + b);
}

// Two threads change neighbour bytes. The main thread loads both at once.
// outcomes neighbour_bytes: 0 3 7 65280 65283 65287
ADBG_TEST(neighbour_bytes) {
  alignas(8) static atomic<unsigned char> c[2];
  c[0] = c[1] = 0;
  thread t([] { c[0].fetch_add(3, RLX); c[0].fetch_or(4, RLX); }), u([] { c[1].fetch_sub(1, RLX); });
  int r = __atomic_load_n((unsigned short *)c, __ATOMIC_RELAXED);
  t.join(); u.join();
  ADBG_ASSERT(c[0] == 7 && c[1] == 255);
  ADBG_OBSERVE("r", r);
}

#ifdef __aarch64__
// LDXP and STXP, or CASP. Both halves count together.
ADBG_TEST(sixteen_bytes) {
  typedef unsigned __int128 wide;
  alignas(16) static wide v;
  v = 0;
  auto f = [] {
    wide old = 0;
    while (!__atomic_compare_exchange_n(&v, &old, old + ((wide)1 << 64) + 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) ADBG_ASSERT((long)old == (long)(old >> 64));
  };
  both(f, f);
  ADBG_ASSERT((long)v == 2 && (long)(v >> 64) == 2);
}
#endif
