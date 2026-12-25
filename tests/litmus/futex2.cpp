// The futex2 system calls. The expected results are those of Linux 7.0.
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include "atomicdbg.h"
using namespace std;

#define CHECK(...) ADBG_ASSERT((__VA_ARGS__), #__VA_ARGS__)
constexpr auto rlx = memory_order_relaxed;
constexpr unsigned U32 = 2, Private = U32 | FUTEX_PRIVATE_FLAG, Numa = 4;
constexpr unsigned long Any = ~0u;

static long result(long r) { return r < 0 ? -errno : r; }
// The numbers are the same on all architectures.
static long wake(void *a, int n, unsigned long mask = Any, unsigned flags = Private) { return result(syscall(454, a, mask, n, flags)); }
static long wait(void *a, unsigned long val, unsigned long mask = Any, unsigned flags = Private, const timespec *t = nullptr, int clk = CLOCK_MONOTONIC) {
  return result(syscall(455, a, val, mask, flags, t, clk));
}
static futex_waitv on(void *a, uint64_t val, unsigned flags = Private, unsigned reserved = 0) { return {val, (uintptr_t)a, flags, reserved}; }
static long waitv(const futex_waitv *w, unsigned n, const timespec *t = nullptr, int clk = CLOCK_MONOTONIC, unsigned flags = 0) {
  return result(syscall(449, w, n, flags, t, clk));
}
static long requeue(const futex_waitv *w, int nWake, int nMove, unsigned flags = 0) { return result(syscall(456, w, flags, nWake, nMove)); }

atomic<int> f, g;

// ---- wait and wake

ADBG_TEST(futex2_wake_relaxed) {
  thread t([] { wait(&f, 0); });
  f.store(1, rlx);
  wake(&f, 1);
  t.join();
}

// Unlike FUTEX_WAKE, a count of 0 wakes nobody.
// expect futex2_wake_zero: deadlock
ADBG_TEST(futex2_wake_zero) {
  thread t([] { wait(&f, 0); });
  f = 1;
  wake(&f, 0);
  t.join();
}

// expect futex2_no_common_bit: deadlock
ADBG_TEST(futex2_no_common_bit) {
  thread t([] { wait(&f, 0, 1); });
  f = 1;
  wake(&f, 1, 2);
  t.join();
}

// The older calls see the same futexes.
ADBG_TEST(futex2_with_futex) {
  thread t([] { wait(&f, 0); }), u([] { syscall(SYS_futex, &g, FUTEX_WAIT_PRIVATE, 0, nullptr); });
  f = 1, g = 1;
  syscall(SYS_futex, &f, FUTEX_WAKE_PRIVATE, 1);
  wake(&g, 1);
  t.join(); u.join();
}

// expect futex2_private_shared: deadlock
ADBG_TEST(futex2_private_shared) {
  thread t([] { wait(&f, 0, Any, U32); });
  f = 1;
  wake(&f, 1);
  t.join();
}

// ---- requeue

ADBG_TEST(futex2_requeue) {
  thread t([] { wait(&f, 0); });
  futex_waitv w[2] = {on(&f, 0), on(&g, 99)}; // the second value is not looked at
  long n = requeue(w, 0, 1);
  if (n) CHECK(wake(&f, 1) == 0);
  g = 1;
  f = 1;
  wake(&f, 1);
  wake(&g, 1);
  t.join();
}

// ---- waitv

// Either futex wakes it, and the result says which.
ADBG_TEST(futex2_waitv) {
  static long r;
  thread t([] {
    futex_waitv w[2] = {on(&f, 0), on(&g, 0)};
    r = waitv(w, 2);
  });
  g.store(1, rlx);
  long n = wake(&g, 1);
  t.join();
  CHECK(n ? r == 1 : r == -EAGAIN || r >= 0); // without a wake: spurious
}

// expect futex2_waitv_other: deadlock
ADBG_TEST(futex2_waitv_other) {
  static atomic<int> h;
  thread t([] {
    futex_waitv w[2] = {on(&f, 0), on(&g, 0)};
    waitv(w, 2);
  });
  wake(&h, 1);
  t.join();
}

// A woken thread stays queued on its other futexes until it runs. A wake there
// counts it, so it wakes nobody else.
// expect futex2_waitv_takes_wake: deadlock
ADBG_TEST(futex2_waitv_takes_wake) {
  static atomic<int> ready;
  thread t([] {
    futex_waitv w[2] = {on(&f, 0), on(&g, 0)};
    waitv(w, 2);
  });
  thread u([] {
    ready = 1;
    while (g == 0) wait(&g, 0);
  });
  while (!ready) this_thread::yield();
  wake(&f, 1);
  g = 1;
  wake(&g, 1);
  t.join(); u.join();
}

// It is woken from the first futex before it looks at the second.
ADBG_TEST(futex2_waitv_woken_early) {
  static long r;
  thread t([] {
    futex_waitv w[2] = {on(&f, 0), on(&g, 0)};
    r = waitv(w, 2);
  });
  long n = wake(&f, 1);
  g = 1;
  wake(&g, 1);
  t.join();
  if (n) CHECK(r >= 0); // though g may have changed when it looked there
}

// It is moved along with the futex that it is queued on.
ADBG_TEST(futex2_waitv_requeue) {
  static atomic<int> h;
  static long r;
  thread t([] {
    futex_waitv w[2] = {on(&f, 0), on(&g, 0)};
    r = waitv(w, 2);
  });
  futex_waitv w[2] = {on(&g, 0), on(&h, 0)};
  if (requeue(w, 0, 1) == 1) {
    CHECK(wake(&g, 1) == 0);
    CHECK(wake(&h, 1) <= 1);
  } else {
    g = 1;
    wake(&g, 1);
  }
  t.join();
  CHECK(r == 1 || r == -EAGAIN || r == 0);
}

// The array is read without synchronization.
// expect futex2_waitv_race: data_race
ADBG_TEST(futex2_waitv_race) {
  static futex_waitv w[1];
  w[0] = on(&f, 1);
  thread t([] { waitv(w, 1); });
  w[0].val = 2;
  t.join();
}

ADBG_TEST(futex2_waitv_barrier) {
  static atomic<int> x, y;
  static int a, b;
  auto pass = [] {
    futex_waitv w[1] = {on(&f, 1)};
    waitv(w, 1);
  };
  thread t([=] { x.store(1, rlx); pass(); a = y.load(rlx); });
  y.store(1, rlx); pass(); b = x.load(rlx);
  t.join();
  CHECK(a || b);
}

// ---- errors

ADBG_TEST(futex2_errors) {
  timespec bad{0, 1000000000}, negative{-1, 0}, past{0, 0};
  void *odd = (char *)&f + 1;
  f = 1, g = 2;
  CHECK(wake(&f, 1) == 0);
  CHECK(wake(&f, 1, 0) == -EINVAL);
  CHECK(wake(&f, 1, ~0ul) == -EINVAL);
  CHECK(wake(&f, -1) == 0);
  CHECK(wake(odd, 1) == -EINVAL);
  CHECK(wake(odd, 0) == -EINVAL);
  CHECK(wake(&f, 1, Any, 0) == -EINVAL); // 8 bits
  CHECK(wake(&f, 1, Any, 3) == -EINVAL); // 64 bits
  CHECK(wake(&f, 1, Any, Private | 16) == -EINVAL);

  CHECK(wait(&f, 9) == -EAGAIN);
  CHECK(wait(&f, 9, Any, Private, nullptr, 77) == -EAGAIN);
  CHECK(wait(&f, 9, Any, Private, &bad) == -EINVAL);
  CHECK(wait(&f, 9, Any, Private, &negative) == -EINVAL);
  CHECK(wait(&f, 1, Any, Private, &past, CLOCK_BOOTTIME) == -EINVAL);
  CHECK(wait(&f, 1, 0) == -EINVAL);
  CHECK(wait(&f, 1ul << 32) == -EINVAL);
  CHECK(wait(&f, 1, 1ul << 32) == -EINVAL);
  CHECK(wait(odd, 1) == -EINVAL);
  long r = wait(&f, 1, Any, Private, &past);
  CHECK(r == -ETIMEDOUT || r == 0); // 0: spurious

  auto req = [](futex_waitv a, futex_waitv b, int nWake = 1, int nMove = 1, unsigned flags = 0) {
    futex_waitv w[2] = {a, b};
    return requeue(w, nWake, nMove, flags);
  };
  CHECK(req(on(&f, 1), on(&g, 2)) == 0);
  CHECK(req(on(&f, 1), on(&f, 1)) == 0);
  CHECK(req(on(&f, 7), on(&g, 2)) == -EAGAIN);
  CHECK(req(on(&f, 1), on(&g, 2), 1, 1, 1) == -EINVAL);
  CHECK(req(on(&f, 7), on(&g, 2), -1, 1) == -EINVAL);
  CHECK(req(on(&f, 1), on(&g, 2), 1, -1) == -EINVAL);
  CHECK(req(on(&f, 1), on(&g, 2, U32)) == -EINVAL);
  CHECK(req(on(&f, 1), on(&g, 2, Private, 1)) == -EINVAL);
  CHECK(req(on(&f, 1), on(odd, 2)) == -EINVAL);
  CHECK(req(on(&f, 1ull << 32), on(&g, 2)) == -EINVAL);
  CHECK(requeue(nullptr, 1, 1) == -EINVAL);

  futex_waitv w[2] = {on(&f, 1), on(&g, 2)}, mixed[2] = {on(&f, 1), on(&g, 2, U32)}, differ[2] = {on(&f, 1), on(&g, 7)};
  futex_waitv reserved[2] = {on(&f, 1), on(&g, 2, Private, 1)}, unaligned[2] = {on(&f, 7), on(odd, 2)};
  CHECK(waitv(w, 0, &past) == -EINVAL);
  CHECK(waitv(w, 129, &past) == -EINVAL);
  CHECK(waitv(nullptr, 2, &past) == -EINVAL);
  CHECK(waitv(w, 2, &past, CLOCK_MONOTONIC, 1) == -EINVAL);
  CHECK(waitv(w, 2, &past, CLOCK_BOOTTIME) == -EINVAL);
  CHECK(waitv(w, 1, &negative) == -EINVAL);
  CHECK(waitv(differ, 2, nullptr, 77) == -EAGAIN);
  CHECK(waitv(reserved, 2, &past) == -EINVAL);
  CHECK(waitv(unaligned, 2, &past) == -EINVAL);
  r = waitv(w, 2, &past);
  CHECK(r == -ETIMEDOUT || r == 0 || r == 1);
  r = waitv(mixed, 2, &past, CLOCK_REALTIME);
  CHECK(r == -ETIMEDOUT || r == 0 || r == 1);
}

// expect futex2_numa_unsupported: error
ADBG_TEST(futex2_numa_unsupported) { wake(&f, 1, Any, Private | Numa); }
