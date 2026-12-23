// Raw futex calls. The expected results are those of Linux 7.0.
#include <atomic>
#include <cerrno>
#include <climits>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include "atomicdbg.h"
using namespace std;

#define CHECK(...) ADBG_ASSERT((__VA_ARGS__), #__VA_ARGS__)
constexpr auto rlx = memory_order_relaxed;

// The result, or -errno.
static long call(void *a, int op, int val, const void *ts = nullptr, void *b = nullptr, unsigned val3 = 0) {
  long r = syscall(SYS_futex, a, op, val, ts, b, val3);
  return r < 0 ? -errno : r;
}
static long wait(void *a, int val) { return call(a, FUTEX_WAIT_PRIVATE, val); }
static long wake(void *a, int n) { return call(a, FUTEX_WAKE_PRIVATE, n); }
static long waitBits(void *a, int val, unsigned bits) { return call(a, FUTEX_WAIT_BITSET_PRIVATE, val, nullptr, nullptr, bits); }
static long wakeBits(void *a, int n, unsigned bits) { return call(a, FUTEX_WAKE_BITSET_PRIVATE, n, nullptr, nullptr, bits); }
static long requeue(void *a, int nWake, long nMove, void *b) { return call(a, FUTEX_REQUEUE_PRIVATE, nWake, (void *)nMove, b); }
static long cmpRequeue(void *a, int nWake, long nMove, void *b, int val) {
  return call(a, FUTEX_CMP_REQUEUE_PRIVATE, nWake, (void *)nMove, b, val);
}
static long wakeOp(void *a, int nA, long nB, void *b, unsigned op) { return call(a, FUTEX_WAKE_OP_PRIVATE, nA, (void *)nB, b, op); }

atomic<int> f, g;

// ---- wake

// The store is relaxed. Wait and wake have full barriers, so the waiter reads 1
// or is woken.
ADBG_TEST(futex_wake_relaxed) {
  thread t([] { wait(&f, 0); });
  f.store(1, rlx);
  wake(&f, 1);
  t.join();
}

// A wake count of 0 or less wakes one thread.
ADBG_TEST(futex_wake_zero) {
  thread t([] { wait(&f, 0); });
  f = 1;
  wake(&f, 0);
  t.join();
}

ADBG_TEST(futex_wake_negative) {
  thread t([] { wait(&f, 0); });
  f = 1;
  wake(&f, -1);
  t.join();
}

// One wake for two waiters.
// expect futex_wake_one_of_two: deadlock
ADBG_TEST(futex_wake_one_of_two) {
  thread t([] { wait(&f, 0); }), u([] { wait(&f, 0); });
  f = 1;
  wake(&f, 1);
  t.join(); u.join();
}

// A shared wake does not see a private wait.
// expect futex_private_shared: deadlock
ADBG_TEST(futex_private_shared) {
  thread t([] { wait(&f, 0); });
  f = 1;
  call(&f, FUTEX_WAKE, INT_MAX);
  t.join();
}

// A wake does not synchronize with the wait it ends.
// expect futex_wake_no_sync: data_race
ADBG_TEST(futex_wake_no_sync) {
  int data = 0;
  thread t([&] { if (wait(&f, 0) == 0) data++; });
  data = 1;
  f = 1;
  wake(&f, 1);
  t.join();
}

// ---- bitsets

ADBG_TEST(futex_bitset_common_bit) {
  thread t([] { waitBits(&f, 0, 3); });
  f = 1;
  wakeBits(&f, 1, 6);
  t.join();
}

// expect futex_bitset_no_common_bit: deadlock
ADBG_TEST(futex_bitset_no_common_bit) {
  thread t([] { waitBits(&f, 0, 1); });
  f = 1;
  wakeBits(&f, 1, 2);
  t.join();
}

// Plain wait and wake match any bit.
ADBG_TEST(futex_bitset_any) {
  thread t([] { waitBits(&f, 0, 4); }), u([] { wait(&g, 0); });
  f = 1, g = 1;
  wake(&f, 1);
  wakeBits(&g, 1, 8);
  t.join(); u.join();
}

// ---- spurious returns

// futex(2): a return of 0 can be a spurious wakeup.
void returnedZero() {
  long r = -1;
  thread t([&] { r = wait(&f, 0); });
  f = 1;
  long woken = wake(&f, 1);
  t.join();
  CHECK(r != 0 || woken == 1);
}
// expect futex_spurious: assertion
ADBG_TEST(futex_spurious) { returnedZero(); }
// args futex_no_spurious: --spurious 0
ADBG_TEST(futex_no_spurious) { returnedZero(); }

// ---- requeue

ADBG_TEST(futex_requeue) {
  thread t([] { wait(&f, 0); });
  f = 1;
  long n = requeue(&f, 0, 1, &g);
  long woken = wake(&g, 1);
  CHECK(n == woken); // a moved thread counts
  t.join();
}

// A moved thread no longer waits on f.
// expect futex_requeue_gone: deadlock
ADBG_TEST(futex_requeue_gone) {
  thread t([] { wait(&f, 0); });
  f = 1;
  requeue(&f, 0, 1, &g);
  wake(&f, 1);
  t.join();
}

// Unlike wake, a requeue with count 0 wakes none.
// expect futex_requeue_zero: deadlock
ADBG_TEST(futex_requeue_zero) {
  thread t([] { wait(&f, 0); });
  f = 1;
  requeue(&f, 0, 0, &g);
  t.join();
}

// One thread is woken, and the other moves.
ADBG_TEST(futex_requeue_wake_and_move) {
  thread t([] { wait(&f, 0); }), u([] { wait(&f, 0); });
  f = 1;
  requeue(&f, 1, INT_MAX, &g);
  wake(&g, 1);
  t.join(); u.join();
}

// Requeue ignores the waiter's bitset, but the waiter keeps it.
// expect futex_requeue_keeps_bitset: deadlock
ADBG_TEST(futex_requeue_keeps_bitset) {
  thread t([] { waitBits(&f, 0, 1); });
  f = 1;
  requeue(&f, 0, 1, &g);
  wakeBits(&g, 1, 2);
  t.join();
}

// The store is relaxed: requeue has a full barrier too.
ADBG_TEST(futex_requeue_relaxed) {
  thread t([] { wait(&f, 0); });
  f.store(1, rlx);
  requeue(&f, 1, 0, &g);
  t.join();
}

ADBG_TEST(futex_cmp_requeue) {
  thread t([] { wait(&f, 0); });
  f = 1;
  CHECK(cmpRequeue(&f, 1, 0, &g, 7) == -EAGAIN);
  CHECK(cmpRequeue(&f, 1, 0, &g, 1) >= 0);
  t.join();
}

// Requeue moves either waiter. n and woken are 1 only if both threads wait. The
// thread that wake finds on f is then the one that did not move.
template <int Stays> void requeuePicks() {
  static atomic<int> up[2];
  thread t([] { wait(&f, 0); up[0] = 1; }), u([] { wait(&f, 0); up[1] = 1; });
  long n = requeue(&f, 0, 1, &g), woken = wake(&f, 1);
  CHECK(!(n == 1 && woken == 1 && up[Stays] == 1));
  f = 1;
  wake(&f, 2), wake(&g, 1);
  t.join(); u.join();
}
// expect futex_requeue_first_stays: assertion
// args futex_requeue_first_stays: --bound -1
ADBG_TEST(futex_requeue_first_stays) { requeuePicks<0>(); }
// expect futex_requeue_second_stays: assertion
ADBG_TEST(futex_requeue_second_stays) { requeuePicks<1>(); }

// ---- wake_op

// Sets g and wakes its waiter if g was 0.
ADBG_TEST(futex_wake_op) {
  thread t([] { wait(&g, 0); });
  wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 0));
  CHECK(g == 1);
  t.join();
}

// The comparison fails, so the waiter on g sleeps on.
// expect futex_wake_op_not_equal: deadlock
ADBG_TEST(futex_wake_op_not_equal) {
  thread t([] { wait(&g, 0); });
  wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 3));
  t.join();
}

// The waiters of the first word are woken whatever the comparison gives.
// The store is relaxed.
ADBG_TEST(futex_wake_op_first) {
  thread t([] { wait(&f, 0); });
  f.store(1, rlx);
  wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 3));
  t.join();
}

ADBG_TEST(futex_wake_op_values) {
  auto op = [](int old, int o, int arg) {
    g = old;
    CHECK(wakeOp(&f, 1, 1, &g, FUTEX_OP(o, arg, FUTEX_OP_CMP_EQ, 0)) == 0);
    return g.load();
  };
  CHECK(op(6, FUTEX_OP_SET, 3) == 3);
  CHECK(op(6, FUTEX_OP_ADD, -1) == 5); // the argument has 12 bits and a sign
  CHECK(op(6, FUTEX_OP_OR, 9) == 15);
  CHECK(op(6, FUTEX_OP_ANDN, 2) == 4);
  CHECK(op(6, FUTEX_OP_XOR, 3) == 5);
  CHECK(op(6, FUTEX_OP_ADD | FUTEX_OP_OPARG_SHIFT, 4) == 22);
}

// The comparison is signed.
ADBG_TEST(futex_wake_op_signed) {
  g = -5;
  thread t([] { wait(&g, -5); });
  wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 0, FUTEX_OP_CMP_LT, 0));
  t.join();
}

// The change of g and the wake on f are one step. A thread that sees the change
// and then waits on f is not woken by it.
ADBG_TEST(futex_wake_op_one_step) {
  int saw = 0;
  thread t([&] { saw = g; wait(&f, 0); });
  long n = wakeOp(&f, 1, 0, &g, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 0));
  f = 1;
  wake(&f, 1);
  t.join();
  CHECK(!(n == 1 && saw == 1));
}

// ---- barriers

// Store buffering: each operation is a full barrier.
template <class Op> void isBarrier(Op op) {
  static atomic<int> x, y;
  int a = 0, b = 0;
  thread t([&] { y.store(1, rlx); atomic_thread_fence(memory_order_seq_cst); b = x.load(rlx); });
  x.store(1, rlx);
  op();
  a = y.load(rlx);
  t.join();
  CHECK(a == 1 || b == 1);
}
ADBG_TEST(futex_wait_barrier) { isBarrier([] { wait(&f, 1); }); }
ADBG_TEST(futex_wake_barrier) { isBarrier([] { wake(&f, 1); }); }
ADBG_TEST(futex_requeue_barrier) { isBarrier([] { requeue(&f, 1, 1, &g); }); }
ADBG_TEST(futex_wake_op_barrier) { isBarrier([] { wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 0)); }); }

// ---- errors

ADBG_TEST(futex_errors) {
  timespec bad{0, 1000000000}, past{-1, 0}, shortTime{0, 1000};
  void *odd = (char *)&f + 1;
  CHECK(wait(&f, 1) == -EAGAIN);
  long r = call(&f, FUTEX_WAIT_PRIVATE, 0, &shortTime);
  CHECK(r == -ETIMEDOUT || r == 0); // 0: spurious
  CHECK(call(&f, FUTEX_WAIT_PRIVATE, 1, &bad) == -EINVAL);
  CHECK(call(&f, FUTEX_WAIT_PRIVATE, 1, &past) == -EINVAL);
  CHECK(waitBits(&f, 1, 0) == -EINVAL);
  CHECK(wakeBits(&f, 1, 0) == -EINVAL);
  CHECK(wait(odd, 0) == -EINVAL);
  CHECK(wake(odd, 1) == -EINVAL);
  CHECK(requeue(&f, 1, 1, odd) == -EINVAL);
  CHECK(requeue(&f, -1, 1, &g) == -EINVAL);
  CHECK(requeue(&f, 1, -1, &g) == -EINVAL);
  CHECK(call(&f, FUTEX_WAKE_PRIVATE | FUTEX_CLOCK_REALTIME, 1) == -ENOSYS);
  CHECK(wakeOp(&f, 1, 1, &g, FUTEX_OP(5, 1, FUTEX_OP_CMP_EQ, 0)) == -ENOSYS);
  CHECK(g == 0);
  CHECK(wakeOp(&f, 1, 1, &g, FUTEX_OP(FUTEX_OP_SET, 1, 6, 0)) == -ENOSYS);
  CHECK(g == 1); // the operation is done before the comparison is checked
}

// expect futex_pi_unsupported: error
ADBG_TEST(futex_pi_unsupported) { call(&f, FUTEX_LOCK_PI_PRIVATE, 0); }

// futex_wake(2). Its number is the same on all architectures.
// expect futex2_unsupported: error
ADBG_TEST(futex2_unsupported) { syscall(454, &f, 1, 1, 0x82); }

// ---- users

// The word can be half of a 64-bit atomic.
ADBG_TEST(futex_half_word) {
  static atomic<long> w;
  thread t([] { wait(&w, 0); });
  w = 1;
  wake(&w, 1);
  t.join();
}

// The third mutex of Drepper, "Futexes Are Tricky". 2: locked, may have waiters.
struct Mutex {
  atomic<int> v{0};
  void lock() {
    int c = 0;
    if (v.compare_exchange_strong(c, 1, memory_order_acquire)) return;
    lockContended();
  }
  void lockContended() { while (v.exchange(2, memory_order_acquire)) wait(&v, 2); }
  void unlock() { if (v.exchange(0, memory_order_release) == 2) wake(&v, 1); }
};

ADBG_TEST(futex_mutex) {
  static Mutex m;
  static int data = 0;
  auto add = [] { m.lock(); data++; m.unlock(); };
  thread t(add);
  add();
  t.join();
  CHECK(data == 2);
}

// A condition variable that moves its waiters to the mutex on broadcast.
struct Cond {
  atomic<int> seq{0};
  void waitOn(Mutex &m) {
    int s = seq.load(rlx);
    m.unlock();
    wait(&seq, s);
    m.lockContended(); // a moved thread must leave the mutex marked 2
  }
  void broadcast(Mutex &m) {
    int s = seq.fetch_add(1, rlx) + 1;
    cmpRequeue(&seq, 0, INT_MAX, &m.v, s);
  }
};

// The broadcaster holds the mutex and marks it 2, so its unlock wakes a moved
// thread.
template <bool Mark> void broadcastTwo() {
  static Mutex m;
  static Cond c;
  static bool ready;
  auto waiter = [] {
    m.lock();
    while (!ready) c.waitOn(m);
    m.unlock();
  };
  thread t(waiter), u(waiter);
  if (Mark) m.lockContended();
  else m.lock();
  ready = true;
  c.broadcast(m);
  m.unlock();
  t.join(); u.join();
}
// args futex_cond_requeue: --bound 1
ADBG_TEST(futex_cond_requeue) { broadcastTwo<true>(); }
// args futex_cond_requeue_unmarked: --bound 1
// expect futex_cond_requeue_unmarked: deadlock
ADBG_TEST(futex_cond_requeue_unmarked) { broadcastTwo<false>(); }
