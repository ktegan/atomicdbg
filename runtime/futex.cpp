// Futexes, used by std::atomic::wait/notify and through them by std::latch,
// std::barrier and std::counting_semaphore. Results and errors are those of
// Linux. PI futexes and the futex2 system calls are not supported.
//
// The kernel runs a full barrier (smp_mb) before reading *addr in wait, before
// looking for waiters in wake, and at the start of requeue. It is modeled as a
// seq_cst fence. Wait reads *addr and queues the thread under a lock that the
// other operations also take, so no other thread runs in between.
// A wait after a wake reads the newest write to *addr that the wake saw, or a
// newer one. This is because wait adds itself to a waiter count before its
// barrier, and wake checks that count after its own.
#include "atomics.h"
#include "choice.h"
#include "execution.h"
#include "interpose.h"
#include "memory.h"
#include "sched.h"

#include <cerrno>
#include <climits>
#include <cstdarg>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>

namespace adbg {

// The newest write to each futex word that a wake or requeue saw.
static std::unordered_map<const int *, int> seen;

// A later wait on addr sees what the current thread sees now.
static void noteSeen(const int *addr) {
  const Loc *L = findLoc((uintptr_t)addr);
  if (!L) return;
  int w = L->mo[oldestReadable(*L, *self)];
  auto [it, fresh] = seen.emplace(addr, w);
  if (!fresh && pos(*L, w) > pos(*L, it->second)) it->second = w;
}

// Reads a futex word as the kernel does under its lock.
static int readWord(int *addr, int atLeast = -1) {
  int v;
  atomicLoad(addr, 4, Relaxed, 0, &v, self->lastSrc, atLeast);
  return v;
}

// abs: absolute deadline on clk, or null.
// The wait may also return 0 spuriously, up to --spurious times in a row:
// futex(2) tells callers to expect that.
static long futexWait(int *addr, int val, const timespec *abs, clockid_t clk, uint32_t bits, bool priv) {
  const char *src = self->lastSrc;
  atomicFence(SeqCst, src);
  int cur;
  {
    NoSwitch locked;
    auto it = seen.find(addr);
    cur = readWord(addr, it == seen.end() ? -1 : it->second);
  }
  int ev = logEv({.kind = EvWait, .addr = (uintptr_t)addr, .size = 4, .value = (uint64_t)val, .src = src});
  if (cur != val) { errno = EAGAIN; return -1; }
  if (spuriousWake(addr)) return 0;
  if (blockUntil({.kind = WFutex, .obj = addr, .futexBits = bits, .futexPrivate = priv, .clock = clk}, abs)) {
    S->events[ev].old = 1;
    errno = ETIMEDOUT;
    return -1;
  }
  return 0;
}

// Notes a wake or requeue of the threads waiting on addr, and returns them.
// Private and shared waits do not see each other.
static std::vector<Thread *> notify(int *addr, uint32_t bits, bool priv) {
  auto ws = waiters(WFutex, addr);
  std::erase_if(ws, [&](Thread *t) { return t->wait.futexPrivate != priv || !(t->wait.futexBits & bits); });
  logEv({.kind = EvNotify, .addr = (uintptr_t)addr, .size = 4, .value = ws.size(), .src = self->lastSrc});
  return ws;
}

// Wakes n of the threads, or all if there are fewer. With `to`, moves them
// there instead. Returns how many.
static int wakeSome(std::vector<Thread *> &ws, int n, int *to = nullptr) {
  int k = 0;
  for (; !ws.empty() && k < n; ++k) {
    size_t i = (size_t)(n - k) >= ws.size() ? 0 : choose(ws.size(), ChWake);
    if (to) ws[i]->wait.obj = to;
    else wake(ws[i]);
    ws.erase(ws.begin() + i);
  }
  return k;
}

// Wakes n threads, but at least one, as the kernel does.
static int futexWake(int *addr, int n, uint32_t bits, bool priv) {
  noteSeen(addr);
  auto ws = notify(addr, bits, priv);
  int woken = wakeSome(ws, std::max(n, 1));
  if (woken) progress();
  return woken;
}

// Wakes nWake waiters of a and moves nMove others to b. If cmp is set, only
// if *a == *cmp.
static long futexRequeue(int *a, int *b, int nWake, int nMove, const int *cmp, bool priv) {
  atomicFence(SeqCst, self->lastSrc);
  if (cmp) {
    NoSwitch locked;
    if (readWord(a) != *cmp) { errno = EAGAIN; return -1; }
  }
  noteSeen(a), noteSeen(b);
  auto ws = notify(a, ~0u, priv);
  int n = wakeSome(ws, nWake);
  n += wakeSome(ws, nMove, b);
  if (n) progress();
  return n;
}

static bool compare(int op, int a, int b) {
  switch (op) {
  case FUTEX_OP_CMP_EQ: return a == b;
  case FUTEX_OP_CMP_NE: return a != b;
  case FUTEX_OP_CMP_LT: return a < b;
  case FUTEX_OP_CMP_LE: return a <= b;
  case FUTEX_OP_CMP_GT: return a > b;
  default: return a >= b;
  }
}

// Changes *b as op says, wakes waiters of a, and wakes waiters of b if b's old
// value compares as op says. The kernel's atomic operation is a full barrier
// for what follows it.
static long futexWakeOp(int *a, int *b, int nA, int nB, uint32_t op, bool priv) {
  auto sx12 = [](uint32_t x) { return (int)(x << 20) >> 20; };
  int kind = op >> 28 & 7, cmp = op >> 24 & 15, arg = sx12(op >> 12), cmparg = sx12(op), old;
  if (op >> 31) arg = 1 << (arg & 31);
  if (kind > FUTEX_OP_XOR) { errno = ENOSYS; return -1; }
  if (kind == FUTEX_OP_ANDN) arg = ~arg;
  constexpr int kRmw[] = {RmwXchg, RmwAdd, RmwOr, RmwAnd, RmwXor}; // by FUTEX_OP_*
  const char *src = self->lastSrc;
  sched();
  {
    NoSwitch locked;
    atomicRmw(b, 4, kRmw[kind], SeqCst, 0, &arg, &old, src);
    atomicFence(SeqCst, src);
  }
  if (cmp > FUTEX_OP_CMP_GE) { errno = ENOSYS; return -1; }
  int n = futexWake(a, nA, ~0u, priv);
  if (compare(cmp, old, cmparg)) n += futexWake(b, nB, ~0u, priv);
  else noteSeen(b);
  return n;
}

static long futexCall(int *addr, int op, int val, const timespec *ts, int *addr2, uint32_t val3) {
  int cmd = op & FUTEX_CMD_MASK, val2 = (int)(intptr_t)ts;
  bool priv = op & FUTEX_PRIVATE_FLAG, realtime = op & FUTEX_CLOCK_REALTIME;
  bool waits = cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET, moves = cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  auto err = [](int e) { errno = e; return -1L; };
  if (!waits && !moves && cmd != FUTEX_WAKE && cmd != FUTEX_WAKE_BITSET && cmd != FUTEX_WAKE_OP)
    fail(StError, self->lastSrc, "futex operation %d is not supported", cmd);
  if (waits && ts && (ts->tv_sec < 0 || (unsigned long)ts->tv_nsec >= 1000000000)) return err(EINVAL);
  if (realtime && !waits) return err(ENOSYS);
  uint32_t bits = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ? val3 : ~0u;
  if (!bits || (uintptr_t)addr % 4) return err(EINVAL);
  if ((moves || cmd == FUTEX_WAKE_OP) && (uintptr_t)addr2 % 4) return err(EINVAL);
  if (moves && (val < 0 || val2 < 0)) return err(EINVAL);
  if (moves) return futexRequeue(addr, addr2, val, val2, cmd == FUTEX_CMP_REQUEUE ? (int *)&val3 : nullptr, priv);
  if (cmd == FUTEX_WAKE_OP) return futexWakeOp(addr, addr2, val, val2, val3, priv);
  if (!waits) {
    atomicFence(SeqCst, self->lastSrc);
    return futexWake(addr, val, bits, priv);
  }
  clockid_t clk = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  timespec abs;
  if (cmd == FUTEX_WAIT && ts) { // relative timeout
    abs = toTimespec(clockNow(clk) + ns(*ts));
    ts = &abs;
  }
  return futexWait(addr, val, ts, clk, bits, priv);
}

} // namespace adbg

using namespace adbg;

extern "C" long syscall(long nr, ...) {
  va_list ap;
  va_start(ap, nr);
  long a[6];
  for (long &x : a) x = va_arg(ap, long);
  va_end(ap);
  if (interposed()) {
    if (nr == SYS_futex) return futexCall((int *)a[0], (int)a[1], (int)a[2], (const timespec *)a[3], (int *)a[4], (uint32_t)a[5]);
    // futex_waitv, futex_wake, futex_wait, futex_requeue: the same on all architectures
    if (nr == 449 || (nr >= 454 && nr <= 456)) fail(StError, self->lastSrc, "futex2 system call %ld is not supported", nr);
  }
  return REAL(syscall)(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}
