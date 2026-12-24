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
#include "futex.h"

#include "execution.h"
#include "interpose.h"
#include "memory.h"
#include "sched.h"
#include "snapshot.h"

#include <cerrno>
#include <climits>
#include <cstdarg>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace adbg {

int futexTid = -1; // this thread holds the kernel's futex locks: no other thread runs
bool futexInWait;  // it is in a wait
std::unordered_map<uintptr_t, int> futexSeen; // per futex word: newest write a wake or requeue saw

} // namespace adbg

using namespace adbg;

extern "C" {

// abs: absolute deadline on clk, or null.
// The wait may also return 0 spuriously, up to --spurious times in a row:
// futex(2) tells callers to expect that.
static long futexWait(int *addr, int val, const timespec *abs, clockid_t clk, uint32_t bits, bool priv) {
  Thread &t = *self;
  const char *src = t.lastSrc;
  __adbg_fence(SeqCst, src);
  int cur;
  futexTid = t.id, futexInWait = true;
  __adbg_load(addr, 4, Relaxed, &cur, src);
  futexTid = -1, futexInWait = false;
  int ev = logEv(EvWait, Relaxed, nullptr, (uintptr_t)addr, 4, val, src);
  if (cur != val) { errno = EAGAIN; return -1; }
  t.spin.now.locals = localsHash();
  if (spuriousWake(addr)) return 0;
  t.futexBits = bits, t.futexPrivate = priv;
  if (blockUntil(WFutex, addr, abs, clk)) { S->events[ev].old = 1; errno = ETIMEDOUT; return -1; }
  return 0;
}

// A later wait on addr sees what the current thread sees now.
static void futexSaw(int *addr) {
  auto l = Locs.find((uintptr_t)addr);
  if (l == Locs.end()) return;
  Loc &L = *l->second;
  int w = L.mo[lowBound(L, *self)];
  auto [it, fresh] = futexSeen.emplace((uintptr_t)addr, w);
  if (!fresh && pos(L, w) > pos(L, it->second)) it->second = w;
}

// Threads waiting on addr. Private and shared waits do not see each other.
static std::vector<Thread *> futexWaiters(int *addr, uint32_t bits, bool priv) {
  std::vector<Thread *> ws;
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WFutex && T[i]->waitObj == addr && T[i]->futexPrivate == priv && T[i]->futexBits & bits)
      ws.push_back(T[i]);
  return ws;
}

// Wakes n of the threads, or all if there are fewer. With `to`, moves them
// there instead. Returns how many.
static int futexPick(std::vector<Thread *> &ws, int n, int *to = nullptr) {
  int k = 0;
  for (; !ws.empty() && k < n; ++k) {
    size_t i = (size_t)(n - k) >= ws.size() ? 0 : choose(ws.size(), ChWake);
    if (to) ws[i]->waitObj = to;
    else wake(ws[i]);
    ws.erase(ws.begin() + i);
  }
  return k;
}

// Wakes n threads, but at least one, as the kernel does.
static int futexWakeQueue(int *addr, int n, uint32_t bits, bool priv) {
  futexSaw(addr);
  auto ws = futexWaiters(addr, bits, priv);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)addr, 4, ws.size(), self->lastSrc);
  int woken = futexPick(ws, std::max(n, 1));
  if (woken) progress();
  return woken;
}

// Wakes nWake waiters of a and moves nMove others to b. If cmp is set, only
// if *a == *cmp.
static long futexRequeue(int *a, int *b, int nWake, int nMove, const int *cmp, bool priv) {
  const char *src = self->lastSrc;
  __adbg_fence(SeqCst, src);
  if (cmp) {
    int cur;
    futexTid = self->id;
    __adbg_load(a, 4, Relaxed, &cur, src);
    futexTid = -1;
    if (cur != *cmp) { errno = EAGAIN; return -1; }
  }
  futexSaw(a), futexSaw(b);
  auto ws = futexWaiters(a, ~0u, priv);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)a, 4, ws.size(), src);
  int n = futexPick(ws, nWake);
  n += futexPick(ws, nMove, b);
  if (n) progress();
  return n;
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
  constexpr int kRmw[] = {0, 1, 5, 3, 6}; // llvm::AtomicRMWInst::BinOp
  const char *src = self->lastSrc;
  sched();
  futexTid = self->id;
  __adbg_rmw(b, 4, kRmw[kind], SeqCst, &arg, &old, src);
  __adbg_fence(SeqCst, src);
  futexTid = -1;
  if (cmp > FUTEX_OP_CMP_GE) { errno = ENOSYS; return -1; }
  bool hit = cmp == FUTEX_OP_CMP_EQ ? old == cmparg : cmp == FUTEX_OP_CMP_NE ? old != cmparg :
             cmp == FUTEX_OP_CMP_LT ? old < cmparg : cmp == FUTEX_OP_CMP_LE ? old <= cmparg :
             cmp == FUTEX_OP_CMP_GT ? old > cmparg : old >= cmparg;
  int n = futexWakeQueue(a, nA, ~0u, priv);
  if (hit) n += futexWakeQueue(b, nB, ~0u, priv);
  else futexSaw(b);
  return n;
}

static long futexCall(int *addr, int op, int val, const timespec *ts, int *addr2, uint32_t val3) {
  int cmd = op & FUTEX_CMD_MASK, val2 = (int)(intptr_t)ts;
  bool priv = op & FUTEX_PRIVATE_FLAG, realtime = op & FUTEX_CLOCK_REALTIME;
  bool waits = cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET, moves = cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  auto fail = [](int e) { errno = e; return -1L; };
  if (!waits && !moves && cmd != FUTEX_WAKE && cmd != FUTEX_WAKE_BITSET && cmd != FUTEX_WAKE_OP)
    finish(StError, self->lastSrc, "futex operation %d is not supported", cmd);
  if (waits && ts && (ts->tv_sec < 0 || (unsigned long)ts->tv_nsec >= 1000000000)) return fail(EINVAL);
  if (realtime && !waits) return fail(ENOSYS);
  uint32_t bits = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ? val3 : ~0u;
  if (!bits || (uintptr_t)addr % 4) return fail(EINVAL);
  if ((moves || cmd == FUTEX_WAKE_OP) && (uintptr_t)addr2 % 4) return fail(EINVAL);
  if (moves && (val < 0 || val2 < 0)) return fail(EINVAL);
  if (moves) return futexRequeue(addr, addr2, val, val2, cmd == FUTEX_CMP_REQUEUE ? (int *)&val3 : nullptr, priv);
  if (cmd == FUTEX_WAKE_OP) return futexWakeOp(addr, addr2, val, val2, val3, priv);
  if (!waits) {
    __adbg_fence(SeqCst, self->lastSrc);
    return futexWakeQueue(addr, val, bits, priv);
  }
  clockid_t clk = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  timespec abs;
  if (cmd == FUTEX_WAIT && ts) { // relative timeout
    int64_t d = clockNow(clk) + ns(*ts);
    abs = {d / 1000000000, d % 1000000000};
    ts = &abs;
  }
  return futexWait(addr, val, ts, clk, bits, priv);
}

long syscall(long nr, ...) {
  va_list ap;
  va_start(ap, nr);
  long a[6];
  for (long &x : a) x = va_arg(ap, long);
  va_end(ap);
  if (active()) {
    if (nr == SYS_futex) return futexCall((int *)a[0], (int)a[1], (int)a[2], (const timespec *)a[3], (int *)a[4], (uint32_t)a[5]);
    // futex_waitv, futex_wake, futex_wait, futex_requeue: the same on all architectures
    if (nr == 449 || (nr >= 454 && nr <= 456)) finish(StError, self->lastSrc, "futex2 system call %ld is not supported", nr);
  }
  return REAL(syscall)(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

} // extern "C"
