// Futexes, used by std::atomic::wait/notify and through them by std::latch,
// std::barrier and std::counting_semaphore. Results and errors are those of
// Linux. PI and NUMA futexes are not supported.
//
// The kernel runs a full barrier (smp_mb) before reading *addr in wait, before
// looking for waiters in wake, and at the start of requeue. It is modeled as a
// seq_cst fence. Wait reads *addr and queues the thread under a lock that the
// other operations also take, so no other thread runs in between.
// A wait after a wake reads the newest write to *addr that the wake saw, or a
// newer one. This is because wait adds itself to a waiter count before its
// barrier, and wake checks that count after its own.
#include "access.h"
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

// Waits until one of the futexes is woken, and returns its index in `on`. abs:
// absolute deadline on clk, or null. The thread queues on one futex after the
// other, so an early one may be woken before it looks at a later one. Until
// the thread runs again it stays queued on all of them, so a wake may choose a
// thread that another wake has woken already.
// The wait may also return spuriously, up to --spurious times in a row:
// futex(2) tells callers to expect that.
static long futexWait(const std::vector<FutexWait> &on, const timespec *abs, clockid_t clk) {
  const char *src = self->lastSrc;
  std::vector<FutexWait> &queue = self->futexes;
  // Leaves the queues. Returns the index of a woken futex, the last as in Linux.
  auto leave = [&](int error) -> long {
    long r = -1;
    for (size_t i = 0; i < queue.size(); ++i)
      if (queue[i].woken) r = i;
    queue.clear();
    if (on.size() > 1) self->tell(r);
    if (r < 0) errno = error;
    return r;
  };
  int ev = -1;
  for (const FutexWait &f : on) {
    atomicFence(SeqCst, src);
    int cur;
    {
      NoSwitch locked;
      auto it = seen.find(f.addr);
      cur = readWord(f.addr, it == seen.end() ? -1 : it->second);
    }
    ev = logEv({.kind = EvWait, .addr = (uintptr_t)f.addr, .size = 4, .value = (uint32_t)f.val, .src = src});
    if (cur != f.val) return leave(EAGAIN);
    queue.push_back(f);
  }
  if (std::none_of(queue.begin(), queue.end(), [](auto &f) { return f.woken; })) {
    if (spuriousWake(on[0].addr)) queue[on.size() > 1 ? choose(on.size(), ChWake) : 0].woken = true;
    else S->events[ev].old = blockUntil({.kind = WFutex, .clock = clk}, abs);
  }
  return leave(ETIMEDOUT);
}

// A thread queued on a futex.
struct Queued { Thread *t; FutexWait *f; };

// Notes a wake or requeue of the threads queued on addr, and returns them.
// Private and shared waits do not see each other.
static std::vector<Queued> notify(int *addr, uint32_t bits, bool priv) {
  std::vector<Queued> r;
  for (int i = 0; i < nthreads; ++i)
    for (FutexWait &f : T[i]->futexes)
      if (f.addr == addr && f.priv == priv && f.bits & bits && !f.woken) r.push_back({T[i], &f});
  logEv({.kind = EvNotify, .addr = (uintptr_t)addr, .size = 4, .value = r.size(), .src = self->lastSrc});
  return r;
}

// Wakes n of the threads, or all if there are fewer. With `to`, moves them
// there instead. Returns how many.
static int wakeSome(std::vector<Queued> &q, int n, int *to = nullptr) {
  int k = 0;
  for (; !q.empty() && k < n; ++k) {
    size_t i = (size_t)(n - k) >= q.size() ? 0 : choose(q.size(), ChWake);
    auto [t, f] = q[i];
    if (to) f->addr = to;
    else {
      f->woken = true;
      if (t->st == Blocked) wake(t);
    }
    q.erase(q.begin() + i);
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

static long error(int e) {
  errno = e;
  return -1;
}
static bool aligned(const int *addr) { return (uintptr_t)addr % 4 == 0; }
// Reads *t, if there is one. Whether it is a time.
static bool validTime(const timespec *t) {
  if (!t) return true;
  timespec x = readTime(t);
  return x.tv_sec >= 0 && (unsigned long)x.tv_nsec < 1000000000;
}

static long futexCall(int *addr, int op, int val, const timespec *ts, int *addr2, uint32_t val3) {
  int cmd = op & FUTEX_CMD_MASK, val2 = (int)(intptr_t)ts;
  bool priv = op & FUTEX_PRIVATE_FLAG, realtime = op & FUTEX_CLOCK_REALTIME;
  bool waits = cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET, moves = cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  if (!waits && !moves && cmd != FUTEX_WAKE && cmd != FUTEX_WAKE_BITSET && cmd != FUTEX_WAKE_OP)
    fail(StError, self->lastSrc, "futex operation %d is not supported", cmd);
  if (waits && !validTime(ts)) return error(EINVAL);
  if (realtime && cmd != FUTEX_WAIT_BITSET) return error(ENOSYS);
  uint32_t bits = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ? val3 : ~0u;
  if (!bits || !aligned(addr)) return error(EINVAL);
  if ((moves || cmd == FUTEX_WAKE_OP) && !aligned(addr2)) return error(EINVAL);
  if (moves && (val < 0 || val2 < 0)) return error(EINVAL);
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
  return futexWait({{addr, val, bits, priv}}, ts, clk);
}

// ---------------------------------------------------------------- futex2
// The same on all architectures.
enum { SysWaitv = 449, SysWake = 454, SysWait = 455, SysRequeue = 456 };

// Whether Linux accepts these flags of a futex, and v as a value or mask for it.
static bool validFutex2(uint32_t flags, uint64_t v) {
  enum { Size = 3, Size32 = 2, Numa = 4, Policy = 8 }; // FUTEX2_*
  if (flags & ~(Size | Numa | Policy | FUTEX_PRIVATE_FLAG) || (flags & Size) != Size32 || v >> 32) return false;
  if (flags & (Numa | Policy)) fail(StError, self->lastSrc, "NUMA futexes are not supported");
  return true;
}

// The n futexes at w. None: an error.
static std::vector<FutexWait> readFutexes(const futex_waitv *w, uint32_t n) {
  if (!w) return {};
  access((uintptr_t)w, n * sizeof *w, PlainRead, self->lastSrc);
  std::vector<FutexWait> r;
  for (uint32_t i = 0; i < n; ++i) {
    if (!validFutex2(w[i].flags, w[i].val) || w[i].__reserved || w[i].uaddr % 4) return {};
    r.push_back({(int *)w[i].uaddr, (int)w[i].val, ~0u, (w[i].flags & FUTEX_PRIVATE_FLAG) != 0});
  }
  return r;
}

static bool validDeadline(const timespec *abs, clockid_t clk) {
  return !abs || (validTime(abs) && (clk == CLOCK_MONOTONIC || clk == CLOCK_REALTIME));
}

static long waitvCall(const futex_waitv *w, uint32_t n, uint32_t flags, const timespec *abs, clockid_t clk) {
  if (flags || !n || n > FUTEX_WAITV_MAX || !validDeadline(abs, clk)) return error(EINVAL);
  auto on = readFutexes(w, n);
  return on.empty() ? error(EINVAL) : futexWait(on, abs, clk);
}

static long wakeCall(int *addr, uint64_t mask, int n, uint32_t flags) {
  if (!validFutex2(flags, mask) || !mask || !aligned(addr)) return error(EINVAL);
  if (!n) return 0; // unlike FUTEX_WAKE
  atomicFence(SeqCst, self->lastSrc);
  return futexWake(addr, n, mask, flags & FUTEX_PRIVATE_FLAG);
}

static long waitCall(int *addr, uint64_t val, uint64_t mask, uint32_t flags, const timespec *abs, clockid_t clk) {
  if (!validFutex2(flags, val | mask) || !mask || !aligned(addr) || !validDeadline(abs, clk)) return error(EINVAL);
  return futexWait({{addr, (int)val, (uint32_t)mask, (flags & FUTEX_PRIVATE_FLAG) != 0}}, abs, clk);
}

static long requeueCall(const futex_waitv *w, uint32_t flags, int nWake, int nMove) {
  if (flags || nWake < 0 || nMove < 0) return error(EINVAL);
  auto f = readFutexes(w, 2);
  if (f.empty() || f[0].priv != f[1].priv) return error(EINVAL);
  return futexRequeue(f[0].addr, f[1].addr, nWake, nMove, &f[0].val, f[0].priv);
}

} // namespace adbg

using namespace adbg;

extern "C" long syscall(long nr, ...) {
  va_list ap;
  va_start(ap, nr);
  long a[6];
  for (long &x : a) x = va_arg(ap, long);
  va_end(ap);
  if (interposed()) switch (nr) {
    case SYS_gettid: return gettid();
    case SYS_futex: return futexCall((int *)a[0], (int)a[1], (int)a[2], (const timespec *)a[3], (int *)a[4], (uint32_t)a[5]);
    case SysWaitv: return waitvCall((const futex_waitv *)a[0], (uint32_t)a[1], (uint32_t)a[2], (const timespec *)a[3], (clockid_t)a[4]);
    case SysWake: return wakeCall((int *)a[0], a[1], (int)a[2], (uint32_t)a[3]);
    case SysWait: return waitCall((int *)a[0], a[1], a[2], (uint32_t)a[3], (const timespec *)a[4], (clockid_t)a[5]);
    case SysRequeue: return requeueCall((const futex_waitv *)a[0], (uint32_t)a[1], (int)a[2], (int)a[3]);
    }
  return REAL(syscall)(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}
