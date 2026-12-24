// Interposed locks, condition variables, semaphores, call_once and clocks.
#include "atomics.h"
#include "choice.h"
#include "execution.h"
#include "interpose.h"
#include "memory.h"
#include "sched.h"
#include "symbols.h"

#include <cerrno>
#include <semaphore.h>
#include <unordered_map>

namespace adbg {

// ---------------------------------------------------------------- acquiring and releasing
// The object of a synchronisation call.
struct Obj {
  const void *p;
  uint64_t size;
};

// What an unlock, post or finished initialization hands to those that
// synchronize with it.
struct Released {
  VC clock;
  int ev = -1;
};

// The current thread locks o, or takes from it, and synchronizes with r.
static void acquire(Obj o, const Released &r, uint64_t value = 0, bool shared = false) {
  self->vc.join(r.clock);
  logEv({.kind = EvLock, .order = Acquire, .shared = shared, .addr = (uintptr_t)o.p, .size = o.size, .value = value,
         .sync = r.ev, .src = self->lastSrc});
}

// The threads that wait for obj try again.
static void wakeWaiters(const void *obj) {
  for (Thread *t : waiters(WLock, obj)) wake(t);
  progress();
}

// The current thread unlocks o, or posts to it.
static Released release(Obj o, uint64_t value = 0, bool shared = false) {
  Released r{self->vc, logEv({.kind = EvUnlock, .order = Release, .shared = shared, .addr = (uintptr_t)o.p, .size = o.size,
                              .value = value, .src = self->lastSrc})};
  self->tick();
  wakeWaiters(o.p);
  return r;
}

// How long a call waits: not at all, until a time on a clock, or for ever.
struct Patience {
  bool tryOnly = false;
  const timespec *until = nullptr;
  clockid_t clock = CLOCK_REALTIME;
};
constexpr Patience kForever, kTry{true};

// obj is taken: waits for a change. Returns 0, EBUSY or ETIMEDOUT.
static int waitFor(const void *obj, const Patience &p) {
  if (p.tryOnly) return EBUSY;
  return blockUntil({.kind = WLock, .obj = obj, .clock = p.clock}, p.until) ? ETIMEDOUT : 0;
}

// ---------------------------------------------------------------- mutexes and spin locks
struct Mutex {
  int owner = -1, count = 0; // count: recursive locks held
  Released rel;
};
static std::unordered_map<const void *, Mutex> mutexes;

static bool isRecursive(const pthread_mutex_t *m) { return (m->__data.__kind & 3) == PTHREAD_MUTEX_RECURSIVE_NP; }
static Obj mutexObj(const void *m) { return {m, sizeof(pthread_mutex_t)}; }

static int relock(const void *m, bool recursive, const Patience &p) {
  Mutex &M = mutexes[m];
  if (M.owner == self->id && recursive) { ++M.count; return 0; }
  while (M.owner != -1) {
    if (M.owner == self->id && !p.tryOnly)
      fail(StDeadlock, self->lastSrc, "T%d locks mutex %s it already holds", self->id, symbolize((uintptr_t)m).c_str());
    if (int e = waitFor(m, p)) return e;
  }
  M.owner = self->id;
  M.count = 1;
  acquire(mutexObj(m), M.rel);
  return 0;
}

static int mutexLock(const void *m, bool recursive, const Patience &p = kForever) {
  sched();
  return relock(m, recursive, p);
}

static void unlock(const void *m) {
  Mutex &M = mutexes[m];
  if (M.owner == self->id && --M.count > 0) return;
  M.owner = -1;
  M.rel = release(mutexObj(m));
}

static int mutexUnlock(const void *m) {
  sched();
  unlock(m);
  return 0;
}

// ---------------------------------------------------------------- reader-writer locks
// std::shared_mutex. Readers synchronize with earlier writers, writers with
// earlier readers and writers.
struct RwLock {
  int writer = -1, readers = 0;
  Released rel;    // by the last writer
  VC readersClock; // of all unlocks by readers
};
static std::unordered_map<const void *, RwLock> rwLocks;

static int rwLock(pthread_rwlock_t *l, bool write, const Patience &p = kForever) {
  sched();
  RwLock &R = rwLocks[l];
  while (R.writer != -1 || (write && R.readers)) {
    if (R.writer == self->id) return EDEADLK;
    if (int e = waitFor(l, p)) return e;
  }
  if (write) {
    R.writer = self->id;
    self->vc.join(R.readersClock);
  } else ++R.readers;
  acquire({l, sizeof *l}, R.rel, write, !write);
  return 0;
}

static int rwUnlock(pthread_rwlock_t *l) {
  sched();
  RwLock &R = rwLocks[l];
  bool write = R.writer == self->id, read = !write && R.readers;
  if (write) R.writer = -1;
  if (read) --R.readers;
  Released r = release({l, sizeof *l}, 0, read);
  if (write) R.rel = r;
  if (read) R.readersClock.join(r.clock);
  return 0;
}

// ---------------------------------------------------------------- one-time initialization
// pthread_once (std::call_once) and function-local statics. Callers that find
// it done synchronize with its completion.
struct Once {
  enum { NotRun, Running, Done } state = NotRun;
  int owner = -1;
  Released rel;
};
static std::unordered_map<const void *, Once> onces;

// True if the caller must run the initialization.
static bool onceBegin(const void *o) {
  sched();
  Once &I = onces[o];
  while (I.state == Once::Running) {
    if (I.owner == self->id) fail(StDeadlock, self->lastSrc, "T%d recursively runs a one-time initialization", self->id);
    waitFor(o, kForever);
  }
  if (I.state == Once::Done) {
    acquire({o, 1}, I.rel);
    return false;
  }
  I.state = Once::Running;
  I.owner = self->id;
  return true;
}

static void onceDone(const void *o) {
  Once &I = onces[o];
  I.state = Once::Done;
  I.owner = -1;
  I.rel = release({o, 1});
}

// It threw: the next caller runs it again.
static void onceFailed(const void *o) {
  onces[o] = {};
  wakeWaiters(o);
}

static int runOnce(pthread_once_t *o, void (*fn)()) {
  // *o is as in glibc: 0 for a new object, 2 once done. Done without a record
  // here: it ran before the test.
  constexpr int kDone = 2;
  auto it = onces.find(o);
  if (*o == 0 && it != onces.end() && it->second.state == Once::Done) onces.erase(it);
  else if (*o == kDone && it == onces.end()) return 0;
  const char *src = self->lastSrc;
  if (!onceBegin(o)) return 0;
  try { fn(); } catch (...) { onceFailed(o); throw; }
  *o = kDone;
  self->lastSrc = src;
  onceDone(o);
  return 0;
}

// ---------------------------------------------------------------- semaphores
// A wait synchronizes with all earlier posts.
struct Semaphore {
  int64_t value = 0;
  Released rel;
};
static std::unordered_map<const void *, Semaphore> semaphores;

static Semaphore &semOf(sem_t *s) {
  auto [it, fresh] = semaphores.try_emplace(s);
  if (fresh) { // it was initialized before the test
    int v = 0;
    REAL(sem_getvalue)(s, &v);
    it->second.value = v;
  }
  return it->second;
}

static int semPost(sem_t *s) {
  sched();
  Semaphore &X = semOf(s);
  Released r = release({s, sizeof *s}, ++X.value);
  X.rel.clock.join(r.clock);
  X.rel.ev = r.ev;
  return 0;
}

static int semWait(sem_t *s, const Patience &p = kForever) {
  sched();
  Semaphore &X = semOf(s);
  while (X.value == 0)
    if (int e = waitFor(s, p)) { errno = e == EBUSY ? EAGAIN : e; return -1; }
  acquire({s, sizeof *s}, X.rel, --X.value);
  return 0;
}

// ---------------------------------------------------------------- condition variables
static int condWait(pthread_cond_t *c, pthread_mutex_t *m, const Patience &p = kForever) {
  sched();
  const char *src = self->lastSrc;
  unlock(m);
  int ev = logEv({.kind = EvWait, .addr = (uintptr_t)c, .src = src});
  bool timeout = !spuriousWake(c) && blockUntil({.kind = WCond, .obj = c, .clock = p.clock}, p.until);
  S->events[ev].old = timeout;
  relock(m, isRecursive(m), kForever);
  return timeout ? ETIMEDOUT : 0;
}

static int condNotify(pthread_cond_t *c, bool all) {
  sched();
  auto ws = waiters(WCond, c);
  logEv({.kind = EvNotify, .addr = (uintptr_t)c, .value = ws.size(), .src = self->lastSrc});
  if (ws.empty()) return 0;
  if (!all) ws = {ws[choose(ws.size(), ChWake)]};
  for (Thread *t : ws) wake(t);
  progress();
  return 0;
}

} // namespace adbg

using namespace adbg;

// ---------------------------------------------------------------- the interposed functions
extern "C" {

// Defines pthread function NAME: during a test, `what` replaces it.
#define INTERPOSE(name, params, args, what) \
  int name params { \
    if (!interposed()) return REAL(name) args; \
    return what; \
  }

INTERPOSE(pthread_mutex_lock, (pthread_mutex_t *m), (m), mutexLock(m, isRecursive(m)))
INTERPOSE(pthread_mutex_trylock, (pthread_mutex_t *m), (m), mutexLock(m, isRecursive(m), kTry))
INTERPOSE(pthread_mutex_timedlock, (pthread_mutex_t *m, const timespec *abs), (m, abs),
          mutexLock(m, isRecursive(m), {false, abs}))
INTERPOSE(pthread_mutex_clocklock, (pthread_mutex_t *m, clockid_t clk, const timespec *abs), (m, clk, abs),
          mutexLock(m, isRecursive(m), {false, abs, clk}))
INTERPOSE(pthread_mutex_unlock, (pthread_mutex_t *m), (m), mutexUnlock(m))

INTERPOSE(pthread_spin_lock, (pthread_spinlock_t *l), (l), mutexLock((const void *)l, false))
INTERPOSE(pthread_spin_trylock, (pthread_spinlock_t *l), (l), mutexLock((const void *)l, false, kTry))
INTERPOSE(pthread_spin_unlock, (pthread_spinlock_t *l), (l), mutexUnlock((const void *)l))

INTERPOSE(pthread_rwlock_rdlock, (pthread_rwlock_t *l), (l), rwLock(l, false))
INTERPOSE(pthread_rwlock_wrlock, (pthread_rwlock_t *l), (l), rwLock(l, true))
INTERPOSE(pthread_rwlock_tryrdlock, (pthread_rwlock_t *l), (l), rwLock(l, false, kTry))
INTERPOSE(pthread_rwlock_trywrlock, (pthread_rwlock_t *l), (l), rwLock(l, true, kTry))
INTERPOSE(pthread_rwlock_timedrdlock, (pthread_rwlock_t *l, const timespec *abs), (l, abs), rwLock(l, false, {false, abs}))
INTERPOSE(pthread_rwlock_timedwrlock, (pthread_rwlock_t *l, const timespec *abs), (l, abs), rwLock(l, true, {false, abs}))
INTERPOSE(pthread_rwlock_clockrdlock, (pthread_rwlock_t *l, clockid_t clk, const timespec *abs), (l, clk, abs),
          rwLock(l, false, {false, abs, clk}))
INTERPOSE(pthread_rwlock_clockwrlock, (pthread_rwlock_t *l, clockid_t clk, const timespec *abs), (l, clk, abs),
          rwLock(l, true, {false, abs, clk}))
INTERPOSE(pthread_rwlock_unlock, (pthread_rwlock_t *l), (l), rwUnlock(l))

INTERPOSE(pthread_once, (pthread_once_t *o, void (*fn)()), (o, fn), runOnce(o, fn))

INTERPOSE(sem_post, (sem_t *s), (s), semPost(s))
INTERPOSE(sem_wait, (sem_t *s), (s), semWait(s))
INTERPOSE(sem_trywait, (sem_t *s), (s), semWait(s, kTry))
INTERPOSE(sem_timedwait, (sem_t *s, const timespec *abs), (s, abs), semWait(s, {false, abs}))
INTERPOSE(sem_clockwait, (sem_t *s, clockid_t clk, const timespec *abs), (s, clk, abs), semWait(s, {false, abs, clk}))
INTERPOSE(sem_getvalue, (sem_t *s, int *v), (s, v), (*v = semOf(s).value, 0))
int sem_init(sem_t *s, int pshared, unsigned v) {
  int r = REAL(sem_init)(s, pshared, v);
  if (interposed()) semaphores[s] = {v, {}};
  return r;
}

INTERPOSE(pthread_cond_clockwait, (pthread_cond_t *c, pthread_mutex_t *m, clockid_t clk, const timespec *abs), (c, m, clk, abs),
          condWait(c, m, {false, abs, clk}))
#undef INTERPOSE

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
  if (!interposed()) return REAL_COND(pthread_cond_wait)(c, m);
  return condWait(c, m);
}
int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const timespec *abs) {
  if (!interposed()) return REAL_COND(pthread_cond_timedwait)(c, m, abs);
  return condWait(c, m, {false, abs, c->__data.__wrefs & 2 ? CLOCK_MONOTONIC : CLOCK_REALTIME});
}
int pthread_cond_signal(pthread_cond_t *c) {
  if (!interposed()) return REAL_COND(pthread_cond_signal)(c);
  return condNotify(c, false);
}
int pthread_cond_broadcast(pthread_cond_t *c) {
  if (!interposed()) return REAL_COND(pthread_cond_broadcast)(c);
  return condNotify(c, true);
}

// The compiler's inline check of a static's guard byte is an instrumented
// acquire load; the release below makes it see the static as initialized.
int __cxa_guard_acquire(int64_t *g) {
  if (!interposed()) return REAL(__cxa_guard_acquire)(g);
  return onceBegin(g);
}
void __cxa_guard_release(int64_t *g) {
  if (!interposed()) return REAL(__cxa_guard_release)(g);
  uint8_t one = 1;
  atomicStore(g, 1, Release, &one, self->lastSrc);
  onceDone(g);
}
void __cxa_guard_abort(int64_t *g) {
  if (!interposed()) return REAL(__cxa_guard_abort)(g);
  onceFailed(g);
}

int clock_gettime(clockid_t c, timespec *ts) {
  if (!interposed() || c < 0 || c >= kClocks || c == CLOCK_PROCESS_CPUTIME_ID || c == CLOCK_THREAD_CPUTIME_ID)
    return REAL(clock_gettime)(c, ts);
  *ts = toTimespec(readClock(c));
  return 0;
}

#define UNSUPPORTED(name, params, ...) \
  int name params { \
    if (interposed()) fail(StError, self->lastSrc, #name " is not supported"); \
    return REAL(name)(__VA_ARGS__); \
  }
UNSUPPORTED(pthread_barrier_wait, (pthread_barrier_t *b), b)
UNSUPPORTED(pthread_cancel, (pthread_t t), t)
UNSUPPORTED(pthread_tryjoin_np, (pthread_t t, void **r), t, r)
UNSUPPORTED(pthread_timedjoin_np, (pthread_t t, void **r, const struct timespec *abs), t, r, abs)
UNSUPPORTED(pthread_clockjoin_np, (pthread_t t, void **r, clockid_t c, const struct timespec *abs), t, r, c, abs)
#undef UNSUPPORTED

} // extern "C"
