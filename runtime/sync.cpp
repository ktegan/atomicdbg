// Interposed locks, condition variables, semaphores, call_once and clocks.
#include "execution.h"
#include "interpose.h"
#include "memory.h"
#include "sched.h"
#include "snapshot.h"
#include "symbols.h"

#include <cerrno>
#include <semaphore.h>
#include <threads.h>

namespace adbg {

struct MutexState {
  int owner = -1, count = 0; // count: recursive locks held
  VC rel;
  int relEv = -1;
};
static std::unordered_map<const void *, MutexState> Mx;

static bool isRecursive(const pthread_mutex_t *m) { return (m->__data.__kind & 3) == PTHREAD_MUTEX_RECURSIVE_NP; }

// Locks a mutex-like object; returns 0, EBUSY (tryOnly) or ETIMEDOUT (abs).
static int mutexLock(const void *m, const char *src, bool recursive = false, bool tryOnly = false,
              const timespec *abs = nullptr, clockid_t clk = CLOCK_REALTIME) {
  MutexState &M = Mx[m];
  if (M.owner == self->id && recursive) { ++M.count; return 0; }
  while (M.owner != -1) {
    if (tryOnly) return EBUSY;
    if (M.owner == self->id) finish(StDeadlock, src, "T%d locks mutex %s it already holds", self->id, symbolize((uintptr_t)m).c_str());
    if (blockUntil(WMutex, m, abs, clk)) return ETIMEDOUT;
  }
  M.owner = self->id;
  M.count = 1;
  self->vc.join(M.rel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)m, sizeof(pthread_mutex_t), 0, src);
  S->events[ev].sync = M.relEv;
  return 0;
}

// obj was unlocked, posted or initialized: the threads waiting for it try again.
static void wakeWaiters(const void *obj) {
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WMutex && T[i]->waitObj == obj) wake(T[i]);
  progress();
}

static void mutexUnlock(const void *m, const char *src) {
  MutexState &M = Mx[m];
  if (M.owner == self->id && --M.count > 0) return;
  M.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)m, sizeof(pthread_mutex_t), 0, src);
  M.rel = self->vc;
  M.owner = -1;
  self->vc.c[self->id]++;
  wakeWaiters(m);
}

} // namespace adbg

using namespace adbg;

extern "C" {

int pthread_mutex_lock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_lock)(m);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m));
}

int pthread_mutex_trylock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_trylock)(m);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), true);
}

int pthread_mutex_clocklock(pthread_mutex_t *m, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_mutex_clocklock)(m, clk, abs);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), false, abs, clk);
}

int pthread_mutex_timedlock(pthread_mutex_t *m, const struct timespec *abs) {
  if (!active()) return REAL(pthread_mutex_timedlock)(m, abs);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), false, abs, CLOCK_REALTIME);
}

int pthread_spin_lock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_lock)(l);
  sched();
  return mutexLock((const void *)l, self->lastSrc);
}

int pthread_spin_trylock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_trylock)(l);
  sched();
  return mutexLock((const void *)l, self->lastSrc, false, true);
}

int pthread_spin_unlock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_unlock)(l);
  sched();
  mutexUnlock((const void *)l, self->lastSrc);
  return 0;
}

// Reader-writer locks (std::shared_mutex). Readers synchronize with earlier
// writers, writers with earlier readers and writers.
struct RwState {
  int writer = -1, readers = 0;
  VC wrel, rrel;
  int relEv = -1;
};
static std::unordered_map<const void *, RwState> Rw;

static int rwLock(pthread_rwlock_t *l, bool write, bool tryOnly, const timespec *abs = nullptr,
                  clockid_t clk = CLOCK_REALTIME) {
  sched();
  RwState &R = Rw[l];
  while (R.writer != -1 || (write && R.readers)) {
    if (R.writer == self->id) return EDEADLK;
    if (tryOnly) return EBUSY;
    if (blockUntil(WMutex, l, abs, clk)) return ETIMEDOUT;
  }
  if (write) {
    R.writer = self->id;
    self->vc.join(R.rrel);
  } else ++R.readers;
  self->vc.join(R.wrel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)l, sizeof *l, write, self->lastSrc);
  S->events[ev].sync = R.relEv;
  S->events[ev].shared = !write;
  return 0;
}

#define RWLOCK(name, ...) \
  int pthread_rwlock_##name(pthread_rwlock_t *l) { \
    if (!active()) return REAL(pthread_rwlock_##name)(l); \
    return rwLock(l, __VA_ARGS__); \
  }
RWLOCK(rdlock, false, false)
RWLOCK(wrlock, true, false)
RWLOCK(tryrdlock, false, true)
RWLOCK(trywrlock, true, true)
#undef RWLOCK

int pthread_rwlock_timedrdlock(pthread_rwlock_t *l, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_timedrdlock)(l, abs);
  return rwLock(l, false, false, abs);
}
int pthread_rwlock_timedwrlock(pthread_rwlock_t *l, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_timedwrlock)(l, abs);
  return rwLock(l, true, false, abs);
}
int pthread_rwlock_clockrdlock(pthread_rwlock_t *l, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_clockrdlock)(l, clk, abs);
  return rwLock(l, false, false, abs, clk);
}
int pthread_rwlock_clockwrlock(pthread_rwlock_t *l, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_clockwrlock)(l, clk, abs);
  return rwLock(l, true, false, abs, clk);
}

int pthread_rwlock_unlock(pthread_rwlock_t *l) {
  if (!active()) return REAL(pthread_rwlock_unlock)(l);
  sched();
  RwState &R = Rw[l];
  int ev = logEv(EvUnlock, Release, nullptr, (uintptr_t)l, sizeof *l, 0, self->lastSrc);
  if (R.writer == self->id) {
    R.writer = -1;
    R.wrel = self->vc;
    R.relEv = ev;
  } else if (R.readers) {
    S->events[ev].shared = true;
    --R.readers;
    R.rrel.join(self->vc);
  }
  self->vc.c[self->id]++;
  wakeWaiters(l);
  return 0;
}

// One-time initialization: pthread_once (std::call_once) and function-local
// statics. Callers that find it done synchronize with its completion.
struct OnceState {
  int state = 0, owner = -1; // 0 not run, 1 running, 2 done
  VC rel;
  int relEv = -1;
};
static std::unordered_map<const void *, OnceState> Once;

// True if the caller must run the initialization.
static bool onceBegin(const void *o, const char *src) {
  sched();
  OnceState &Ob = Once[o];
  while (Ob.state == 1) {
    if (Ob.owner == self->id) finish(StDeadlock, src, "T%d recursively runs a one-time initialization", self->id);
    block(WMutex, o, -1);
  }
  if (Ob.state == 2) {
    self->vc.join(Ob.rel);
    int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)o, 1, 0, src);
    S->events[ev].sync = Ob.relEv;
    return false;
  }
  Ob.state = 1;
  Ob.owner = self->id;
  return true;
}

static void onceEnd(const void *o, bool done, const char *src) {
  OnceState &Ob = Once[o];
  Ob.state = done ? 2 : 0;
  Ob.owner = -1;
  if (done) {
    Ob.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)o, 1, 0, src);
    Ob.rel = self->vc;
    self->vc.c[self->id]++;
  }
  wakeWaiters(o);
}

int pthread_once(pthread_once_t *o, void (*fn)()) {
  if (!active()) return REAL(pthread_once)(o, fn);
  // *o is as in glibc: 0 for a new object, 2 once done. Done without a record
  // here: it ran before the test.
  constexpr int kDone = 2;
  if (*o == 0) { if (auto it = Once.find(o); it != Once.end() && it->second.state == 2) Once.erase(it); }
  else if (*o == kDone && !Once.count(o)) return 0;
  const char *src = self->lastSrc;
  if (onceBegin(o, src)) {
    try { fn(); } catch (...) { onceEnd(o, false, src); throw; }
    *o = kDone;
    onceEnd(o, true, src);
  }
  return 0;
}

// The compiler's inline check of a static's guard byte is an instrumented
// acquire load; the release below makes it see the static as initialized.
int __cxa_guard_acquire(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_acquire)(g);
  return onceBegin(g, self->lastSrc);
}

void __cxa_guard_release(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_release)(g);
  uint8_t one = 1;
  __adbg_store(g, 1, Release, &one, self->lastSrc);
  onceEnd(g, true, self->lastSrc);
}

void __cxa_guard_abort(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_abort)(g);
  onceEnd(g, false, self->lastSrc);
}

// Semaphores. A wait synchronizes with all earlier posts.
struct SemState {
  int64_t value = 0;
  VC rel;
  int relEv = -1;
};
static std::unordered_map<const void *, SemState> Sem;

static SemState &semOf(sem_t *s) {
  auto it = Sem.find(s);
  if (it == Sem.end()) {
    int v = 0;
    REAL(sem_getvalue)(s, &v);
    it = Sem.emplace(s, SemState{v, {}, -1}).first;
  }
  return it->second;
}

int sem_init(sem_t *s, int pshared, unsigned v) {
  int r = REAL(sem_init)(s, pshared, v);
  if (active()) Sem[s] = SemState{v, {}, -1};
  return r;
}

int sem_post(sem_t *s) {
  if (!active()) return REAL(sem_post)(s);
  sched();
  SemState &X = semOf(s);
  ++X.value;
  X.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)s, sizeof *s, X.value, self->lastSrc);
  X.rel.join(self->vc);
  self->vc.c[self->id]++;
  wakeWaiters(s);
  return 0;
}

static int semWait(sem_t *s, bool tryOnly, const timespec *abs, clockid_t clk) {
  sched();
  SemState &X = semOf(s);
  while (X.value == 0) {
    if (tryOnly) { errno = EAGAIN; return -1; }
    if (blockUntil(WMutex, s, abs, clk)) { errno = ETIMEDOUT; return -1; }
  }
  --X.value;
  self->vc.join(X.rel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)s, sizeof *s, X.value, self->lastSrc);
  S->events[ev].sync = X.relEv;
  return 0;
}

int sem_wait(sem_t *s) {
  if (!active()) return REAL(sem_wait)(s);
  return semWait(s, false, nullptr, CLOCK_REALTIME);
}
int sem_trywait(sem_t *s) {
  if (!active()) return REAL(sem_trywait)(s);
  return semWait(s, true, nullptr, CLOCK_REALTIME);
}
int sem_timedwait(sem_t *s, const struct timespec *abs) {
  if (!active()) return REAL(sem_timedwait)(s, abs);
  return semWait(s, false, abs, CLOCK_REALTIME);
}
int sem_clockwait(sem_t *s, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(sem_clockwait)(s, clk, abs);
  return semWait(s, false, abs, clk);
}
int sem_getvalue(sem_t *s, int *v) {
  if (!active()) return REAL(sem_getvalue)(s, v);
  *v = semOf(s).value;
  return 0;
}

int clock_gettime(clockid_t c, struct timespec *ts) {
  if (!active() || c < 0 || c >= kClocks || c == CLOCK_PROCESS_CPUTIME_ID || c == CLOCK_THREAD_CPUTIME_ID)
    return REAL(clock_gettime)(c, ts);
  if (self->clockEv == S->nevents) vclock += 1000000;
  self->clockEv = S->nevents;
  int64_t t = clockNow(c);
  ts->tv_sec = t / 1000000000;
  ts->tv_nsec = t % 1000000000;
  return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_unlock)(m);
  sched();
  mutexUnlock(m, self->lastSrc);
  return 0;
}

static int condWait(pthread_cond_t *c, pthread_mutex_t *m, const timespec *abs, clockid_t clk) {
  sched();
  const char *src = self->lastSrc;
  Thread &t = *self;
  t.spin.now.locals = localsHash();
  mutexUnlock(m, src);
  int ev = logEv(EvWait, Relaxed, nullptr, (uintptr_t)c, 0, 0, src);
  bool spurious = spuriousWake(c);
  bool timeout = !spurious && blockUntil(WCond, c, abs, clk);
  S->events[ev].old = timeout;
  mutexLock(m, src, isRecursive(m));
  return timeout ? ETIMEDOUT : 0;
}

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
  if (!active()) return REAL_COND(pthread_cond_wait)(c, m);
  return condWait(c, m, nullptr, CLOCK_REALTIME);
}

int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *ts) {
  if (!active()) return REAL_COND(pthread_cond_timedwait)(c, m, ts);
  return condWait(c, m, ts, c->__data.__wrefs & 2 ? CLOCK_MONOTONIC : CLOCK_REALTIME);
}

int pthread_cond_clockwait(pthread_cond_t *c, pthread_mutex_t *m, clockid_t clk, const struct timespec *ts) {
  if (!active())
    return REAL(pthread_cond_clockwait)(c, m, clk, ts);
  return condWait(c, m, ts, clk);
}

static void condNotify(pthread_cond_t *c, bool all) {
  sched();
  std::vector<Thread *> ws;
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WCond && T[i]->waitObj == c) ws.push_back(T[i]);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)c, 0, ws.size(), self->lastSrc);
  if (ws.empty()) return;
  if (all) for (Thread *t : ws) wake(t);
  else wake(ws[choose(ws.size(), ChWake)]);
  progress();
}

int pthread_cond_signal(pthread_cond_t *c) {
  if (!active()) return REAL_COND(pthread_cond_signal)(c);
  condNotify(c, false);
  return 0;
}

int pthread_cond_broadcast(pthread_cond_t *c) {
  if (!active()) return REAL_COND(pthread_cond_broadcast)(c);
  condNotify(c, true);
  return 0;
}

// C11 threads. glibc's types are the pthread ones, and its functions call
// pthread's without passing through the ones above.
static int c11(int r) { return r == 0 ? thrd_success : r == EBUSY ? thrd_busy : r == ETIMEDOUT ? thrd_timedout : thrd_error; }
static pthread_mutex_t *mtx(mtx_t *m) { return (pthread_mutex_t *)m; }
static pthread_cond_t *cnd(cnd_t *c) { return (pthread_cond_t *)c; }
// As in glibc, the int result is returned in the register of a pointer result.
int thrd_create(thrd_t *t, thrd_start_t fn, void *arg) { return c11(pthread_create(t, nullptr, (void *(*)(void *))(void *)fn, arg)); }
int thrd_join(thrd_t t, int *res) {
  void *r;
  int e = pthread_join(t, &r);
  if (res && !e) *res = (int)(intptr_t)r;
  return c11(e);
}
void thrd_exit(int res) { pthread_exit((void *)(intptr_t)res); }
int mtx_lock(mtx_t *m) { return c11(pthread_mutex_lock(mtx(m))); }
int mtx_trylock(mtx_t *m) { return c11(pthread_mutex_trylock(mtx(m))); }
int mtx_timedlock(mtx_t *m, const struct timespec *abs) { return c11(pthread_mutex_timedlock(mtx(m), abs)); }
int mtx_unlock(mtx_t *m) { return c11(pthread_mutex_unlock(mtx(m))); }
int cnd_wait(cnd_t *c, mtx_t *m) { return c11(pthread_cond_wait(cnd(c), mtx(m))); }
int cnd_timedwait(cnd_t *c, mtx_t *m, const struct timespec *abs) { return c11(pthread_cond_timedwait(cnd(c), mtx(m), abs)); }
int cnd_signal(cnd_t *c) { return c11(pthread_cond_signal(cnd(c))); }
int cnd_broadcast(cnd_t *c) { return c11(pthread_cond_broadcast(cnd(c))); }
void call_once(once_flag *o, void (*fn)()) { pthread_once((pthread_once_t *)o, fn); }
int tss_create(tss_t *key, tss_dtor_t dtor) { return c11(pthread_key_create(key, dtor)); }
void tss_delete(tss_t key) { pthread_key_delete(key); }

#define UNSUPPORTED(name, params, ...) \
  int name params { \
    if (active()) finish(StError, self->lastSrc, #name " is not supported"); \
    return REAL(name)(__VA_ARGS__); \
  }
UNSUPPORTED(pthread_barrier_wait, (pthread_barrier_t *b), b)
UNSUPPORTED(pthread_cancel, (pthread_t t), t)
UNSUPPORTED(pthread_tryjoin_np, (pthread_t t, void **r), t, r)
UNSUPPORTED(pthread_timedjoin_np, (pthread_t t, void **r, const struct timespec *abs), t, r, abs)
UNSUPPORTED(pthread_clockjoin_np, (pthread_t t, void **r, clockid_t c, const struct timespec *abs), t, r, c, abs)
#undef UNSUPPORTED

} // extern "C"
