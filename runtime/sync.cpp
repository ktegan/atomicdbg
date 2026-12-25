// Interposed locks, condition variables, semaphores, call_once and clocks.
#include "access.h"
#include "atomics.h"
#include "choice.h"
#include "execution.h"
#include "interpose.h"
#include "memory.h"
#include "sched.h"
#include "symbols.h"

#include <array>
#include <cerrno>
#include <cstdarg>
#include <poll.h>
#include <semaphore.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>
#include <unordered_map>

namespace adbg {

// ---------------------------------------------------------------- acquiring and releasing
// The object of a synchronisation call.
struct Obj {
  const void *p;
  uint64_t size;
  const char *what;
};
static Obj mutexObj(const void *m) { return {m, sizeof(pthread_mutex_t), "mutex"}; }
static Obj objOf(const pthread_rwlock_t *l) { return {l, sizeof *l, "reader-writer lock"}; }
static Obj objOf(const sem_t *s) { return {s, sizeof *s, "semaphore"}; }
static Obj onceObj(const void *o) { return {o, 1, "one-time initialization"}; }

// The current thread uses the object at p. That races with its creation and
// destruction, but not with other uses.
static void touch(const void *p) { access((uintptr_t)p, 1, true, true, self->lastSrc); }

[[noreturn, gnu::format(printf, 2, 3)]] static void undefined(const void *p, const char *fmt, ...) {
  char what[256];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(what, sizeof what, fmt, ap);
  va_end(ap);
  fail(StAssert, self->lastSrc, "undefined behavior: T%d %s (%s)", self->id, what, symbolize((uintptr_t)p).c_str());
}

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

// The current thread looks at o and learns how many are available.
static void noteLook(Obj o, uint64_t available) {
  logEv({.kind = EvPoll, .addr = (uintptr_t)o.p, .size = o.size, .value = available, .src = self->lastSrc});
}

// Whether a wait can use p's time and clock.
static bool valid(const Patience &p) {
  return !p.until || ((uint64_t)p.until->tv_nsec < 1000000000 && (p.clock == CLOCK_REALTIME || p.clock == CLOCK_MONOTONIC));
}

// o is taken: waits for a change. Returns 0, EBUSY, ETIMEDOUT or EINVAL.
static int waitFor(Obj o, const Patience &p) {
  if (!valid(p)) return EINVAL;
  if (!p.tryOnly) {
    bool timeout = blockUntil({.kind = WLock, .obj = o.p, .what = o.what, .clock = p.clock}, p.until);
    touch(o.p);
    if (!timeout) return 0;
  }
  noteLook(o, 0);
  return p.tryOnly ? EBUSY : ETIMEDOUT;
}

// The object at p is created or destroyed: a plain write.
static void renew(const void *p) { access((uintptr_t)p, 1, true, false, self->lastSrc); }
static void destroy(const void *p) {
  for (WaitKind k : {WLock, WCond})
    for (Thread *t : waiters(k, p)) undefined(p, "destroys an object that T%d waits for", t->id);
  renew(p);
}

// ---------------------------------------------------------------- mutexes and spin locks
struct Mutex {
  int owner = -1, count = 0; // count: recursive locks held
  Released rel;
};
static std::unordered_map<const void *, Mutex> mutexes;

static int kindOf(const pthread_mutex_t *m) {
  if (m->__data.__kind == -1) undefined(m, "uses a mutex after its destruction");
  return m->__data.__kind & 3;
}

static int relock(const void *m, int kind, const Patience &p) {
  Mutex &M = mutexes[m];
  if (M.owner == self->id && kind == PTHREAD_MUTEX_RECURSIVE_NP) { ++M.count; return 0; }
  while (M.owner != -1) {
    if (M.owner == self->id && !p.tryOnly && kind == PTHREAD_MUTEX_ERRORCHECK_NP) return EDEADLK;
    if (M.owner == self->id && !p.tryOnly && !p.until)
      fail(StDeadlock, self->lastSrc, "T%d locks mutex %s it already holds", self->id, symbolize((uintptr_t)m).c_str());
    if (int e = waitFor(mutexObj(m), p)) return e;
  }
  M.owner = self->id;
  M.count = 1;
  acquire(mutexObj(m), M.rel);
  return 0;
}

static int mutexLock(const void *m, int kind, const Patience &p = kForever) {
  sched();
  touch(m);
  return relock(m, kind, p);
}

// The current thread must hold m. The owner is unknown if something not
// instrumented locked m: then m itself says that it is locked.
static void checkHeld(const pthread_mutex_t *m, const char *does) {
  if (mutexes[m].owner == -1 && !m->__data.__lock) undefined(m, "%s a mutex that no thread holds", does);
}
// Whether m is of the type that reports such misuse, and the thread does not hold it.
static bool notMine(const pthread_mutex_t *m) { return kindOf(m) == PTHREAD_MUTEX_ERRORCHECK_NP && mutexes[m].owner != self->id; }

static void unlock(const void *m) {
  Mutex &M = mutexes[m];
  if (M.owner != -1 && M.owner != self->id) undefined(m, "unlocks a mutex that T%d holds", M.owner);
  if (M.owner == self->id && --M.count > 0) return;
  M.owner = -1;
  M.rel = release(mutexObj(m));
}

static int mutexUnlock(const pthread_mutex_t *m) {
  sched();
  touch(m);
  if (notMine(m)) return EPERM;
  checkHeld(m, "unlocks");
  unlock(m);
  return 0;
}

static int spinUnlock(const void *l) {
  sched();
  touch(l);
  if (mutexes[l].owner == -1) undefined(l, "unlocks a spin lock that no thread holds");
  unlock(l);
  return 0;
}

static void createMutex(const void *m) {
  renew(m);
  mutexes.erase(m);
}
static void destroyMutex(const void *m) {
  if (int o = mutexes[m].owner; o != -1) undefined(m, "destroys a lock that T%d holds", o);
  destroy(m);
  mutexes.erase(m);
}

// ---------------------------------------------------------------- reader-writer locks
// std::shared_mutex. Readers synchronize with earlier writers, writers with
// earlier readers and writers.
struct RwLock {
  int writer = -1, readers = 0;
  std::array<int, kMaxThreads> reads{}; // readers, by thread
  Released rel;    // by the last writer
  VC readersClock; // of all unlocks by readers
};
static std::unordered_map<const void *, RwLock> rwLocks;

static int rwLock(pthread_rwlock_t *l, bool write, const Patience &p = kForever) {
  sched();
  touch(l);
  RwLock &R = rwLocks[l];
  // With this type a waiting writer stops new readers. While only readers
  // hold the lock, all who wait are writers.
  bool afterWriters = !write && l->__data.__flags == PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP;
  while (R.writer != -1 || (write && R.readers) || (afterWriters && R.readers && !waiters(WLock, l).empty())) {
    if (R.writer == self->id && !p.tryOnly) return EDEADLK;
    if (int e = waitFor(objOf(l), p)) {
      if (write) wakeWaiters(l); // readers may wait for this writer
      return e;
    }
  }
  if (write) {
    R.writer = self->id;
    self->vc.join(R.readersClock);
  } else ++R.readers, ++R.reads[self->id];
  acquire(objOf(l), R.rel, write, !write);
  return 0;
}

static int rwUnlock(pthread_rwlock_t *l) {
  sched();
  touch(l);
  RwLock &R = rwLocks[l];
  bool write = R.writer == self->id, read = !write && R.reads[self->id];
  if (!write && !read && !l->__data.__readers) undefined(l, "unlocks a reader-writer lock that it does not hold");
  if (write) R.writer = -1;
  if (read) --R.readers, --R.reads[self->id];
  Released r = release(objOf(l), 0, read);
  if (write) R.rel = r;
  if (read) R.readersClock.join(r.clock);
  return 0;
}

static void destroyRwLock(pthread_rwlock_t *l) {
  if (RwLock &R = rwLocks[l]; R.writer != -1 || R.readers) undefined(l, "destroys a lock that a thread holds");
  destroy(l);
  rwLocks.erase(l);
}

// ---------------------------------------------------------------- one-time initialization
// pthread_once (std::call_once) and function-local statics. Callers that find
// it done synchronize with its completion. A run that ends by an exception
// synchronizes with the next one ([thread.once.callonce]).
struct Once {
  enum { NotRun, Running, Done } state = NotRun;
  int owner = -1;
  Released rel; // by the last run
};
static std::unordered_map<const void *, Once> onces;

// True if the caller must run the initialization.
static bool onceBegin(const void *o) {
  sched();
  Once &I = onces[o];
  while (I.state == Once::Running) {
    if (I.owner == self->id) fail(StDeadlock, self->lastSrc, "T%d recursively runs a one-time initialization", self->id);
    waitFor(onceObj(o), kForever);
  }
  if (I.rel.ev >= 0) acquire(onceObj(o), I.rel);
  if (I.state == Once::Done) return false;
  I.state = Once::Running;
  I.owner = self->id;
  self->tell(1);
  return true;
}

// state: NotRun if it threw, so that the next caller runs it again.
static void onceEnds(const void *o, decltype(Once::state) state) {
  Once &I = onces[o];
  I.state = state;
  I.owner = -1;
  I.rel = release(onceObj(o));
}

static int runOnce(pthread_once_t *o, void (*fn)()) {
  // *o is as in glibc: 0 for a new object, 2 once done. Done without a record
  // here: it ran before the test.
  constexpr int kDone = 2;
  auto it = onces.find(o);
  if (*o == 0 && it != onces.end() && it->second.state == Once::Done) onces.erase(it);
  else if (*o == kDone && it == onces.end()) return 0;
  const char *src = self->lastSrc;
  touch(o);
  if (!onceBegin(o)) return 0;
  try { fn(); } catch (...) { onceEnds(o, Once::NotRun); throw; }
  *o = kDone;
  self->lastSrc = src;
  onceEnds(o, Once::Done);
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
  touch(s);
  Semaphore &X = semOf(s);
  if (X.value == SEM_VALUE_MAX) { noteLook(objOf(s), X.value); errno = EOVERFLOW; return -1; }
  Released r = release(objOf(s), ++X.value);
  self->spin.wrote((uintptr_t)s, X.value, X.value - 1);
  X.rel.clock.join(r.clock);
  X.rel.ev = r.ev;
  return 0;
}

static int semWait(sem_t *s, const Patience &p = kForever) {
  sched();
  touch(s);
  Semaphore &X = semOf(s);
  while (X.value == 0)
    if (int e = waitFor(objOf(s), p)) { errno = e == EBUSY ? EAGAIN : e; return -1; }
  acquire(objOf(s), X.rel, --X.value);
  self->spin.wrote((uintptr_t)s, X.value, X.value + 1);
  for (uint32_t c : X.rel.clock.c) self->tell(c); // the event names only the last post
  return 0;
}

static int semGetValue(sem_t *s, int *v) {
  sched();
  touch(s);
  int n = semOf(s).value;
  plainWrite((uintptr_t)v, sizeof *v, &n, self->lastSrc);
  noteLook(objOf(s), n);
  return 0;
}

// ---------------------------------------------------------------- condition variables
static int condWait(pthread_cond_t *c, pthread_mutex_t *m, const Patience &p = kForever) {
  sched();
  touch(c);
  touch(m);
  const char *src = self->lastSrc;
  if (!valid(p)) return EINVAL;
  if (notMine(m)) return EPERM;
  checkHeld(m, "waits with");
  for (Thread *t : waiters(WCond, c))
    if (t->wait.mutex != m) undefined(c, "waits for a condition variable with another mutex than T%d", t->id);
  unlock(m);
  int ev = logEv({.kind = EvWait, .addr = (uintptr_t)c, .src = src});
  bool spurious = spuriousWake(c);
  if (spurious) sched(); // others may take the mutex first
  bool timeout = !spurious && blockUntil({.kind = WCond, .obj = c, .mutex = m, .clock = p.clock}, p.until);
  S->events[ev].old = timeout;
  touch(m);
  relock(m, kindOf(m), kForever);
  return timeout ? ETIMEDOUT : 0;
}

static int condNotify(pthread_cond_t *c, bool all) {
  sched();
  touch(c);
  auto ws = waiters(WCond, c);
  logEv({.kind = EvNotify, .addr = (uintptr_t)c, .value = ws.size(), .src = self->lastSrc});
  if (ws.empty()) return 0;
  if (!all) ws = {ws[choose(ws.size(), ChWake)]};
  for (Thread *t : ws) wake(t);
  progress();
  return 0;
}

void forgetLocks(uintptr_t a, uint64_t n) {
  auto forget = [=](auto &records) { std::erase_if(records, [=](auto &x) { return (uintptr_t)x.first - a < n; }); };
  forget(mutexes);
  forget(rwLocks);
  forget(onces);
  forget(semaphores);
}

// ---------------------------------------------------------------- sleeping
// The thread waits until the virtual clock reaches the time.
static int sleepUntil(clockid_t c, const timespec &t) {
  sched();
  blockUntil({.kind = WSleep, .clock = c}, &t);
  return 0;
}
static int sleepFor(const timespec &d) { return sleepUntil(CLOCK_MONOTONIC, toTimespec(clockNow(CLOCK_MONOTONIC) + ns(d))); }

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

INTERPOSE(pthread_mutex_lock, (pthread_mutex_t *m), (m), mutexLock(m, kindOf(m)))
INTERPOSE(pthread_mutex_trylock, (pthread_mutex_t *m), (m), mutexLock(m, kindOf(m), kTry))
INTERPOSE(pthread_mutex_timedlock, (pthread_mutex_t *m, const timespec *abs), (m, abs),
          mutexLock(m, kindOf(m), {false, abs}))
INTERPOSE(pthread_mutex_clocklock, (pthread_mutex_t *m, clockid_t clk, const timespec *abs), (m, clk, abs),
          mutexLock(m, kindOf(m), {false, abs, clk}))
INTERPOSE(pthread_mutex_unlock, (pthread_mutex_t *m), (m), mutexUnlock(m))

INTERPOSE(pthread_spin_lock, (pthread_spinlock_t *l), (l), mutexLock((const void *)l, PTHREAD_MUTEX_NORMAL))
INTERPOSE(pthread_spin_trylock, (pthread_spinlock_t *l), (l), mutexLock((const void *)l, PTHREAD_MUTEX_NORMAL, kTry))
INTERPOSE(pthread_spin_unlock, (pthread_spinlock_t *l), (l), spinUnlock((const void *)l))

// Creation and destruction. The real functions run too: the object's own
// memory says of what type it is, or that it is destroyed.
#define INTERPOSE_ALSO(name, params, args, real, what) \
  int name params { \
    if (interposed()) what; \
    return real(name) args; \
  }
INTERPOSE_ALSO(pthread_mutex_init, (pthread_mutex_t *m, const pthread_mutexattr_t *a), (m, a), REAL, createMutex(m))
INTERPOSE_ALSO(pthread_mutex_destroy, (pthread_mutex_t *m), (m), REAL, destroyMutex(m))
INTERPOSE_ALSO(pthread_spin_init, (pthread_spinlock_t *l, int shared), (l, shared), REAL, createMutex((const void *)l))
INTERPOSE_ALSO(pthread_spin_destroy, (pthread_spinlock_t *l), (l), REAL, destroyMutex((const void *)l))
INTERPOSE_ALSO(pthread_rwlock_init, (pthread_rwlock_t *l, const pthread_rwlockattr_t *a), (l, a), REAL,
               (renew(l), rwLocks.erase(l)))
INTERPOSE_ALSO(pthread_rwlock_destroy, (pthread_rwlock_t *l), (l), REAL, destroyRwLock(l))
INTERPOSE_ALSO(pthread_cond_init, (pthread_cond_t *c, const pthread_condattr_t *a), (c, a), REAL_COND, renew(c))
INTERPOSE_ALSO(pthread_cond_destroy, (pthread_cond_t *c), (c), REAL_COND, destroy(c))
INTERPOSE_ALSO(sem_destroy, (sem_t *s), (s), REAL, (destroy(s), semaphores.erase(s)))
#undef INTERPOSE_ALSO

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
INTERPOSE(sem_getvalue, (sem_t *s, int *v), (s, v), semGetValue(s, v))
int sem_init(sem_t *s, int pshared, unsigned v) {
  int r = REAL(sem_init)(s, pshared, v);
  if (interposed() && r == 0) {
    renew(s);
    semaphores[s] = {v, {}};
  }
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
  onceEnds(g, Once::Done);
}
void __cxa_guard_abort(int64_t *g) {
  if (!interposed()) return REAL(__cxa_guard_abort)(g);
  onceEnds(g, Once::NotRun);
}

int clock_gettime(clockid_t c, timespec *ts) {
  if (!interposed() || c < 0 || c >= kClocks || c == CLOCK_PROCESS_CPUTIME_ID || c == CLOCK_THREAD_CPUTIME_ID)
    return REAL(clock_gettime)(c, ts);
  *ts = toTimespec(readClock(c));
  return 0;
}

int gettimeofday(timeval *tv, void *tz) {
  if (!interposed()) return REAL(gettimeofday)(tv, tz);
  timespec ts = toTimespec(readClock(CLOCK_REALTIME));
  *tv = {ts.tv_sec, ts.tv_nsec / 1000};
  return 0;
}
time_t time(time_t *t) {
  if (!interposed()) return REAL(time)(t);
  time_t now = toTimespec(readClock(CLOCK_REALTIME)).tv_sec;
  if (t) *t = now;
  return now;
}
int timespec_get(timespec *ts, int base) {
  if (!interposed() || base != TIME_UTC) return REAL(timespec_get)(ts, base);
  *ts = toTimespec(readClock(CLOCK_REALTIME));
  return base;
}

int nanosleep(const timespec *d, timespec *rem) {
  if (!interposed() || d->tv_sec < 0 || (uint64_t)d->tv_nsec > 999999999) return REAL(nanosleep)(d, rem);
  return sleepFor(*d);
}
int clock_nanosleep(clockid_t c, int flags, const timespec *t, timespec *rem) {
  if (!interposed() || t->tv_sec < 0 || (uint64_t)t->tv_nsec > 999999999) return REAL(clock_nanosleep)(c, flags, t, rem);
  return flags & TIMER_ABSTIME ? sleepUntil(c, *t) : sleepFor(*t);
}
int usleep(useconds_t us) {
  if (!interposed()) return REAL(usleep)(us);
  return sleepFor(toTimespec(us * 1000ll));
}
unsigned sleep(unsigned s) {
  if (!interposed()) return REAL(sleep)(s);
  return sleepFor({(time_t)s, 0});
}

// Sleeps, if they wait for no file. Else they run as they are.
int select(int n, fd_set *r, fd_set *w, fd_set *e, timeval *tv) {
  if (!interposed() || r || w || e || !tv || tv->tv_sec < 0 || tv->tv_usec < 0) return REAL(select)(n, r, w, e, tv);
  return sleepFor({tv->tv_sec, tv->tv_usec * 1000});
}
int poll(pollfd *fds, nfds_t n, int ms) {
  if (!interposed() || n || ms < 0) return REAL(poll)(fds, n, ms);
  return sleepFor(toTimespec(ms * 1000000ll));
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
