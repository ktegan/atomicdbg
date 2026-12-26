#include "sched.h"

#include "access.h"
#include "certify.h"
#include "choice.h"
#include "commute.h"
#include "execution.h"
#include "graph.h"
#include "interpose.h"
#include "promise.h"
#include "switch.h"
#include "symbols.h"

#include <cerrno>
#include <cstring>
#include <link.h>

namespace adbg {

Thread *T[kMaxThreads];
int nthreads;
constinit thread_local Thread *self;
int preemptions;
int idleRounds;

static std::string describeWait(const Thread &t) {
  const Wait &w = t.wait;
  auto obj = [&] { return symbolize((uintptr_t)w.obj); };
  switch (w.kind) {
  case WNone: break;
  case WJoin: return "joining T" + std::to_string(w.tid);
  case WAll: return "waiting for all threads to finish";
  case WLock: return std::string("waiting for ") + w.what + " " + obj();
  case WCond: return "waiting on condition variable " + obj();
  case WFutex: {
    std::string s;
    for (const FutexWait &f : t.futexes) s += (s.empty() ? "waiting for a notify on " : " or ") + symbolize((uintptr_t)f.addr);
    return s;
  }
  case WSleep: return "sleeping";
  case WParked: return "stopped at a failure";
  }
  return "?";
}

// No thread can go on.
[[noreturn]] static void stuck() {
  if (promisesOpen()) discard("a promised value was never written");
  std::string m;
  bool spin = false;
  for (int i = 0; i < nthreads; ++i) {
    const Thread &t = *T[i];
    if (t.st == Finished) continue;
    spin |= t.st == Runnable;
    m += "T" + std::to_string(i) + " " + (t.st == Runnable ? "spinning" : describeWait(t)) + "; ";
  }
  if (spin)
    fail(StLivelock, self->lastSrc, "no thread can make progress: %s(spinning threads keep reading values no other thread will change)", m.c_str());
  fail(StDeadlock, self->lastSrc, "deadlock: %s", m.c_str());
}

static void timeOut(Thread &t);

// ---------------------------------------------------------------- picking a thread
// A thread that may run next.
struct Alt {
  int tid;
  enum { Ready, Spinner, Timeout } how;
  bool preempts; // it counts for the preemption bound
};

// Lists the alternatives and returns how many there are. None: only spinning
// threads can run, and each goes round again for free (idleRound).
static int alternatives(Alt (&alts)[kMaxThreads]) {
  const Thread &t = *self;
  bool cur = t.st == Runnable && !t.spin.kind && mayRun(t.id);
  int n = 0;
  if (cur) alts[n++] = {t.id, Alt::Ready, false};
  for (int i = 0; i < nthreads; ++i) {
    if (i == t.id || !mayRun(i) || T[i]->st != Runnable || T[i]->spin.kind) continue;
    if (!cur || S->bound < 0 || preemptions < S->bound) alts[n++] = {i, Alt::Ready, cur};
    else S->boundHit = true;
  }
  bool ready = n;
  // The next two cost a preemption. Without a bound each thread has its own
  // limit: how often in a row it did the same.
  auto affordable = [](int inARow) {
    if (S->bound < 0 ? inARow < kMaxContinued : preemptions < S->bound) return true;
    if (S->bound < 0) S->capped |= CapSpin;
    else S->boundHit = true;
    return false;
  };
  // A spinning thread yields. One that changes something may also go on.
  for (int i = 0; i < nthreads; ++i)
    if (mayRun(i) && T[i]->st == Runnable && T[i]->spin.kind == Spin::Yield && affordable(T[i]->spin.continued)) alts[n++] = {i, Alt::Spinner, true};
  int nBeforeTimeouts = n;
  // A wait with a deadline may time out: for free if no thread is ready.
  for (int i = 0; i < nthreads; ++i)
    if (mayRun(i) && T[i]->st == Blocked && T[i]->wait.timed && (!ready || affordable(T[i]->timeouts))) alts[n++] = {i, Alt::Timeout, ready};
  // Only spinners are left: they go round again for free instead (idleRound).
  return ready || n > nBeforeTimeouts ? n : 0;
}

// Only spinning threads remain: lets each go round again. It is a livelock once
// pure spinners have repeated all their reads and nothing changed. With a
// thread stopped at a failure, the others run only to keep the promises.
// Spinners that change something then get kMaxContinued rounds.
static void idleRound() {
  bool any = false, pure = true, fresh = false;
  for (int i = 0; i < nthreads; ++i)
    if (Spin &sp = T[i]->spin; T[i]->st == Runnable && sp.kind && mayRun(i)) {
      any = true;
      pure &= sp.kind == Spin::Pure;
      fresh |= sp.idleRound();
    }
  if (any && !pure && threadStopped() && ++idleRounds > kMaxContinued) {
    S->capped |= CapSpin;
    stuck();
  }
  if (!any || (pure && !fresh && ++idleRounds > kIdleRounds)) stuck();
}

// Discards the execution if its state was explored before. Only events change
// the state, so it looks once per event: a second look would find this
// execution's own record. It skips the replayed choices for the same reason:
// earlier runs recorded those states. checkedTo skips what this execution
// recorded before it stopped for a certification.
static void checkState() {
  if (S->nevents == S->checkedAt) return;
  S->checkedAt = S->nevents;
  if (S->mode == Mode::Search && S->nchoices >= S->prefixLen && S->nevents > S->checkedTo && seenState())
    discard("reached an already explored state");
}

// Picks the thread that performs the next operation and hands it the turn.
// Returns when the current thread has the turn again.
// step: the current thread is at an operation, which counts for --max-steps.
// commutes: see schedCommuting.
static void pickNext(bool step, bool commutes) {
  Thread &t = *self;
  stepOperationEnds();
  if (promisesOpen()) checkKeepable();
  if (step && ++S->steps > O.maxSteps) cutOff(CapSteps, "execution exceeded %lu steps", (unsigned long)O.maxSteps);
  // With a preemption bound it stays a choice: the order decides what the bound cuts off.
  // The units of a string operation may be stored again at each point (strRepeat).
  if (commutes && S->bound < 0 && t.st == Runnable && !t.spin.kind && t.str.empty()) return;
  stepEnds();
  checkState();
  Alt alts[kMaxThreads];
  int n;
  while (!(n = alternatives(alts))) idleRound();
  // A step that only ends a join needs no choice, as in schedCommuting.
  if (S->bound < 0)
    if (Alt *a = std::find_if(alts, alts + n, [](const Alt &a) { return T[a.tid]->joins; }); a != alts + n) alts[0] = *a, n = 1;
  n = std::remove_if(alts, alts + n, [](const Alt &a) { return a.how != Alt::Timeout && asleep(a.tid); }) - alts;
  if (!n) discard("each step would repeat explored ones");
  uint32_t choice = S->nchoices, idx = choose(n, ChSched);
  const Alt &a = alts[idx];
  int earlier[kMaxThreads];
  for (uint32_t k = 0; k < idx; ++k) earlier[k] = alts[k].how == Alt::Timeout ? -1 : alts[k].tid;
  stepBegins(choice, n, idx, a.tid, earlier);
  if (a.how == Alt::Timeout) stepIsOther();
  Thread &next = *T[a.tid];
  next.joins = false;
  preemptions += a.preempts;
  // Others stall while a spinner goes on: one preemption covers a run of spin reads.
  if (a.how == Alt::Spinner) next.spin.resume();
  if (a.how == Alt::Timeout) timeOut(next);
  if (&next == &t) return;
  t.spin.freeReads = 0;
  switchTo(&next);
}

// ---------------------------------------------------------------- scheduling points
static int noSwitch; // how many NoSwitch exist
NoSwitch::NoSwitch() { ++noSwitch; }
NoSwitch::~NoSwitch() { --noSwitch; }

// Between two operations of the current thread. First what ends the last one:
// its step in commute.h, its non-temporal stores, and the certification of open
// promises, which looks at all that it did. Then other threads may run. What
// follows belongs to the next operation, and sees what they did.
static void schedulingPoint(NtStores nt, bool commutes) {
  stepOperationEnds();
  if (nt == NtStores::Land) ntDrain();
  certifyStep();
  // A thread's start commutes, so its first operation needs no choice of its own.
  if (!self->started) self->started = commutes = true;
  if (!noSwitch) pickNext(true, commutes);
  stepOperationBegins();
  strRepeat();
  noteReplayPoint();
}

void sched(NtStores nt) { schedulingPoint(nt, false); }
void schedCommuting() { schedulingPoint(NtStores::Land, true); }

// ---------------------------------------------------------------- blocking
void block(const Wait &w) {
  self->st = Blocked;
  self->wait = w;
  if (w.kind != WJoin) stepIsOther();
  pickNext(false, false);
  if (w.kind != WJoin) stepIsOther(); // the rest of the operation
}

void wake(Thread *t) {
  t->st = Runnable;
  t->wait = {};
  t->timedOut = false;
  t->timeouts = 0;
}

void park() {
  self->st = Blocked;
  self->wait = {.kind = WParked};
  for (;;) pickNext(false, false);
}

void leaveToOthers() { pickNext(false, false); }

bool blockUntil(Wait w, const timespec *abs) {
  if (abs) w.timed = true, w.deadline = ns(*abs);
  block(w);
  if (self->timedOut) self->tell(ETIMEDOUT);
  return self->timedOut;
}

std::vector<Thread *> waiters(WaitKind k, const void *obj) {
  std::vector<Thread *> r;
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait.kind == k && T[i]->wait.obj == obj) r.push_back(T[i]);
  return r;
}

bool othersFinished() {
  return std::all_of(T + 1, T + nthreads, [](const Thread *t) { return t->st == Finished; });
}

// ---------------------------------------------------------------- spinning
// The program's thread_local variables: their offset from `self` and size.
static const std::pair<ptrdiff_t, size_t> tls = [] {
  std::pair<ptrdiff_t, size_t> r{};
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *r) { // the program comes first
    for (int k = 0; k < i->dlpi_phnum; ++k)
      if (i->dlpi_phdr[k].p_type == PT_TLS)
        *(std::pair<ptrdiff_t, size_t> *)r = {(char *)i->dlpi_tls_data - (char *)&self, i->dlpi_phdr[k].p_memsz};
    return 1;
  }, &r);
  return r;
}();

// Its stack (its locals, at -O0), its thread_local variables, what it wrote
// elsewhere, and the time it saw: a loop that polls a clock may keep only the
// seconds.
void Thread::observe() {
  uint64_t h = 0;
  auto add = [&h](const char *p, const char *end) {
    for (uint64_t v = 0; p < end; p += 8) memcpy(&v, p, std::min<size_t>(8, end - p)), h = mix(h, v);
  };
  if (frame) add(frame, stackTop);
  add((char *)&self + tls.first, (char *)&self + tls.first + tls.second);
  spin.now.locals = mix(mix(h, written), lastClock.time);
}

bool spuriousWake(const void *obj) {
  self->observe();
  Spin &spin = self->spin;
  auto &r = spin.spurious[obj];
  bool spurious = r.n < O.spurious && choose(2, ChWake) == 1;
  if (r.n >= O.spurious && r.at != spin.now) S->capped |= CapSpurious;
  r.note(spurious, spin.now);
  if (spurious) retryMaySucceed();
  return spurious;
}

void retryMaySucceed() {
  idleRounds = 0;
  self->spin.idle.clear();
}

// If the change only restored the writer's earlier state, such as a guard
// cleared after a poll, the writer keeps spinning. Such a change delays a
// livelock report only if another thread can run, as that one may wait for the
// value in between.
void progress(const Thread *restorer, uintptr_t a) {
  for (int i = 0; i < nthreads; ++i) {
    Thread &x = *T[i];
    if (&x == restorer) continue;
    if (!restorer || x.st == Runnable) idleRounds = 0;
    x.spin.changed(self->spin, a);
  }
}

// ---------------------------------------------------------------- virtual time
int64_t vclock;
int64_t clockBase[kClocks];
constexpr int64_t kSecond = 1000000000;
timespec readTime(const timespec *ts) {
  access((uintptr_t)ts, sizeof *ts, PlainRead, self->lastSrc);
  return *ts;
}
int64_t ns(const timespec &ts) { return std::min<int64_t>(ts.tv_sec, 1ll << 32) * kSecond + ts.tv_nsec; } // at most 136 years
timespec toTimespec(int64_t t) { return {t / kSecond, t % kSecond}; }
int64_t clockNow(clockid_t c) { return (c >= 0 && c < kClocks ? clockBase[c] : 0) + vclock; }

int64_t readClock(clockid_t c) {
  sched(NtStores::Stay); // another thread's wait may time out before
  constexpr int64_t kFirst = kSecond / 1000, kLast = kFirst << 30;
  stepIsOther();
  auto &r = self->lastClock;
  if (r.nevents != S->nevents && !self->spin.spinning) r.step = 0;
  else if (r.step < kLast) vclock += r.step = std::max(2 * r.step, kFirst);
  r.nevents = S->nevents;
  int64_t t = clockNow(c);
  self->tell(t);
  r.time = t;
  return t;
}

timespec fromNow(clockid_t c, const timespec &d) {
  sched();
  self->tell(vclock);
  return toTimespec(clockNow(c) + ns(d));
}

void initClocks() {
  for (int c = 0; c < kClocks; ++c) {
    timespec ts{};
    if (REAL(clock_gettime)(c, &ts) == 0) clockBase[c] = ns(ts);
  }
}

static void timeOut(Thread &t) {
  constexpr int64_t kLatest = 3 * kSecond * kSecond; // about 95 years: no sum with a time overflows
  vclock = std::min(kLatest, vclock + std::max<int64_t>(0, t.wait.deadline - clockNow(t.wait.clock)));
  int n = t.timeouts + 1;
  wake(&t);
  t.timedOut = true;
  t.timeouts = n;
}

} // namespace adbg
