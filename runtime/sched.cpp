// Picks the thread that runs next. Blocking, waking, spinning and virtual time.
#include "sched.h"

#include "access.h"
#include "certify.h"
#include "execution.h"
#include "futex.h"
#include "graph.h"
#include "interpose.h"
#include "snapshot.h"
#include "symbols.h"

namespace adbg {

Thread *T[kMaxThreads];
int nthreads;
constinit thread_local Thread *self;
std::atomic<int> g_turn;
int preemptions;
int idleRounds;              // scheduling rounds in which every thread was spinning

static const char *waitDesc(Thread *t) {
  static char buf[128];
  switch (t->wait) {
  case WJoin: snprintf(buf, sizeof buf, "joining T%d", t->waitTid); break;
  case WAll: snprintf(buf, sizeof buf, "waiting for all threads to finish"); break;
  case WMutex: snprintf(buf, sizeof buf, "waiting for mutex %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WCond: snprintf(buf, sizeof buf, "waiting on condition variable %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WFutex: snprintf(buf, sizeof buf, "waiting for a notify on %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WParked: snprintf(buf, sizeof buf, "stopped at a failure"); break;
  default: snprintf(buf, sizeof buf, "?");
  }
  return buf;
}

[[noreturn]] static void stuck() {
  if (!Promises.empty()) finish(StDiscarded, nullptr, "a promised value was never written");
  std::string m;
  bool spin = false;
  for (int i = 0; i < nthreads; ++i) {
    Thread *t = T[i];
    if (t->st == Finished) continue;
    if (t->st == Runnable) { spin = true; m += "T" + std::to_string(i) + " spinning; "; }
    else m += "T" + std::to_string(i) + " " + waitDesc(t) + "; ";
  }
  if (spin)
    finish(StLivelock, self->lastSrc, "no thread can make progress: %s(spinning threads keep reading values no other thread will change)", m.c_str());
  finish(StDeadlock, self->lastSrc, "deadlock: %s", m.c_str());
}

int64_t vclock; // ns the test's clocks have advanced (see clockNow)

static void timeOut(Thread *t);

// Picks the thread that performs the next operation and hands it the turn.
// Called by the current thread before each visible operation.
// commutes: the current thread's next step gives the same graph before or
// after any step of the others, up to thread numbers. So it needs no choice.
void pickNext(bool countSteps, bool commutes) {
  Thread *t = self;
  if (!Promises.empty()) checkKeepable();
  if (countSteps && ++S->steps > O.maxSteps)
    finish(StBound, nullptr, "execution exceeded %lu steps", (unsigned long)O.maxSteps);
  // With a preemption bound it stays a choice: the order decides what the bound cuts off.
  if (commutes && O.bound < 0 && t->st == Runnable && !t->spin.kind) return;
  // The state is checked once per new event: without one it is the state
  // already recorded at the previous scheduling point of this execution, or
  // of the one whose choices it replays.
  if (S->nevents != S->checkedAt) {
    S->checkedAt = S->nevents;
    if (!S->random && !S->certifying && S->nchoices >= S->prefixLen && S->nevents > S->checkedTo && seenState())
      finish(StDiscarded, nullptr, "reached an already explored state");
  }
  // Spinning threads yield. A yield spinner may also continue, at the cost of
  // a preemption; a pure spinner would only repeat itself.
  // A blocked thread with a deadline may time out: for free when no other
  // thread can run, otherwise at the cost of a preemption.
  int alts[kMaxThreads], n = 0, spin[kMaxThreads], ns = 0, tmo[kMaxThreads], nt = 0;
  auto may = [](int i) { return !soloMask || soloMask >> i & 1; };
  bool cur = t->st == Runnable && !t->spin.kind && may(t->id);
  if (cur) alts[n++] = t->id;
  bool canPreempt = !cur || O.bound < 0 || preemptions < O.bound;
  for (int i = 0; i < nthreads; ++i) {
    Thread &u = *T[i];
    if (!may(i)) continue;
    if (u.st == Blocked && u.timed) { tmo[nt++] = i; continue; }
    if (u.st != Runnable) continue;
    if (!u.spin.kind) {
      if (i == t->id) continue;
      if (canPreempt) alts[n++] = i;
      else S->boundHit = true;
    } else if (u.spin.kind == Spin::Yield) {
      if (O.bound < 0 ? u.spin.continued < kSpinCap : preemptions < O.bound) spin[ns++] = i;
      else if (O.bound < 0) S->capped |= CapSpin;
      else S->boundHit = true;
    }
  }
  bool freeTimeouts = n == 0 && ns == 0;
  if (freeTimeouts)
    for (int k = 0; k < nt; ++k) alts[n++] = tmo[k];
  if (n == 0) {
    // Only spinning threads remain. Let each go round again. It is a livelock
    // once pure spinners have reread all their locations and nothing changed.
    // With a thread parked at a failure, the others run only to keep the
    // promises. Yield spinners then get kSpinCap rounds.
    bool anySpin = false, pure = true, fresh = false;
    for (int i = 0; i < nthreads; ++i)
      if (Spin &sp = T[i]->spin; T[i]->st == Runnable && sp.kind && may(i)) {
        anySpin = true;
        pure &= sp.kind == Spin::Pure;
        fresh |= sp.idleRound();
      }
    if (anySpin && !pure && parked && ++idleRounds > kSpinCap) {
      S->capped |= CapSpin;
      stuck();
    }
    if (!anySpin || (pure && !fresh && ++idleRounds > kSpinLimit)) stuck();
    return pickNext(false);
  }
  for (int k = 0; k < ns; ++k) alts[n + k] = spin[k];
  int nc = 0; // charged timeouts
  for (int k = 0; k < nt && !freeTimeouts; ++k) {
    if (O.bound < 0 ? T[tmo[k]]->timeouts < kSpinCap : preemptions < O.bound) alts[n + ns + nc++] = tmo[k];
    else if (O.bound < 0) S->capped |= CapSpin;
    else S->boundHit = true;
  }
  int pick = choose(n + ns + nc, ChSched), next = alts[pick];
  if (pick >= n + ns) ++preemptions;
  else if (pick >= n) {
    // Others stall while it runs: one preemption covers a run of spin reads.
    ++preemptions;
    T[next]->spin.resume();
  } else if (cur && next != t->id) ++preemptions;
  if (next != t->id) t->spin.freeReads = 0;
  if (T[next]->st == Blocked) timeOut(T[next]);
  if (next == t->id) return;
  switchTo(T[next]);
}

// A thread's start commutes, so its first operation needs no choice of its own.
void schedulingPoint(bool drain, bool commutes) {
  if (drain && self && !self->nt.empty()) ntDrain();
  if (self && !Promises.empty() && !soloMask) recertify();
  if (self && !self->started) self->started = commutes = true;
  if (!self || self->id != futexTid) pickNext(true, commutes);
  if (self && !self->str.empty()) strRepeat();
  if (self) opStart();
}

// Records where the current thread's operation starts (see certified).
void opStart() {
  Thread &t = *self;
  t.opChoice = S->nchoices;
  t.opNev = t.nev;
  t.opHash = choiceHash;
  const CertReq &q = S->certReq;
  if (S->certifying && !soloMask && !(q.mask >> t.id & 1) && t.id == q.rtid && t.nev == q.nev) startSolo();
}

void block(WaitKind k, const void *obj, int tid) {
  self->st = Blocked;
  self->wait = k;
  self->waitObj = obj;
  self->waitTid = tid;
  pickNext(false);
}

void wake(Thread *t) {
  t->st = Runnable;
  t->wait = WNone;
  t->waitObj = nullptr;
  t->timed = t->timedOut = false;
  t->timeouts = 0;
}

// During a test, clocks show the time the run started plus vclock, the same in
// every execution. Timeouts advance vclock to their deadline, and so does
// reading a clock again with no event in between (by 1 ms), so that loops
// polling a clock end.
static int64_t clockBase[kClocks];
int64_t ns(const timespec &ts) { return ts.tv_sec * 1000000000ll + ts.tv_nsec; }
int64_t clockNow(clockid_t c) { return (c >= 0 && c < kClocks ? clockBase[c] : 0) + vclock; }

void initClocks() {
  for (int c = 0; c < kClocks; ++c) {
    timespec ts{};
    if (REAL(clock_gettime)(c, &ts) == 0) clockBase[c] = ns(ts);
  }
}

static void timeOut(Thread *t) {
  int64_t now = clockNow(t->dlClock);
  if (t->deadline > now) vclock += t->deadline - now;
  int n = t->timeouts + 1;
  wake(t);
  t->timedOut = true;
  t->timeouts = n;
}

// Blocks until woken or, if abs is set, until the deadline; true on timeout.
bool blockUntil(WaitKind k, const void *obj, const timespec *abs, clockid_t clk) {
  if (abs) {
    self->timed = true;
    self->dlClock = clk;
    self->deadline = ns(*abs);
  }
  block(k, obj, -1);
  if (self->timedOut) { // the thread can tell a timeout from a wakeup
    self->timedOutAt = mix(self->timedOutAt, self->nev);
  }
  return self->timedOut;
}

// Whether the current wait on obj returns spuriously: up to --spurious times in a row.
bool spuriousWake(const void *obj) {
  auto &sp = self->spin.spurious[obj];
  bool spurious = false;
  if (sp.n < O.spurious) spurious = choose(2, ChWake) == 1;
  else if (sp.at != self->spin.now) S->capped |= CapSpurious;
  sp = {spurious ? sp.n + 1 : 0, self->spin.now};
  return spurious;
}

// Something changed that spinning threads may be waiting for. If the change only
// restored the writer's earlier state, such as a guard cleared after a poll,
// pass the writer: it keeps spinning. Such a change delays a livelock report
// only if another thread can run, as that one may wait for the value in between.
// a: address of the atomic write that changed it, if any.
void progress(const Thread *restorer, uintptr_t a) {
  for (int i = 0; i < nthreads; ++i) {
    Thread &x = *T[i];
    if (&x == restorer) continue;
    if (!restorer || x.st == Runnable) idleRounds = 0;
    x.spin.changed(self->spin, a);
  }
}

} // namespace adbg
