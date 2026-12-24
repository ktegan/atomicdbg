// How an execution starts and ends.
#include "execution.h"

#include "access.h"
#include "graph.h"
#include "interpose.h"
#include "promise.h"
#include "report.h"
#include "sched.h"
#include "snapshot.h"
#include "symbols.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace adbg {

Shared *S;
bool g_active; // inside a child execution, test running
static const char *curTest; // in a child execution: the test's name

static void finalize() {
  for (Loc *L : AllLocs) {
    int prev = -1;
    for (int w : L->mo) {
      int ev = W[w].ev;
      if (ev < 0) continue;
      if (prev >= 0) S->events[prev].moNext = ev;
      prev = ev;
    }
  }
  S->nlocs = std::min<uint32_t>(AllLocs.size(), kMaxLocs);
  for (uint32_t i = 0; i < S->nlocs; ++i) {
    LocInfo &li = S->locs[i];
    li.addr = AllLocs[i]->addr;
    li.size = AllLocs[i]->size;
    li.racy = AllLocs[i]->racy;
    snprintf(li.name, sizeof li.name, "%s", symbolize(AllLocs[i]->addr).c_str());
  }
  // Plain accesses, mutexes and condition variables get entries too, so the
  // parent can name them.
  std::unordered_map<uintptr_t, int> plain;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    Event &e = S->events[i];
    if (e.loc >= 0 || !e.addr || S->nlocs >= kMaxLocs) continue;
    auto [it, fresh] = plain.try_emplace(e.addr, S->nlocs);
    if (fresh) {
      LocInfo &li = S->locs[S->nlocs++];
      li = {};
      li.addr = e.addr;
      li.size = e.size;
      snprintf(li.name, sizeof li.name, "%s", symbolize(e.addr).c_str());
    }
    e.loc = it->second;
  }
}

std::vector<Deferred> deferred;
bool parked;
static std::vector<std::pair<const char *, const char *>> heldReach; // (name, src) of hits while promises are open

static void markReach(const char *name, const char *src, bool hit) {
  for (int i = 0; i < S->nreach; ++i)
    if (S->reach[i].name == name) { S->reach[i].hit |= hit; return; }
  if (S->nreach < kMaxReach) S->reach[S->nreach++] = {name, src, hit};
}

void noteReach(const char *name, const char *src, bool hit) {
  if (hit && !Promises.empty()) heldReach.push_back({name, src});
  markReach(name, src, hit && Promises.empty());
}

void releaseDeferred() {
  for (auto &[name, src] : heldReach) markReach(name, src, true);
  heldReach.clear();
  if (deferred.empty()) return;
  auto it = std::find_if(deferred.begin(), deferred.end(), [](const Deferred &d) {
    S->raceSrc = d.raceSrc;
    return ignoreSpec(d.st, d.src) < 0;
  });
  const Deferred &d = it == deferred.end() ? deferred[0] : *it;
  S->failEvent = d.failEvent;
  S->raceTid = d.raceTid;
  S->raceSrc = d.raceSrc;
  snprintf(S->raceWhat, sizeof S->raceWhat, "%s", d.raceWhat.c_str());
  finish(d.st, d.src, "%s", d.msg.c_str());
}

void dropDeferred() {
  heldReach.clear();
  deferred.clear();
}

void deferFailure(int st, const char *src, const char *msg, uint32_t raceClk, int raceEv) {
  deferred.push_back({st, src, msg, S->raceWhat, S->failEvent, S->raceTid, S->raceSrc, self->id,
                      self->vc.c[self->id], raceClk, raceEv});
}

// Stops the current thread at a failure until the open promises are kept.
[[noreturn]] static void defer(int st, const char *src, const char *msg) {
  deferFailure(st, src, msg);
  parked = true;
  self->st = Blocked;
  self->wait = WParked;
  for (;;) pickNext(false);
}

// ---------------------------------------------------------------- --ignore
//
// A spec KIND[:PLACE] matches a failure of that kind; "*" matches any. PLACE
// is "file" or "file:line" and matches whole path components. It matches the
// failing operation, the other access of a data race, or a stuck thread.
// libstdc++-notify matches a deadlock or livelock in which a load of
// libstdc++'s waiter count read a stale value. After a matching data race the
// thread goes on, and nothing is reported. Any other matching failure drops
// the execution.
extern const char *const kIgnoreNotify = "libstdc++-notify";

static bool atPlace(const char *src, const std::string &place) {
  if (!src) return false;
  for (const char *p = strstr(src, place.c_str()); p; p = strstr(p + 1, place.c_str()))
    if ((p == src || p[-1] == '/') && (!p[place.size()] || p[place.size()] == ':')) return true;
  return false;
}

static bool staleWaiterCount(int st) {
  if (st != StDeadlock && st != StLivelock) return false;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (e.stale && e.kind == EvLoad && symbolize(e.addr).find("std::__detail::__waiter_pool") != std::string::npos)
      return true;
  }
  return false;
}

void countIgnored(int k) { S->ignoredNow |= 1u << k; }

int ignoreSpec(int st, const char *src) {
  if (st < StAssert || st > StHang) return -1;
  for (size_t k = 0; k < O.ignore.size(); ++k) {
    const std::string &s = O.ignore[k];
    if (s == kIgnoreNotify) {
      if (staleWaiterCount(st)) return k;
      continue;
    }
    size_t c = s.find(':');
    std::string place = c == std::string::npos ? "" : s.substr(c + 1);
    if (s.substr(0, c) != "*" && s.substr(0, c) != statusName(st)) continue;
    if (place.empty() || atPlace(src, place) || (st == StRace && atPlace(S->raceSrc, place))) return k;
    if (st == StDeadlock || st == StLivelock)
      for (int i = 0; i < nthreads; ++i)
        if (T[i]->st != Finished && atPlace(T[i]->lastSrc, place)) return k;
  }
  return -1;
}

void addOutcome(const Outcome &a) {
  if (!a.n) return;
  for (uint32_t i = 0; i < S->noutcomes; ++i) {
    const Outcome &b = S->outcomes[i];
    bool same = a.n == b.n; // the same values by name, observed in any order
    for (uint32_t k = 0; same && k < a.n; ++k) {
      same = false;
      for (uint32_t j = 0; j < b.n && !same; ++j) same = !strcmp(a.names[k], b.names[j]) && a.vals[k] == b.vals[j];
    }
    if (same) return;
  }
  if (S->noutcomes == kMaxOutcomes) S->outcomesFull = true;
  else S->outcomes[S->noutcomes++] = a;
}

// --graphs: appends this execution as one line.
static void writeGraph() {
  std::string g = "{\"test\":\"" + std::string(curTest) + "\",\"status\":\"" + std::string(statusName(S->status)) + "\",\"model\":\"" +
                  (O.mca ? "mca" : O.cxx ? "c++" : "rc11") + "\",\"outcome\":{";
  for (uint32_t k = 0; k < S->obs.n; ++k)
    g += (k ? ",\"" : "\"") + std::string(S->obs.names[k]) + "\":" + std::to_string(S->obs.vals[k]);
  g += "}," + graphJson(*S) + "}";
  for (char &c : g) if (c == '\n') c = ' ';
  g += '\n';
  int fd = open(O.graphs.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0644);
  if (fd < 0) return;
  for (size_t off = 0; off < g.size();) {
    ssize_t n = write(fd, g.data() + off, g.size() - off);
    if (n <= 0) break;
    off += n;
  }
  close(fd);
}

// The child writes its pid here just before it exits, so the explorer can
// go on while the kernel tears the child down.
int doneFd[2] = {-1, -1};
static void signalDone() {
  pid_t me = (pid_t)REAL(syscall)(SYS_getpid);
  if (doneFd[1] >= 0) REAL(syscall)(SYS_write, doneFd[1], &me, sizeof me);
}

[[noreturn]] void finish(int st, const char *src, const char *fmt, ...) {
  char msg[sizeof S->msg];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof msg, fmt, ap);
  va_end(ap);
  if (!Promises.empty()) {
    // The execution is only valid if the promised writes happen.
    if (self && (st == StAssert || st == StHb || st == StDeadlock || st == StError)) defer(st, src, msg);
    if (st == StOk) {
      st = StDiscarded;
      snprintf(msg, sizeof msg, "a promised value was never written");
    }
  }
  if (int k = ignoreSpec(st, src); k >= 0) {
    countIgnored(k);
    S->ignoredDrop = true;
    st = StDiscarded;
    snprintf(msg, sizeof msg, "ignored (--ignore %s)", O.ignore[k].c_str());
  } else if (staleWaiterCount(st)) {
    size_t n = strlen(msg);
    snprintf(msg + n, sizeof msg - n, "\n  libstdc++'s notify read a stale waiter count and skipped the wake: a lost wakeup "
             "in libstdc++ itself (see README); --ignore %s skips these executions", kIgnoreNotify);
  }
  if (st == StOk && !S->certifying) addOutcome(S->obs);
  if (st == StOk && !S->certifying && !S->random && foundBefore()) {
    st = StDiscarded;
    snprintf(msg, sizeof msg, "an execution found before");
  }
  S->status = st;
  S->failSrc = src;
  memcpy(S->msg, msg, sizeof msg);
  finalize();
  // The report code below must not reach the runtime's interposed functions
  // (its function-local statics would run the scheduler).
  g_active = false;
  if (!O.graphs.empty() && st != StDiscarded && st != StCert && !S->certifying) writeGraph();
  fflush(stdout);
  fflush(stderr);
  signalDone();
  _exit(st == StOk ? 0 : 1);
}

// For instrumented code. A thread that pthread_create here did not start would
// run unchecked, so it is an error.
bool checked() {
  if (!g_active || self) return g_active;
  S->status = StError;
  snprintf(S->msg, sizeof S->msg, "instrumented code runs in a thread that adbg did not start");
  signalDone();
  _exit(1);
}

static void onSignal(int sig) {
  if (sig == SIGALRM && self && !oneKernelThread) self = T[g_turn]; // any kernel thread may get the alarm
  if (self && sig != SIGALRM && !Promises.empty()) defer(StSignal, self->lastSrc, strsignal(sig));
  if (self && !Promises.empty()) { // a timeout: the promises cannot be kept now
    S->status = StDiscarded;
    S->capped |= CapUnconfirmed;
    snprintf(S->msg, sizeof S->msg, "a promised value was never written (timed out)");
    signalDone();
    _exit(1);
  }
  S->status = sig == SIGALRM ? StHang : StSignal;
  if (sig == SIGALRM)
    snprintf(S->msg, sizeof S->msg, "execution did not finish within the timeout, after %lu operations (a thread may loop forever, or spin on a plain, non-atomic variable)", (unsigned long)S->steps);
  else snprintf(S->msg, sizeof S->msg, "%s", strsignal(sig));
  S->failSrc = self ? self->lastSrc : nullptr;
  signalDone();
  _exit(1);
}

[[noreturn]] void runChild(const Test &t, int outFd) {
  endWithExplorer();
  curTest = t.name;
  dup2(outFd, 1);
  dup2(outFd, 2);
  for (int s : {SIGSEGV, SIGBUS, SIGFPE, SIGABRT, SIGILL, SIGALRM}) signal(s, onSignal);
  alarm(O.timeoutSec);
  rng.seed(S->seed);
  if (!O.hbA.empty()) {
    hbA = parseSpec(O.hbA);
    hbB = parseSpec(O.hbB);
  }
  Thread *t0 = new Thread;
  t0->id = 0;
  t0->vc.c[0] = 1;
  T[nthreads++] = t0;
  self = t0;
  t0->stackTop = (char *)__builtin_frame_address(0);
  g_turn = 0;
  g_active = true;
  logEv(EvStart, Relaxed, nullptr, 0, 0, 0, nullptr);
  t.fn();
  ntDrain();
  bool allDone;
  while (true) {
    allDone = true;
    for (int i = 1; i < nthreads; ++i) allDone &= T[i]->st == Finished;
    if (allDone) break;
    block(WAll, nullptr, -1);
  }
  for (int i = 1; i < nthreads; ++i) t0->vc.join(T[i]->vc);
  finish(StOk, nullptr, "ok");
}

} // namespace adbg
