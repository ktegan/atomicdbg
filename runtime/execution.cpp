#include "execution.h"

#include "access.h"
#include "choice.h"
#include "graph.h"
#include "hb.h"
#include "heap.h"
#include "interpose.h"
#include "pages.h"
#include "promise.h"
#include "report.h"
#include "run.h"
#include "sched.h"
#include "snapshot.h"
#include "switch.h"
#include "symbols.h"
#include "tables.h"

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#include <unordered_map>

namespace adbg {

Shared *S;
bool g_active;
std::vector<Test> &tests() { static std::vector<Test> t; return t; }
static const char *curTest; // in a child execution: the test's name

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

// The index of the --ignore spec that a failure matches, or -1. raceSrc: of a
// data race, the earlier access.
static int ignoreSpec(int st, const char *src, const char *raceSrc = nullptr) {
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
    if (place.empty() || atPlace(src, place) || atPlace(raceSrc, place)) return k;
    if (st == StDeadlock || st == StLivelock)
      for (int i = 0; i < nthreads; ++i)
        if (T[i]->st != Finished && atPlace(T[i]->lastSrc, place)) return k;
  }
  return -1;
}

bool raceIgnored(const char *src, const char *earlier) {
  int k = ignoreSpec(StRace, src, earlier);
  if (k >= 0) S->ignoredNow |= 1u << k;
  return k >= 0;
}

// ---------------------------------------------------------------- the end
// Sets Event::moNext from the modification orders.
static void linkWrites() {
  for (Loc *L : AllLocs) {
    int prev = -1;
    for (int w : L->mo) {
      int ev = W[w].ev;
      if (ev < 0) continue;
      if (prev >= 0) S->events[prev].moNext = ev;
      prev = ev;
    }
  }
}

// Fills S->locs, so that the explorer can name what the events access: the
// atomic locations, then the memory, mutexes and condition variables of the
// other events.
static void nameLocations() {
  S->nlocs = 0;
  auto add = [](uintptr_t addr, uint64_t size, bool racy) {
    LocInfo &li = S->locs[S->nlocs++];
    li = {};
    li.addr = addr;
    li.size = size;
    li.racy = racy;
    snprintf(li.name, sizeof li.name, "%s", symbolize(addr).c_str());
  };
  for (const Loc *L : AllLocs)
    if (S->nlocs < kMaxLocs) add(L->addr, L->size, L->racy);
  std::unordered_map<uintptr_t, int> others;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    Event &e = S->events[i];
    if (e.loc >= 0 || !e.addr || S->nlocs >= kMaxLocs) continue;
    auto [it, fresh] = others.try_emplace(e.addr, S->nlocs);
    if (fresh) add(e.addr, e.size, false);
    e.loc = it->second;
  }
}

// --graphs: appends this execution as one line.
static void writeGraph() {
  std::string g = executionJson(curTest) + "\n";
  int fd = open(O.graphs.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0644);
  if (fd < 0) S->graphsError = errno;
  for (size_t off = 0; off < g.size() && !S->graphsError;) {
    ssize_t n = write(fd, g.data() + off, g.size() - off);
    if (n <= 0) S->graphsError = n ? errno : EIO;
    else off += n;
  }
  close(fd);
}

// Ends the process. The result is in S already.
[[noreturn]] static void leave(int code) {
  reportEnd();
  _exit(code);
}

void end(Status st, const char *msg, const char *src) {
  S->status = st;
  S->failSrc = src;
  snprintf(S->msg, sizeof S->msg, "%s", msg);
  linkWrites();
  nameLocations();
  noteReuse();
  // The report code below must not reach the runtime's interposed functions
  // (its function-local statics would run the scheduler).
  g_active = false;
  if (!O.graphs.empty() && st != StDiscarded && st != StCutOff && st != StCert && S->mode != Mode::Certify) writeGraph();
  fflush(stdout);
  fflush(stderr);
  leave(st == StOk ? 0 : 1);
}

void discard(const char *why) { end(StDiscarded, why); }

#define FORMAT(msg, fmt) \
  char msg[sizeof S->msg]; \
  { \
    va_list ap; \
    va_start(ap, fmt); \
    vsnprintf(msg, sizeof msg, fmt, ap); \
    va_end(ap); \
  }

void cutOff(Cap limit, const char *fmt, ...) {
  S->capped |= limit;
  FORMAT(msg, fmt)
  end(StCutOff, msg);
}

// Ends the execution with failure f, or drops it if --ignore says so.
[[noreturn]] static void report(const Failure &f) {
  S->failEvent = f.ev;
  S->raceTid = f.with.tid;
  S->raceSrc = f.with.src;
  snprintf(S->raceWhat, sizeof S->raceWhat, "%s", f.with.what);
  if (int k = ignoreSpec(f.st, f.src, f.with.src); k >= 0) {
    S->ignoredNow |= 1u << k;
    S->ignoredDrop = true;
    discard(("ignored (--ignore " + O.ignore[k] + ")").c_str());
  }
  std::string msg = f.msg;
  if (staleWaiterCount(f.st))
    msg += std::string("\n  libstdc++'s notify read a stale waiter count and skipped the wake: a lost wakeup "
                       "in libstdc++ itself (see docs/limitations.md); --ignore ") + kIgnoreNotify + " skips these executions";
  end(f.st, msg.c_str(), f.src);
}

// ---------------------------------------------------------------- failures while promises are open
static std::vector<Failure> deferred;
static std::vector<std::pair<const char *, const char *>> heldReach; // (name, src) of ADBG_REACHABLE hits
static bool stopped; // a thread stopped at a failure

bool threadStopped() { return stopped; }

void fail(Status st, const char *src, const char *fmt, ...) {
  FORMAT(msg, fmt)
  if (!S) { // before main, in a global constructor
    fprintf(stderr, "adbg: %s, at %s\n", msg, shortSrc(src).c_str());
    _exit(2);
  }
  Failure f{st, src, msg, S->failEvent, {}, self ? self->id : -1, self ? self->clock() : 0};
  if (!promisesOpen() || !self) report(f);
  deferred.push_back(f);
  stopped = true;
  park();
}

void failRace(const char *src, int ev, const RaceWith &with, const char *msg) {
  Failure f{StRace, src, msg, ev, with, self->id, self->clock()};
  if (!promisesOpen()) report(f);
  deferred.push_back(f);
}

void reached(const char *name, const char *src, bool hit) {
  bool held = hit && promisesOpen();
  if (held) heldReach.push_back({name, src});
  noteReach(name, src, hit && !held);
}

void reportDeferred() {
  for (auto &[name, src] : heldReach) noteReach(name, src, true);
  heldReach.clear();
  if (deferred.empty()) return;
  auto it = std::find_if(deferred.begin(), deferred.end(), [](const Failure &f) { return ignoreSpec(f.st, f.src, f.with.src) < 0; });
  report(it == deferred.end() ? deferred[0] : *it);
}

void dropDeferred() {
  heldReach.clear();
  deferred.clear();
}

uint64_t deferredHash(uint64_t h) {
  for (const Failure &f : deferred) h = mix(h, f.st | (uint64_t)f.ev << 8);
  return h;
}

bool racedWithKnown(int tid, int after, const VC &known) {
  return std::any_of(deferred.begin(), deferred.end(), [&](const Failure &f) {
    return f.st == StRace && f.with.tid == tid && f.with.ev > after && known.c[f.tid] >= f.clk;
  });
}

void dropKnownRaces(int tid, int after, const VC &known) {
  std::erase_if(deferred, [&](const Failure &f) {
    return f.st == StRace && f.tid == tid && f.ev > after && known.c[f.with.tid] >= f.with.clk;
  });
}

// ---------------------------------------------------------------- the process
bool checked() {
  if (!g_active || self) return g_active;
  S->status = StError;
  snprintf(S->msg, sizeof S->msg, "instrumented code runs in a thread that adbg did not start");
  leave(1);
}

static void *programCounter(void *context) {
  auto &m = ((ucontext_t *)context)->uc_mcontext;
#if defined __x86_64__
  return (void *)m.gregs[REG_RIP];
#elif defined __aarch64__
  return (void *)m.pc;
#else
  return (void *)m.__gregs[REG_PC];
#endif
}

// --no-reuse: reports a use of locked memory. The place of the last operation
// is known, and the library that the instruction is in.
static void failIfFreed(uintptr_t a, void *pc) {
  const PagedBlock *b = pagedBlock(a);
  if (!b || !b->freed || !self) return;
  Dl_info in{}, own{};
  std::string use, freed;
  dladdr((void *)failIfFreed, &own);
  if (dladdr(pc, &in) && in.dli_fbase != own.dli_fbase) use = std::string(" in ") + basename(in.dli_fname);
  if (self->lastSrc) use += ", at or after " + shortSrc(self->lastSrc);
  if (b->freedAt) freed = " at " + shortSrc(b->freedAt);
  fail(StFreed, self->lastSrc, "use of freed memory: T%d%s; T%d freed the block%s", self->id, use.c_str(), b->freedBy, freed.c_str());
}

static void onSignal(int sig, siginfo_t *info, void *context) {
  if (sig == SIGALRM) self = running(); // any kernel thread may get the alarm
  if (sig == SIGSEGV) failIfFreed((uintptr_t)info->si_addr, programCounter(context));
  bool open = self && promisesOpen();
  if (open && sig != SIGALRM) fail(StSignal, self->lastSrc, "%s", strsignal(sig));
  if (open) { // a timeout: the promises cannot be kept now
    S->status = StDiscarded;
    S->capped |= CapUnconfirmed;
    snprintf(S->msg, sizeof S->msg, "a promised value was never written (timed out)");
    leave(1);
  }
  S->status = sig == SIGALRM ? StHang : StSignal;
  if (sig == SIGALRM)
    snprintf(S->msg, sizeof S->msg, 
             "execution did not finish within the timeout, after %lu operations (a thread may loop forever, or spin on a plain, "
             "non-atomic variable, or wait in a system call that is not modelled, such as read)", (unsigned long)S->steps);
  else snprintf(S->msg, sizeof S->msg, "%s", strsignal(sig));
  S->failSrc = self ? self->lastSrc : nullptr;
  leave(1);
}

// The test returned and all its threads ended.
[[noreturn]] static void testDone() {
  if (promisesOpen()) discard("a promised value was never written");
  if (S->mode != Mode::Certify) addOutcome(S->obs);
  if (S->mode == Mode::Search && foundBefore()) discard("an execution found before");
  end(StOk, "ok");
}

void runChild(const Test &t, int outFd) {
  endWithExplorer();
  curTest = t.name;
  dup2(outFd, 1);
  dup2(outFd, 2);
  for (int s : {SIGSEGV, SIGBUS, SIGFPE, SIGABRT, SIGILL, SIGALRM}) {
    struct sigaction a {};
    a.sa_sigaction = onSignal, a.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(s, &a, nullptr);
  }
  alarm(O.timeoutSec);
  seedChoices(S->seed);
  initHbQuery();
  Thread *t0 = new Thread;
  t0->id = 0;
  t0->handle = pthread_self();
  t0->vc.c[0] = 1;
  T[nthreads++] = t0;
  self = t0;
  t0->stackTop = (char *)__builtin_frame_address(0);
  firstTurn();
  g_active = true;
  logEv({.kind = EvStart});
  __adbg_clear();
  t.fn();
  ntDrain();
  while (!othersFinished()) block({.kind = WAll});
  for (int i = 1; i < nthreads; ++i) t0->vc.join(T[i]->vc);
  testDone();
}

} // namespace adbg
