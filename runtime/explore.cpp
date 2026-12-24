// The search: runs executions depth-first, in rounds and with a rising bound.
#include "explore.h"

#include "analysis.h"
#include "graph.h"
#include "offers.h"
#include "report.h"
#include "snapshot.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

std::string readFd(int fd) {
  std::string s;
  char buf[4096];
  for (off_t off = 0;;) {
    ssize_t n = pread(fd, buf, sizeof buf, off);
    if (n <= 0) break;
    s.append(buf, n);
    off += n;
  }
  return s;
}

static void writeCoverage() {
  if (O.coverage.empty()) return;
  FILE *f = fopen(O.coverage.c_str(), "a");
  if (!f) return;
  for (const char *c : S->covered)
    if (c) fprintf(f, "%s\n", c);
  fclose(f);
}

double now() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

// --model c++: merges the values found in this round into those offered;
// true if some load could take a new one. If none could, another round would
// only repeat this one.
bool mergeOffers() {
  bool grew = false;
  for (const OfferSet &f : S->newOffers)
    for (uint32_t i = 0; f.addr && i < f.n; ++i)
      grew |= addValue(S->offers, f.addr, f.size, f.vals[i], f.tids[i]) && isAsked(f.addr, f.size, f.tids[i]);
  memset(S->newOffers, 0, sizeof S->newOffers);
  return grew;
}

constexpr int kCertRuns = 64; // executions one certification may try
uint64_t certRuns, certifications;
Discarded discarded[32];
void noteDiscarded(const char *why, uint64_t n) {
  for (Discarded &d : discarded)
    if (!d.n || !strcmp(d.why, why)) {
      if (!d.n) snprintf(d.why, sizeof d.why, "%s", why);
      d.n += n;
      return;
    }
}

// A child may die or hang with promises open, where its own handlers cannot
// help. For example, a stray write through a promised pointer can wreck its
// stack. Such a failure would count only once the promises are kept, and they
// cannot be.
static void unconfirmed() {
  if (!S->promisesOpen) return;
  S->status = StDiscarded;
  S->capped |= CapUnconfirmed;
  snprintf(S->msg, sizeof S->msg, "a promised value was never written (the execution ended unexpectedly)");
}

// The test runs on the explorer's stack, below runOne's frame. Its stack
// variables must have the same addresses in every execution. But runOne has
// several callers: search, certify, and the --jobs workers. So runOne starts
// the child at this fixed address.
char *runBase;

// Children that ended, or will at once, for runOne to wait for. Not on the
// heap (see certify).
static pid_t exiting[64];
static int nexiting;
static void reapLater(pid_t p) {
  if (nexiting < 64) exiting[nexiting++] = p;
  else waitpid(p, nullptr, 0);
}

void dropSnaps(uint32_t depth) { // those taken at choice `depth` or later
  for (; S->nsnaps && S->snaps[S->nsnaps - 1].depth >= depth; --S->nsnaps) {
    kill(S->snaps[S->nsnaps - 1].pid, SIGKILL);
    reapLater(S->snaps[S->nsnaps - 1].pid);
  }
}

// Starts the next run from the deepest snapshot on its path. -1: there is none.
static pid_t startFromSnap() {
  for (; S->ndead; --S->ndead) waitpid(S->dead[S->ndead - 1], nullptr, 0);
  uint32_t end = S->certifying ? S->certReq.n0 : S->prefixLen, k = S->nsnaps;
  if (!S->certifying) dropSnaps(end), k = S->nsnaps;
  while (k && S->snaps[k - 1].depth >= end) --k;
  // Something else, such as the kernel when memory runs out, may have killed a copy.
  auto gone = [&] {
    if (waitpid(S->snaps[k - 1].pid, nullptr, WNOHANG) == 0) return false;
    std::copy(S->snaps + k, S->snaps + S->nsnaps--, S->snaps + k - 1);
    return true;
  };
  while (k && gone()) --k;
  if (!k) return -1;
  Snap s = S->snaps[k - 1];
  const Choice &c = S->choices[s.depth];
  if (!S->certifying && s.depth + 1 == end && c.idx + 1 == c.count) { // the last run that needs it
    --S->nsnaps;
    setFlag(&S->go[s.slot], GoRun);
    return s.pid;
  }
  S->runner = 0;
  setFlag(&S->go[s.slot], GoFork);
  while (!__atomic_load_n(&S->runner, __ATOMIC_ACQUIRE)) {
    timespec second{1, 0};
    rawCall(SYS_futex, (long)&S->runner, FUTEX_WAIT, 0, (long)&second);
    if (!S->runner && gone()) return -1;
  }
  return S->runner;
}

// Runs one execution with the current choice prefix.
void runOne(const Test &t, int outFd) {
  static_cast<ExecOut &>(*S) = {};
  S->explorer = getpid();
  ftruncate(outFd, 0);
  fflush(stdout);
  if (doneFd[0] < 0 && pipe2(doneFd, O_NONBLOCK) != 0) doneFd[0] = doneFd[1] = -1;
  for (int i = 0; i < nexiting;)
    if (waitpid(exiting[i], nullptr, WNOHANG) != 0) exiting[i] = exiting[--nexiting];
    else ++i;
  char *frame = (char *)__builtin_frame_address(0);
  if (frame <= runBase) {
    S->status = StError;
    snprintf(S->msg, sizeof S->msg, "the explorer's stack is deeper than %zu bytes", kRunDepth);
    return;
  }
  volatile char *pad = (char *)alloca(frame - runBase);
  pad[0] = 0;
  pid_t pid = startFromSnap();
  if (pid < 0 && (pid = fork()) == 0) runChild(t, outFd);
  // Pids from other children (one killed just after it wrote) are skipped.
  auto doneNow = [&] {
    bool mine = false;
    for (pid_t who; read(doneFd[0], &who, sizeof who) == sizeof who;) mine |= who == pid;
    return mine;
  };
  if (int pfd = doneFd[0] < 0 ? -1 : (int)syscall(SYS_pidfd_open, pid, 0); pfd >= 0) {
    pollfd p[2] = {{doneFd[0], POLLIN, 0}, {pfd, POLLIN, 0}};
    // The child's alarm normally ends it; this catches a child stuck where
    // the alarm cannot (its handler is not async-signal-safe).
    int ms = O.timeoutSec > 0 ? (O.timeoutSec + 10) * 1000 : -1, n;
    bool done = false;
    do {
      while ((n = poll(p, 2, ms)) < 0 && errno == EINTR) {}
      done = n > 0 && doneNow();
    } while (n > 0 && !done && !(p[1].revents & POLLIN));
    close(pfd);
    if (n == 0) {
      kill(pid, SIGKILL);
      waitpid(pid, nullptr, 0);
      S->status = StHang;
      snprintf(S->msg, sizeof S->msg, "execution did not finish within the timeout and was killed");
      unconfirmed();
      return;
    }
    if (done) {
      reapLater(pid);
      if (S->status == StError && S->msg[0] == 0) snprintf(S->msg, sizeof S->msg, "execution signalled its end without a result");
      return;
    }
  }
  int ws = 0;
  waitpid(pid, &ws, 0);
  if (doneFd[0] >= 0) doneNow();
  if (S->status == StError && S->msg[0] == 0) {
    snprintf(S->msg, sizeof S->msg, "execution ended unexpectedly (%s)",
             WIFSIGNALED(ws) ? strsignal(WTERMSIG(ws)) : "exit without finishing the test");
    unconfirmed();
  }
}

// Adds a set of early stores with which a certification succeeded. False if
// it succeeded without any, or if the set does not fit.
static bool addEarlySet(CertEntry &c, const EarlySet &a) {
  if (!a.n || a.n > kMaxEarly) return false;
  auto has = [](const EarlySet &s, const EarlyStore &x) {
    return std::any_of(s.s, s.s + s.n, [&](const EarlyStore &y) { return !memcmp(&x, &y, sizeof x); });
  };
  for (uint32_t i = 0; i < c.nsets; ++i)
    if (std::all_of(c.sets[i].s, c.sets[i].s + c.sets[i].n, [&](const EarlyStore &x) { return has(a, x); })) return true;
  if (c.nsets == kMaxEarlySets) return false;
  c.sets[c.nsets++] = a;
  return true;
}

// The choices with which a thread wrote a promised value alone. A similar
// certification tries them first, as one success is enough. Not on the heap
// (see certify).
struct Witness { uint64_t like; uint32_t n; Choice c[24]; };
static Witness witnesses[1024];

// Decides the certification an execution stopped for after `stopped`
// choices (see certified): replays the choices before the promise's first
// read, then searches the writing thread's own choices.
// The stopped execution then runs again. The states it recorded do not count
// as explored.
void certify(const Test &t, int outFd, uint32_t stopped) {
  const CertReq q = S->certReq;
  S->checkedTo = S->checkedAt;
  // Not on the heap: children inherit the explorer's heap layout, and
  // addresses identify locations across executions.
  static Choice saved[kMaxChoices];
  std::copy(S->choices + q.n0, S->choices + stopped, saved);
  uint8_t capped = S->capped;
  bool boundHit = S->boundHit, nondet = S->nondeterministic;
  uint64_t hbChecks = S->hbChecks;
  CertEntry e{q.key, 1, 0, {}};
  S->certifying = true;
  S->random = false;
  S->earlySkipped = false;
  ++certifications;
  Witness &wit = witnesses[q.like % std::size(witnesses)];
  if (wit.like == q.like) {
    std::copy(wit.c, wit.c + wit.n, S->choices + q.n0);
    S->prefixLen = q.n0 + wit.n;
    S->certEarly = false;
    runOne(t, outFd);
    ++certRuns;
    if (S->certOk) e.res = 2;
  }
  // First without early stores. If that fails, with them: every set that
  // works, or no condition if there are too many.
  for (int early = 0; early < 2 && e.res == 1 && (!early || S->earlySkipped); ++early) {
    S->certEarly = early;
    S->prefixLen = q.n0;
    for (int runs = 0;; ++runs) {
      if (runs == kCertRuns) {
        if (e.nsets) e.res = 2;
        else if (early || !S->earlySkipped) capped |= CapCert;
        break;
      }
      runOne(t, outFd);
      ++certRuns;
      if (S->certOk && !early && S->nchoices - q.n0 <= std::size(wit.c)) {
        wit.like = q.like, wit.n = S->nchoices - q.n0;
        std::copy(S->choices + q.n0, S->choices + S->nchoices, wit.c);
      }
      if (S->certOk && !addEarlySet(e, S->early)) { e.res = 2; break; }
      int i = (int)S->nchoices - 1;
      while (i >= (int)q.n0 && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      if (i < (int)q.n0) break;
      S->choices[i].idx++;
      S->prefixLen = i + 1;
    }
  }
  if (e.res == 1 && e.nsets) e.res = 3;
  S->certifying = false;
  S->capped = capped;
  S->boundHit = boundHit;
  S->nondeterministic = nondet;
  S->hbChecks = hbChecks;
  std::copy(saved, saved + (stopped - q.n0), S->choices + q.n0);
  for (uint32_t i = q.key % kMaxCerts, n = 0;; ++n, i = (i + 1) % kMaxCerts) {
    if (n == kMaxCerts) { memset(S->certs, 0, sizeof S->certs); n = 0; }
    if (!S->certs[i].key) { S->certs[i] = e; break; }
  }
}

// Depth-first search over all choices with the current preemption bound,
// until a failure, the end of the search, --max-execs or `deadline`.
static void search(const Test &t, int outFd, Search &r, double deadline) {
  if (resuming) return searchParallel(t, outFd, r, deadline);
  ++roundGen, ++searchGen;
  S->prefixLen = 0;
  S->boundHit = false;
  r.rounds = 0;
  r.complete = false;
  S->random = O.randomRuns > 0;
  if ((O.jobs > 1 || !O.checkpoint.empty()) && !S->random) return searchParallel(t, outFd, r, deadline);
  for (;;) {
    S->random = O.randomRuns > 0;
    S->seed = O.seed * 1000003 + r.execs + r.redundant;
    runOne(t, outFd);
    if (S->status == StCert) { // certify, then run the same choices again
      uint32_t stopped = S->nchoices;
      certify(t, outFd, stopped);
      S->prefixLen = stopped;
      continue;
    }
    S->checkedTo = 0;
    if (S->status != StDiscarded || S->ignoredDrop) // count executions each --ignore spec matched
      for (size_t k = 0; k < O.ignore.size(); ++k) S->ignored[k] += S->ignoredNow >> k & 1;
    if (S->status == StDiscarded) { // explored before, or no valid seq_cst order
      ++r.redundant;
      if (O.stats) noteDiscarded(S->msg);
    } else ++r.execs;
    if (S->status == StBound) ++r.pruned;
    else if (S->status != StOk && S->status != StDiscarded) { r.failed = true; return; }
    if (S->random) {
      if (O.cxx) mergeOffers();
      if (r.execs >= O.randomRuns || r.execs + r.redundant >= O.maxExecs || (deadline && now() > deadline)) return;
      S->prefixLen = 0;
      continue;
    }
    int i = (int)S->nchoices - 1;
    while (i >= 0 && S->choices[i].idx + 1 >= S->choices[i].count) --i;
    if (i < 0 && O.cxx && mergeOffers()) {
      // Search again, offering the new values.
      if (++r.rounds < kMaxRounds) { ++roundGen; S->prefixLen = 0; continue; }
      S->capped |= CapOffers;
    }
    if (i < 0) { r.complete = true; return; }
    S->choices[i].idx++;
    S->prefixLen = i + 1;
    if (r.execs + r.redundant >= O.maxExecs || (deadline && now() > deadline)) return;
  }
}

// Returns true if the test passed.
bool explore(const Test &t, int outFd) {
  memset(static_cast<TestOut *>(S), 0, sizeof(TestOut));
  certRuns = certifications = 0;
  memset(discarded, 0, sizeof discarded);
  // With --time, search with bound 0, 1, 2, ... until the budget is spent.
  double deadline = O.timeSec > 0 ? now() + O.timeSec : 0;
  if (deadline && !O.randomRuns) O.bound = 0;
  Search r;
  int done = -2;     // largest bound searched completely
  bool hit = true;   // that search was cut off by its bound
  if (!O.checkpoint.empty()) {
    noteLayout();
    if (loadCheckpoint(t, r, deadline)) done = ckDone, hit = ckHit;
    signal(SIGINT, onStopSignal);
    signal(SIGTERM, onStopSignal);
  }
  for (;;) {
    ckDone = done, ckHit = hit;
    search(t, outFd, r, deadline);
    if (r.failed) {
      std::string out = readFd(outFd);
      printReport(*S, O, t.name, r.execs, out);
      writeJson(*S, O, t.name, r.execs, r.pruned, false, out);
      writeCoverage();
      return false;
    }
    if (!r.complete || S->random) break;
    done = O.bound;
    hit = S->boundHit && done >= 0;
    if (!hit || !deadline) break;
    ++O.bound;
  }
  bool complete = done != -2, exhaustive = complete && !hit && !S->capped && !r.pruned;
  if (done >= 0) O.bound = done;
  S->boundHit = !exhaustive;
  if (!S->random && r.pruned == r.execs) {
    printf("INCOMPLETE  %s  all %lu executions were cut off (%s); nothing was checked\n", t.name,
           (unsigned long)r.execs, S->msg);
    S->status = StBound;
    writeJson(*S, O, t.name, r.execs, r.pruned, complete, "");
    return false;
  }
  for (int i = 0; i < S->nreach; ++i)
    if (!S->reach[i].hit) {
      S->status = StAssert;
      S->failSrc = S->reach[i].src;
      S->nevents = 0;
      snprintf(S->msg, sizeof S->msg, "ADBG_REACHABLE(\"%s\") was never true in %lu executions%s", S->reach[i].name,
               (unsigned long)r.execs, exhaustive ? "" : " (the search was not exhaustive)");
      printReport(*S, O, t.name, r.execs, "");
      writeJson(*S, O, t.name, r.execs, r.pruned, done != -2, "");
      return false;
    }
  S->status = StOk;
  S->nevents = 0;
  std::string lim;
  std::vector<std::string> limits;
  auto add = [&](bool on, std::string s) {
    if (on) lim += (lim.empty() ? "" : ", ") + s, limits.push_back(s);
  };
  add(hit, std::to_string(done) + " preemptions");
  add(r.pruned, std::to_string(O.maxSteps) + " operations per execution (--max-steps)");
  add(S->capped & CapStale, std::to_string(O.staleRepeat) + " stale reads in a row (--stale-repeat)");
  add(S->capped & CapSpurious, std::to_string(O.spurious) + " spurious CAS failures or wakeups in a row (--spurious)");
  add(S->capped & CapSpin, std::to_string(kSpinCap) + " continued spin loop iterations");
  add(S->capped & CapOffers, std::to_string(kMaxOfferVals) + " values per location and " + std::to_string(kMaxRounds) +
                                 " rounds for later writes (--model " + O.model + ")");
  add(S->capped & CapPromise, std::to_string(O.promiseEvents) + " events with a later write's value unwritten (--promise-events)");
  add(S->capped & CapCert, std::to_string(kCertRuns) + " executions per certification (--model " + O.model + ")");
  add(S->capped & CapLateSync, "releases not promised (racy loads and loads over 16 bytes take no promises)");
  add(S->capped & CapUnconfirmed, "executions that crashed or timed out before a later write's value was written");
  std::string how = S->random ? "random sample"
                    : exhaustive ? "exhaustive"
                    : complete && !lim.empty() ? "exhaustive up to " + lim
                    : complete ? "not exhaustive"
                    : deadline ? "--time ran out, not exhaustive"
                    : "stopped at --max-execs, not exhaustive; " + std::to_string(r.redundant) +
                          " other runs discarded as already explored or invalid";
  if (deadline && done >= 0 && !exhaustive) how += "; --time ran out at " + std::to_string(done + 1);
  printf("PASS  %s  %lu executions (%s)", t.name, (unsigned long)r.execs, how.c_str());
  if (r.pruned) printf(", %lu pruned by --max-steps", (unsigned long)r.pruned);
  printf("\n");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    if (S->ignored[k]) printf("      --ignore %s matched in %lu executions\n", O.ignore[k].c_str(), (unsigned long)S->ignored[k]);
  if (!O.hbA.empty())
    printf("      happens-before %s -> %s held in every execution (%lu checks)%s\n", O.hbA.c_str(), O.hbB.c_str(),
           (unsigned long)S->hbChecks, S->hbChecks ? "" : "  WARNING: B never executed");
  if (S->nondeterministic)
    printf("      WARNING: the test is not deterministic for a fixed schedule; results may be incomplete\n");
  // The search varies the latest choices first: cut off, it has barely varied the early ones.
  if (!S->random && !complete)
    printf("      WARNING: the search was cut off and varied mostly the executions' last choices; "
           "--random N samples them all\n");
  if (O.stats) {
    printf("      runs: %lu executions, %lu discarded, %lu certification runs for %lu certifications\n",
           (unsigned long)r.execs, (unsigned long)r.redundant, (unsigned long)certRuns, (unsigned long)certifications);
    std::sort(std::begin(discarded), std::end(discarded), [](auto &a, auto &b) { return a.n > b.n; });
    for (const Discarded &d : discarded)
      if (d.n) printf("        %lu discarded: %s\n", (unsigned long)d.n, d.why);
  }
  if (S->noutcomes && !O.quiet) {
    printf("      %u outcome%s%s:\n", S->noutcomes, S->noutcomes == 1 ? "" : "s",
           S->outcomesFull ? " (table full, more exist)" : "");
    for (uint32_t i = 0; i < S->noutcomes; ++i) {
      const Outcome &o = S->outcomes[i];
      printf("       ");
      for (uint32_t k = 0; k < o.n; ++k) printf(" %s=%lld;", o.names[k], (long long)o.vals[k]);
      printf("\n");
    }
  }
  if (O.cxx && O.promiseAnalysis && !O.quiet) {
    int n[3] = {};
    for (const AnalysedRead &a : S->analysed)
      if (a.src) ++n[a.bits & NotAnalysed ? 2 : a.bits & NoPromises];
    printf("      promise analysis: %d reads need no later writes' values, %d may, %d not covered\n", n[1], n[0], n[2]);
    for (const AnalysedRead &a : S->analysed)
      if (a.src && a.bits & NotAnalysed) printf("        not covered: %s: %s\n", a.src, whyUnanalysed(a.src));
  }
  writeJson(*S, O, t.name, r.execs, r.pruned, complete, "", &limits, &how);
  writeCoverage();
  return true;
}

} // namespace adbg
