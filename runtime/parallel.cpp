// --jobs N: the search runs in N worker processes. Each takes a subtree (a
// choice prefix) from a shared stack. When another worker is idle, it gives
// away the other choices at its shallowest open choice point. A round ends
// when every worker is idle. The explorer then merges what the workers found
// (later writes' values, certifications, outcomes) and starts the next round.
// The table `found` is shared, so each execution graph counts once. Workers do
// not allocate on the heap, because executions forked from any of them must see
// the same addresses.
//
// --checkpoint FILE: the explorer saves the search to FILE every
// --checkpoint-every seconds, and on SIGINT or SIGTERM. The workers first put
// the rest of their subtrees back on the stack and stop. The explorer then
// goes on, or exits after a signal. The same command resumes from FILE.
#include "explore.h"

#include "analysis.h"
#include "graph.h"
#include "offers.h"
#include "snapshot.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <malloc.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

constexpr uint32_t kMaxItems = 1 << 16, kPool = 1 << 22;
struct Item { uint32_t off, len; }; // prefix: pool[off, off + len)
struct WorkerOut {
  uint64_t execs, pruned, redundant, certRuns, certifications;
  bool failed, cut; // cut: --max-execs or --time stopped it
  Discarded discarded[32];
  uint32_t outLen;
  char out[1 << 16]; // the failing execution's output
};
struct Coord {
  std::atomic<int> lock;
  int idle;
  bool finished, stop, pause;
  std::atomic<uint64_t> runs;
  std::atomic<uint32_t> spawners[kMaxThreads];
  uint32_t nitems, poolUsed; // the items' prefixes lie in pool in stack order
  Item items[kMaxItems];
  WorkerOut out[kMaxJobs];
  Choice pool[kPool];
};
static Coord *C;
static Shared *Sw[kMaxJobs];
static volatile sig_atomic_t stopSignal; // SIGINT or SIGTERM: save the checkpoint and exit

static void lockC() {
  for (int z = 0; !C->lock.compare_exchange_weak(z, 1, std::memory_order_acquire); z = 0) sched_yield();
}
static void unlockC() { C->lock.store(0, std::memory_order_release); }

// Pushes the prefix S->choices[0, d) followed by choice d with index k; false if full.
static bool pushItem(uint32_t d, uint32_t k) {
  if (C->nitems == kMaxItems || C->poolUsed + d + 1 > kPool) return false;
  Item &it = C->items[C->nitems++];
  it = {C->poolUsed, d + 1};
  Choice *c = C->pool + it.off;
  std::copy(S->choices, S->choices + d + 1, c);
  c[d].idx = k;
  C->poolUsed += d + 1;
  return true;
}

// Takes an item into S->choices; false when the round is over or stopped.
static bool takeItem(uint32_t &len) {
  lockC();
  ++C->idle;
  for (;;) {
    if (C->stop || C->finished || C->pause) break;
    if (C->nitems) {
      const Item &it = C->items[--C->nitems];
      std::copy(C->pool + it.off, C->pool + it.off + it.len, S->choices);
      len = it.len;
      C->poolUsed = it.off;
      --C->idle;
      unlockC();
      return true;
    }
    if (C->idle == O.jobs) { C->finished = true; break; }
    unlockC();
    timespec ts{0, 100000};
    nanosleep(&ts, nullptr);
    lockC();
  }
  unlockC();
  return false;
}

// Gives away the other choices at the shallowest open choice point at or
// below floor; the worker keeps the current one and no longer backtracks
// above it.
static void donate(uint32_t &floor) {
  lockC();
  for (uint32_t d = floor; d < S->nchoices; ++d) {
    const Choice &c = S->choices[d];
    if (c.idx + 1 >= c.count) continue;
    uint32_t n0 = C->nitems, p0 = C->poolUsed;
    bool ok = true;
    for (uint32_t k = c.count - 1; ok && k > c.idx; --k) ok = pushItem(d, k);
    if (ok) floor = d + 1;
    else C->nitems = n0, C->poolUsed = p0;
    break;
  }
  unlockC();
}

[[noreturn]] static void worker(const Test &t, int j, double deadline, pid_t explorer) {
  prctl(PR_SET_PDEATHSIG, SIGKILL); // do not outlive the explorer
  if (getppid() != explorer) _exit(3);
  signal(SIGINT, SIG_IGN); // the explorer saves and stops the search
  signal(SIGTERM, SIG_IGN);
  S = Sw[j];
  // The worker's own state cache, in place of the explorer's: the same layout.
  if (mmap(visited, sizeof(Visited) * kVisited, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED)
    _exit(3);
  if (doneFd[0] >= 0) close(doneFd[0]), close(doneFd[1]), doneFd[0] = doneFd[1] = -1;
  int outFd = memfd_create("adbg-output", 0);
  WorkerOut &w = C->out[j];
  certRuns = certifications = 0;
  memset(discarded, 0, sizeof discarded);
  uint32_t floor;
  while (takeItem(floor)) {
    dropSnaps(0);
    S->prefixLen = floor;
    for (;;) {
      for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= C->spawners[k].load(std::memory_order_relaxed);
      runOne(t, outFd);
      for (int k = 0; k < kMaxThreads; ++k) C->spawners[k].fetch_or(S->spawners[k], std::memory_order_relaxed);
      if (S->status == StCert) {
        uint32_t stopped = S->nchoices;
        certify(t, outFd, stopped);
        S->prefixLen = stopped;
        continue;
      }
      S->checkedTo = 0;
      ++C->runs;
      if (S->status != StDiscarded || S->ignoredDrop)
        for (size_t k = 0; k < O.ignore.size(); ++k) S->ignored[k] += S->ignoredNow >> k & 1;
      if (S->status == StDiscarded) {
        ++w.redundant;
        if (O.stats) noteDiscarded(S->msg);
      } else ++w.execs;
      if (S->status == StBound) ++w.pruned;
      else if (S->status != StOk && S->status != StDiscarded) {
        std::string out = readFd(outFd);
        w.outLen = std::min(out.size(), sizeof w.out);
        memcpy(w.out, out.data(), w.outLen);
        w.failed = true;
        lockC();
        C->stop = true;
        unlockC();
        goto done;
      }
      if (C->pause) { // the rest of the subtree goes back on the stack
        lockC();
        for (uint32_t d = floor; d < S->nchoices; ++d)
          for (uint32_t k = S->choices[d].idx + 1; k < S->choices[d].count; ++k)
            if (!pushItem(d, k)) C->stop = w.cut = true; // cannot be saved: the search is cut
        unlockC();
        goto done;
      }
      int i = (int)S->nchoices - 1;
      while (i >= (int)floor && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      if (i >= (int)floor && C->idle && !C->nitems) {
        donate(floor);
        while (i >= (int)floor && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      }
      if (i < (int)floor) break;
      S->choices[i].idx++;
      S->prefixLen = i + 1;
      if (C->stop || C->runs >= O.maxExecs || (deadline && now() > deadline)) {
        w.cut = true;
        lockC();
        C->stop = true;
        unlockC();
        goto done;
      }
    }
  }
done:
  w.certRuns = certRuns;
  w.certifications = certifications;
  memcpy(w.discarded, discarded, sizeof discarded);
  _exit(0);
}

// Adds a worker's findings to S.
static void mergeWorker(const Shared &w) {
  S->boundHit |= w.boundHit;
  S->capped |= w.capped;
  S->nondeterministic |= w.nondeterministic;
  S->hbChecks += w.hbChecks;
  for (int k = 0; k < kMaxIgnore; ++k) S->ignored[k] += w.ignored[k];
  for (const char *c : w.covered)
    for (size_t h = (uintptr_t)c >> 3, n = 0; c && n < kMaxLocs; ++h, ++n) {
      const char *&d = S->covered[h % kMaxLocs];
      if (d == c) break;
      if (!d) { d = c; break; }
    }
  for (const AnalysedRead &a : w.analysed)
    if (a.src) noteRead(a.src, a.bits);
  for (int i = 0; i < w.nreach; ++i) {
    int k = 0;
    while (k < S->nreach && S->reach[k].name != w.reach[i].name) ++k;
    if (k < S->nreach) S->reach[k].hit |= w.reach[i].hit;
    else if (S->nreach < kMaxReach) S->reach[S->nreach++] = w.reach[i];
  }
  for (uint32_t i = 0; i < w.noutcomes; ++i) addOutcome(w.outcomes[i]);
  S->outcomesFull |= w.outcomesFull;
  for (const WideVal &v : w.wide)
    if (WideVal *d = v.key ? wideSlot(v.key) : nullptr; d && !d->key) *d = v;
  for (const CertEntry &c : w.certs)
    for (uint32_t i = c.key % kMaxCerts, n = 0; c.key && n < kMaxCerts; ++n, i = (i + 1) % kMaxCerts) {
      if (S->certs[i].key == c.key) break;
      if (!S->certs[i].key) { S->certs[i] = c; break; }
    }
  for (const OfferSet &f : w.newOffers)
    for (uint32_t i = 0; f.addr && i < f.n; ++i) addValue(S->newOffers, f.addr, f.size, f.vals[i], f.tids[i]);
  for (const Asked &x : w.asked)
    if (x.addr) noteAsked(x.addr, x.size, x.tids);
  S->askedFull |= w.askedFull;
  for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= w.spawners[k];
}

// The checkpoint: the search state between explore's bounds and rounds.
struct Checkpoint {
  char magic[8];
  char test[256];
  uint64_t layout[5];   // addresses that executions depend on; must match to resume
  uint64_t args;        // hash of Options::fixedArgs; must match too
  int bound, done;      // explore: the bound being searched, the largest searched completely
  bool hit;
  Search r;
  uint32_t roundGen, searchGen;
  double left;          // --time seconds left
  uint64_t certRuns, certifications;
  uint32_t nitems, poolUsed;
};
constexpr char kMagic[8] = "adbgck4";
int ckDone = -2;
bool ckHit = true;
bool resuming;
static uint64_t layout[5];

// Maps the workers' memory far below where the kernel places new mappings. The
// test's thread stacks are mapped later, and so get the same addresses as
// without --jobs. This matters because programs may hash thread-local
// addresses.
static void mapWorkers() {
  if (C) return;
  size_t nc = (sizeof(Coord) + 4095) & ~(size_t)4095, n = nc + sizeof(Shared) * kMaxJobs;
  int fl = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE;
  char *m = (char *)mmap((void *)0x100000000000, n, PROT_READ | PROT_WRITE, fl | MAP_FIXED_NOREPLACE, -1, 0);
  if (m == MAP_FAILED) m = (char *)mmap(nullptr, n, PROT_READ | PROT_WRITE, fl, -1, 0);
  if (m == MAP_FAILED) { perror("mmap"); _exit(2); }
  C = (Coord *)m;
  for (int j = 0; j < kMaxJobs; ++j) Sw[j] = (Shared *)(m + nc + j * sizeof(Shared));
}

void noteLayout() {
  mapWorkers();
  void *m = malloc(64), *pm = mmap(nullptr, 1 << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  layout[0] = (uint64_t)runBase, layout[1] = (uint64_t)sbrk(0), layout[2] = (uint64_t)m, layout[3] = (uint64_t)&noteLayout;
  layout[4] = (uint64_t)pm;
  free(m);
  munmap(pm, 1 << 20);
}

static bool writeAll(int fd, const void *p, size_t n) {
  for (const char *c = (const char *)p; n;) {
    ssize_t k = write(fd, c, n);
    if (k <= 0) return false;
    c += k, n -= k;
  }
  return true;
}
static bool readAll(int fd, void *p, size_t n) {
  for (char *c = (char *)p; n;) {
    ssize_t k = read(fd, c, n);
    if (k <= 0) return false;
    c += k, n -= k;
  }
  return true;
}

static void saveCheckpoint(const Test &t, const Search &r, double deadline) {
  Checkpoint h{};
  memcpy(h.magic, kMagic, sizeof kMagic);
  snprintf(h.test, sizeof h.test, "%s", t.name);
  memcpy(h.layout, layout, sizeof layout);
  h.args = std::hash<std::string>()(O.fixedArgs);
  h.bound = O.bound, h.done = ckDone, h.hit = ckHit, h.r = r;
  h.roundGen = roundGen, h.searchGen = searchGen;
  h.left = deadline ? deadline - now() : 0;
  h.certRuns = certRuns, h.certifications = certifications;
  h.nitems = C->nitems, h.poolUsed = C->poolUsed;
  static char tmp[4096]; // not on the heap (see the --jobs comment)
  snprintf(tmp, sizeof tmp, "%s.tmp", O.checkpoint.c_str());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  bool ok = fd >= 0 && writeAll(fd, &h, sizeof h) && writeAll(fd, S, sizeof *S) && writeAll(fd, found, sizeof(Found) * kFound) &&
            writeAll(fd, discarded, sizeof discarded) && writeAll(fd, C->items, sizeof(Item) * h.nitems) &&
            writeAll(fd, C->pool, sizeof(Choice) * h.poolUsed) && fsync(fd) == 0;
  if (fd >= 0) close(fd);
  if (!ok || rename(tmp, O.checkpoint.c_str()) != 0) fprintf(stderr, "adbg: could not write the checkpoint %s\n", O.checkpoint.c_str());
}

// Loads the checkpoint for test t if there is one; exits if it does not fit.
bool loadCheckpoint(const Test &t, Search &r, double &deadline) {
  int fd = open(O.checkpoint.c_str(), O_RDONLY);
  if (fd < 0) return false;
  static Checkpoint h;
  auto bad = [&](const char *why) {
    fprintf(stderr, "adbg: cannot resume from %s: %s\n", O.checkpoint.c_str(), why);
    _exit(2);
  };
  if (!readAll(fd, &h, sizeof h) || memcmp(h.magic, kMagic, sizeof kMagic)) bad("not a checkpoint of this version");
  if (strcmp(h.test, t.name)) bad("it is for another test");
  if (h.args != std::hash<std::string>()(O.fixedArgs)) bad("the options differ");
  if (memcmp(h.layout, layout, sizeof layout))
    bad("the memory layout differs (another build, command line or environment; runs with a checkpoint need "
        "address randomization off, which adbg sets)");
  if (!readAll(fd, S, sizeof *S) || !readAll(fd, found, sizeof(Found) * kFound) || !readAll(fd, discarded, sizeof discarded) ||
      h.nitems > kMaxItems || h.poolUsed > kPool || !readAll(fd, C->items, sizeof(Item) * h.nitems) ||
      !readAll(fd, C->pool, sizeof(Choice) * h.poolUsed))
    bad("the file is truncated");
  close(fd);
  O.bound = h.bound, ckDone = h.done, ckHit = h.hit, r = h.r;
  roundGen = h.roundGen, searchGen = h.searchGen;
  if (deadline) deadline = now() + h.left;
  certRuns = h.certRuns, certifications = h.certifications;
  C->nitems = h.nitems, C->poolUsed = h.poolUsed;
  resuming = true;
  return true;
}

void onStopSignal(int) { stopSignal = 1; }

void searchParallel(const Test &t, int outFd, Search &r, double deadline) {
  mapWorkers();
  C->runs = r.execs + r.redundant;
  bool fresh = !resuming;
  resuming = false;
  double nextSave = now() + O.checkpointSec;
  for (;;) {
    C->idle = 0;
    C->finished = C->stop = C->pause = false;
    if (fresh) C->nitems = 1, C->poolUsed = 0, C->items[0] = {0, 0};
    fresh = true;
    for (int k = 0; k < kMaxThreads; ++k) C->spawners[k] = S->spawners[k];
    memset(C->out, 0, sizeof C->out);
    fflush(nullptr);
    pid_t pids[kMaxJobs], self = getpid();
    for (int j = 0; j < O.jobs; ++j) {
      memcpy(Sw[j], S, sizeof(Shared));
      Sw[j]->hbChecks = 0;
      memset(Sw[j]->ignored, 0, sizeof Sw[j]->ignored);
      memset(Sw[j]->newOffers, 0, sizeof Sw[j]->newOffers);
      if ((pids[j] = fork()) == 0) worker(t, j, deadline, self);
    }
    bool cut = false, lost = false;
    int failed = -1;
    for (int left = O.jobs, ws; left;) {
      for (int j = 0; j < O.jobs; ++j) {
        if (!pids[j] || waitpid(pids[j], &ws, WNOHANG) == 0) continue;
        pids[j] = 0, --left;
        if (WIFEXITED(ws) && WEXITSTATUS(ws) == 0) continue;
        if (!lost) // the others would wait for it, for its lock or for it to be idle
          for (int k = 0; k < O.jobs; ++k)
            if (pids[k]) kill(pids[k], SIGKILL);
        lost = true;
      }
      if (!left) break;
      if (!O.checkpoint.empty() && !C->pause && (stopSignal || now() >= nextSave)) C->pause = true;
      timespec ts{0, 50000000};
      nanosleep(&ts, nullptr);
    }
    for (int j = 0; j < O.jobs; ++j) {
      const WorkerOut &w = C->out[j];
      r.execs += w.execs, r.pruned += w.pruned, r.redundant += w.redundant;
      certRuns += w.certRuns, certifications += w.certifications;
      for (const Discarded &d : w.discarded)
        if (d.n) noteDiscarded(d.why, d.n);
      if (w.failed && failed < 0) failed = j;
      cut |= w.cut;
      mergeWorker(*Sw[j]);
    }
    if (lost && failed < 0) {
      S->status = StError, S->nevents = 0, S->failSrc = nullptr;
      snprintf(S->msg, sizeof S->msg, "a --jobs worker process died");
      ftruncate(outFd, 0);
      r.failed = true;
      return;
    }
    if (failed >= 0) {
      uint64_t hb = S->hbChecks, ignored[kMaxIgnore];
      memcpy(ignored, S->ignored, sizeof ignored);
      memcpy(S, Sw[failed], sizeof(Shared));
      S->hbChecks = hb;
      memcpy(S->ignored, ignored, sizeof ignored);
      ftruncate(outFd, 0);
      pwrite(outFd, C->out[failed].out, C->out[failed].outLen, 0);
      r.failed = true;
      return;
    }
    if (cut) return;
    if (C->pause && !C->finished) { // saved mid-round: the items are the rest of it
      saveCheckpoint(t, r, deadline);
      if (stopSignal) {
        printf("STOPPED  %s  %lu executions so far; the same command resumes from %s\n", t.name, (unsigned long)r.execs,
               O.checkpoint.c_str());
        fflush(nullptr);
        _exit(3);
      }
      nextSave = now() + O.checkpointSec;
      fresh = false;
      continue;
    }
    if (O.cxx && mergeOffers()) {
      if (++r.rounds < kMaxRounds) { ++roundGen; continue; }
      S->capped |= CapOffers;
    }
    r.complete = true;
    return;
  }
}

} // namespace adbg
