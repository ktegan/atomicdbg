// Each worker takes a subtree from the shared list (work.h). When another
// worker is idle, it gives part of its subtree away. A round ends when every
// worker is idle. The explorer then merges what the workers found (later
// writes' values, certifications, outcomes) and starts the next round. The
// table of graphs is shared, so each execution graph counts once.
//
// To save a checkpoint the explorer pauses the workers: they put the rest of
// their subtrees back on the list and exit.
#include "parallel.h"

#include "checkpoint.h"
#include "snapshot.h"
#include "tables.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

// What a worker reports. Its findings are in its copy of Shared.
struct WorkerOut {
  Counts n;
  bool failed = false; // its last execution failed
  bool cut = false;    // it stopped before the end of its subtree
  uint32_t outLen = 0;
  char out[1 << 16] = {}; // the failing execution's output
};

struct Coord {
  Work work;
  WorkerOut out[kMaxJobs];
  alignas(4096) Shared shared[kMaxJobs];
};
static Coord *C;

// Maps the workers' memory far below where the kernel places new mappings. The
// test's thread stacks are mapped later, and so get the same addresses as
// without --jobs. This matters because programs may hash thread-local
// addresses.
Work &work() {
  if (C) return C->work;
  int fl = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE;
  void *m = mmap((void *)0x100000000000, sizeof(Coord), PROT_READ | PROT_WRITE, fl | MAP_FIXED_NOREPLACE, -1, 0);
  if (m == MAP_FAILED) m = mmap(nullptr, sizeof(Coord), PROT_READ | PROT_WRITE, fl, -1, 0);
  if (m == MAP_FAILED) { perror("mmap"); _exit(2); }
  C = (Coord *)m; // all zero: that is how each part starts
  return C->work;
}

// ---------------------------------------------------------------- a worker
// Searches the subtree of the first `floor` choices of S, or stops with the others.
static void searchSubtree(const Test &t, uint32_t floor, const Search &r, WorkerOut &w) {
  Work &work = C->work;
  dropSnapshots(0);
  S->prefixLen = floor;
  for (;;) {
    for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= work.spawners[k];
    bool ok = runChoices(t, w.n);
    for (int k = 0; k < kMaxThreads; ++k) work.spawners[k] |= S->spawners[k];
    ++work.runs;
    if (!ok) {
      std::string out = runOutput();
      w.outLen = std::min(out.size(), sizeof w.out);
      memcpy(w.out, out.data(), w.outLen);
      w.failed = work.stop = true;
      return;
    }
    if (S->racyWordsGrew) {
      work.stop = true;
      return;
    }
    if (work.pause) {
      if (!work.putBack(floor)) w.cut = work.stop = true; // it cannot be saved
      return;
    }
    int i = lastOpenChoice(floor);
    if (i >= 0 && work.wanted()) {
      work.donate(floor);
      i = lastOpenChoice(floor);
    }
    if (i < 0) return;
    takeNextChoice(i);
    if (work.stop || r.outOfBudget(work.runs)) {
      w.cut = work.stop = true;
      return;
    }
  }
}

[[noreturn]] static void worker(const Test &t, int j, const Search &r, pid_t explorer) {
  prctl(PR_SET_PDEATHSIG, SIGKILL); // do not outlive the explorer
  if (getppid() != explorer) _exit(3);
  signal(SIGINT, SIG_IGN); // the explorer saves and stops the search
  signal(SIGTERM, SIG_IGN);
  S = &C->shared[j];
  if (!ownStates()) _exit(3);
  initWorkerRuns();
  for (uint32_t floor; C->work.take(floor);) searchSubtree(t, floor, r, C->out[j]);
  dropSnapshots(0);
  _exit(0);
}

// ---------------------------------------------------------------- the explorer
// Runs the workers until all have exited. False if one died: then it stops
// the others, which would wait for it.
static bool runWorkers(const Test &t, const Search &r) {
  fflush(nullptr);
  pid_t pids[kMaxJobs], me = getpid();
  for (int j = 0; j < O.jobs; ++j) {
    startWorkerCopy(C->shared[j]);
    C->out[j] = {};
    if ((pids[j] = fork()) == 0) worker(t, j, r, me);
  }
  bool died = false;
  for (int left = O.jobs, ws;;) {
    for (int j = 0; j < O.jobs; ++j) {
      if (!pids[j] || waitpid(pids[j], &ws, WNOHANG) == 0) continue;
      pids[j] = 0, --left;
      if (WIFEXITED(ws) && WEXITSTATUS(ws) == 0) continue;
      for (int k = 0; k < O.jobs && !died; ++k)
        if (pids[k]) kill(pids[k], SIGKILL);
      died = true;
    }
    if (!left) return !died;
    if (checkpointDue()) C->work.pause = true;
    timespec ts{0, 50000000};
    nanosleep(&ts, nullptr);
  }
}

// Makes worker j's failure the result in S. What all workers counted stays.
static void adoptFailure(int j) {
  static_cast<ExecOut &>(*S) = C->shared[j];
  std::copy_n(C->shared[j].events, S->nevents, S->events);
  std::copy_n(C->shared[j].locs, S->nlocs, S->locs);
  setRunOutput(C->out[j].out, C->out[j].outLen);
}

void searchParallel(const Test &t, Search &r) {
  if (!r.resumed) work().addWholeTree();
  r.resumed = false;
  for (;;) {
    work().startRound(r.n.runs());
    bool ok = runWorkers(t, r), cut = false;
    int failed = -1;
    for (int j = 0; j < O.jobs; ++j) {
      const WorkerOut &w = C->out[j];
      r.n.add(w.n);
      cut |= w.cut;
      if (w.failed && failed < 0) failed = j;
      mergeWorker(C->shared[j]);
    }
    if (failed >= 0) {
      adoptFailure(failed);
      r.failed = true;
      return;
    }
    if (!ok) {
      static_cast<ExecOut &>(*S) = {};
      snprintf(S->msg, sizeof S->msg, "a --jobs worker process died");
      setRunOutput("", 0);
      r.failed = true;
      return;
    }
    if (startAgain(r)) {
      work().addWholeTree();
      continue;
    }
    if (cut) return;
    if (!work().finished()) { // paused: the list holds the rest of the round
      saveCheckpoint(t, r);
      continue;
    }
    if (!nextRound(r)) { r.boundComplete = true; return; }
    work().addWholeTree();
  }
}

} // namespace adbg
