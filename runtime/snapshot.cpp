#include "snapshot.h"

#include "raw.h"
#include "shared.h"
#include "switch.h"

#include <cmath>
#include <csignal>
#include <cstring>
#include <linux/futex.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

// ---------------------------------------------------------------- in an execution
void endWithExplorer() {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (rawCall(SYS_getppid) != S->explorer) rawCall(SYS_exit_group, 3);
}

// Makes room for a snapshot: drops the one whose loss costs least, close to
// its neighbours and far from here.
static bool thinSnaps() {
  if (S->ndead == kMaxSnaps) return false;
  uint32_t best = 0;
  double least = HUGE_VAL;
  for (uint32_t i = 0; i + 1 < S->nsnaps; ++i) {
    double cost = double(S->snaps[i + 1].nevents - (i ? S->snaps[i - 1].nevents : 0)) / (S->nevents - S->snaps[i].nevents + 1);
    if (cost < least) least = cost, best = i;
  }
  rawCall(SYS_kill, S->snaps[best].pid, SIGKILL);
  S->dead[S->ndead++] = S->snaps[best].pid;
  std::copy(S->snaps + best + 1, S->snaps + S->nsnaps--, S->snaps + best);
  return true;
}

// What the execution has put in shared memory and in its output.
struct Saved {
  ExecOut out;
  alignas(Event) char events[sizeof(Event) * kMaxEvents];
  LocInfo locs[kMaxLocs];
  char text[1 << 14];
  long len;

  // False if there is too much output.
  bool save() {
    len = rawCall(SYS_lseek, 1, 0, SEEK_END);
    if (len < 0 || len > (long)sizeof text || rawCall(SYS_pread64, 1, (long)text, len, 0) != len) return false;
    out = *S;
    memcpy(events, S->events, S->nevents * sizeof(Event));
    std::copy(S->locs, S->locs + S->nlocs, locs);
    return true;
  }
  void restore() const {
    static_cast<ExecOut &>(*S) = out;
    memcpy(S->events, events, out.nevents * sizeof(Event));
    std::copy(locs, locs + out.nlocs, S->locs);
    rawCall(SYS_ftruncate, 1, 0);
    rawCall(SYS_pwrite64, 1, (long)text, len, 0);
    rawCall(SYS_lseek, 1, len, SEEK_SET);
  }
};
// Bytes: ExecOut has nonzero defaults, so a Saved would take room in the binary.
alignas(Saved) static char savedBytes[sizeof(Saved)];

void leaveSnapshot(uint32_t depth) {
  if (!oneKernelThread) return;
  Saved &saved = reinterpret_cast<Saved &>(savedBytes);
  if (S->nsnaps == kMaxSnaps && !thinSnaps()) return;
  if (!saved.save()) return;
  uint64_t used = 0;
  for (uint32_t i = 0; i < S->nsnaps; ++i) used |= 1ull << S->snaps[i].slot;
  uint32_t slot = __builtin_ctzll(~used);
  int *go = &S->go[slot];
  *go = GoWait;
  // The copies are the explorer's children. fork() would free the other threads' stacks.
  auto copy = [] {
    long pid = rawCall(SYS_clone, CLONE_PARENT | SIGCHLD);
    if (!pid) endWithExplorer();
    return (int)pid;
  };
  if (int pid = copy()) {
    if (pid > 0) S->snaps[S->nsnaps++] = {pid, depth, saved.out.nevents, slot};
    return;
  }
  for (;;) {
    waitWhile(go, GoWait);
    if (*go == GoRun) break;
    *go = GoWait;
    int pid = copy();
    if (!pid) break;
    setFlag(&S->runner, pid);
  }
  saved.restore();
  alarm(O.timeoutSec);
}

// ---------------------------------------------------------------- in the explorer
// Children that ended, or will at once, to wait for. Not on the heap: see
// runChoices in search.h.
static pid_t exiting[64];
static int nexiting;

void reapLater(pid_t p) {
  if (nexiting < 64) exiting[nexiting++] = p;
  else waitpid(p, nullptr, 0);
}

void reapEnded() {
  for (int i = 0; i < nexiting;)
    if (waitpid(exiting[i], nullptr, WNOHANG) != 0) exiting[i] = exiting[--nexiting];
    else ++i;
}

void dropSnapshots(uint32_t depth) {
  for (; S->nsnaps && S->snaps[S->nsnaps - 1].depth >= depth; --S->nsnaps) {
    kill(S->snaps[S->nsnaps - 1].pid, SIGKILL);
    reapLater(S->snaps[S->nsnaps - 1].pid);
  }
}

pid_t startFromSnapshot() {
  bool certifying = S->mode == Mode::Certify;
  for (; S->ndead; --S->ndead) waitpid(S->dead[S->ndead - 1], nullptr, 0);
  uint32_t end = certifying ? S->certReq.n0 : S->prefixLen, k = S->nsnaps;
  if (!certifying) dropSnapshots(end), k = S->nsnaps;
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
  if (!certifying && s.depth + 1 == end && c.idx + 1 == c.count) { // the last run that needs it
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

} // namespace adbg
