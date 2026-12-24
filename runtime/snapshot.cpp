// Switches between threads, makes choices, and leaves stopped copies of the
// execution from which later runs start.
#include "snapshot.h"

#include "execution.h"
#include "interpose.h"

#include <climits>
#include <cmath>
#include <linux/futex.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

uint64_t choiceHash;
std::mt19937_64 rng;

// Switching threads. pthread_create gives each test thread its stack and its
// thread-local storage. On x86-64 the first thread's kernel thread then runs
// them all: a switch changes the stack pointer and the FS register, which
// points to the thread-local storage. The new kernel threads stop at once and
// never run again. Elsewhere each thread keeps its kernel thread and waits for
// g_turn.
#ifdef __x86_64__
extern "C" {
// Saves the current thread, its stack pointer in *sp, and continues the thread saved as `to`.
void adbgSwitch(void **sp, void *to);
// Saves the current thread the same way, sets *saved, and stops the kernel
// thread. It no longer uses the stack once *saved is set.
void adbgPark(void **sp, int *saved);
}
asm(R"(
.pushsection .text
.macro ADBG_SAVE
  push %rbx
  push %rbp
  push %r12
  push %r13
  push %r14
  push %r15
  sub $8, %rsp
  stmxcsr (%rsp)
  fnstcw 4(%rsp)
  rdfsbase %rax
  push %rax
  mov %rsp, (%rdi)
.endm
.globl adbgSwitch
.hidden adbgSwitch
.type adbgSwitch, @function
adbgSwitch:
  ADBG_SAVE
  mov %rsi, %rsp
  pop %rax
  wrfsbase %rax
  ldmxcsr (%rsp)
  fldcw 4(%rsp)
  add $8, %rsp
  pop %r15
  pop %r14
  pop %r13
  pop %r12
  pop %rbp
  pop %rbx
  ret
.size adbgSwitch, . - adbgSwitch
.globl adbgPark
.hidden adbgPark
.type adbgPark, @function
adbgPark:
  ADBG_SAVE
  movl $1, (%rsi)
  mov %rsi, %rdi       # futex(saved, FUTEX_WAKE, 1)
  mov $1, %esi
  mov $1, %edx
  mov $202, %eax
  syscall
1:
  mov $34, %eax        # pause()
  syscall
  jmp 1b
.size adbgPark, . - adbgPark
.popsection
)");
// HWCAP2_FSGSBASE: the kernel allows wrfsbase. ADBG_KERNEL_THREADS is for testing the other way.
const bool oneKernelThread = getauxval(AT_HWCAP2) & 2 && !getenv("ADBG_KERNEL_THREADS");
#else
void adbgSwitch(void **, void *) {}
void adbgPark(void **, int *) {}
#endif

long rawCall(long nr, long a, long b, long c, long d) { return REAL(syscall)(nr, a, b, c, d, 0L, 0L); }
void waitWhile(int *f, int v) {
  while (__atomic_load_n(f, __ATOMIC_ACQUIRE) == v) rawCall(SYS_futex, (long)f, FUTEX_WAIT, v);
}

static void futexWait(int v) {
  REAL(syscall)(SYS_futex, (int *)&g_turn, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0);
}

static void giveTurn(int id) {
  g_turn.store(id, std::memory_order_release);
  REAL(syscall)(SYS_futex, (int *)&g_turn, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

static void waitTurn(int id) {
  for (int v; (v = g_turn.load(std::memory_order_acquire)) != id;) futexWait(v);
}

void switchTo(Thread *next) {
  Thread *t = self;
  if (oneKernelThread) return adbgSwitch(&t->sp, next->sp);
  giveTurn(next->id);
  if (t->st != Finished) waitTurn(t->id);
}

// A new thread waits here to be switched to for the first time.
void waitFirstTurn() {
  if (!oneKernelThread) return waitTurn(self->id);
  uint64_t all = ~0ull; // signals go to the kernel thread that runs
  rawCall(SYS_rt_sigprocmask, SIG_BLOCK, (long)&all, 0, sizeof all);
  adbgPark(&self->sp, &self->saved);
}

// Wakes all waiters: a copy just killed may still wait on the slot of the one that is meant.
void setFlag(int *f, int v) {
  __atomic_store_n(f, v, __ATOMIC_RELEASE);
  rawCall(SYS_futex, (long)f, FUTEX_WAKE, INT_MAX);
}

// Ends this process when the explorer ends, or now if it has.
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

// Leaves a stopped copy of this process, so that later runs need not replay
// the choices before `depth`. Returns in this execution, and in each run that
// starts from the copy. It needs all threads on this kernel thread.
static void snapshot(uint32_t depth) {
  // What the execution has put in shared memory and in its output.
  static ExecOut out;
  static Event events[kMaxEvents];
  static LocInfo locs[kMaxLocs];
  static char text[1 << 14];
  if (S->nsnaps == kMaxSnaps && !thinSnaps()) return;
  long len = rawCall(SYS_lseek, 1, 0, SEEK_END);
  if (len < 0 || len > (long)sizeof text || rawCall(SYS_pread64, 1, (long)text, len, 0) != len) return;
  out = *S;
  std::copy(S->events, S->events + S->nevents, events);
  std::copy(S->locs, S->locs + S->nlocs, locs);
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
    if (pid > 0) S->snaps[S->nsnaps++] = {pid, depth, out.nevents, slot};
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
  static_cast<ExecOut &>(*S) = out;
  std::copy(events, events + out.nevents, S->events);
  std::copy(locs, locs + out.nlocs, S->locs);
  rawCall(SYS_ftruncate, 1, 0);
  rawCall(SYS_pwrite64, 1, (long)text, len, 0);
  rawCall(SYS_lseek, 1, len, SEEK_SET);
  alarm(O.timeoutSec);
}

uint32_t choose(uint32_t n, uint8_t kind) {
  if (n <= 1) return 0;
  uint32_t i = S->nchoices;
  if (i >= kMaxChoices) finish(StBound, nullptr, "too many choices in one execution");
  // Later runs differ here if this choice is new, or replayed with alternatives left.
  if (oneKernelThread && !S->random && !S->certifying && (i >= S->prefixLen || S->choices[i].idx + 1 < S->choices[i].count)) snapshot(i);
  uint32_t idx;
  if (i < S->prefixLen) {
    idx = S->choices[i].idx;
    if (S->choices[i].count != n || S->choices[i].kind != kind) {
      S->nondeterministic = true;
      if (idx >= n) idx = 0;
    }
  } else {
    idx = S->random ? rng() % n : 0;
  }
  S->choices[i] = {idx, n, kind};
  S->nchoices = i + 1;
  choiceHash = mix(choiceHash, idx | (uint64_t)n << 32 | (uint64_t)kind << 60);
  if (kind != ChSched && self) self->branched = true;
  return idx;
}

} // namespace adbg
