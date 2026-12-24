#include "run.h"

#include "interpose.h"
#include "snapshot.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace adbg {

// The test runs on the explorer's stack, below runOne's frame. Its stack
// variables must have the same addresses in every execution. But runOne has
// several callers: the search, certify, and the --jobs workers. So runOne
// starts the child at this fixed address.
static char *stackBase;
constexpr size_t kRunDepth = 1 << 20; // room for the explorer's own frames

static int outFd = -1; // the output of the current execution
static int endPipe[2] = {-1, -1}; // see reportEnd

void initRuns(void *mainFrame) {
  // 64 KB aligned: the same for command lines of slightly different length.
  stackBase = (char *)(((uintptr_t)mainFrame - kRunDepth) & ~(uintptr_t)0xffff);
  outFd = memfd_create("adbg-output", 0);
  if (pipe2(endPipe, O_NONBLOCK) != 0) endPipe[0] = endPipe[1] = -1;
}

void initWorkerRuns() {
  for (int fd : {outFd, endPipe[0], endPipe[1]}) close(fd);
  outFd = memfd_create("adbg-output", 0);
  if (pipe2(endPipe, O_NONBLOCK) != 0) endPipe[0] = endPipe[1] = -1;
}

const void *runStack() { return stackBase; }

std::string runOutput() {
  std::string s;
  char buf[4096];
  for (ssize_t n; (n = pread(outFd, buf, sizeof buf, s.size())) > 0;) s.append(buf, n);
  return s;
}

void setRunOutput(const char *text, size_t n) {
  ftruncate(outFd, 0);
  pwrite(outFd, text, n, 0);
}

void reportEnd() {
  pid_t me = (pid_t)REAL(syscall)(SYS_getpid);
  if (endPipe[1] >= 0) REAL(syscall)(SYS_write, endPipe[1], &me, sizeof me);
}

// Whether child pid has reported its end. Reports of other children (one
// killed just after its report) are skipped.
static bool reported(pid_t pid) {
  bool mine = false;
  for (pid_t who; endPipe[0] >= 0 && read(endPipe[0], &who, sizeof who) == sizeof who;) mine |= who == pid;
  return mine;
}

enum class End { Reported, Exited, Stuck };

// Waits until child pid reports its end or exits. The child's alarm normally
// ends it in time. The timeout here catches a child stuck where the alarm
// cannot help, as its handler is not async-signal-safe.
static End await(pid_t pid) {
  int pfd = endPipe[0] < 0 ? -1 : (int)syscall(SYS_pidfd_open, pid, 0);
  if (pfd < 0) return End::Exited;
  pollfd p[2] = {{endPipe[0], POLLIN, 0}, {pfd, POLLIN, 0}};
  int ms = O.timeoutSec > 0 ? (O.timeoutSec + 10) * 1000 : -1, n;
  bool done = false;
  do {
    while ((n = poll(p, 2, ms)) < 0 && errno == EINTR) {}
    done = n > 0 && reported(pid);
  } while (n > 0 && !done && !(p[1].revents & POLLIN));
  close(pfd);
  return n == 0 ? End::Stuck : done ? End::Reported : End::Exited;
}

// The child died or hung where its own handlers cannot help. With promises
// open, for example, a stray write through a promised pointer can wreck its
// stack. Such a failure would count only once the promises are kept, and they
// cannot be.
static void unexpectedEnd() {
  if (!S->promisesOpen) return;
  S->status = StDiscarded;
  S->capped |= CapUnconfirmed;
  snprintf(S->msg, sizeof S->msg, "a promised value was never written (the execution ended unexpectedly)");
}

void runOne(const Test &t) {
  static_cast<ExecOut &>(*S) = {};
  S->explorer = getpid();
  ftruncate(outFd, 0);
  fflush(stdout);
  reapEnded();
  char *frame = (char *)__builtin_frame_address(0);
  if (frame <= stackBase) {
    S->status = StError;
    snprintf(S->msg, sizeof S->msg, "the explorer's stack is deeper than %zu bytes", kRunDepth);
    return;
  }
  volatile char *pad = (char *)alloca(frame - stackBase);
  pad[0] = 0;
  pid_t pid = startFromSnapshot();
  if (pid < 0 && (pid = fork()) == 0) runChild(t, outFd);
  End end = await(pid);
  if (end == End::Reported) {
    reapLater(pid);
    if (S->status == StError && !S->msg[0]) snprintf(S->msg, sizeof S->msg, "execution signalled its end without a result");
    return;
  }
  if (end == End::Stuck) kill(pid, SIGKILL);
  int ws = 0;
  waitpid(pid, &ws, 0);
  if (end == End::Stuck) {
    S->status = StHang;
    snprintf(S->msg, sizeof S->msg, "execution did not finish within the timeout and was killed");
    return unexpectedEnd();
  }
  reported(pid);
  if (S->status == StError && !S->msg[0]) {
    snprintf(S->msg, sizeof S->msg, "execution ended unexpectedly (%s)",
             WIFSIGNALED(ws) ? strsignal(WTERMSIG(ws)) : "exit without finishing the test");
    unexpectedEnd();
  }
}

} // namespace adbg
