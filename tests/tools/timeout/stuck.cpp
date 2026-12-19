#include <atomicdbg.h>
#include <signal.h>
#include <unistd.h>
// The child blocks SIGALRM, so only the parent can end it.
ADBG_TEST(stuck) {
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGALRM);
  sigprocmask(SIG_BLOCK, &s, nullptr);
  for (;;) pause();
}
