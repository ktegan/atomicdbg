// Interposed clocks and sleeps. They use the virtual time of sched.h.
#include "execution.h"
#include "interpose.h"
#include "sched.h"

#include <poll.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>

namespace adbg {

// The thread waits until the virtual clock reaches the time.
static int sleepUntil(clockid_t c, const timespec &t) {
  sched();
  blockUntil({.kind = WSleep, .clock = c}, &t);
  return 0;
}
static int sleepFor(const timespec &d) { return sleepUntil(CLOCK_MONOTONIC, toTimespec(clockNow(CLOCK_MONOTONIC) + ns(d))); }

static bool valid(const timespec &t) { return t.tv_sec >= 0 && (uint64_t)t.tv_nsec < 1000000000; }

} // namespace adbg

using namespace adbg;

extern "C" {

int clock_gettime(clockid_t c, timespec *ts) {
  if (!interposed() || c < 0 || c >= kClocks || c == CLOCK_PROCESS_CPUTIME_ID || c == CLOCK_THREAD_CPUTIME_ID)
    return REAL(clock_gettime)(c, ts);
  *ts = toTimespec(readClock(c));
  return 0;
}

int gettimeofday(timeval *tv, void *tz) {
  if (!interposed()) return REAL(gettimeofday)(tv, tz);
  timespec ts = toTimespec(readClock(CLOCK_REALTIME));
  *tv = {ts.tv_sec, ts.tv_nsec / 1000};
  return 0;
}
time_t time(time_t *t) {
  if (!interposed()) return REAL(time)(t);
  time_t now = toTimespec(readClock(CLOCK_REALTIME)).tv_sec;
  if (t) *t = now;
  return now;
}
int timespec_get(timespec *ts, int base) {
  if (!interposed() || base != TIME_UTC) return REAL(timespec_get)(ts, base);
  *ts = toTimespec(readClock(CLOCK_REALTIME));
  return base;
}

int nanosleep(const timespec *d, timespec *rem) {
  if (!interposed()) return REAL(nanosleep)(d, rem);
  timespec t = readTime(d);
  return valid(t) ? sleepFor(t) : REAL(nanosleep)(&t, rem);
}
int clock_nanosleep(clockid_t c, int flags, const timespec *t, timespec *rem) {
  if (!interposed()) return REAL(clock_nanosleep)(c, flags, t, rem);
  timespec d = readTime(t);
  bool sleeps = c == CLOCK_REALTIME || c == CLOCK_MONOTONIC || c == CLOCK_BOOTTIME || c == CLOCK_TAI || c == CLOCK_PROCESS_CPUTIME_ID;
  if (!sleeps || !valid(d)) return REAL(clock_nanosleep)(c, flags, &d, rem); // an error
  return flags & TIMER_ABSTIME ? sleepUntil(c, d) : sleepFor(d);
}
int usleep(useconds_t us) {
  if (!interposed()) return REAL(usleep)(us);
  return sleepFor(toTimespec(us * 1000ll));
}
unsigned sleep(unsigned s) {
  if (!interposed()) return REAL(sleep)(s);
  return sleepFor({(time_t)s, 0});
}

// Sleeps, if they wait for no file. Else they run as they are.
int select(int n, fd_set *r, fd_set *w, fd_set *e, timeval *tv) {
  if (!interposed() || r || w || e || !tv || tv->tv_sec < 0 || tv->tv_usec < 0) return REAL(select)(n, r, w, e, tv);
  return sleepFor({tv->tv_sec, tv->tv_usec * 1000});
}
int poll(pollfd *fds, nfds_t n, int ms) {
  if (!interposed() || n || ms < 0) return REAL(poll)(fds, n, ms);
  return sleepFor(toTimespec(ms * 1000000ll));
}

} // extern "C"
