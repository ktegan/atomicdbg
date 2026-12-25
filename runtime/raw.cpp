#include "raw.h"

#include "interpose.h"

#include <climits>
#include <linux/futex.h>
#include <sys/syscall.h>

namespace adbg {

long rawCall(long nr, long a, long b, long c, long d) { return REAL(syscall)(nr, a, b, c, d, 0L, 0L); }

void waitWhile(int *f, int v) {
  while (__atomic_load_n(f, __ATOMIC_ACQUIRE) == v) rawCall(SYS_futex, (long)f, FUTEX_WAIT, v);
}

void setFlag(int *f, int v) {
  __atomic_store_n(f, v, __ATOMIC_RELEASE);
  rawCall(SYS_futex, (long)f, FUTEX_WAKE, INT_MAX);
}

} // namespace adbg
