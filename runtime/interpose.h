// Calls to the C library functions that the runtime replaces.
#pragma once
#include <atomic>
#include <dlfcn.h>

namespace adbg {

// The definition of F that the runtime's own hides, looked up on first use:
// global constructors call these functions before main.
template <auto *F> decltype(F) realFn(const char *name, const char *ver = nullptr) {
  static std::atomic<decltype(F)> fn; // constant-initialized: a guard would call __cxa_guard_acquire
  auto f = fn.load(std::memory_order_relaxed);
  if (!f) {
    void *p = ver ? dlvsym(RTLD_NEXT, name, ver) : nullptr;
    f = (decltype(F))(p ? p : dlsym(RTLD_NEXT, name));
    fn.store(f, std::memory_order_relaxed);
  }
  return f;
}
#define REAL(f) realFn<&f>(#f)
#define REAL_COND(f) realFn<&f>(#f, "GLIBC_2.3.2") // dlsym may find the older condition variables

} // namespace adbg
