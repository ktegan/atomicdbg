// atomicdbg user API.
//
// Production code may include this header; without -DATOMICDBG every macro
// except ADBG_TEST is a no-op.
#pragma once

#define ADBG_STR2(x) #x
#define ADBG_STR(x) ADBG_STR2(x)
#define ADBG_HERE __FILE__ ":" ADBG_STR(__LINE__) ":0"

#ifdef ATOMICDBG
extern "C" {
void __adbg_register_test(const char *name, void (*fn)());
void __adbg_assert_fail(const char *msg, const char *src);
void __adbg_reachable(const char *name, int hit, const char *src);
void __adbg_racy(int enter);
}

// Defines a test. The runtime runs it many times, exploring thread schedules
// and every value each atomic load may legally return.
#define ADBG_TEST(name)                                                        \
  static void name();                                                          \
  [[maybe_unused]] static int name##_adbg_reg =                                \
      (__adbg_register_test(#name, name), 0);                                  \
  static void name()

// Fails the current execution and prints its trace.
#define ADBG_ASSERT(cond, msg)                                                 \
  do {                                                                         \
    if (!(cond)) __adbg_assert_fail(msg, ADBG_HERE);                           \
  } while (0)

// Fails the run if `cond` is never true in any explored execution.
// Used to check that a weak behaviour can actually happen.
#define ADBG_REACHABLE(cond, name) __adbg_reachable(name, (cond) ? 1 : 0, ADBG_HERE)

namespace adbg {
// Accesses made while a RacyScope is alive are deliberate races (seqlock-style
// reads/writes of a payload). They are modelled as relaxed atomic accesses of
// aligned units (--granule bytes, default 8), like P1478
// atomic_load_per_byte_memcpy, so stale and torn values are explored instead
// of being reported as undefined behaviour.
struct RacyScope {
  RacyScope() { __adbg_racy(1); }
  ~RacyScope() { __adbg_racy(0); }
  RacyScope(const RacyScope &) = delete;
  RacyScope &operator=(const RacyScope &) = delete;
};
} // namespace adbg

#else
namespace adbg {
struct RacyScope {};
} // namespace adbg
#define ADBG_TEST(name) [[maybe_unused]] static void name()
#define ADBG_ASSERT(cond, msg) ((void)0)
#define ADBG_REACHABLE(cond, name) ((void)0)
#endif

#define ADBG_CAT2(a, b) a##b
#define ADBG_CAT(a, b) ADBG_CAT2(a, b)
#define ADBG_RACY_SCOPE() ::adbg::RacyScope ADBG_CAT(adbg_racy_, __LINE__)
