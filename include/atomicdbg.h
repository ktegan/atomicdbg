// atomicdbg user API.
//
// Production code may include this header; without -DATOMICDBG every macro
// except ADBG_TEST is a no-op. -DADBG_STRESS (adbg stress) registers tests
// and records assertions and outcomes for native runs (runtime/stress.c).
#pragma once

#define ADBG_STR2(x) #x
#define ADBG_STR(x) ADBG_STR2(x)
#define ADBG_HERE __FILE__ ":" ADBG_STR(__LINE__) ":0"

#if defined(ATOMICDBG) || defined(ADBG_STRESS)
#ifdef __cplusplus
extern "C" {
#endif
void __adbg_register_test(const char *name, void (*fn)(void));
void __adbg_assert_fail(const char *msg, const char *src);
void __adbg_reachable(const char *name, int hit, const char *src);
void __adbg_racy(int enter);
void __adbg_observe(const char *name, long long value);
#ifdef __cplusplus
}
#endif

// Defines a test. The runtime runs it many times, exploring thread schedules
// and every value each atomic load may legally return.
#ifdef __cplusplus
#define ADBG_TEST(name)                                                        \
  static void name();                                                          \
  [[maybe_unused]] static int name##_adbg_reg =                                \
      (__adbg_register_test(#name, name), 0);                                  \
  static void name()
#else
#define ADBG_TEST(name)                                                        \
  static void name(void);                                                      \
  __attribute__((constructor)) static void name##_adbg_reg(void) {             \
    __adbg_register_test(#name, name);                                         \
  }                                                                            \
  static void name(void)
#endif

// Fails the current execution and prints its trace.
#define ADBG_ASSERT(cond, msg)                                                 \
  do {                                                                         \
    if (!(cond)) __adbg_assert_fail(msg, ADBG_HERE);                           \
  } while (0)

// Fails the run if `cond` is never true in any explored execution.
// Used to check that a weak behaviour can actually happen.
#define ADBG_REACHABLE(cond, name) __adbg_reachable(name, (cond) ? 1 : 0, ADBG_HERE)

// Records a value of the execution's outcome (for example a register of a
// litmus test, read after the threads are joined). A passing run lists every
// distinct outcome; `name` must be a string literal.
#define ADBG_OBSERVE(name, value) __adbg_observe(name, (long long)(value))

#ifdef __cplusplus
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
#endif

#else
#ifdef __cplusplus
namespace adbg {
struct RacyScope {};
} // namespace adbg
#endif
#define ADBG_TEST(name) __attribute__((unused)) static void name(void)
#define ADBG_ASSERT(cond, msg) ((void)0)
#define ADBG_REACHABLE(cond, name) ((void)0)
#define ADBG_OBSERVE(name, value) ((void)0)
#endif

#define ADBG_CAT2(a, b) a##b
#define ADBG_CAT(a, b) ADBG_CAT2(a, b)
#ifdef __cplusplus
#define ADBG_RACY_SCOPE() ::adbg::RacyScope ADBG_CAT(adbg_racy_, __LINE__)
#endif
