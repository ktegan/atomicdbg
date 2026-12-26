// atomicdbg user API.
//
// Production code may include this header. Without -DATOMICDBG the macros do
// nothing and do not evaluate their arguments, and ADBG_TEST defines an unused
// function.
// With -DADBG_STRESS (adbg stress and adbg binary) they register tests, and
// record assertions and outcomes (runtime/stress.c, runtime/binary.c). A racy
// scope then does nothing, so that the compiler sees the code as in production.
#pragma once

#define ADBG_STR2(x) #x
#define ADBG_STR(x) ADBG_STR2(x)
#define ADBG_HERE __FILE__ ":" ADBG_STR(__LINE__) ":0"

#ifdef ATOMICDBG
#ifdef __cplusplus
extern "C" {
#endif
void __adbg_pool_free(const void *p, unsigned long n, const char *src);
void __adbg_pool_alloc(const void *p, unsigned long n, const char *src);
#ifdef __cplusplus
}
#endif

// For a program's own memory pool. ADBG_POOL_FREE(p, n): the n bytes at p are
// free, and any use is an error. ADBG_POOL_ALLOC(p, n): they are a new object.
// Leave out bytes that the pool uses while the block is free, such as the link
// of a free list. Only adbg check does something here.
#define ADBG_POOL_FREE(p, n) __adbg_pool_free(p, n, ADBG_HERE)
#define ADBG_POOL_ALLOC(p, n) __adbg_pool_alloc(p, n, ADBG_HERE)
#else
#define ADBG_POOL_FREE(p, n) ((void)0)
#define ADBG_POOL_ALLOC(p, n) ((void)0)
#endif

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

// ADBG_ASSERT(cond) or ADBG_ASSERT(cond, "message"): if cond is false, fails
// the current execution and prints its trace.
#define ADBG_ASSERT(...) ADBG_ASSERT_PICK(__VA_ARGS__, ADBG_ASSERT2, ADBG_ASSERT1, )(__VA_ARGS__)
#define ADBG_ASSERT_PICK(a, b, which, ...) which
#define ADBG_ASSERT1(cond) ADBG_ASSERT2(cond, #cond)
#define ADBG_ASSERT2(cond, msg)                                                \
  do {                                                                         \
    if (!(cond)) __adbg_assert_fail(msg, ADBG_HERE);                           \
  } while (0)

// Fails the run if `cond` is never true in any explored execution. Put it where
// the test always gets to: one that never runs is not noticed.
// Used to check that a weak behaviour can actually happen.
#define ADBG_REACHABLE(cond, name) __adbg_reachable(name, (cond) ? 1 : 0, ADBG_HERE)

// Records a value of the execution's outcome (for example a register of a
// litmus test, read after the threads are joined). A passing run lists every
// distinct outcome; `name` must be a string literal, and `value` no
// floating-point number.
#ifdef __cplusplus
#define ADBG_OBSERVE(name, value) __adbg_observe(name, ::adbg::observed(value))
#else
#define ADBG_OBSERVE(name, value) __adbg_observe(name, (long long)(value))
#endif

#ifdef __cplusplus
namespace adbg {
// The value for ADBG_OBSERVE. Floating-point values would lose their fraction.
template <class T> long long observed(T v) { return (long long)v; }
long long observed(float) = delete;
long long observed(double) = delete;
long long observed(long double) = delete;
} // namespace adbg
#endif
#else
#define ADBG_TEST(name) __attribute__((unused)) static void name(void)
#define ADBG_ASSERT(...) ((void)0)
#define ADBG_REACHABLE(cond, name) ((void)0)
#define ADBG_OBSERVE(name, value) ((void)0)
#endif

#ifdef __cplusplus
namespace adbg {
// ADBG_RACY_SCOPE(); marks the rest of the enclosing block as a RacyScope.
// Accesses made while a RacyScope is alive are deliberate races, such as a
// seqlock's payload copy. They are modelled as relaxed atomic accesses of
// aligned units (--granule bytes, default 8), like P1478
// atomic_load_per_byte_memcpy. Stale and torn values are then explored, not
// reported as undefined behaviour.
#ifdef ATOMICDBG
struct RacyScope {
  RacyScope() { __adbg_racy(1); }
  ~RacyScope() { __adbg_racy(0); }
  RacyScope(const RacyScope &) = delete;
  RacyScope &operator=(const RacyScope &) = delete;
};
#else
struct [[maybe_unused]] RacyScope {};
#endif
} // namespace adbg
#elif defined(ATOMICDBG)
__attribute__((unused)) static void __adbg_racy_leave(int *unused) { __adbg_racy(*unused); }
#define ADBG_RACY_SCOPE() \
  __attribute__((cleanup(__adbg_racy_leave))) int ADBG_CAT(adbg_racy_, __LINE__) = (__adbg_racy(1), 0)
#else
#define ADBG_RACY_SCOPE() ((void)0)
#endif

#define ADBG_CAT2(a, b) a##b
#define ADBG_CAT(a, b) ADBG_CAT2(a, b)
#ifdef __cplusplus
#define ADBG_RACY_SCOPE() [[maybe_unused]] ::adbg::RacyScope ADBG_CAT(adbg_racy_, __LINE__)
#endif
