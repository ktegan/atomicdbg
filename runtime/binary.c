// The main program for adbg binary. It stops itself right before the test, so
// that adbg can copy its memory (binary/process.py).
// usage: PROGRAM --list | --test NAME
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct test { const char *name; void (*fn)(void); } *tests;
static int ntests;

// What binary/process.py reads.
__attribute__((used)) struct { void (*test)(void); void *thread_pointer; pthread_t self; } adbg_binary_start;

void __adbg_register_test(const char *name, void (*fn)(void)) {
  tests = realloc(tests, (ntests + 1) * sizeof *tests);
  tests[ntests++] = (struct test){name, fn};
}

// The emulator acts at the first instruction of these (binary/tso_models.py).
__attribute__((noinline)) void __adbg_assert_fail(const char *msg, const char *src) { __asm__ volatile("" ::"r"(msg), "r"(src)); }
__attribute__((noinline)) void __adbg_reachable(const char *name, int hit, const char *src) { __asm__ volatile("" ::"r"(name), "r"(hit), "r"(src)); }
__attribute__((noinline)) void __adbg_observe(const char *name, long long v) { __asm__ volatile("" ::"r"(name), "r"(v)); }

// Glibc uses no atomic operations until the first thread starts. On x86, binary/tso_models.py changes that.
#ifndef __x86_64__
static void *nothing(void *p) { return p; }
static void start_a_thread(void) {
  pthread_t t;
  if (!pthread_create(&t, NULL, nothing, NULL)) pthread_join(t, NULL);
}
#else
static void start_a_thread(void) {}
#endif

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--list"))
    for (int i = 0; i < ntests; ++i) puts(tests[i].name);
  if (argc != 3 || strcmp(argv[1], "--test")) return 0;
  for (int i = 0; i < ntests; ++i)
    if (!strcmp(tests[i].name, argv[2])) {
      start_a_thread();
      adbg_binary_start.test = tests[i].fn;
      adbg_binary_start.thread_pointer = __builtin_thread_pointer();
      adbg_binary_start.self = pthread_self();
      kill(getpid(), SIGSTOP);
    }
  return 0;
}
