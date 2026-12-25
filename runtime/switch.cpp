#include "switch.h"

#include "interpose.h"
#include "raw.h"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace adbg {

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

static int turn; // id of the running thread, if each has its kernel thread

static void waitTurn(int id) {
  for (int v; (v = __atomic_load_n(&turn, __ATOMIC_ACQUIRE)) != id;) waitWhile(&turn, v);
}

void firstTurn() { turn = 0; }
Thread *running() { return self && !oneKernelThread ? T[turn] : self; }

void switchTo(Thread *next) {
  Thread *t = self;
  if (oneKernelThread) return adbgSwitch(&t->sp, next->sp);
  setFlag(&turn, next->id);
  if (t->st != Finished) waitTurn(t->id);
}

void waitFirstTurn() {
  if (!oneKernelThread) return waitTurn(self->id);
  uint64_t all = ~0ull; // signals go to the kernel thread that runs
  rawCall(SYS_rt_sigprocmask, SIG_BLOCK, (long)&all, 0, sizeof all);
  adbgPark(&self->sp, &self->saved);
}

void waitUntilReady(Thread *t) {
  if (oneKernelThread) waitWhile(&t->saved, 0);
}

} // namespace adbg
