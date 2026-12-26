// Plain, racy-scope and non-temporal accesses, and data races.
#pragma once
#include "memory.h"

namespace adbg {

// Accesses in an adbg::RacyScope count as atomic: they race only with plain
// ones.
enum AccessKind : uint8_t { PlainRead, AtomicWrite, AtomicRead, PlainWrite, Free };
// Checks [a, a+n) for conflicting accesses not ordered by happens-before, and
// records this one. Returns whether another thread has touched the bytes.
bool access(uintptr_t a, uint64_t n, AccessKind kind, const char *src);
// [a, a+n) was allocated: forgets all accesses to it.
void newMemory(uintptr_t a, uint64_t n);
// --no-reuse: reports a use of locked memory before the runtime reads it.
void checkLocked(uintptr_t a, uint64_t n, const char *src);
// Forgets the locks, semaphores and once flags there (sync.cpp).
void forgetLocks(uintptr_t a, uint64_t n);
// The current thread frees [a, a+n). An access races with that until the
// memory is allocated again. If the block is `gone`, any later use is an error.
void freeMemory(uintptr_t a, uint64_t n, bool gone, const char *src);

void plainRead(uintptr_t a, uint64_t n, void *out, const char *src);
void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src);
// Uninstrumented code will write [a, a+n) for the current thread.
void unseenWrite(uintptr_t a, uint64_t n, const char *src);

// A call may read, and if `writes` write, the object at a (0: any memory). The
// runtime does not see which bytes, so it cannot find their races. Notes the
// limit if another thread accesses the object in no order with the call, or
// has an atomic at a itself. what, src: the call, for the message.
void unseenCall(uintptr_t a, bool writes, const char *what, const char *src);
// A call accesses [a, a+n) in an adbg::RacyScope, but only the newest values.
// Notes the limit if another thread writes there, or reads what the call
// writes, in no order with it.
void unseenRacy(uintptr_t a, uint64_t n, bool writes, const char *what, const char *src);

// Accesses in an adbg::RacyScope. string: a memcpy or memset, which may run as
// a fast-string instruction.
void racyRead(uintptr_t a, uint64_t n, uint8_t *out, const char *src);
void racyWrite(uintptr_t a, uint64_t n, const uint8_t *in, const char *src, bool string = false);
// Units of the thread's last string operation may be stored again.
void strRepeat();

// All the thread's non-temporal stores land.
void ntDrain();
// Called before the thread accesses [a, a+n) and [a2, a2+n2): its stores to
// those bytes land, and any others may. n = 0 means no bytes.
void ntBefore(uintptr_t a, uint64_t n, uintptr_t a2 = 0, uint64_t n2 = 0);

} // namespace adbg
