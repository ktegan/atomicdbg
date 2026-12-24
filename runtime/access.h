// Plain, racy-scope and non-temporal accesses, and data races.
#pragma once
#include "memory.h"

namespace adbg {

// Checks [a, a+n) for conflicting accesses not ordered by happens-before, and
// records this one. atomicKind: an atomic or racy-scope access. These race
// only with plain ones. Returns whether another thread has touched the bytes.
bool access(uintptr_t a, uint64_t n, bool write, bool atomicKind, const char *src);
// Forgets all accesses to [a, a+n): the memory is freed or new.
void eraseRange(uintptr_t a, uint64_t n);

void plainRead(uintptr_t a, uint64_t n, void *out, const char *src);
void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src);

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
