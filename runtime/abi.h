// What the instrumentation pass and the runtime agree on: the calls the pass
// inserts and the numbers it passes. Calls made by the test itself are in
// include/atomicdbg.h.
//
// p: the accessed address. n: its size in bytes. in, out: buffers in the
// caller for the value written or read. src: "file:line:col" of the access.
#pragma once
#include <cstdint>

namespace adbg {

enum Order : uint8_t { Relaxed = 0, Consume = 1, Acquire = 2, Release = 3, AcqRel = 4, SeqCst = 5 };

// The promise analysis's verdict on an atomic read: no later write may depend
// on it, or the analysis does not cover it. 0: a later write may depend on it.
enum ReadBits { NoPromises = 1, NotAnalysed = 2 };

// As in llvm::AtomicRMWInst::BinOp (checked by the pass).
enum RmwOp { RmwXchg, RmwAdd, RmwSub, RmwAnd, RmwNand, RmwOr, RmwXor, RmwMax, RmwMin, RmwUMax, RmwUMin,
             RmwFAdd, RmwFSub, RmwFMax, RmwFMin };

enum CopyShared { SharedDst = 1, SharedSrc = 2 }; // sides of a memcpy that other threads may access

} // namespace adbg

extern "C" {
// Atomic operations. order: an Order. verdict: of the read, ReadBits.
void __adbg_load(void *p, uint64_t n, int order, int verdict, void *out, const char *src);
void __adbg_store(void *p, uint64_t n, int order, void *in, const char *src);
void __adbg_rmw(void *p, uint64_t n, int op, int order, int verdict, void *in, void *out, const char *src);
int __adbg_cas(void *p, uint64_t n, int succ, int fail, int verdict, int weak, void *expected, void *desired, void *out, const char *src);
void __adbg_fence(int order, const char *src);
void __adbg_sfence(const char *src);

// Plain accesses other threads may see.
void __adbg_read(void *p, uint64_t n, void *out, const char *src);
void __adbg_write(void *p, uint64_t n, void *in, const char *src);
void __adbg_write_nt(void *p, uint64_t n, void *in, const char *src); // non-temporal
void __adbg_memcpy(void *dst, void *from, uint64_t n, int shared, const char *src);
void __adbg_memset(void *dst, int v, uint64_t n, const char *src);
// The call itself does the access. racy: names it if it is in a racy scope.
void __adbg_access(void *p, uint64_t n, int write, const char *racy, const char *src);

// The call at src to the function callee (null: an intrinsic or assembly) may
// read, and if `writes` write, the object at p (null: any memory). The
// runtime does not see which bytes.
void __adbg_unseen(void *callee, void *p, int writes, const char *what, const char *src);

// Objects.
void __adbg_alloc(void *p, uint64_t n);
void __adbg_free(void *p, const char *src);
void __adbg_delete(void *p, const char *src); // operator delete, which the program may replace
void __adbg_at(const char *src); // the place of the synchronisation call that follows
void __adbg_name(void *p, uint64_t n, const char *name);
void __adbg_clear();

// Called by a constructor of each instrumented module. tab: n pairs of a read
// the promise analysis does not cover and the reason.
void __adbg_analysis(const char *const *tab, int n);
// The same. tab: the n functions the module defines, but for its static ones.
void __adbg_functions(void *const *tab, int n);
}
