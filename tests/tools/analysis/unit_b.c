#include <stdatomic.h>

extern atomic_int x;
void touch(void) { atomic_store_explicit(&x, 1, memory_order_relaxed); }
