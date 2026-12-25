// Checks the execution so far against the model as a whole: the seq_cst
// order, --model mca, and coherence with promises kept.
#pragma once
#include "memory.h"

namespace adbg {

// Discards the execution if no order fits. Called at the end of each operation
// (`last`). kept: it kept the last open promise, so coherence is checked too.
void checkOrders(const AOp &last, bool kept);

// Earlier operations changed: a read got a later write, or happens-before
// grew. The next checkOrders looks at the whole execution again. sc: the change
// may affect the seq_cst order too.
void ordersChanged(bool sc);

} // namespace adbg
