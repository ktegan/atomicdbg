// The query --hb A B: every time an operation at source place B runs, some
// operation at A must happen before it.
#pragma once

namespace adbg {

void initHbQuery(); // at the start of an execution
// Every operation calls these with its source place, before and after it.
void hbPre(const char *src);
void hbPost(const char *src);
bool hbWatched(const char *src); // whether src is at A or B

} // namespace adbg
