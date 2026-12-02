#pragma once
#include <atomic>
extern int e;
// b.h
// line 5
inline void after() { e = 1; }    // line 6: runs after the release
