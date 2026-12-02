#pragma once
#include <atomic>
extern int d;
// ab.h
// line 5
inline void before() { d = 1; }   // line 6: runs before the release
