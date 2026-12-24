// Text and JSON reports.
#pragma once
#include "shared.h"

namespace adbg {

void printReport(const Shared &S, const Options &O, const char *test, uint64_t execs, const std::string &output);
// limits/how: a passing test's search limits and summary, as on the PASS line
void writeJson(const Shared &S, const Options &O, const char *test, uint64_t execs,
               uint64_t pruned, bool complete, const std::string &output,
               const std::vector<std::string> *limits = nullptr, const std::string *how = nullptr);
std::string eventText(const Shared &S, const Event &E);
std::string graphJson(const Shared &S); // "locations":[...],"events":[...]
const char *statusName(int s);

} // namespace adbg
