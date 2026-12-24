// Text and JSON reports. The JSON is the interface for external UIs; see
// docs/json-format.md.

#include "report.h"

#include "analysis.h"
#include "symbols.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace adbg {

static const char *orderName(int o) {
  static const char *n[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"};
  return o < 6 ? n[o] : "?";
}

static const char *kindName(int k) {
  static const char *n[] = {"load", "store", "rmw", "cas_fail", "fence", "read", "write", "spawn",
                            "start", "end", "join", "lock", "unlock", "wait", "notify", "assert", "free", "poll"};
  return k < 17 ? n[k] : "?";
}

struct Src { std::string file; int line = 0, col = 0; };

static Src parseSrc(const char *s) {
  Src r;
  if (!s) return r;
  std::string str = s;
  auto c2 = str.rfind(':');
  auto c1 = c2 == std::string::npos || c2 == 0 ? std::string::npos : str.rfind(':', c2 - 1);
  if (c1 == std::string::npos) { r.file = str; return r; }
  r.file = str.substr(0, c1);
  r.line = atoi(str.c_str() + c1 + 1);
  r.col = atoi(str.c_str() + c2 + 1);
  return r;
}

static std::string base(const std::string &f) {
  auto p = f.rfind('/');
  return p == std::string::npos ? f : f.substr(p + 1);
}

static std::string sourceLine(const Src &s) {
  static std::map<std::string, std::vector<std::string>> cache;
  if (s.line <= 0) return "";
  auto it = cache.find(s.file);
  if (it == cache.end()) {
    std::vector<std::string> lines;
    std::ifstream in(s.file);
    for (std::string l; std::getline(in, l);) lines.push_back(l);
    it = cache.emplace(s.file, std::move(lines)).first;
  }
  if (s.line > (int)it->second.size()) return "";
  std::string l = it->second[s.line - 1];
  size_t b = l.find_first_not_of(" \t");
  return b == std::string::npos ? "" : l.substr(b);
}

static std::string locName(const Event &e) {
  if (e.loc >= 0 && e.loc < (int)S->nlocs) return S->locs[e.loc].name;
  return symbolize(e.addr);
}

static std::string jsonStr(const std::string &s) {
  std::string r = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') { r += '\\'; r += c; }
    else if (c == '\n') r += "\\n";
    else if (c == '\t') r += "\\t";
    else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); r += b; }
    else r += c;
  }
  return r + "\"";
}

const char *statusName(int s) {
  static const char *n[] = {"ok", "assertion", "data_race", "deadlock", "livelock",
                            "happens_before", "signal", "hang", "bound", "error", "redundant", "certify"};
  return s >= 0 && s < 12 ? n[s] : "?";
}

std::string eventText(const Event &e) {
  char b[256];
  std::string loc = locName(e);
  unsigned long v = e.value, old = e.old;
  switch (e.kind) {
  case EvLoad: snprintf(b, sizeof b, "load  %-8s %s -> %lu", orderName(e.order), loc.c_str(), v); break;
  case EvStore: snprintf(b, sizeof b, "store %-8s %s = %lu", orderName(e.order), loc.c_str(), v); break;
  case EvRmw: snprintf(b, sizeof b, "rmw   %-8s %s %lu -> %lu", orderName(e.order), loc.c_str(), old, v); break;
  case EvCasFail: snprintf(b, sizeof b, "cas   %-8s %s failed, read %lu", orderName(e.order), loc.c_str(), v); break;
  case EvFence: snprintf(b, sizeof b, "fence %s", orderName(e.order)); break;
  case EvRead: snprintf(b, sizeof b, "read  plain    %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvWrite: snprintf(b, sizeof b, "write plain    %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvSpawn: snprintf(b, sizeof b, "spawn T%d", e.other); break;
  case EvStart: snprintf(b, sizeof b, "start"); break;
  case EvEnd: snprintf(b, sizeof b, "end"); break;
  case EvJoin: snprintf(b, sizeof b, "join  T%d", e.other); break;
  case EvLock: snprintf(b, sizeof b, "lock  %s%s", loc.c_str(), e.shared ? "  (shared)" : ""); break;
  case EvUnlock: snprintf(b, sizeof b, "unlock %s%s", loc.c_str(), e.shared ? "  (shared)" : ""); break;
  case EvWait: snprintf(b, sizeof b, "wait  %s", loc.c_str()); break;
  case EvNotify: snprintf(b, sizeof b, "notify %s (%lu waiting)", loc.c_str(), v); break;
  case EvAssert: snprintf(b, sizeof b, "ASSERTION FAILED"); break;
  case EvFree: snprintf(b, sizeof b, "free  %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvPoll: snprintf(b, sizeof b, "poll  %s: %lu available", loc.c_str(), v); break;
  default: snprintf(b, sizeof b, "?");
  }
  std::string r = b;
  if (e.racy) r += "  [racy]";
  if (e.kind == EvLoad || e.kind == EvRmw || e.kind == EvCasFail) {
    r += e.rf == -1 ? "  (initial value)" : e.rf < 0 ? "  (promised: a later write's value, not yet written)"
                                                : "  (from #" + std::to_string(e.rf) + ")";
    if (e.rf > &e - S->events) r += " LATER WRITE";
    if (e.stale) r += " STALE";
  }
  if (e.sync >= 0 && e.kind != EvStart) r += "  syncs with #" + std::to_string(e.sync);
  return r;
}

static void printFailure(const TestResult &r) {
  Src fs = parseSrc(S->failSrc);
  printf("FAIL  %s  (%s, execution %lu)\n", r.test, statusName(S->status), (unsigned long)r.search.n.execs);
  printf("  %s\n", S->msg);
  if (S->failSrc) printf("  at %s:%d  %s\n", base(fs.file).c_str(), fs.line, sourceLine(fs).c_str());
  if (O.quiet || S->nevents == 0) return;

  printf("\n  Failing execution (%u events):\n", S->nevents);
  printf("  %5s  %-3s  %-58s %s\n", "#", "thr", "operation", "source");
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    // Collapse repeated identical operations (spin loops).
    uint32_t j = i;
    while (j + 1 < S->nevents && S->events[j + 1].tid == e.tid && S->events[j + 1].src == e.src &&
           S->events[j + 1].kind == e.kind && S->events[j + 1].value == e.value && S->events[j + 1].rf == e.rf &&
           S->events[j + 1].other == e.other && S->events[j + 1].addr == e.addr && e.src)
      ++j;
    Src s = parseSrc(e.src);
    std::string op = eventText(e);
    if (j > i) op += "  x" + std::to_string(j - i + 1);
    std::string where = e.src ? base(s.file) + ":" + std::to_string(s.line) : "";
    printf("  %5u  T%-2d  %-58s %-18s %s\n", i, e.tid, op.c_str(), where.c_str(),
           e.src ? sourceLine(s).substr(0, 70).c_str() : "");
    i = j;
  }
  if (S->status == StRace) {
    Src o = parseSrc(S->raceSrc);
    printf("\n  Conflicting earlier access: %s by T%d at %s:%d  %s\n", S->raceWhat, S->raceTid, base(o.file).c_str(),
           o.line, sourceLine(o).c_str());
  }
  if (!r.output.empty()) printf("\n  Program output in this execution:\n%s\n", r.output.c_str());
}

static void printPass(const TestResult &r) {
  const Counts &n = r.search.n;
  printf("PASS  %s  %lu executions (%s)", r.test, (unsigned long)n.execs, r.how.c_str());
  if (n.cutOff) printf(", %lu pruned by --max-steps", (unsigned long)n.cutOff);
  printf("\n");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    if (S->ignored[k]) printf("      --ignore %s matched in %lu executions\n", O.ignore[k].c_str(), (unsigned long)S->ignored[k]);
  if (!O.hbA.empty())
    printf("      happens-before %s -> %s held in every execution (%lu checks)%s\n", O.hbA.c_str(), O.hbB.c_str(),
           (unsigned long)S->hbChecks, S->hbChecks ? "" : "  WARNING: B never executed");
  if (S->nondeterministic)
    printf("      WARNING: the test is not deterministic for a fixed schedule; results may be incomplete\n");
  // The search varies the latest choices first: cut off, it has barely varied the early ones.
  if (!O.randomRuns && !r.complete)
    printf("      WARNING: the search was cut off and varied mostly the executions' last choices; "
           "--random N samples them all\n");
}

static void printStats(const Counts &n) {
  printf("      runs: %lu executions, %lu discarded, %lu certification runs for %lu certifications\n", (unsigned long)n.execs,
         (unsigned long)n.discarded, (unsigned long)n.certRuns, (unsigned long)n.certifications);
  std::vector<const Counts::Reason *> rs;
  for (const auto &r : n.reasons)
    if (r.n) rs.push_back(&r);
  std::sort(rs.begin(), rs.end(), [](auto a, auto b) { return a->n > b->n; });
  for (auto r : rs) printf("        %lu discarded: %s\n", (unsigned long)r->n, r->why);
}

static void printOutcomes() {
  if (!S->noutcomes) return;
  printf("      %u outcome%s%s:\n", S->noutcomes, S->noutcomes == 1 ? "" : "s", S->outcomesFull ? " (table full, more exist)" : "");
  for (const Outcome *o = S->outcomes; o < S->outcomes + S->noutcomes; ++o) {
    printf("       ");
    for (uint32_t k = 0; k < o->n; ++k) printf(" %s=%lld;", o->names[k], (long long)o->vals[k]);
    printf("\n");
  }
}

static void printAnalysis() {
  int cleared = 0, may = 0, uncovered = 0;
  for (const AnalysedRead &a : S->analysed)
    if (a.src) ++(a.bits & NotAnalysed ? uncovered : a.bits & NoPromises ? cleared : may);
  printf("      promise analysis: %d reads need no later writes' values, %d may, %d not covered\n", cleared, may, uncovered);
  for (const AnalysedRead &a : S->analysed)
    if (a.src && a.bits & NotAnalysed) printf("        not covered: %s: %s\n", a.src, whyUnanalysed(a.src));
}

void printResult(const TestResult &r) {
  if (S->status == StBound && !r.search.n.execs)
    printf("INCOMPLETE  %s  all %lu runs were discarded; nothing was checked\n", r.test, (unsigned long)r.search.n.discarded);
  else if (S->status == StBound)
    printf("INCOMPLETE  %s  all %lu executions were cut off (%s); nothing was checked\n", r.test, (unsigned long)r.search.n.execs, r.search.n.cutOffBy);
  if (S->status != StOk && S->status != StBound) {
    printFailure(r);
    if (S->capped & CapUnseen) printf("  note: the checker does not see what the %s does to shared memory, so this failure may be wrong\n", S->unseen);
  }
  if (S->status != StOk) return;
  printPass(r);
  if (O.stats) printStats(r.search.n);
  if (O.quiet) return;
  printOutcomes();
  if (O.cxx && O.promiseAnalysis) printAnalysis();
}

// ---------------------------------------------------------------- JSON
static std::string jsonSrc(const char *p) {
  if (!p) return "null";
  Src s = parseSrc(p);
  return "{\"file\":" + jsonStr(s.file) + ",\"line\":" + std::to_string(s.line) + ",\"col\":" + std::to_string(s.col) +
         ",\"text\":" + jsonStr(sourceLine(s)) + "}";
}

std::string graphJson() {
  std::string r;
  char buf[512];
  r += "\"locations\":[";
  for (uint32_t i = 0; i < S->nlocs; ++i) {
    snprintf(buf, sizeof buf, "%s{\"id\":%u,\"name\":%s,\"addr\":%lu,\"size\":%u,\"racy\":%s}", i ? "," : "", i,
             jsonStr(S->locs[i].name).c_str(), (unsigned long)S->locs[i].addr, S->locs[i].size,
             S->locs[i].racy ? "true" : "false");
    r += buf;
  }
  r += "],\n\"events\":[\n";
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    snprintf(buf, sizeof buf,
             "%s{\"id\":%u,\"tid\":%d,\"kind\":\"%s\",\"order\":\"%s\",\"loc\":%d,\"addr\":%lu,\"size\":%lu,"
             "\"value\":%lu,\"old\":%lu,\"rf\":%d,\"stale\":%s,\"racy\":%s,\"pair\":%s,\"shared\":%s,\"sync\":%d,\"mo_next\":%d,\"other\":%d,",
             i ? ",\n" : "", i, e.tid, kindName(e.kind), orderName(e.order), e.loc, (unsigned long)e.addr,
             (unsigned long)e.size, (unsigned long)e.value, (unsigned long)e.old, e.rf, e.stale ? "true" : "false",
             e.racy ? "true" : "false", e.pair ? "true" : "false", e.shared ? "true" : "false", e.sync, e.moNext, e.other);
    r += buf;
    r += "\"label\":" + jsonStr(eventText(e)) + ",\"src\":" + jsonSrc(e.src) + "}";
  }
  return r + "\n]";
}

void writeJson(const TestResult &r) {
  if (O.json.empty()) return;
  FILE *f = fopen(O.json.c_str(), "w");
  if (!f) { perror(O.json.c_str()); return; }
  fprintf(f, "{\"tool\":\"atomicdbg\",\"kind\":\"check\",\"version\":1,\"tests\":%d,\n", O.ntests);
  fprintf(f, "\"test\":%s,\"result\":\"%s\",\"status\":\"%s\",\"message\":%s,\n", jsonStr(r.test).c_str(),
          S->status == StOk ? "pass" : S->status == StBound ? "incomplete" : "fail", statusName(S->status), jsonStr(S->msg).c_str());
  fprintf(f, "\"model\":\"%s\",\"base_model\":\"%s\",", O.model.c_str(), O.baseModel);
  fprintf(f, "\"ignored\":[");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    fprintf(f, "%s{\"spec\":%s,\"executions\":%lu}", k ? "," : "", jsonStr(O.ignore[k]).c_str(), (unsigned long)S->ignored[k]);
  fprintf(f, "],");
  fprintf(f, "\"executions\":%lu,\"pruned\":%lu,\"complete\":%s,\"exhaustive\":%s,\"preemption_bound\":%d,\n",
          (unsigned long)r.search.n.execs, (unsigned long)r.search.n.cutOff, r.complete ? "true" : "false",
          r.exhaustive ? "true" : "false", r.bound());
  if (S->status == StOk) {
    fprintf(f, "\"limits\":[");
    for (size_t k = 0; k < r.limits.size(); ++k) fprintf(f, "%s%s", k ? "," : "", jsonStr(r.limits[k]).c_str());
    fprintf(f, "],\"how\":%s,\n", jsonStr(r.how).c_str());
  }
  if (!O.hbA.empty())
    fprintf(f, "\"hb_query\":{\"a\":%s,\"b\":%s,\"checks\":%lu},\n", jsonStr(O.hbA).c_str(), jsonStr(O.hbB).c_str(),
            (unsigned long)S->hbChecks);
  fprintf(f, "\"fail_src\":%s,\"fail_event\":%d,\n", jsonSrc(S->failSrc).c_str(), S->status == StOk ? -1 : S->failEvent);
  fprintf(f, "\"outcomes\":[");
  for (uint32_t i = 0; i < S->noutcomes; ++i) {
    const Outcome &o = S->outcomes[i];
    fprintf(f, "%s{", i ? "," : "");
    for (uint32_t k = 0; k < o.n; ++k) fprintf(f, "%s%s:%lld", k ? "," : "", jsonStr(o.names[k]).c_str(), (long long)o.vals[k]);
    fprintf(f, "}");
  }
  fprintf(f, "],\"outcomes_complete\":%s,\n", S->outcomesFull ? "false" : "true");
  if (S->status == StRace)
    fprintf(f, "\"race\":{\"tid\":%d,\"what\":%s,\"src\":%s},\n", S->raceTid, jsonStr(S->raceWhat).c_str(),
            jsonSrc(S->raceSrc).c_str());

  fprintf(f, "%s,\n", graphJson().c_str());
  // Edges: po (program order), rf (reads-from), sw (synchronizes-with), mo (modification order).
  fprintf(f, "\"edges\":[\n");
  bool first = true;
  auto edge = [&](int a, int b, const char *t) {
    fprintf(f, "%s{\"from\":%d,\"to\":%d,\"type\":\"%s\"}", first ? "" : ",\n", a, b, t);
    first = false;
  };
  std::map<int, int> lastOf;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (lastOf.count(e.tid)) edge(lastOf[e.tid], i, "po");
    lastOf[e.tid] = i;
    if (e.rf >= 0) edge(e.rf, i, "rf");
    if (e.sync >= 0) edge(e.sync, i, "sw");
    if (e.moNext >= 0) edge(i, e.moNext, "mo");
  }
  fprintf(f, "\n],\n\"output\":%s}\n", jsonStr(r.output).c_str());
  fclose(f);
}

} // namespace adbg
