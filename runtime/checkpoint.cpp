#include "checkpoint.h"

#include "graph.h"
#include "parallel.h"
#include "sched.h"

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <link.h>
#include <malloc.h>
#include <signal.h>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>

namespace adbg {

// Addresses that executions depend on. They must be the same to resume.
struct Layout {
  const void *stack, *heapEnd, *block, *code, *mapping;
};
static Layout layout;

// Hash of the files that the program consists of: itself and its libraries.
static uint64_t program;

static uint64_t hashProgram() {
  uint64_t h = 0;
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *h) {
    int fd = open(*i->dlpi_name ? i->dlpi_name : "/proc/self/exe", O_RDONLY);
    struct stat st;
    if (fd < 0) return 0; // the kernel's vdso
    if (!fstat(fd, &st) && st.st_size > 0)
      if (void *p = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0); p != MAP_FAILED) {
        *(uint64_t *)h = mix(*(uint64_t *)h, std::hash<std::string_view>()({(const char *)p, (size_t)st.st_size}));
        munmap(p, st.st_size);
      }
    close(fd);
    return 0;
  }, &h);
  return h;
}

static Layout currentLayout() {
  constexpr size_t kSize = 1 << 20;
  void *block = malloc(64), *mapping = mmap(nullptr, kSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  free(block);
  munmap(mapping, kSize);
  return {runStack(), sbrk(0), block, (const void *)&currentLayout, mapping};
}

// The file starts with this. S, savedGraphs() and Work::saved() follow.
struct Header {
  char magic[8];
  char test[256];
  uint64_t program;
  Layout layout;
  uint64_t args;  // hash of Options::fixedArgs
  Search r;
  double left;    // --time seconds left
  int64_t clocks[kClocks]; // clockBase
  Work::Sizes work;
};
constexpr char kMagic[8] = "adbgcka";
static_assert(std::is_trivially_copyable_v<Shared> && std::is_trivially_copyable_v<Header>);

// Calls io for each part after the header, until one fails.
template <class F> static bool eachPart(F io) {
  // Of S->explored, its last member, only what belongs to the choices.
  const size_t rest = sizeof S->explored;
  if (!io(Bytes{S, sizeof *S - rest}) || !io(Bytes{S->explored, std::min<size_t>(S->prefixLen, kMaxChoices) * sizeof *S->explored})) return false;
  for (Bytes b : savedGraphs())
    if (!io(b)) return false;
  for (Bytes b : work().saved())
    if (!io(b)) return false;
  return true;
}

static volatile sig_atomic_t stopSignal;
static double nextSave;

bool checkpointDue() { return !O.checkpoint.empty() && (stopSignal || now() >= nextSave); }

static void load(const Test &t, Search &r) {
  int fd = open(O.checkpoint.c_str(), O_RDONLY);
  if (fd < 0) return;
  auto bad = [&](const char *why) {
    fprintf(stderr, "adbg: cannot resume from %s: %s\n", O.checkpoint.c_str(), why);
    _exit(2);
  };
  auto readPart = [fd](Bytes b) {
    for (ssize_t k; b.n; b.p = (char *)b.p + k, b.n -= k)
      if ((k = read(fd, b.p, b.n)) <= 0) return false;
    return true;
  };
  static Header h;
  if (!readPart({&h, sizeof h}) || memcmp(h.magic, kMagic, sizeof kMagic)) bad("not a checkpoint of this version");
  if (strcmp(h.test, t.name)) bad("it is for another test");
  if (h.args != std::hash<std::string>()(O.fixedArgs)) bad("the options differ");
  if (h.program != program) bad("the program or a library has changed");
  if (memcmp(&h.layout, &layout, sizeof layout))
    bad("the memory layout differs (another command line or environment; runs with a checkpoint need "
        "address randomization off, which adbg sets)");
  work().size = h.work;
  if (!work().sizesFit() || !eachPart(readPart)) bad("the file is truncated");
  close(fd);
  memcpy(clockBase, h.clocks, sizeof clockBase);
  double deadline = r.deadline ? now() + h.left : 0;
  r = h.r;
  r.deadline = deadline;
  r.resumed = true;
}

void openCheckpoint(const Test &t, Search &r) {
  program = hashProgram();
  work(); // mapped now, so that the layout includes it
  layout = currentLayout();
  load(t, r);
  nextSave = now() + O.checkpointSec;
  for (int s : {SIGINT, SIGTERM}) signal(s, [](int) { stopSignal = 1; });
}

void saveCheckpoint(const Test &t, const Search &r) {
  static Header h; // too large for the explorer's stack
  memcpy(h.magic, kMagic, sizeof kMagic);
  snprintf(h.test, sizeof h.test, "%s", t.name);
  h.program = program;
  h.layout = layout;
  h.args = std::hash<std::string>()(O.fixedArgs);
  h.r = r;
  h.left = r.deadline ? r.deadline - now() : 0;
  memcpy(h.clocks, clockBase, sizeof clockBase);
  h.work = work().size;
  static char tmp[4096]; // not on the heap, whose layout executions inherit
  snprintf(tmp, sizeof tmp, "%s.tmp", O.checkpoint.c_str());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  auto writePart = [fd](Bytes b) {
    for (ssize_t k; b.n; b.p = (char *)b.p + k, b.n -= k)
      if ((k = write(fd, b.p, b.n)) <= 0) return false;
    return true;
  };
  bool ok = fd >= 0 && writePart({&h, sizeof h}) && eachPart(writePart) && fsync(fd) == 0;
  if (fd >= 0) close(fd);
  if (!ok || rename(tmp, O.checkpoint.c_str()) != 0) fprintf(stderr, "adbg: could not write the checkpoint %s\n", O.checkpoint.c_str());
  if (stopSignal) {
    printf("STOPPED  %s  %lu executions so far; the same command resumes from %s\n", t.name, (unsigned long)r.n.execs,
           O.checkpoint.c_str());
    fflush(nullptr);
    _exit(3);
  }
  nextSave = now() + O.checkpointSec;
}

} // namespace adbg
