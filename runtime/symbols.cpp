// Names of addresses and source places for messages.
#include "symbols.h"

#include "hash.h"
#include "heap.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <vector>

#include <cstdio>
#include <cstdlib>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

extern "C" char *__cxa_demangle(const char *, char *, size_t *, int *);

namespace adbg {

struct Sym { uintptr_t addr; size_t size; std::string name; };
static std::vector<Sym> Syms;

// Reads object symbols from the executable's .symtab to name globals.
void loadSymbols() {
  int fd = open("/proc/self/exe", O_RDONLY);
  if (fd < 0) return;
  off_t len = lseek(fd, 0, SEEK_END);
  auto *base = (const uint8_t *)mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (base == MAP_FAILED) return;
  uintptr_t bias = 0;
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *b) { *(uintptr_t *)b = i->dlpi_addr; return 1; }, &bias);
  auto *eh = (const Elf64_Ehdr *)base;
  auto *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
  for (int i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != SHT_SYMTAB) continue;
    auto *syms = (const Elf64_Sym *)(base + sh[i].sh_offset);
    const char *str = (const char *)(base + sh[sh[i].sh_link].sh_offset);
    for (size_t k = 0; k < sh[i].sh_size / sizeof(Elf64_Sym); ++k)
      if (ELF64_ST_TYPE(syms[k].st_info) == STT_OBJECT && syms[k].st_size)
        Syms.push_back({bias + syms[k].st_value, syms[k].st_size, str + syms[k].st_name});
  }
  std::sort(Syms.begin(), Syms.end(), [](auto &a, auto &b) { return a.addr < b.addr; });
  munmap((void *)base, len);
}

static std::string demangle(const std::string &n) {
  if (n.compare(0, 2, "_Z")) return n; // a C name: "v" would demangle as the type void
  int st = 0;
  char *d = __cxa_demangle(n.c_str(), nullptr, nullptr, &st);
  if (!d) return n;
  std::string r = d;
  freeFromLibrary(d);
  return r;
}

// Named stack variables and struct fields, registered by instrumented code,
// also by the program's static constructors: these are constructed first.
struct Named { uintptr_t addr; uint64_t size; const char *name; };
static __attribute__((init_priority(101))) std::vector<Named> Objs;
static __attribute__((init_priority(101))) std::unordered_map<uintptr_t, uint32_t> ObjAt; // hash of address and size -> index

void nameObject(uintptr_t a, uint64_t n, const char *name) {
  auto [it, fresh] = ObjAt.try_emplace(mix(a, n), Objs.size());
  if (fresh) Objs.push_back({a, n, name});
  else Objs[it->second].name = name;
}

// The global that contains a, or null.
static const Sym *symbolAt(uintptr_t a) {
  auto it = std::upper_bound(Syms.begin(), Syms.end(), a, [](uintptr_t x, const Sym &s) { return x < s.addr; });
  return it != Syms.begin() && a < (--it)->addr + it->size ? &*it : nullptr;
}

std::pair<uintptr_t, uintptr_t> namedObject(uintptr_t a) {
  if (const Sym *s = symbolAt(a)) return {s->addr, s->addr + s->size};
  std::pair<uintptr_t, uintptr_t> r{a, a + 1};
  for (const Named &o : Objs)
    if (a >= o.addr && a < o.addr + o.size && o.size > r.second - r.first) r = {o.addr, o.addr + o.size};
  return r;
}

std::string symbolize(uintptr_t a) {
  const Named *best = nullptr;
  for (const Named &o : Objs)
    if (a >= o.addr && a < o.addr + o.size && (!best || o.size < best->size)) best = &o;
  if (best) return a == best->addr ? best->name : best->name + std::string("+") + std::to_string(a - best->addr);
  if (const Sym *s = symbolAt(a)) {
    std::string n = demangle(s->name);
    return a == s->addr ? n : n + "+" + std::to_string(a - s->addr);
  }
  char buf[32];
  snprintf(buf, sizeof buf, "0x%lx", (unsigned long)a);
  return buf;
}

Src parseSrc(const char *s) {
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

std::string base(const std::string &f) {
  auto p = f.rfind('/');
  return p == std::string::npos ? f : f.substr(p + 1);
}

std::string shortSrc(const char *src) {
  if (!src) return "?";
  Src s = parseSrc(src);
  return s.file == src ? base(s.file) : base(s.file) + ":" + std::to_string(s.line);
}

} // namespace adbg
