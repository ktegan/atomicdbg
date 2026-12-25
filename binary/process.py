"""A copy of a stopped process: its memory, its symbols and its thread-local data."""
import bisect, ctypes, dataclasses, os, pathlib, re, signal, struct, subprocess

# The emulator has no AVX, so glibc must choose other string functions. Lazy binding would run the dynamic linker in the test.
ENVIRONMENT = {"GLIBC_TUNABLES": "glibc.cpu.hwcaps=-AVX,-AVX2,-AVX512F,-AVX512VL,-ERMS,-FSRM,-XSAVE,-XSAVEC", "LD_BIND_NOW": "1"}
ADDR_NO_RANDOMIZE = 0x40000


class NoVerdict(Exception):
    """The program does something that the emulator does not model."""


@dataclasses.dataclass
class Module:
    """A file mapped into the process. address in memory = address in the file + bias."""
    path: str
    bias: int
    end: int


class Process:
    """The program at the moment when it stops itself before the test. The process itself is gone."""

    def __init__(self, program, test):
        no_randomize = lambda: ctypes.CDLL(None).personality(ADDR_NO_RANDOMIZE)  # the same addresses in every run
        p = subprocess.Popen([program, "--test", test], env={**os.environ, **ENVIRONMENT}, stdin=subprocess.DEVNULL, preexec_fn=no_randomize)
        try:
            if not os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1]): raise NoVerdict("the program ended before the test")
            if len(os.listdir(f"/proc/{p.pid}/task")) > 1: raise NoVerdict("a thread runs before the test")
            self.pid, self.memory, self.modules = p.pid, {}, []
            self.clock = []  # the ranges where the kernel keeps the time
            self.read_memory(f"/proc/{p.pid}")
        finally:
            p.kill()
            p.wait()
        self.symbols, self.sorted = {}, []
        for m in self.modules: self.read_symbols(m)
        self.sorted.sort()
        if "adbg_binary_start" not in self.symbols:
            raise NoVerdict("the program has no symbol adbg_binary_start: link runtime/binary.c, and do not strip")
        self.test, self.tp = struct.unpack("<2Q", self.read(self.symbols["adbg_binary_start"][0], 16))
        self.read_thread_data()

    def read_memory(self, proc):
        """memory: {start: bytes} for each readable mapping."""
        with open(f"{proc}/mem", "rb", 0) as mem:
            for line in open(f"{proc}/maps"):
                m = re.match(r"(\w+)-(\w+) (\S+) (\w+) \S+ \S+ *(.*)", line)
                lo, hi, path = int(m[1], 16), int(m[2], 16), m[5]
                if path.startswith("/"):
                    if not self.modules or self.modules[-1].path != path:
                        with open(path, "rb") as f: relocatable = f.read(18)[16:17] == b"\3"  # ET_DYN
                        self.modules.append(Module(path, lo - int(m[4], 16) if relocatable else 0, hi))
                    self.modules[-1].end = hi
                if path.startswith("[vvar"): self.clock.append((lo, hi))
                if m[3][0] != "r" or path.startswith(("[vvar", "[vsyscall")): continue
                mem.seek(lo)
                try:
                    self.memory[lo] = mem.read(hi - lo)
                except OSError:  # beyond the end of a mapped file
                    pass

    def read(self, address, n):
        for lo, data in self.memory.items():
            if lo <= address < lo + len(data): return data[address - lo:address - lo + n]
        raise NoVerdict(f"cannot read the program's memory at {address:#x}")

    def read_symbols(self, module):
        """symbols: {name: addresses}, of all modules. sorted: (address, size, name)."""
        for table in ([], ["-D"]):
            out = subprocess.run(["nm", "--defined-only", "-S", *table, module.path], capture_output=True, text=True).stdout
            for m in re.finditer(r"^(\w+)(?: (\w+))? (\w) (\S+)$", out, re.M):
                if m[3] in "aAN": continue
                address, name = int(m[1], 16) + module.bias, m[4].split("@")[0]
                known = self.symbols.setdefault(name, [])
                if address in known: continue
                known.append(address)
                self.sorted.append((address, int(m[2] or "0", 16), name))

    def read_thread_data(self):
        """The bytes [tls, tls + len(thread_data)) are the main thread's thread_local variables and its control block.
        A new thread starts with a copy of them."""
        word = lambda a: struct.unpack("<Q", self.read(a, 8))[0]
        dtv = word(self.tp + 8)
        self.dtv, self.dtv_size = dtv - 16, 16 * (word(dtv - 16) + 2)  # glibc's table: where each module's variables are
        blocks = [word(self.dtv + i) for i in range(32, self.dtv_size, 16)]
        self.tls = min([b for b in blocks if self.tp - (1 << 20) < b < self.tp], default=self.tp) & ~63
        self.thread_data = self.read(self.tls, self.tp - self.tls + 0xa00)
        tid = struct.pack("<I", self.pid)
        self.tid_offset = self.thread_data.find(tid, self.tp - self.tls)  # in the control block
        if self.tid_offset < 0: raise NoVerdict("this C library is not known: no thread id in its control block")

    def name(self, address):
        """The object or function at an address, else its file, else None."""
        i = bisect.bisect(self.sorted, (address, 1 << 64, "")) - 1
        for start, size, name in reversed(self.sorted[max(0, i - 3):i + 1]):
            if start <= address < start + max(size, 1):
                return name if address == start else f"{name}+{address - start}"
        return next((pathlib.Path(m.path).name for m in self.modules if m.bias <= address < m.end), None)

    def is_code(self, address):
        m = self.modules[0]  # the program
        return m.bias <= address < m.end and not a_library(m.path)

    def lines(self, addresses):
        """{address: "/path/file.cpp:12"} for the instructions that the debug information covers."""
        found = {}
        for m in self.modules:
            inside = [a for a in addresses if m.bias <= a < m.end and m.path != "[heap]"]
            if not inside or a_library(m.path): continue
            out = subprocess.run(["addr2line", "-e", m.path, *(hex(a - m.bias) for a in inside)], capture_output=True, text=True).stdout
            for a, line in zip(inside, out.splitlines()):
                line = line.split(" ")[0]
                if not line.startswith("??") and not line.endswith(":?"): found[a] = line
        return found


def a_library(path):
    return pathlib.Path(path).name.startswith(("libc.", "ld-linux", "libstdc++", "libm.", "libgcc"))
