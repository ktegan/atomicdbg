"""A copy of a stopped process: its memory, its symbols and its thread-local data."""
import bisect, ctypes, dataclasses, os, pathlib, platform, re, shutil, struct, subprocess

from .layout import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS

# The emulator has no AVX, so glibc must choose other string functions. Lazy binding would run the dynamic linker in the test.
ENVIRONMENT = {"GLIBC_TUNABLES": "glibc.cpu.hwcaps=-AVX,-AVX2,-AVX512F,-AVX512VL,-ERMS,-FSRM,-XSAVE,-XSAVEC", "LD_BIND_NOW": "1"}
ADDR_NO_RANDOMIZE = 0x40000
MACHINES = {62: "x86_64", 183: "aarch64", 243: "riscv64"}  # in the header of a program
QEMU_BASE = 0x200000000000  # where QEMU puts address 0 of a program for another processor
MODELS = {"aarch64": "neoverse-v1,sve=off"}  # ARMv8.4: with newer processors the C library uses instructions that are not modelled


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
        self.machine, self.program = machine_of(program), os.path.realpath(program)
        self.emulator = [os.path.realpath(x) for x in starter(program)[:1]]
        self.base = QEMU_BASE if self.machine != platform.machine() else 0
        env = {**os.environ, **ENVIRONMENT} if self.machine == "x86_64" else {**os.environ, "LD_BIND_NOW": "1"}
        p = subprocess.Popen([*starter(program), program, "--test", test], env=env, stdin=subprocess.DEVNULL, preexec_fn=no_randomize)
        try:
            if not os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1]): raise NoVerdict("the program ended before the test")
            if not self.base and len(os.listdir(f"/proc/{p.pid}/task")) > 1: raise NoVerdict("a thread runs before the test")
            self.pid, self.memory, self.modules = p.pid, {}, []
            self.clock = []  # the ranges where the kernel keeps the time
            self.read_memory(f"/proc/{p.pid}")
        finally:
            p.kill()
            p.wait()
        self.symbols, self.sorted = {}, []
        self.variables = max([tls_size(m.path) for m in self.modules if m.path != "[heap]"], default=0)
        for m in self.modules: self.read_symbols(m)
        self.sorted.sort()
        if "adbg_binary_start" not in self.symbols:
            raise NoVerdict("the program has no symbol adbg_binary_start: link runtime/binary.c, and do not strip")
        self.test, self.tp, self.handle = struct.unpack("<3Q", self.read(self.symbols["adbg_binary_start"][0], 24))
        self.read_thread_data()

    def read_memory(self, proc):
        """memory: {start: bytes} for each readable mapping."""
        with open(f"{proc}/mem", "rb", 0) as mem:
            for line in open(f"{proc}/maps"):
                m = re.match(r"(\w+)-(\w+) (\S+) (\w+) \S+ \S+ *(.*)", line)
                lo, hi, path = int(m[1], 16) - self.base, int(m[2], 16) - self.base, m[5]
                if self.base and not 0 <= lo < 1 << 47: continue  # QEMU's own memory
                if path in self.emulator: continue
                if path.startswith("/"):
                    if not self.modules or self.modules[-1].path != path:
                        with open(path, "rb") as f: relocatable = f.read(18)[16:17] == b"\3"  # ET_DYN
                        self.modules.append(Module(path, lo - int(m[4], 16) if relocatable else 0, hi))
                    self.modules[-1].end = hi
                if path.startswith("[vvar"): self.clock.append((lo, hi))
                if m[3][0] != "r" or path.startswith(("[vvar", "[vsyscall")): continue
                mem.seek(lo + self.base)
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
        dtv = word(self.tp + {"x86_64": 8, "aarch64": 0, "riscv64": -16}[self.machine])
        self.dtv, self.dtv_size = dtv - 16, 16 * (word(dtv - 16) + 2)  # glibc's table: where each module's variables are
        blocks = [b for b in (word(self.dtv + i) for i in range(32, self.dtv_size, 16)) if b and abs(b - self.tp) < 1 << 20]  # 0: not in use
        self.tls = min([self.handle, *blocks]) & ~63
        end = max([self.handle + 0xa00, *(b + self.variables for b in blocks if b >= self.tp)])
        self.thread_data = self.read(self.tls, end - self.tls)
        self.tid_offset = self.thread_data.find(struct.pack("<I", self.pid), self.handle - self.tls)  # in the control block
        if self.tid_offset < 0: raise NoVerdict("this C library is not known: no thread id in its control block")

    def thread_copy(self, t):
        """What thread t has of its own: [(address, bytes)], its thread pointer and its pthread_t. That is a copy of the main
        thread's variables, control block and dtv, where pointers into them are moved."""
        if t == 0: return [], self.tp, self.handle
        block, size = BLOCKS + t * BLOCK, len(self.thread_data)
        dtv = block + size + 63 & ~63
        if dtv + self.dtv_size > block + BLOCK: raise NoVerdict("too many thread_local variables")

        def move(data):
            out = bytearray(data)
            for i in range(0, len(data) - 7, 8):
                p = struct.unpack_from("<Q", data, i)[0]
                if self.tls <= p < self.tls + size: struct.pack_into("<Q", out, i, p - self.tls + block)
                elif self.dtv <= p < self.dtv + self.dtv_size: struct.pack_into("<Q", out, i, p - self.dtv + dtv)
            return bytes(out)
        copy = [(block, move(self.thread_data)), (dtv, move(self.read(self.dtv, self.dtv_size))),
                (block + self.tid_offset, struct.pack("<I", self.pid + t))]
        return copy, block + self.tp - self.tls, block + self.handle - self.tls

    def name(self, address):
        """The object or function at an address, else its file, else None."""
        i = bisect.bisect(self.sorted, (address, 1 << 64, "")) - 1
        for start, size, name in reversed(self.sorted[max(0, i - 3):i + 1]):
            if start <= address < start + max(size, 1):
                return name if address == start else f"{name}+{address - start}"
        return next((pathlib.Path(m.path).name for m in self.modules if m.bias <= address < m.end), None)

    def describe(self, address):
        """The same, also for the stack, thread data and heap of a thread. Any other address as a number."""
        for what, start, size in ("stack", STACKS, STACK), ("thread data", BLOCKS, BLOCK), ("heap", HEAPS, HEAP):
            if start <= address < start + MAX_THREADS * size: return f"T{(address - start) // size}'s {what}+{(address - start) % size:#x}"
        return self.name(address) or hex(address)

    def is_code(self, address):
        return any(m.bias <= address < m.end and m.path == self.program for m in self.modules)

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


def machine_of(program):
    """The processor that an ELF file is for, as platform.machine() names it."""
    with open(program, "rb") as f: head = f.read(20)
    return MACHINES.get(struct.unpack_from("<H", head, 18)[0], "an unknown processor")


def starter(program):
    """The command that runs a program for another processor: QEMU, or nothing for this processor's."""
    machine = machine_of(program)
    if machine == platform.machine(): return []
    root = os.environ.get("ADBG_SYSROOT", "")
    qemu = shutil.which(f"qemu-{machine}") or shutil.which(f"qemu-{machine}-static") or shutil.which(f"{root}/usr/bin/qemu-{machine}")
    if not qemu: raise NoVerdict(f"the program is for {machine}. To load it here, install QEMU (the package qemu-user)")
    libraries = f"{root}/usr/{machine}-linux-gnu"
    model = ["-cpu", MODELS[machine]] if machine in MODELS and "QEMU_CPU" not in os.environ else []
    return [qemu, *model, "-B", hex(QEMU_BASE), *(["-L", libraries] if os.path.isdir(libraries) and "QEMU_LD_PREFIX" not in os.environ else [])]


def tls_size(file):
    """The size of the thread_local variables of an ELF file."""
    try:
        with open(file, "rb") as f:
            head = f.read(64)
            if head[:5] != b"\x7fELF\2": return 0
            offset, size, count = *struct.unpack_from("<Q", head, 32), *struct.unpack_from("<2H", head, 54)
            f.seek(offset)
            table = f.read(size * count)
    except OSError:
        return 0
    return max([struct.unpack_from("<Q", table, i + 40)[0] for i in range(0, len(table), size) if table[i] == 7], default=0)
