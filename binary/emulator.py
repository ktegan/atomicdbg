"""Runs single machine instructions of a copied process (process.py) and reports their memory accesses.

As in Xavier (Bharadwaj, "Explicit-State Model Checking of Concurrent x86-64 Assembly", Virginia Tech, 2020), the program
runs as it was compiled, and an instruction does not change memory: the caller decides when its stores reach it."""
import ctypes, struct

import capstone, capstone.x86_const as cx
from unicorn import UC_ARCH_X86, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_64, Uc, UcError
from unicorn import unicorn_const as uc_const, x86_const as ux
from unicorn.unicorn_py3.unicorn import uclib

from .process import NoVerdict

MAX_THREADS = 32
STACKS, STACK = 0x100000000000, 1 << 18  # the address of thread t's stack is STACKS + t * STACK
BLOCKS, BLOCK = 0x110000000000, 1 << 20  # its thread_local variables and control block
HEAPS, HEAP = 0x120000000000, 1 << 24    # what it allocates
STUB = 0x130000000000                    # where a thread function returns to
DONE = STUB + 15                         # a thread that gets here has ended

NAMES = ["rip", "rsp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", *(f"r{i}" for i in range(8, 16)), "fs_base", "eflags",
         *(f"xmm{i}" for i in range(16))]
REGS = [getattr(ux, "UC_X86_REG_" + n.upper()) for n in NAMES]
R = {n: i for i, n in enumerate(NAMES)}  # the position of a register in a thread's `regs`. An xmm register takes two
LAYOUT = struct.Struct(f"<{len(NAMES) + 16}Q")

BARRIERS = {cx.X86_INS_MFENCE, cx.X86_INS_CPUID}
UNMODELLED = {cx.X86_INS_RDTSC: "reads the clock", cx.X86_INS_RDTSCP: "reads the clock", cx.X86_INS_RDRAND: "makes random numbers",
              cx.X86_INS_RDSEED: "makes random numbers", cx.X86_INS_XBEGIN: "starts a transaction"}


class Failure(Exception):
    """The test fails."""


def words(address, n):
    """The addresses of the aligned 8-byte words that n bytes touch."""
    return range(address & ~7, address + n, 8)


class Emulator:
    def __init__(self, process):
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.ctl_set_cpu_model(ux.UC_CPU_X86_EPYC_ROME)
        for start, data in process.memory.items():
            uc.mem_map(start, len(data))
            uc.mem_write(start, data)
        for start, size in (STACKS, STACK), (BLOCKS, BLOCK), (HEAPS, HEAP): uc.mem_map(start, size * MAX_THREADS)
        uc.mem_map(STUB, 4096)
        # mov rbx, rax; mov rax, __call_tls_dtors; call rax; hlt. A static program without such destructors lacks the function.
        dtors = process.symbols.get("__call_tls_dtors")
        call = b"\x48\xb8" + struct.pack("<Q", dtors[0]) + b"\xff\xd0" if dtors else b"\x90" * 12
        uc.mem_write(STUB, b"\x48\x89\xc3" + call + b"\xf4")
        self.thread_pointers = [process.tp] + [self.thread_block(process, t) for t in range(1, MAX_THREADS)]
        self.reads, self.writes, self.old, self.invalid, self.clock = [], [], [], None, process.clock
        uc.hook_add(UC_HOOK_MEM_READ, self.on_read)
        uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write)
        uc.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)
        # Unicorn's functions for several registers are slow in Python, so set_regs and get_regs call the C functions.
        self.registers = ctypes.create_string_buffer(LAYOUT.size)
        at = ctypes.addressof(self.registers)
        self.register_ids = (ctypes.c_int * len(REGS))(*REGS)
        self.register_pointers = (ctypes.c_void_p * len(REGS))(*(at + 8 * (i + max(0, i - R["xmm0"])) for i in range(len(REGS))))
        self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembler.detail = True
        self.decoded = {}
        self.mem = {}   # {word address: 8 bytes}: where memory differs from the copied process
        self.base = {}  # the contents of such words in the copied process
        self.instructions = 0

    def thread_block(self, process, t):
        """Copies the main thread's thread_local variables, control block and dtv for thread t. Returns its thread pointer.
        Pointers into the block and to the dtv are moved."""
        block, size = BLOCKS + t * BLOCK, len(process.thread_data)
        dtv = block + size + 63 & ~63
        if dtv + process.dtv_size > block + BLOCK: raise NoVerdict("too many thread_local variables")

        def move(data):
            out = bytearray(data)
            for i in range(0, len(data) - 7, 8):
                p = struct.unpack_from("<Q", data, i)[0]
                if process.tls <= p < process.tls + size: struct.pack_into("<Q", out, i, p - process.tls + block)
                elif process.dtv <= p < process.dtv + process.dtv_size: struct.pack_into("<Q", out, i, p - process.dtv + dtv)
            return bytes(out)
        self.uc.mem_write(block, move(process.thread_data))
        self.uc.mem_write(dtv, move(process.read(process.dtv, process.dtv_size)))
        self.uc.mem_write(block + process.tid_offset, struct.pack("<I", process.pid + t))
        return block + process.tp - process.tls

    def on_read(self, uc, access, address, size, value, data):
        self.reads.append((address, size))

    def on_write(self, uc, access, address, size, value, data):
        """Runs before the write. Splits it at word boundaries."""
        self.old.append((address, bytes(uc.mem_read(address, size))))
        new = (value & (1 << 8 * size) - 1).to_bytes(size, "little")
        cut = min(size, 8 - address % 8)
        self.writes.append((address, new[:cut]))
        if cut < size: self.writes.append((address + cut, new[cut:]))

    def on_invalid(self, uc, access, address, size, value, data):
        self.invalid = address
        return False

    def start(self, t, function, argument=0, back=STUB):
        """The registers of a new thread. It returns to `back`."""
        regs = [0] * (len(NAMES) + 16)
        sp = STACKS + (t + 1) * STACK - 4096 - 8
        self.write(sp, struct.pack("<Q", back))
        for name, value in dict(rip=function, rsp=sp, rdi=argument, fs_base=self.thread_pointers[t], eflags=0x202).items(): regs[R[name]] = value
        return tuple(regs)

    def set_regs(self, regs):
        LAYOUT.pack_into(self.registers, 0, *regs)
        uclib.uc_reg_write_batch(self.uc._uch, self.register_ids, self.register_pointers, len(REGS))

    def get_regs(self):
        uclib.uc_reg_read_batch(self.uc._uch, self.register_ids, self.register_pointers, len(REGS))
        return LAYOUT.unpack(self.registers)

    def set_memory(self, mem):
        for a in self.mem.keys() - mem.keys(): self.uc.mem_write(a, self.base[a])
        for a, v in mem.items():
            if self.mem.get(a) != v: self.uc.mem_write(a, v)
        self.mem = dict(mem)

    def write(self, address, data):
        """Stores to memory."""
        changed = words(address, len(data))
        for w in changed:
            if w not in self.base: self.base[w] = self.read(w, 8)
        self.uc.mem_write(address, data)
        for w in changed:
            v = self.read(w, 8)
            if v == self.base[w]: self.mem.pop(w, None)
            else: self.mem[w] = v

    def read(self, address, n):
        return bytes(self.uc.mem_read(address, n))

    def string(self, address):
        out = b""
        while b"\0" not in out: out += self.read(address + len(out), 1)
        return out[:-1].decode(errors="replace")

    def forget(self, start, end):
        """Drops the changes to a range that nothing reads any more, so that states which differ only there become equal."""
        for a in [a for a in self.mem if start <= a < end]:
            self.uc.mem_write(a, self.base[a])
            del self.mem[a]

    def instruction(self, rip):
        """(kind, text, length, count) of the instruction at rip. Kinds:
        local    no memory access; `count` of them can run at once
        memory   other loads and stores
        barrier  also empties the store buffer: a LOCK or XCHG instruction, or a fence
        syscall"""
        if rip not in self.decoded: self.decoded[rip] = self.decode(rip)
        return self.decoded[rip]

    def decode(self, rip):
        try:
            i = next(self.disassembler.disasm(self.read(rip, 16), rip))
        except (StopIteration, UcError):
            return "unknown", "an unknown instruction", 0, 1
        text = f"{i.mnemonic} {i.op_str}".strip()
        if i.id in UNMODELLED: return "unknown", f"{i.mnemonic}, which {UNMODELLED[i.id]}", i.size, 1
        if i.id in (cx.X86_INS_UD2, cx.X86_INS_INT3, cx.X86_INS_HLT): return "trap", text, i.size, 1
        if i.mnemonic.startswith(("movnt", "clflush", "clwb", "f", "v")) and not i.mnemonic.startswith("vzero"):
            return "unknown", f"{i.mnemonic}, which is not modelled", i.size, 1  # non-temporal stores, x87 and AVX
        memory = any(o.type == cx.X86_OP_MEM for o in i.operands) and i.id not in (cx.X86_INS_LEA, cx.X86_INS_NOP)
        if i.id == cx.X86_INS_SYSCALL: return "syscall", text, i.size, 1
        if i.prefix[0] == 0xf0 or i.id in BARRIERS or i.id == cx.X86_INS_XCHG and memory: return "barrier", text, i.size, 1
        groups = set(i.groups)
        stack = {cx.X86_GRP_CALL, cx.X86_GRP_RET} & groups or i.id in (cx.X86_INS_PUSH, cx.X86_INS_POP, cx.X86_INS_LEAVE, cx.X86_INS_PUSHFQ, cx.X86_INS_POPFQ)
        if memory or stack or i.prefix[0]: return "memory", text, i.size, 1
        if cx.X86_GRP_JUMP in groups: return "local", text, i.size, 1
        after = self.instruction(rip + i.size) if len(text) else None
        return "local", text, i.size, 1 + (after[3] if after[0] == "local" and after[3] < 50 else 0)

    def run(self, rip, count, view):
        """Runs `count` instructions with the current registers. Only a single one may access memory. view: [(address, bytes)],
        what the thread sees instead of memory. Memory stays as it was: self.reads and self.writes tell what the instruction
        did."""
        uc, under = self.uc, []
        for a, d in view:
            under.append((a, self.read(a, len(d))))
            uc.mem_write(a, d)
        self.emulate(rip, count)
        if self.writes and self.get_regs()[0] == rip and self.instruction(rip)[1][:3] != "rep":
            # Unicorn sometimes starts a store again, and counts it twice. It then stops before the store has run.
            self.emulate(rip, 2)
            n, m = len(self.reads) // 2, len(self.writes) // 2
            if self.reads != self.reads[:n] * 2 or self.writes != self.writes[:m] * 2:
                raise NoVerdict(f"the emulator does not get past `{self.instruction(rip)[1]}`")
            del self.reads[n:], self.writes[m:]
        for a, d in reversed(under): uc.mem_write(a, d)
        self.instructions += count

    def emulate(self, rip, count):
        """Runs instructions, records their accesses, and undoes their writes."""
        self.reads.clear(); self.writes.clear(); self.old.clear()
        try:
            self.uc.emu_start(rip, 0, count=count)
        except UcError as e:
            text = self.instruction(rip)[1]
            if any(lo <= (self.invalid or 0) < hi for lo, hi in self.clock):
                raise NoVerdict("the test reads the clock, which is not modelled")
            if self.invalid is not None: raise Failure(f"invalid memory access: address {self.invalid:#x}")
            if e.errno == uc_const.UC_ERR_INSN_INVALID: raise NoVerdict(f"the emulator cannot run `{text}`")
            raise Failure(f"{e} at `{text}`")
        for a, d in reversed(self.old): self.uc.mem_write(a, d)
