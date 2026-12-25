"""Decodes and runs single ARM64 instructions: what they compute, which registers that depends on, how they order memory."""
import operator, re, struct

import capstone, capstone.arm64 as ca
from unicorn import UC_ARCH_ARM64, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc, UcError
from unicorn import arm64_const as ua, unicorn_const as uc_const

from .layout import Failure
from .process import NoVerdict

# Positions in a thread's registers: x0 to x30, then these, then v0 to v31.
LR, SP, FLAGS, TP, V0 = 30, 31, 32, 33, 34
COUNT = V0 + 32
IDS = [getattr(ua, f"UC_ARM64_REG_X{i}") for i in range(31)] + [ua.UC_ARM64_REG_SP, ua.UC_ARM64_REG_NZCV, ua.UC_ARM64_REG_TPIDR_EL0]
IDS += [getattr(ua, f"UC_ARM64_REG_Q{i}") for i in range(32)]
ARGUMENTS, RESULT, SYSCALL_NUMBER = range(8), 0, 8

PLAIN, WEAK, STRONG = 0, 1, 2  # how an access orders: not, as LDAPR, as LDAR and STLR
ATOMIC = re.compile(r"(casp|cas|swp|(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin))(al|a|l|)(b|h|)$")
SYSTEM = {"dczid_el0": 0x10}  # "DC ZVA is not allowed": the C library then clears memory with plain stores


class Instruction:
    """kind: nothing, local, branch, isb, fence, load, store, exclusive (a store-exclusive), atomic, syscall, trap or unknown.
    reads, writes: registers. address: the registers that an address is made of. status: what a store-exclusive sets.
    acquire, release: PLAIN, WEAK or STRONG. before, after: the accesses that a fence orders, out of "RW"."""

    def __init__(self, i):
        self.pc, self.next, self.text = i.address, i.address + 4, f"{i.mnemonic} {i.op_str}".strip()
        self.kind, self.acquire, self.release, self.exclusive, self.size, self.noresult = "local", PLAIN, PLAIN, False, 0, False
        m, found = i.mnemonic, i.regs_access()
        reads, writes = ({r for r in (number(i.reg_name(x)) for x in xs) if r is not None} for xs in found)
        operands = [number(i.reg_name(o.reg)) for o in i.operands if o.type == ca.ARM64_OP_REG]
        self.address = tuple({number(i.reg_name(x)) for o in i.operands if o.type == ca.ARM64_OP_MEM for x in (o.mem.base, o.mem.index) if x} - {None})
        some = lambda xs: {x for x in xs if x is not None}
        if i.cc not in (0, ca.ARM64_CC_AL, ca.ARM64_CC_NV): reads.add(FLAGS)
        if i.update_flags: writes.add(FLAGS)
        # Capstone is wrong about the registers of these, and of the atomic instructions below.
        if m in ("cmp", "cmn", "tst"): reads, writes = reads | some(operands), {FLAGS}
        if m.startswith(("cbz", "cbnz", "tb")): reads.discard(FLAGS)
        if m == "ret" and not operands: reads.add(LR)
        wide = 16 if re.match(r"\w+ q", self.text) else 8 if re.search(r"\bx\d+|\bxzr", i.op_str.split("[")[0]) else 4
        atomic = ATOMIC.match(m)
        if m.startswith(("dmb", "dsb")):
            self.kind = "fence"
            self.before, self.after = ("R", "RW") if i.op_str.endswith("ld") else ("W", "W") if i.op_str.endswith("st") else ("RW", "RW")
        elif m == "isb": self.kind = "isb"
        elif m == "svc": self.kind = "syscall"
        elif m in ("brk", "hlt", "udf"): self.kind = "trap"
        elif m in ("b", "bl", "br", "blr", "ret") or m.startswith(("b.", "cbz", "cbnz", "tb")): self.kind = "branch"
        elif m == "mrs":
            name = i.op_str.split(",")[1].strip()
            if name == "tpidr_el0": reads = {TP}
            elif name in SYSTEM: self.constant = SYSTEM[name]
            elif name not in ("fpcr", "fpsr", "midr_el1", "ctr_el0"): self.kind = "unknown"
        elif m in ("msr", "wfe", "wfi", "wfet", "wfit", "dc", "sys", "sysl"): self.kind = "unknown" if m not in ("wfe",) else "local"
        # Pointers are not signed: that makes no difference to a program that works.
        elif m.startswith(("prfm", "hint", "bti", "ic")) or re.match(r"(pac|aut|xpac)(i|d|laswp)", m): self.kind, reads, writes = "nothing", set(), set()
        elif atomic:
            self.kind, op = "atomic", atomic[1]
            pair = op == "casp"
            old = operands[:2] if pair else operands[:1]        # what cas compares and sets
            new = operands[2:4] if pair else operands[1:2]
            if op in ("cas", "casp"): reads, writes, self.compare = some(old + new), some(old), tuple(old)
            else: reads, writes, self.compare = some(old), some(new), None
            reads |= set(self.address)
            self.each = {"b": 1, "h": 2}.get(atomic[3], 8 if i.op_str.startswith("x") else 4)
            self.size = self.each * (2 if pair else 1)
            self.acquire, self.release = STRONG * ("a" in atomic[2]), STRONG * ("l" in atomic[2])
            # Without a result it is no load for DMB LD, and cannot acquire.
            self.noresult = op.startswith("st") or op not in ("cas", "casp") and not writes
            if self.noresult: self.acquire = PLAIN
        elif m.startswith(("stxr", "stlxr", "stxp", "stlxp")):
            self.kind, self.exclusive, self.release = "exclusive", True, STRONG * m.startswith("stl")
            self.status, self.data = operands[0], tuple(operands[1:3] if "xp" in m else operands[1:2])
            self.each = {"b": 1, "h": 2}.get(m[-1], 8 if i.op_str.split(",")[1].strip()[0] == "x" else 4)
            self.size = self.each * len(self.data)
            reads, writes = some(self.data) | set(self.address), some([self.status])
        elif self.address and m.startswith("st"): self.kind, self.release = "store", STRONG if m.startswith("stlr") else WEAK if m.startswith("stlur") else PLAIN
        elif self.address and m.startswith("ld"):
            self.kind, self.exclusive = "load", "xr" in m or "xp" in m
            self.acquire = STRONG if m.startswith(("ldar", "ldax")) else WEAK if m.startswith("ldap") else PLAIN
            if self.exclusive and "xp" in m: self.size = 2 * wide
        elif self.address: self.kind = "unknown"
        if m.startswith("stlur"): self.release = STRONG
        self.reads, self.writes = tuple(sorted(reads)), tuple(sorted(writes))
        self.data_reads = tuple(r for r in self.reads if r not in self.address)
        # results: what a load sets or a store writes, in the order of memory. one_by_one: each comes from its own part of it.
        kinds = [o.type for o in i.operands]
        at = kinds.index(ca.ARM64_OP_MEM) if ca.ARM64_OP_MEM in kinds else 0
        self.results = operands[:at]
        if self.kind in ("load", "store") and ca.ARM64_OP_REG in kinds[at:]: self.kind = "unknown"  # moves the address by a register
        self.one_by_one = self.kind in ("load", "store") and bool(self.results) and not re.match(r"(ld|st)[234]", m)
        self.input, self.base = getter(self.reads), getter(self.address)
        # Post- and pre-indexed forms also write the address register. That value does not depend on the memory.
        self.moves_base = set(self.writes) & set(self.address) if self.kind in ("load", "store") and re.search(r"\]!|\], ", self.text) else set()
        self.effects, self.places, self.checked = {}, {}, False  # caches


def getter(positions):
    return operator.itemgetter(*positions) if positions else lambda regs: ()


def number(name):
    """The position of a register, or None for the zero register."""
    if name in ("wzr", "xzr", None): return None
    if name in ("sp", "wsp"): return SP
    if name == "nzcv": return FLAGS
    if name in ("fp", "lr"): return 29 if name == "fp" else LR
    if name[0] in "wx" and name[1:].isdigit(): return int(name[1:])
    if name[0] in "vqdshb" and name[1:].split(".")[0].isdigit(): return V0 + int(name[1:].split(".")[0])
    raise NoVerdict(f"register {name} is not modelled")


class Emulator:
    """Runs instructions on a fixed copy of the program's memory. What threads change is kept by the caller."""

    def __init__(self, memory):
        self.uc = uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.ctl_set_cpu_model(ua.UC_CPU_ARM64_MAX)
        uc.reg_write(ua.UC_ARM64_REG_CPACR_EL1, 3 << 20)  # allows the vector registers
        for start, data in memory.items():
            uc.mem_map(start, len(data))
            if type(data) is not range: uc.mem_write(start, bytes(data))  # a range is empty memory of that length
        self.reads, self.writes, self.old, self.invalid = [], [], [], None
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, kind, a, n, value, _: self.reads.append((a, n)))
        uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write)
        uc.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)
        self.disassembler = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.disassembler.detail = True
        self.decoded, self.words, self.instructions = {}, {}, 0
        self.fillings = []  # for check()

    def on_write(self, uc, kind, address, size, value, _):
        """Runs before the write."""
        self.old.append((address, bytes(uc.mem_read(address, size))))
        self.writes.append((address, (value & (1 << 8 * size) - 1).to_bytes(size, "little")))

    def on_invalid(self, uc, kind, address, size, value, _):
        self.invalid = address
        return False

    def word(self, address):
        """The 8 bytes at an aligned address, as they were at the start."""
        w = self.words.get(address)
        if w is None:
            try: w = self.words[address] = bytes(self.uc.mem_read(address, 8))
            except UcError: raise Failure(f"invalid memory access: address {address:#x}")
        return w

    def instruction(self, pc):
        i = self.decoded.get(pc)
        if i is None:
            try: i = Instruction(next(self.disassembler.disasm(bytes(self.uc.mem_read(pc, 4)), pc)))
            except UcError: raise Failure(f"jump to {pc:#x}, where there is no code")
            except StopIteration: raise NoVerdict(f"an unknown instruction at {pc:#x}")
            self.decoded[pc] = i
        return i

    def start(self, i, regs, seen=(), restore=False):
        """Runs instruction i once, with the bytes `seen` in memory: [(address, bytes)]. Fills self.reads and self.writes, and
        leaves memory as it was. restore: sets all registers, also those that it does not read."""
        uc = self.uc
        for r in range(COUNT) if restore else i.reads: uc.reg_write(IDS[r], regs[r])
        self.reads.clear(); self.writes.clear(); self.old.clear()
        self.invalid = None
        under = [(a, bytes(uc.mem_read(a, len(d)))) for a, d in seen]
        for a, d in seen: uc.mem_write(a, d)
        try: uc.emu_start(i.pc, 0, count=1)
        except UcError as e:
            if self.invalid is not None: raise Failure(f"invalid memory access: address {self.invalid:#x}")
            if e.errno == uc_const.UC_ERR_INSN_INVALID: raise NoVerdict(f"the emulator cannot run `{i.text}`")
            raise Failure(f"{e} at `{i.text}`")
        finally:
            for a, d in reversed(under + self.old): uc.mem_write(a, d)

    def places(self, i, regs):
        """The (address, size) of the reads and of the writes of a load or store, in parts of at most 8 bytes."""
        key = i.base(regs)
        found = i.places.get(key)
        if found is None:
            self.start(i, regs)
            found = i.places[key] = tuple(parts(self.reads)), tuple(parts([(a, len(d)) for a, d in self.writes]))
        return found

    def run(self, i, regs, seen=()):
        """({register: value} as pairs, writes, next address) of an instruction that reads the bytes `seen`: ((address, bytes), ...)."""
        key = i.input(regs), seen
        found = i.effects.get(key)
        if found is None:
            constant = getattr(i, "constant", None)
            if constant is not None: found = tuple((r, constant) for r in i.writes), (), i.next
            else:
                if not i.checked: self.check(i, regs, seen)
                self.start(i, regs, seen)
                found = tuple((r, self.uc.reg_read(IDS[r])) for r in i.writes), tuple(self.writes), self.uc.reg_read(ua.UC_ARM64_REG_PC)
            i.effects[key] = found
        return found

    def check(self, i, regs, seen):
        """Checks what the disassembler says about registers: changing others makes no difference, and no others change.
        A wrong answer would hide a dependency."""
        i.checked, uc, results = True, self.uc, []
        if not self.fillings:
            for filling in 0x5a5a5a5a5a50, 0xa5a5a5a5a5a0:
                for r in range(COUNT): uc.reg_write(IDS[r], (filling >> 4 & 15) << 28 if r == FLAGS else filling + 16 * r)
                self.fillings.append((uc.context_save(), uc.reg_read_batch(IDS)))
        for registers, before in self.fillings:
            uc.context_restore(registers)
            try: self.start(i, regs, seen)
            except Failure:
                self.start(i, regs, seen, restore=True)  # fails too, if the program is wrong
                raise NoVerdict(f"the emulator does not know all registers that `{i.text}` reads")
            after = uc.reg_read_batch(IDS)
            if any(before[r] != after[r] for r in range(COUNT) if r not in i.reads and r not in i.writes):
                raise NoVerdict(f"the emulator does not know all registers that `{i.text}` writes")
            results.append((list(self.reads), list(self.writes), uc.reg_read(ua.UC_ARM64_REG_PC), [after[r] for r in i.writes]))
        if results[0] != results[1]: raise NoVerdict(f"the emulator does not know all registers that `{i.text}` reads")


def parts(accesses):
    for a, n in accesses:
        while n > 8 or a % 8 + n > 8 and n > 0:
            step = 8 - a % 8
            yield a, step
            a, n = a + step, n - step
        if n: yield a, n


def stub(destructors):
    """The code that a thread function returns to, and where in it the thread has ended. It runs the destructors of
    thread_local variables: mov x19, x0; ldr x16, =destructors; blr x16; mov x0, x19; brk"""
    code = [0xaa0003f3, 0x580000b0, 0xd63f0200, 0xaa1303e0, 0xd4200000, 0] if destructors else [0xd503201f] * 4 + [0xd4200000, 0]
    return struct.pack("<6IQ", *code, destructors), 16


def start(argument, stack, back, thread_pointer):
    """The registers of a new thread. It returns to `back`."""
    regs = [0] * COUNT
    regs[0], regs[LR], regs[SP], regs[TP] = argument, back, stack, thread_pointer
    return regs


def leave(th, result):
    """Returns from a modelled function. What the caller may not rely on becomes 0."""
    th.pc = th.regs[LR]
    for r in [*range(18), FLAGS, *range(V0, V0 + 8), *range(V0 + 16, V0 + 32)]: th.regs[r] = th.views[r] = 0
    th.regs[RESULT] = result & (1 << 64) - 1
