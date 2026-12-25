"""Decodes and runs single ARM64 instructions: what they compute, which registers that depends on, how they order memory."""
import re, struct

import capstone, capstone.arm64 as ca
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn import arm64_const as ua

from . import stepper
from .process import NoVerdict
from .stepper import PLAIN, STRONG, WEAK

# Positions in a thread's registers: x0 to x30, then these, then v0 to v31.
LR, SP, FLAGS, TP, V0 = 30, 31, 32, 33, 34
COUNT = V0 + 32
IDS = [getattr(ua, f"UC_ARM64_REG_X{i}") for i in range(31)] + [ua.UC_ARM64_REG_SP, ua.UC_ARM64_REG_NZCV, ua.UC_ARM64_REG_TPIDR_EL0]
IDS += [getattr(ua, f"UC_ARM64_REG_Q{i}") for i in range(32)]
ARGUMENTS, RESULT, SYSCALL_NUMBER = range(8), 0, 8

CONSTANTS = {}  # {register: the symbol whose address it always has}
ONE_STEP = False  # an atomic operation is a load and then a store
ATOMIC = re.compile(r"(casp|cas|swp|(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin))(al|a|l|)(b|h|)$")
SYSTEM = {"dczid_el0": 0x10}  # "DC ZVA is not allowed": the C library then clears memory with plain stores


class Instruction(stepper.Instruction):
    def __init__(self, i):
        self.pc, self.next, self.text = i.address, i.address + 4, f"{i.mnemonic} {i.op_str}".strip()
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
            self.fences = (("R", "RW") if i.op_str.endswith("ld") else ("W", "W") if i.op_str.endswith("st") else ("RW", "RW"),)
        elif m == "isb": self.kind = "isb"
        elif m == "svc": self.kind = "syscall"
        elif m in ("brk", "hlt", "udf"): self.kind = "trap"
        elif m in ("b", "bl", "br", "blr", "ret") or m.startswith(("b.", "cbz", "cbnz", "tb")): self.kind = "branch"
        elif m == "mrs":
            name = i.op_str.split(",")[1].strip()
            if name == "tpidr_el0": reads = {TP}
            elif name in SYSTEM: self.compute = lambda *_: SYSTEM[name]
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
        elif self.address or re.match(r"cpy|set[pmeg]", m): self.kind = "unknown"
        if m.startswith("stlur"): self.release = STRONG
        self.reads, self.writes = tuple(sorted(reads)), tuple(sorted(writes))
        kinds = [o.type for o in i.operands]
        at = kinds.index(ca.ARM64_OP_MEM) if ca.ARM64_OP_MEM in kinds else 0
        self.results = operands[:at]
        if self.kind in ("load", "store") and ca.ARM64_OP_REG in kinds[at:]: self.kind = "unknown"  # moves the address by a register
        self.one_by_one = self.kind in ("load", "store") and bool(self.results) and not re.match(r"(ld|st)[234]", m)
        # Post- and pre-indexed forms also write the address register. That value does not depend on the memory.
        self.moves_base = set(self.writes) & set(self.address) if self.kind in ("load", "store") and re.search(r"\]!|\], ", self.text) else set()
        self.finish()


def number(name):
    """The position of a register, or None for the zero register."""
    if name in ("wzr", "xzr", None): return None
    if name in ("sp", "wsp"): return SP
    if name == "nzcv": return FLAGS
    if name in ("fp", "lr"): return 29 if name == "fp" else LR
    if name[0] in "wx" and name[1:].isdigit(): return int(name[1:])
    if name[0] in "vqdshb" and name[1:].split(".")[0].isdigit(): return V0 + int(name[1:].split(".")[0])
    raise NoVerdict(f"register {name} is not modelled")


class Emulator(stepper.Emulator):
    ids, pc = IDS, ua.UC_ARM64_REG_PC

    def __init__(self, memory):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.ctl_set_cpu_model(ua.UC_CPU_ARM64_MAX)
        uc.reg_write(ua.UC_ARM64_REG_CPACR_EL1, 3 << 20)  # allows the vector registers
        super().__init__(uc, memory)
        self.disassembler = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.disassembler.detail = True

    def fill(self, r, k):
        return (5, 10)[k] << 28 if r == FLAGS else (0x5a5a5a5a5a50, 0xa5a5a5a5a5a0)[k] + 16 * r

    def decode(self, pc):
        found = next(self.disassembler.disasm(bytes(self.uc.mem_read(pc, 4)), pc), None)
        return found and Instruction(found)


def stub(destructors):
    """The code that a thread function returns to, and where in it the thread has ended. It runs the destructors of
    thread_local variables: mov x19, x0; ldr x16, =destructors; blr x16; mov x0, x19; brk"""
    code = [0xaa0003f3, 0x580000b0, 0xd63f0200, 0xaa1303e0, 0xd4200000, 0] if destructors else [0xd503201f] * 4 + [0xd4200000, 0]
    return struct.pack("<6IQ", *code, destructors), 16


def start(argument, stack, back, thread_pointer, creator=None):
    """The registers of a new thread. It returns to `back`. creator: the registers of the thread that starts it."""
    regs = [0] * COUNT
    regs[0], regs[LR], regs[SP], regs[TP] = argument, back, stack, thread_pointer
    return regs


def leave(th, result):
    """Returns from a modelled function. What the caller may not rely on becomes 0."""
    th.pc = th.regs[LR]
    for r in [*range(18), FLAGS, *range(V0, V0 + 8), *range(V0 + 16, V0 + 32)]: th.regs[r] = th.views[r] = 0
    th.regs[RESULT] = result & (1 << 64) - 1
