"""Decodes and runs single RISC-V instructions (RV64GC, Zba, Zbb, Zbs, Zcb, Zicond): what they compute, which registers that depends on, how they
order memory."""
import struct

import capstone
from unicorn import UC_ARCH_RISCV, UC_MODE_RISCV64, Uc
from unicorn import riscv_const as ur

from . import stepper
from .stepper import PLAIN, STRONG

# Positions in a thread's registers: x0 to x31, f0 to f31, then fcsr. x0 is always 0.
LR, SP, TP, RESULT, F0, FCSR, COUNT = 1, 2, 4, 10, 32, 64, 65
IDS = [getattr(ur, f"UC_RISCV_REG_X{i}") for i in range(32)] + [getattr(ur, f"UC_RISCV_REG_F{i}") for i in range(32)] + [ur.UC_RISCV_REG_FCSR]
ARGUMENTS, SYSCALL_NUMBER = range(10, 18), 17
CONSTANTS = {3: "__global_pointer$"}  # {register: the symbol whose address it always has}
ONE_STEP = True  # an atomic operation is one step in the order of memory
WRITTEN_BY_CALLS = [*range(5, 8), *range(10, 18), *range(28, 32), *range(F0, F0 + 8), *range(F0 + 10, F0 + 18), *range(F0 + 28, F0 + 32)]
FULL = (1 << 64) - 1
INSTEAD = 0x0f0000000000  # an unused range, for Instruction.instead


def signed(x, n=64):
    x &= (1 << n) - 1
    return x - (1 << n) if x >> n - 1 else x


def rotated(x, by, n=64):
    x, by = x & (1 << n) - 1, by & n - 1
    return (x >> by | x << n - by) & (1 << n) - 1


low = lambda x: x & 0xffffffff
word = lambda f: lambda *a: signed(f(*a), 32) & FULL  # the W forms give 32 bits with their sign
leading = lambda x, n=64: n - (x & (1 << n) - 1).bit_length()
trailing = lambda x, n=64: ((x | 1 << n) & -(x | 1 << n)).bit_length() - 1
each_byte = lambda f: lambda a: int.from_bytes(bytes(map(f, a.to_bytes(8, "little"))), "little")

# Instructions that Unicorn does not know. {(opcode, funct7, funct3): result of the two registers}
TWO = {
    (0x33, 0x10, 2): lambda a, b: (a << 1) + b, (0x33, 0x10, 4): lambda a, b: (a << 2) + b, (0x33, 0x10, 6): lambda a, b: (a << 3) + b,
    (0x3b, 0x10, 2): lambda a, b: (low(a) << 1) + b, (0x3b, 0x10, 4): lambda a, b: (low(a) << 2) + b, (0x3b, 0x10, 6): lambda a, b: (low(a) << 3) + b,
    (0x3b, 0x04, 0): lambda a, b: low(a) + b, (0x3b, 0x04, 4): lambda a, b: a & 0xffff,  # add.uw, zext.h
    (0x33, 0x20, 7): lambda a, b: a & ~b, (0x33, 0x20, 6): lambda a, b: a | ~b, (0x33, 0x20, 4): lambda a, b: a ^ ~b,
    (0x33, 0x05, 4): lambda a, b: min(signed(a), signed(b)), (0x33, 0x05, 5): min,
    (0x33, 0x05, 6): lambda a, b: max(signed(a), signed(b)), (0x33, 0x05, 7): max,
    (0x33, 0x30, 1): lambda a, b: rotated(a, -b), (0x33, 0x30, 5): rotated,
    (0x3b, 0x30, 1): word(lambda a, b: rotated(a, -b, 32)), (0x3b, 0x30, 5): word(lambda a, b: rotated(a, b, 32)),
    (0x33, 0x24, 1): lambda a, b: a & ~(1 << (b & 63)), (0x33, 0x24, 5): lambda a, b: a >> (b & 63) & 1,
    (0x33, 0x34, 1): lambda a, b: a ^ 1 << (b & 63), (0x33, 0x14, 1): lambda a, b: a | 1 << (b & 63),
    (0x33, 0x07, 5): lambda a, b: a if b else 0, (0x33, 0x07, 7): lambda a, b: 0 if b else a,  # czero.eqz, czero.nez
}
# {(opcode, funct3, upper 12 bits): result of the register}
ONE = {
    (0x13, 1, 0x600): leading, (0x13, 1, 0x601): trailing, (0x13, 1, 0x602): int.bit_count,
    (0x13, 1, 0x604): lambda a: signed(a, 8), (0x13, 1, 0x605): lambda a: signed(a, 16),
    (0x1b, 1, 0x600): lambda a: leading(a, 32), (0x1b, 1, 0x601): lambda a: trailing(a, 32), (0x1b, 1, 0x602): lambda a: low(a).bit_count(),
    (0x13, 5, 0x6b8): lambda a: int.from_bytes(a.to_bytes(8, "little"), "big"), (0x13, 5, 0x287): each_byte(lambda b: 255 * (b > 0)),
}
# {(opcode, funct3, upper 6 bits): result of the register and the constant in the instruction}
SHIFT = {
    (0x13, 5, 0x18): rotated, (0x1b, 5, 0x18): word(lambda a, n: rotated(a, n, 32)), (0x1b, 1, 0x02): lambda a, n: low(a) << n,  # slli.uw
    (0x13, 1, 0x12): lambda a, n: a & ~(1 << n), (0x13, 5, 0x12): lambda a, n: a >> n & 1,
    (0x13, 1, 0x1a): lambda a, n: a ^ 1 << n, (0x13, 1, 0x0a): lambda a, n: a | 1 << n,
}


class Instruction(stepper.Instruction):
    def __init__(self, pc, w, length, text):
        """w: the instruction, or one of 32 bits with the same registers if it is compressed."""
        self.pc, self.next, self.text = pc, pc + length, text
        op, rd, f3, rs1, rs2, f7 = w & 127, w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20 & 31, w >> 25
        reads, writes = {rs1}, {rd}
        if op == 0x57 or op in (0x07, 0x27) and f3 not in (1, 2, 3, 4):
            self.kind, self.text, reads, writes = "unknown", "a vector instruction (-march=rv64gc compiles without them)", set(), set()
        elif op in (0x03, 0x07):
            self.kind, self.address = "load", (rs1,)
            if op == 0x07: writes = {F0 + rd}
            self.results, self.one_by_one = tuple(writes) if writes != {0} else (None,), True
        elif op in (0x23, 0x27):
            data = rs2 if op == 0x23 else F0 + rs2
            self.kind, self.address, reads, writes = "store", (rs1,), {rs1, data}, set()
            self.results, self.one_by_one = (data or None,), True
        elif op == 0x2f: reads, writes = self.atomic(f3, f7 >> 2, rd, rs1, rs2, f7 & 2, f7 & 1)
        elif op == 0x13 or op == 0x1b:
            if found := ONE.get((op, f3, w >> 20)): self.compute = lambda *a: found(a[0] if a else 0) & FULL
            elif shift := SHIFT.get((op, f3, w >> 26)): self.compute = lambda *a: shift(a[0] if a else 0, w >> 20 & 63) & FULL
        elif op == 0x33 or op == 0x3b:
            reads = {rs1, rs2}
            if two := TWO.get((op, f7, f3)):
                order = sorted(reads - {0})
                self.compute = lambda *a: two(*(dict(zip(order, a)).get(r, 0) for r in (rs1, rs2))) & FULL
        elif op == 0x37 or op == 0x17: reads = set()
        elif op == 0x6f: self.kind, reads = "branch", set()
        elif op == 0x67: self.kind = "branch"
        elif op == 0x63: self.kind, reads, writes = "branch", {rs1, rs2}, set()
        elif op == 0x0f:
            self.fence(f3, w >> 28, w >> 24 & 3, w >> 20 & 3)
            reads, writes = set(), set()
        elif op == 0x73:
            if f3 == 0: self.kind, reads, writes = {0: "syscall", 1: "trap"}.get(w >> 20, "unknown"), set(), set()
            elif w >> 20 not in (1, 2, 3): self.kind = "unknown"  # such as the clock
            else: reads, writes = {FCSR, *([rs1] if f3 < 4 else [])}, {FCSR, rd}
        elif op in (0x43, 0x47, 0x4b, 0x4f): reads, writes = {F0 + rs1, F0 + rs2, F0 + (w >> 27), FCSR}, {F0 + rd, FCSR}
        elif op == 0x53:
            kind = f7 >> 2  # which operation, for any size
            from_integer, to_integer, one = kind in (0x1a, 0x1e), kind in (0x14, 0x18, 0x1c), kind in (0x08, 0x0b, 0x18, 0x1a, 0x1c, 0x1e)
            reads = {rs1 if from_integer else F0 + rs1, FCSR, *([] if one else [F0 + rs2])}
            writes = {rd if to_integer else F0 + rd, FCSR}
        else: self.kind, reads, writes = "unknown", set(), set()
        self.reads, self.writes = tuple(sorted(reads - {0})), tuple(sorted(writes - {0}))
        self.address = tuple(r for r in self.address if r)
        self.finish(no_dependency=(FCSR,))

    def atomic(self, f3, operation, rd, rs1, rs2, acquire, release):
        """LR, SC and AMO. Returns (reads, writes)."""
        self.address, self.each = (rs1,), 1 << f3
        self.size, self.acquire, self.release = self.each, STRONG * bool(acquire), STRONG * bool(release)
        # The manual: LR.rl and SC.aq guarantee no more than LR and SC.
        if operation == 2 and not acquire: self.release = PLAIN
        if operation == 3 and not release: self.acquire = PLAIN
        if f3 not in (2, 3) or operation not in (0, 1, 2, 3, 4, 8, 12, 16, 20, 24, 28): self.kind = "unknown"
        elif operation == 2:
            self.kind, self.exclusive, self.results, self.one_by_one = "load", True, (rd or None,), True
            return {rs1}, {rd}
        elif operation == 3: self.kind, self.exclusive, self.status, self.data = "exclusive", True, rd or None, (rs2 or None,)
        else: self.kind = "atomic"
        return {rs1, rs2}, {rd}

    def fence(self, f3, mode, before, after):
        """before, after: 2 for loads, 1 for stores."""
        names = "", "W", "R", "RW"
        if f3 == 1: self.kind = "nothing"  # fence.i
        elif f3: self.kind = "unknown"
        elif mode == 8: self.kind, self.fences = "fence", (("R", "RW"), ("W", "W"))
        elif not before or not after: self.kind = "nothing"  # also pause
        else: self.kind, self.fences = "fence", ((names[before], names[after]),)


def expanded(h):
    """An instruction of 32 bits with the registers of the compressed one, and what they are for. Constants are left out. None if it is not known."""
    f3, rd, rs2, a, b = h >> 13, h >> 7 & 31, h >> 2 & 31, (h >> 7 & 7) + 8, (h >> 2 & 7) + 8  # a, b: the short register fields
    make = lambda op, rd=0, f3=0, rs1=0, rs2=0, f7=0: op | rd << 7 | f3 << 12 | rs1 << 15 | rs2 << 20 | f7 << 25
    if h & 3 == 0:
        if f3 == 0: return make(0x13, b, 0, SP) if h else None
        if f3 in (1, 2, 3): return make((0x07, 0x03, 0x03)[f3 - 1], b, (3, 2, 3)[f3 - 1], a)
        if f3 in (5, 6, 7): return make((0x27, 0x23, 0x23)[f3 - 5], 0, (3, 2, 3)[f3 - 5], a, b)
        return None
    if h & 3 == 1:
        if f3 == 0 or f3 == 1: return make(0x13 if f3 == 0 else 0x1b, rd, 0, rd)
        if f3 == 2: return make(0x13, rd)
        if f3 == 3: return make(0x13, SP, 0, SP) if rd == SP else make(0x37, rd)
        if f3 == 5: return make(0x6f)
        if f3 > 5: return make(0x63, 0, f3 - 6, a)
        if h >> 10 & 3 < 3: return make(0x13, a, 7, a)  # srli, srai and andi read and write the same
        return make(0x33, a, 0, a, b) if h >> 12 & 1 == 0 else make(0x3b, a, 0, a, b) if h >> 5 & 3 < 2 else None
    if f3 == 0: return make(0x13, rd, 0, rd)
    if f3 in (1, 2, 3): return make((0x07, 0x03, 0x03)[f3 - 1], rd, (3, 2, 3)[f3 - 1], SP)
    if f3 > 4: return make((0x27, 0x23, 0x23)[f3 - 5], 0, (3, 2, 3)[f3 - 5], SP, rs2)
    if h >> 12 & 1 == 0: return make(0x33, rd, 0, 0, rs2) if rs2 else make(0x67, 0, 0, rd)
    return make(0x33, rd, 0, rd, rs2) if rs2 else make(0x67, LR, 0, rd) if rd else 0x00100073


def zcb(h):
    """The instruction of 32 bits that does the same as one of the Zcb extension, else None."""
    f3, a, b, which = h >> 13, (h >> 7 & 7) + 8, (h >> 2 & 7) + 8, h >> 10 & 7
    if f3 != 4: return None
    if h & 3 == 0:
        half, offset = which & 1, h >> 5 & 1
        offset = offset << 1 if half else offset << 1 | h >> 6 & 1
        if which < 2: return 0x03 | b << 7 | (4 if not half else 1 if h >> 6 & 1 else 5) << 12 | a << 15 | offset << 20
        if which == 2 or which == 3 and not h >> 6 & 1: return 0x23 | offset << 7 | half << 12 | a << 15 | b << 20
    if h & 3 == 1 and which == 7:
        both = a << 7 | a << 15
        if h >> 5 & 3 == 2: return 0x02000033 | both | b << 20  # mul
        if h >> 5 & 3 == 3:  # zext.b, sext.b, zext.h, sext.h, zext.w, not
            same = {0: 0x0ff07013, 1: 0x60401013, 2: 0x0800403b, 3: 0x60501013, 4: 0x0800003b, 5: 0xfff04013}.get(h >> 2 & 7)
            return same and same | both


class Emulator(stepper.Emulator):
    ids, pc, unsaved = IDS, ur.UC_RISCV_REG_PC, (FCSR,)

    def __init__(self, memory):
        uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64)
        uc.reg_write(ur.UC_RISCV_REG_MSTATUS, 3 << 13)  # allows the floating-point registers
        super().__init__(uc, memory)
        uc.mem_map(INSTEAD, 1 << 16)
        self.instead = {}  # {instruction: its place there}
        self.disassembler = capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC)

    def fill(self, r, k):
        return 0 if r == 0 else 31 * k if r == FCSR else (0x5a5a5a5a5a00, 0xa5a5a5a5a500)[k] + 16 * r

    def decode(self, pc):
        half = struct.unpack("<H", self.uc.mem_read(pc, 2))[0]
        length = 4 if half & 3 == 3 else 2
        w = struct.unpack("<I", self.uc.mem_read(pc, 4))[0] if length == 4 else zcb(half) or expanded(half)
        if w is None: return None
        found = next(self.disassembler.disasm(bytes(self.uc.mem_read(pc, length)), pc), None)
        i = Instruction(pc, w, length, f"{found.mnemonic} {found.op_str}".strip() if found else f"{w if length == 4 else half:#x}")
        if length == 2 and zcb(half):
            i.instead = self.instead.setdefault(w, INSTEAD + 4 * len(self.instead))
            self.uc.mem_write(i.instead, struct.pack("<I", w))
        return i


def stub(destructors):
    """The code that a thread function returns to, and where in it the thread has ended. It runs the destructors of thread_local
    variables: mv s0, a0; auipc t0, 0; ld t0, 20(t0); jalr t0; mv a0, s0; ebreak"""
    code = [0x00050413, 0x00000297, 0x0142b283, 0x000280e7, 0x00040513, 0x00100073] if destructors else [0x00000013] * 5 + [0x00100073]
    return struct.pack("<6IQ", *code, destructors), 20


def start(argument, stack, back, thread_pointer, creator=None):
    """The registers of a new thread. It returns to `back`. creator: the registers of the thread that starts it."""
    regs = [0] * COUNT
    regs[RESULT], regs[LR], regs[SP], regs[TP] = argument, back, stack, thread_pointer
    if creator: regs[3] = creator[3]
    return regs


def leave(th, result):
    """Returns from a modelled function. What the caller may not rely on becomes 0."""
    th.pc = th.regs[LR]
    for r in WRITTEN_BY_CALLS: th.regs[r] = th.views[r] = 0
    th.regs[RESULT] = result & FULL
