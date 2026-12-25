"""Runs single instructions in Unicorn: what the emulators of arm64.py and riscv64.py share."""
import operator

from unicorn import UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError

from .layout import Failure
from .process import NoVerdict

PLAIN, WEAK, STRONG = 0, 1, 2  # how an access orders: not, as LDAPR, as LDAR and STLR


class Instruction:
    """kind: nothing, local, branch, isb, fence, load, store, exclusive (a store-exclusive), atomic, syscall, trap or unknown.
    reads, writes: registers. sources: the registers that the results depend on. address: those that an address is made of. data_reads: the
    others that it reads. results: what a load sets or a store writes, in the order of memory. one_by_one: each comes from its own
    part of it. moves_base: the address registers that it also changes. That value does not depend on the memory.
    size: that of an atomic or exclusive access. each: the size of one register in it. data: what a store-exclusive writes. status: what it
    sets. compare: the registers that a compare-and-swap compares, or None. noresult: an atomic operation that is no load for fences.
    acquire, release: PLAIN, WEAK or STRONG. fences: the pairs of accesses that a fence orders, such as ("R", "RW").
    compute: gives the result of an instruction that Unicorn does not know, from the values of `reads`. instead: the address of one that does
    the same, for Unicorn to run."""
    kind, acquire, release, exclusive, size, noresult = "local", PLAIN, PLAIN, False, 0, False
    reads = writes = address = results = data = fences = ()
    each = status = compare = compute = instead = None
    one_by_one, moves_base = False, frozenset()

    def finish(self, no_dependency=()):
        """Sets what follows from the rest. no_dependency: registers that carry none."""
        self.sources = tuple(r for r in self.reads if r not in no_dependency)
        self.data_reads = tuple(r for r in self.sources if r not in self.address)
        self.input, self.base = getter(self.reads), getter(self.address)
        self.effects, self.places, self.checked = {}, {}, False  # caches


def getter(positions):
    return operator.itemgetter(*positions) if positions else lambda regs: ()


class Emulator:
    """Runs instructions on a fixed copy of the program's memory. What threads change is kept by the caller.
    A subclass gives: ids, Unicorn's number of each register; pc, that of the program counter; fill(r, k), a value for register r
    that differs for k = 0 and 1; decode(pc), the Instruction there. unsaved: registers that Unicorn leaves out of a saved context."""
    unsaved = ()

    def __init__(self, uc, memory):
        self.uc = uc
        for start, data in memory.items():
            uc.mem_map(start, len(data))
            if type(data) is not range: uc.mem_write(start, bytes(data))  # a range is empty memory of that length
        self.reads, self.writes, self.old, self.invalid = [], [], [], None
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, kind, a, n, value, _: self.reads.append((a, n)))
        uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write)
        uc.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)
        self.decoded, self.words = {}, {}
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
            try: i = self.decode(pc)
            except UcError: raise Failure(f"jump to {pc:#x}, where there is no code")
            if not i: raise NoVerdict(f"an unknown instruction at {pc:#x}")
            self.decoded[pc] = i
        return i

    def start(self, i, regs, seen=(), restore=False):
        """Runs instruction i once, with the bytes `seen` in memory: [(address, bytes)]. Fills self.reads and self.writes, and
        leaves memory as it was. restore: sets all registers, also those that it does not read."""
        uc = self.uc
        for r in range(len(self.ids)) if restore else i.reads: uc.reg_write(self.ids[r], regs[r])
        self.reads.clear(); self.writes.clear(); self.old.clear()
        self.invalid = None
        under = [(a, bytes(uc.mem_read(a, len(d)))) for a, d in seen]
        for a, d in seen: uc.mem_write(a, d)
        try: uc.emu_start(i.instead or i.pc, 0, count=1)
        except UcError as e:
            if self.invalid is not None: raise Failure(f"invalid memory access: address {self.invalid:#x}")
            raise NoVerdict(f"the emulator cannot run `{i.text}`: {e}")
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
            if i.compute: found = tuple((r, i.compute(*(regs[x] for x in i.reads))) for r in i.writes), (), i.next
            else:
                if not i.checked: self.check(i, regs, seen)
                self.start(i, regs, seen)
                found = tuple((r, self.uc.reg_read(self.ids[r])) for r in i.writes), tuple(self.writes), i.next if i.instead else self.uc.reg_read(self.pc)
            i.effects[key] = found
        return found

    def check(self, i, regs, seen):
        """Checks what the disassembler says about registers: changing others makes no difference, and no others change.
        A wrong answer would hide a dependency."""
        i.checked, uc, results = True, self.uc, []
        if not self.fillings:
            for k in 0, 1:
                for r, x in enumerate(self.ids): uc.reg_write(x, self.fill(r, k))
                self.fillings.append((uc.context_save(), uc.reg_read_batch(self.ids)))
        for registers, before in self.fillings:
            uc.context_restore(registers)
            for r in self.unsaved: uc.reg_write(self.ids[r], before[r])
            try: self.start(i, regs, seen)
            except Failure:
                self.start(i, regs, seen, restore=True)  # fails too, if the program is wrong
                raise NoVerdict(f"the emulator does not know all registers that `{i.text}` reads")
            after = uc.reg_read_batch(self.ids)
            if any(before[r] != after[r] for r in range(len(self.ids)) if r not in i.reads and r not in i.writes):
                raise NoVerdict(f"the emulator does not know all registers that `{i.text}` writes")
            results.append((list(self.reads), list(self.writes), uc.reg_read(self.pc), [after[r] for r in i.writes]))
        if results[0] != results[1]: raise NoVerdict(f"the emulator does not know all registers that `{i.text}` reads")


def parts(accesses):
    for a, n in accesses:
        while n > 8 or a % 8 + n > 8 and n > 0:
            step = 8 - a % 8
            yield a, step
            a, n = a + step, n - step
        if n: yield a, n
