"""
The 6502 CPU

Cpu6502 decodes, traces and follows the CPU state of 6502 code, and analyses
it once it's traced, to add comments and names. The 6510 (with the 6502's
undocumented opcodes, cpu6510.py) and the 65C02 (cpu65C02.py) are derived
from it. (The base class, cpu.Cpu, has the parts that every CPU shares.)

Opcodes. Cpu6502.opcodes maps each documented opcode to an opcode object,
an instance of one of the Opcode classes nested in Cpu6502. Each is made
from a template such as "LDA (zp),Y" (parsed by
parse_instruction_template()), how the instruction affects A, X and Y, its
cycle count, and a function that updates the CPU state for it. The class
says how the instruction is traced (disassemble(): the addresses to trace
next), which address it refers to (update_references()), how it's written
(instruction()) and how it changes the CPU state (update_cpu_state()).

Tracing (see Cpu.trace()). After most instructions the next one is traced.
A conditional branch is traced both ways, and JMP at its target only.
Tracing stops after RTS, RTI and BRK, and after JMP (addr), whose target
isn't known until it runs. A JSR's target is traced, and tracing carries on
after the JSR, unless a subroutine hook (see hook_subroutine()) says the
subroutine returns somewhere else (e.g. after a string that follows the
JSR) or doesn't return at all. Snippets (snippets6502.py) and effect
patterns (effectpattern.py) recognise common pieces of code, and can add
entry points.

The CPU state. Once the code is traced, Cpu.calculate_cpu_states() goes
through it working out what's known after each instruction: a CpuState,
which holds what's known about A, X and Y (RegState: the set of values it
could have (see valuesets.py), and which instruction last loaded, changed or
used the register) and the flags. It
holds two versions of this (CpuStateDisposition): the pessimistic one is
what's known for certain, which at a label is what all the ways into it
agree on, where those are all branches in the code, and otherwise nothing
(code can come there from elsewhere: see join_states_at_labels()); the optimistic one takes the code to have run
straight through from the instruction before, even past a label. E.g. 'LDA
#5' makes A 5, and 'AND #$0f' makes it 0 to 15; a conditional
branch is taken not to have been taken, so its flag is known after it (and
after BNE or BEQ, what that says about the register that set Z, and after
BPL or BMI, bit 7 of the register that set N: see z_source() and
CpuStateDisposition.n_from); and nothing is known after a JSR, JMP or RTS.
docs/cpus.md describes this for users.

This is most of the time a disassembly takes, so: the states are worked out
again (after tracing from entry points found from what the code does) only
if something they depend on has changed (see _state_inputs()); joining the
states at labels works out only the pessimistic version, the optimistic one
coming from going straight through (see CpuState.dispositions); what doesn't
depend on the state is kept for each instruction while they're worked out
(see instruction_info() and _instruction_effects()); and go() runs without
Python's cyclic garbage collector (see utils.cyclic_gc_paused()).

Analysis. The functions in code_analysis_fns use the CPU states to comment
calls to subroutines described with subroutine() (find_subroutine_calls()),
name constants given with substitute_constants() (substitute_constants(),
SubConst), comment known register values, branches that are always
taken, ADC and SBC with an unusual carry, and rotates and shifts whose
carry is known (show_register_knowledge()), comment redundant instructions
(find_redundant_instructions()), and comment loops that only count with the
cycles they take (comment_delay_loops()) and loops that poll a byte with
what they wait for (comment_polling_loops(), see delays6502.py), and loops
that print with what they write (comment_print_loops(), see prints6502.py),
and loops that wait for something a number of times, e.g. 'Wait for 25
vertical syncs' (comment_wait_loops(), see waitloops6502.py), and loops that
wait for input, e.g. 'Wait until 'Y' or 'N' is typed' (comment_input_loops()),
loops that combine bytes of memory or add them up, e.g. 'Exclusive-OR 8
bytes from sprite onto (l0070)' or 'Set A to the sum of 71 bytes from table'
(comment_combine_loops(), see combineloops6502.py),
loops that test keys from a table, e.g. 'Test the 10 keys in the table at
keys' (comment_key_tables(), see waitloops6502.py), chains of compares,
e.g. 'If A is 1, 3 or 5 go to x, otherwise go to y'
(comment_compare_chains(), see chains6502.py), random number
generators, e.g. 'Step the random number generator in seed to seed+2 (a
24-bit shift register)' (see random6502.py, which comment_routines() uses),
arithmetic on numbers of two or more bytes in memory, e.g. 'Add 40 to
screen (16 bits)' (comment_arithmetic(), see arith6502.py), code that
multiplies by a constant, e.g. 'Multiply A by 10' (comment_multiplication()),
small idioms: hex digits, negating A, and loops that copy whole pages
(comment_idioms(), see idioms6502.py), and subroutines recognised by
running them, e.g. 'Set X:A to A * m' (comment_routines(), see
routines6502.py).
While tracing, find_jump_tables() finds the jump tables whose index's
possible values are known, and traces the code their entries point to. straight_runs() and
memory_writes() say what straight runs of code write to memory, for effect
patterns and the machine modules (e.g. acorn.py and commodore.py).
"""

import arith6502
import classification
import collections
import delays6502
import idioms6502
import prints6502
import routines6502
import waitloops6502
import random6502
import chains6502
import combineloops6502
import countloops6502
import search6502
import heapq
import config
import disassembly
import effectpattern
import labelmanager
import expression
import maker
import mainformatter
import output
import memorymanager
import movemanager
import session
import re
import cpu
import utils
import textencoding
import inline6502
import valuesets
from align import Align
from binaryaddrtype import BinaryAddrType
from comment import OverlappingInstruction
from memorymanager import BinaryAddr
from snippethelper import *


# Opcodes that the code below looks for (e.g. the ADC and SBC ones, to
# comment them when the carry flag is known: see show_register_knowledge())
OPCODE_JSR = 0x20
OPCODE_JMP = 0x4c
OPCODE_RTS = 0x60

OPCODE_ADC_INDEXED_INDIRECT  = 0x61
OPCODE_ADC_ZERO_PAGE         = 0x65
OPCODE_ADC_IMMEDIATE         = 0x69
OPCODE_ADC_ABSOLUTE          = 0x6d
OPCODE_ADC_INDIRECT_INDEXED  = 0x71
OPCODE_ADC_ZERO_PAGE_COMMA_X = 0x75
OPCODE_ADC_ABSOLUTE_COMMA_Y  = 0x79
OPCODE_ADC_ABSOLUTE_COMMA_X  = 0x7d

OPCODE_SBC_INDEXED_INDIRECT  = 0xe1
OPCODE_SBC_ZERO_PAGE         = 0xe5
OPCODE_SBC_IMMEDIATE         = 0xe9
OPCODE_SBC_ABSOLUTE          = 0xed
OPCODE_SBC_INDIRECT_INDEXED  = 0xf1
OPCODE_SBC_ZERO_PAGE_COMMA_X = 0xf5
OPCODE_SBC_ABSOLUTE_COMMA_Y  = 0xf9
OPCODE_SBC_ABSOLUTE_COMMA_X  = 0xfd

class SubConst:
    """Data about a constant substitution.

    These are stored in substitute_constant_list (in the session's trace
    state: see trace.py), by substitute_constants() and machine modules
    such as acorn.py and commodore.py. Cpu6502.substitute_constants() uses
    them."""

    def __init__(self, instruction, reg, constants_dict, define_constant, condition=None):
        """'instruction' is the instruction to look for, with its operand,
        e.g. 'sta sprite_number' or 'jsr $ffee' (the operand is a label's
        name or a hex address). 'reg' is the register ('a', 'x' or 'y')
        whose immediate load before it is to be named, from constants_dict
        ({value: name or expression}). If define_constant, the names used
        are defined as constants.

        condition, if given, is called with the instruction's binary
        address, and the substitution is made only if it returns True."""
        mnemonic, operand, operand_length, prefix, suffix, addr_modes = Cpu6502.parse_instruction(instruction)
        self.condition      = condition
        self.mnemonic       = mnemonic
        self.addr_modes     = addr_modes        # There can be two possible addressing modes, a zp and addr version
        self.operand        = operand           # This is a label
        self._opcode        = None              # not set yet
        self.reg            = reg
        self.constants_dict = constants_dict
        self.define_constant = define_constant

    def get_opcode(self, opcodes):
        """The opcode of the instruction, found in 'opcodes' (the CPU's
        table) from its mnemonic and addressing mode, or None if there isn't
        one. Where the operand could be zero page or absolute (e.g. 'sta
        addr'), its value decides. (Worked out when it's first asked for,
        after tracing, and kept. This also sets 'addr_mode'.)"""
        # If already calculated, return it
        if self._opcode is not None:
            return self._opcode

        # (Only an operand that could be either needs its value. An
        # instruction may have no operand at all, e.g. 'rts'.)
        if len(self.addr_modes) > 1 and self.get_operand_value() >= 0x100:
            self.addr_mode = self.addr_modes[1]
        else:
            self.addr_mode = self.addr_modes[0]

        # Get opcode from mnemonic and addr_mode
        for opcode_key in opcodes:
            if opcodes[opcode_key].mnemonic.lower() == self.mnemonic.lower():
                if opcodes[opcode_key].addr_mode == self.addr_mode:
                    self._opcode = opcode_key
                    return opcode_key

    def get_operand_value(self):
        """The operand's address: the address of the label or optional
        label with the name given, or the hex address given ('$ffee' or
        '&ffee', or 'ffee' if no label has that name)."""
        # A hex address (no name starts with '&' or '$', so this is what the
        # lookups below would give, without searching the labels)
        if self.operand[0] in "&$":
            return int(self.operand[1:], 16)

        # Look up label
        result = labelmanager.addr(self.operand)
        if result is not None:
            return result

        for addr in session.current().disassembly.optional_labels:
            if session.current().disassembly.optional_labels[addr].name == self.operand:
                return addr

        # Assume hex of some kind. Remove common prefixes.
        result = self.operand
        if result[0] in "&$":
            result = result[1:]
        return int(result, 16)


class MemoryWrite:
    """A write to memory by an instruction (see Cpu6502.memory_writes()).

    binary_addr is the instruction's binary address. target is the address
    written (a runtime address), or None if it isn't known (e.g. an indexed
    store), in which case any memory may have changed. value is the value
    written, if it's known (e.g. 'sta' of a known A). reg is the register
    stored ('a', 'x' or 'y'), or None (e.g. STZ, a read-modify-write).
    value_operand is the binary address of the immediate operand the value
    was loaded from (e.g. the 'nn' of 'lda #nn'), if the value is a
    register's that was loaded that way (and not changed since), or None.
    read_modify_write is True for e.g. INC or ASL, which read the memory as
    well."""

    __slots__ = ("binary_addr", "target", "value", "reg", "value_operand", "read_modify_write")

    def __init__(self, binary_addr, target, value=None, reg=None, value_operand=None, read_modify_write=False):
        self.binary_addr = binary_addr
        self.target = target
        self.value = value
        self.reg = reg
        self.value_operand = value_operand
        self.read_modify_write = read_modify_write

    def __repr__(self):
        return "MemoryWrite({0}, {1}, {2}, {3}, {4}, {5})".format(
            hex(self.binary_addr), None if self.target is None else hex(self.target), self.value, self.reg, self.value_operand, self.read_modify_write)


class RegState:
    """What's known about one register (A, X or Y) at a point in the code:
    the set of values it could have (see valuesets.py), and the binary
    addresses of the instructions that last loaded, changed and used it (see
    the attributes in clear()). The addresses are what the analysis comments
    or names, e.g. the 'ldx #nn' that sets X up for a call to a subroutine.

    'possible' is the set, as an int (see valuesets.py): e.g. the values 0 to
    15 after 'and #$0f', and 0 to 9 after 'cmp #10 : bcs skip'. 'value' is
    the value if there's only one, otherwise None (and setting it to a value
    makes that the only one, or with None, any). The rest are worked out from
    the set: 'known_bits' is what all the values agree on, bit by bit, as a
    (known, bits) pair (e.g. (0xf0, 0) for 0 to 15), and 'known' and 'bits'
    its two parts; 'lo' and 'hi' are the least and greatest values; and
    possible_values() lists them all."""

    # (Made and copied very often, so with no per-instance __dict__)
    __slots__ = ("possible", "previous_load_imm", "previous_load", "previous_adjust", "previous_use")

    def __init__(self):
        """Nothing is known to start with."""
        self.clear()

    def clear(self):
        """Forget everything about the register."""
        self.possible           = valuesets.FULL    # The values it could have (see valuesets.py)
        self.previous_load_imm  = None      # The address of the previous load immediate instruction if no adjustments made since
        self.previous_load      = None      # The address of the previous load (immediate or otherwise) instruction if no adjustments made since
        self.previous_adjust    = None      # The address of the previous load or adjust instruction if present
        self.previous_use       = None      # The address of the previous 'read only use of a register' instruction if present

    @property
    def value(self):
        """The value, if it can only be one, otherwise None."""
        return valuesets.value(self.possible)

    @value.setter
    def value(self, v):
        if v is None:
            self.possible = valuesets.FULL
        else:
            assert 0 <= v <= 0xff
            self.possible = valuesets.exact(v)

    @property
    def known_bits(self):
        """What all the values it could have agree on, bit by bit, as a
        (known, bits) pair (see valuesets.known_bits())."""
        return valuesets.known_bits(self.possible)

    @property
    def known(self):
        """A 1 for each bit that all the values it could have agree on."""
        return self.known_bits[0]

    @property
    def bits(self):
        """The values of the bits in 'known' (and 0 for the others)."""
        return self.known_bits[1]

    @property
    def lo(self):
        """The least value it could be."""
        return valuesets.bounds(self.possible)[0]

    @property
    def hi(self):
        """The greatest value it could be."""
        return valuesets.bounds(self.possible)[1]

    def possible_values(self):
        """The values it could be, in order."""
        return valuesets.values(self.possible)

    def copy(self):
        """A fast copy (all the attributes are immutable values)."""
        result = RegState.__new__(RegState)
        result.possible = self.possible
        result.previous_load_imm = self.previous_load_imm
        result.previous_load = self.previous_load
        result.previous_adjust = self.previous_adjust
        result.previous_use = self.previous_use
        return result

    def same(self, other):
        """Whether the two say the same."""
        return (self.possible == other.possible and self.previous_load_imm == other.previous_load_imm
                and self.previous_load == other.previous_load and self.previous_adjust == other.previous_adjust
                and self.previous_use == other.previous_use)

    def get_previous_load_imm_operand(self):
        """The binary address of the immediate operand that the register's
        value was loaded from (e.g. the 'nn' of 'lda #nn', perhaps followed
        by 'tax' for X), if it hasn't changed since, otherwise None. Giving
        that operand an expression names the value."""
        if self.previous_load_imm is not None:
            return self.previous_load_imm+1
        return None

    def __repr__(self):
        """The register's value as text (for __str__())."""
        if self.value is not None or self.possible == valuesets.FULL:
            return "value: {0}".format(self.value)
        return "value: {0}".format(valuesets.describe(self.possible))

    def __str__(self):
        return self.__repr__()

class CpuStateDisposition:
    """One version of what's known about the CPU after an instruction
    (CpuState holds two: optimistic and pessimistic).

    Indexed by register or flag: 'a', 'x' and 'y' give a RegState; 'n',
    'v', 'd', 'i', 'z' and 'c' give the flag, True or False (or 1 or 0) if
    it's known, otherwise None. Z and C can also be 'pending' after a
    compare: unknown, but a branch on one of them that isn't taken says
    something about the other (see update_transfer()). Anything else
    counts 'pending' as unknown.

    The update_*() methods (and decrement() etc.) change it for what an
    instruction does to the flags and the registers' values; the
    Cpu6502.update_*() functions call them for both versions."""

    def __init__(self):
        """Nothing is known to start with."""
        self._d = {
            # For A/X/Y, value is RegState.
            "a": RegState(),
            "x": RegState(),
            "y": RegState(),
            # For flags, value is True/False if known.
            "n": None,
            "v": None,
            "d": None,
            "i": None,
            "z": None,
            "c": None,
        }

        # What the Z flag says about the registers, if anything: (registers,
        # value, binary address), meaning Z is set if and only if each of
        # the registers is that value, as worked out by the instruction at
        # that address (e.g. (('y',), 0, addr) after DEY, or (('a',), $7b,
        # addr) after CMP #$7b). So when a branch that isn't taken shows Z is
        # set, the registers' values are known. (See Cpu6502.z_source().)
        self.z_from = None

        # The registers whose bit 7 the N flag is, if any (e.g. ('a',) after
        # LDA or AND): so when a branch that isn't taken shows what N is,
        # that bit of them is known. (Set with z_from, by
        # Opcode.update_cpu_state().)
        self.n_from = None

        # What the C flag says about a register, if anything: (register, n)
        # after a compare of it with an immediate n (e.g. ('a', 10) after
        # CMP #10), while neither C nor the register has changed since. So
        # when a branch that isn't taken shows what C is, the register is
        # known to be at least n (C set) or less than n (C clear). (See
        # Cpu6502.c_source().)
        self.c_from = None

        # The registers known to hold the same value, if any: a frozenset of
        # two or three of 'a', 'x' and 'y' (e.g. {'a', 'x'} after TAX), while
        # none of them has changed since; otherwise None. So what a branch
        # shows about one of them is true of the others too (see
        # set_inferred()): e.g. X is less than $13 after 'tax : cmp #$13 :
        # bcs addr'. (See update_equal().)
        self.equal = None

        # What's known about the bytes of zero page: the set of values each
        # could have (see valuesets.py), by address, for those that anything
        # is known about (see Cpu6502.update_zero_page()): a byte that could
        # be anything isn't in it. Copies share the dict, so it's never
        # changed: a change makes a new one.
        self.zp = {}

    def copy(self):
        """A fast copy (much faster than copy.deepcopy())."""
        result = CpuStateDisposition.__new__(CpuStateDisposition)
        d = self._d.copy()
        d["a"] = d["a"].copy()
        d["x"] = d["x"].copy()
        d["y"] = d["y"].copy()
        result._d = d
        result.z_from = self.z_from
        result.n_from = self.n_from
        result.c_from = self.c_from
        result.equal = self.equal
        result.zp = self.zp
        return result

    def zp_value(self, address):
        """The value of the byte of zero page at 'address', if it's known
        (it can only be one value), otherwise None."""
        possible = self.zp.get(address)
        return None if possible is None else valuesets.value(possible)

    def pointer(self, address):
        """The address that the two bytes of zero page from 'address' (low
        byte first, wrapping round within zero page) hold, if both are
        known, otherwise None."""
        lo = self.zp_value(address)
        hi = self.zp_value((address + 1) & 0xff)
        return None if lo is None or hi is None else (hi << 8) | lo

    def clear(self):
        """Forget everything: no register or flag is known."""
        self._d["a"].clear()
        self._d["x"].clear()
        self._d["y"].clear()
        self._d["n"] = None
        self._d["v"] = None
        self._d["d"] = None
        self._d["i"] = None
        self._d["z"] = None
        self._d["c"] = None
        self.z_from = None
        self.n_from = None
        self.c_from = None
        self.equal = None
        self.zp = {}

    def __getitem__(self, key):
        assert key in "axynvdizc"
        return self._d[key]

    def __setitem__(self, key, item):
        """Set a register (a RegState, or None for one with nothing known)
        or a flag (True, False, 0, 1, 'pending' or None)."""
        assert key in "axynvdizc"
        if key in "axy":
            if item is None:
                item = RegState()
            assert isinstance(item, RegState)
        else:
            assert item is None or item == 'pending' or utils.is_integer_type(item)
        self._d[key] = item

    def apply_exit(self, preserved, values, zero_page_written=None):
        """What's known after a call to a subroutine whose subroutine()
        declares what it leaves (see Cpu6502.declared_exits()): the
        registers and flags in 'preserved' (a set of 'axynvdizc') are as
        they were ('pending' becomes unknown), the rest are unknown, then the
        registers and flags in 'values' (a dict) have those values. What a flag says
        about the registers (z_from, n_from, c_from) is kept if the flag and
        the registers are preserved. What's known about zero page is kept,
        except for the addresses in 'zero_page_written' (a frozenset), or
        all of it if that's None."""
        for reg in "axy":
            if reg not in preserved:
                self._d[reg].clear()
        for flag in "nvdizc":
            if flag not in preserved or self._d[flag] == "pending":
                self._d[flag] = None
        for name, value in values.items():
            if name in "axy":
                self._d[name].clear()
                self._d[name].value = value
            else:
                self._d[name] = value
        def kept(flag, regs):
            return flag in preserved and all(r in preserved for r in regs)
        if self.z_from is not None and not kept("z", self.z_from[0]):
            self.z_from = None
        if self.n_from is not None and not kept("n", self.n_from):
            self.n_from = None
        if self.c_from is not None and not kept("c", (self.c_from[0],)):
            self.c_from = None
        self.forget_equal(tuple(reg for reg in "axy" if reg not in preserved))
        # (The subroutine may write anywhere in zero page, unless it's
        # declared where it may)
        if zero_page_written is None:
            self.zp = {}
        elif self.zp:
            self.zp = {address: possible for address, possible in self.zp.items() if address not in zero_page_written}

    def update_clear_nz(self, binary_addr):
        """N and Z become unknown."""
        self._d['n'] = None
        self._d['z'] = None

    def update_clear_nza(self, binary_addr):
        """N, Z and A's value become unknown."""
        self._d['n'] = None
        self._d['z'] = None
        self._d['a'].value = None

    def update_clear_nzc(self, binary_addr):
        """N, Z and C become unknown."""
        assert binary_addr is not None
        self._d['n'] = None
        self._d['z'] = None
        self._d['c'] = None

    def update_clear_nzca(self, binary_addr):
        """N, Z, C and A's value become unknown."""
        self._d['n'] = None
        self._d['z'] = None
        self._d['c'] = None
        self._d['a'].value = None

    def update_clear_nz_pending_c(self, binary_addr):
        """N becomes unknown, and Z and C 'pending' (for a compare)."""
        # This is used for comparison instructions.
        # Note c is set to 'pending' so that after "CMP blah:BNE addr" we can set C
        # Similarly z is set to 'pending' so that after "CMP blah:BCS addr" we can clear Z
        self._d['n'] = None
        self._d['z'] = "pending"
        self._d['c'] = "pending"

    def join(self, other, keep_pending=False):
        """What's known both here and in 'other' (another
        CpuStateDisposition): the state where code can come from either
        (see Cpu6502.join_states_at_labels()). A register could have any of
        the values it could have in either; a flag is
        known where both know it and agree ('pending' isn't kept, unless
        keep_pending: then Z or C is 'pending' where it isn't known, if Z
        set means C set in both, see z_implies_c()); a byte of
        zero page could have any of the values it could have in either (if
        both know something about it); z_from,
        n_from and c_from, and where a register was loaded, are kept where
        they're the same; and registers are equal where they're equal in
        both."""
        result = CpuStateDisposition()
        for reg in "axy":
            a, b = self._d[reg], other._d[reg]
            r = result._d[reg]
            r.possible = a.possible | b.possible
            for attr in ("previous_load_imm", "previous_load", "previous_adjust", "previous_use"):
                value = getattr(a, attr)
                setattr(r, attr, value if value == getattr(b, attr) else None)
        for flag in "nvdizc":
            a, b = self._d[flag], other._d[flag]
            if a in (True, False, 0, 1) and b in (True, False, 0, 1) and bool(a) == bool(b):
                result._d[flag] = bool(a)
        if keep_pending and self.z_implies_c() and other.z_implies_c():
            for flag in "zc":
                if result._d[flag] is None:
                    result._d[flag] = "pending"
        result.z_from = self.z_from if self.z_from == other.z_from else None
        result.n_from = self.n_from if self.n_from == other.n_from else None
        result.c_from = self.c_from if self.c_from == other.c_from else None
        if self.equal is not None and other.equal is not None:
            equal = self.equal & other.equal
            result.equal = equal if len(equal) > 1 else None
        result.zp = {}
        for address, possible in self.zp.items():
            if address in other.zp:
                possible |= other.zp[address]
                if possible != valuesets.FULL:
                    result.zp[address] = possible
        return result

    def z_implies_c(self):
        """Whether Z set means C set here, as it does after a compare (see
        update_flag()): Z is known to be clear, C is known to be set, or
        both are 'pending'."""
        z, c = self._d['z'], self._d['c']
        return ((z is not None and z != "pending" and not z) or (c is not None and c != "pending" and bool(c))
                or (z == "pending" and c == "pending"))

    def grown(self, newer):
        """The registers ('a', 'x' and 'y') and bytes of zero page (by
        address) that have values in 'newer' (the state after another time
        round a loop) that they don't have in this one."""
        result = [reg for reg in "axy" if newer._d[reg].possible & ~self._d[reg].possible]
        result.extend(address for address, possible in newer.zp.items()
                      if address not in self.zp or possible & ~self.zp[address])
        return result

    def widen(self, newer, which):
        """'newer' (the state after another time round a loop), with each
        register and byte of zero page in 'which' (see grown()) whose set of
        values has grown since this one made all the values from its least
        to its greatest that agree on the bits that they all agree on, with
        an end that's grown since this one taken to the end it's growing
        towards (0 or $ff). (So it can only grow a few more times: see
        Cpu6502.join_states_at_labels().)"""
        def widened(old, new):
            if old is None or new & ~old == 0:
                return new
            lo, hi = valuesets.bounds(new)
            old_lo, old_hi = valuesets.bounds(old)
            if lo < old_lo:
                lo = 0
            if hi > old_hi:
                hi = 0xff
            return valuesets.from_range(lo, hi) & valuesets.from_known_bits(*valuesets.known_bits(new))

        result = newer.copy()
        for reg in "axy":
            if reg in which:
                result._d[reg].possible = widened(self._d[reg].possible, newer._d[reg].possible)
        # (And the bytes of zero page the same way)
        result.zp = {}
        for address, possible in newer.zp.items():
            if address in which:
                possible = widened(self.zp.get(address), possible)
            if possible != valuesets.FULL:
                result.zp[address] = possible
        return result

    @staticmethod
    def same(a, b):
        """Whether two CpuStateDispositions (or None) say the same."""
        if a is b:
            return True
        if a is None or b is None:
            return False
        for reg in "axy":
            if not a._d[reg].same(b._d[reg]):
                return False
        return (all(a._d[flag] == b._d[flag] for flag in "nvdizc")
                and a.z_from == b.z_from and a.n_from == b.n_from and a.c_from == b.c_from
                and a.equal == b.equal and a.zp == b.zp)

    def carry(self):
        """The C flag as True or False, or None if it isn't known (or is
        'pending')."""
        c = self._d['c']
        if c is None or c == 'pending':
            return None
        return bool(c)

    def set_result(self, reg, possible):
        """The register could now have the values in 'possible' (a set: see
        valuesets.py), the result of an instruction, which sets N and Z from
        it."""
        self._d[reg].possible = possible
        self._d['n'] = valuesets.n_flag(possible)
        self._d['z'] = valuesets.z_flag(possible)

    def update_shift_a(self, binary_addr, kind):
        """ASL, LSR, ROL or ROR A ('kind' is the mnemonic in lower case): A
        could be the shifted values of what it could be before (with the
        bit rotated in for ROL and ROR from C, both ways if C isn't known),
        and C is the bit shifted out, if they all agree on it. N and Z are
        from the result."""
        a = self._d['a'].possible
        carry_in = self.carry()
        if kind == "asl":
            result, carry = valuesets.asl(a)
        elif kind == "lsr":
            result, carry = valuesets.lsr(a)
        elif kind == "rol":
            result, carry = valuesets.rol(a, carry_in)
        else:
            assert kind == "ror"
            result, carry = valuesets.ror(a, carry_in)
        self.set_result('a', result)
        self._d['c'] = carry

    def update_shift_memory(self, binary_addr, kind):
        """ASL, LSR, ROL or ROR of memory ('kind' is the mnemonic in lower
        case): memory isn't known, so C, and N and Z, are unknown, except
        that LSR always clears N, ROR copies C into N, and ROL or ROR of
        a set C leaves a set bit, so Z clear."""
        carry = self.carry()
        self._d['n'] = None
        self._d['z'] = None
        self._d['c'] = None
        if kind == "lsr":
            self._d['n'] = False
        elif kind == "ror" and carry is not None:
            self._d['n'] = carry
        if kind in ("rol", "ror") and carry:
            self._d['z'] = False

    def update_bit(self, binary_addr):
        """N, V and Z become unknown (BIT)."""
        assert binary_addr is not None
        self._d['n'] = None
        self._d['v'] = None
        self._d['z'] = None

    def update_adc_sbc(self, binary_addr):
        """A's value, N, V, Z and C become unknown (ADC, SBC)."""
        assert binary_addr is not None
        self._d['a'].value = None
        self._d['n'] = None
        self._d['v'] = None
        self._d['z'] = None
        self._d['c'] = None

    def update_all_flags(self, binary_addr):
        """All the flags become unknown (PLP)."""
        assert binary_addr is not None
        self._d['n'] = None
        self._d['v'] = None
        self._d['d'] = None
        self._d['i'] = None
        self._d['z'] = None
        self._d['c'] = None

    def update_AND_immediate(self, binary_addr, value=None):
        """AND #imm (the instruction at binary_addr): A could be each value
        it could be before AND the operand (so e.g. AND #0 makes A 0, and AND
        #$0f makes it 0 to 15), with N and Z from the result."""
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        self.set_result('a', valuesets.and_(self._d['a'].possible, v))

    def update_ORA_immediate(self, binary_addr, value=None):
        """ORA #imm (the instruction at binary_addr): A could be each value
        it could be before OR the operand (so e.g. ORA #$80 sets N, and any
        non-zero operand clears Z)."""
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        self.set_result('a', valuesets.or_(self._d['a'].possible, v))

    def update_ORA_memory(self, binary_addr):
        """ORA with a byte of memory whose value isn't known: a bit of A
        that's set in every value it could be before is still set (so e.g.
        'lda #$40 : ora table,x' leaves A non-zero, and Z clear), and the
        rest aren't known, with N and Z from that."""
        known, bits = valuesets.known_bits(self._d['a'].possible)
        self.set_result('a', valuesets.from_known_bits(known & bits, known & bits))

    def update_AND_memory(self, binary_addr):
        """AND with a byte of memory whose value isn't known: a bit of A
        that's clear in every value it could be before is still clear (so
        e.g. 'and #$0f : and table,x' leaves A 0 to 15), and the rest aren't
        known, with N and Z from that."""
        known, bits = valuesets.known_bits(self._d['a'].possible)
        self.set_result('a', valuesets.from_known_bits(known & ~bits & 0xff, 0))

    def update_EOR_immediate(self, binary_addr, value=None):
        """EOR #imm (the instruction at binary_addr): A could be each value
        it could be before EOR the operand."""
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        self.set_result('a', valuesets.eor(self._d['a'].possible, v))

    def compare_immediate(self, binary_addr, reg, value=None):
        """CMP, CPX or CPY #imm (the instruction at binary_addr), comparing
        'reg': as far as what's known about the register says, C is set if
        it's at least the operand, Z if it's equal, and N is bit 7 of the
        difference (each known if it's the same for every value the register
        could have). Z and C are 'pending' where they aren't known (see
        update_transfer())."""
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        n, z, carry = valuesets.compare(self._d[reg].possible, v)
        self._d['n'] = n
        self._d['z'] = "pending" if z is None else z
        self._d['c'] = "pending" if carry is None else carry

    def adc_sbc_immediate(self, binary_addr, subtract, value=None):
        """ADC or SBC #imm (the instruction at binary_addr): if D is known
        to be clear (binary arithmetic), A could be the sum (or difference)
        for each value it could be before, and each value of C if that isn't
        known, with N, Z, C and V from that (each known if it's the same for
        all of them). Otherwise (decimal arithmetic could be on) A, N, V, Z
        and C become unknown."""
        if self._d['d'] is None or self._d['d']:
            self.update_adc_sbc(binary_addr)
            return
        a = self._d['a'].possible
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        carry_in = self.carry()
        if subtract:
            result, carry = valuesets.subtract(a, v, carry_in)
        else:
            result, carry = valuesets.add(a, v, carry_in)
        self.set_result('a', result)
        self._d['c'] = carry
        self._d['v'] = valuesets.overflow(a, v, carry_in, subtracting=subtract)

    def bit_immediate(self, binary_addr, value=None):
        """The 65C02's BIT #imm (the instruction at binary_addr): only Z
        changes, set if A AND the operand is 0, as far as what's known
        about A says."""
        v = (session.current().memory.binary[binary_addr+1] if value is None else value)
        self._d['z'] = valuesets.z_flag(valuesets.and_(self._d['a'].possible, v))

    def decrement(self, addr, reg):
        """DEX, DEY (or the 65C02's DEC A) at addr: the register is one less
        than each value it could be (wrapping round from 0 to $ff), with N
        and Z from it."""
        self.add_to_register(addr, reg, 0xff)

    def increment(self, addr, reg):
        """INX, INY (or the 65C02's INC A) at addr, as decrement() but one
        more (wrapping round from $ff to 0)."""
        self.add_to_register(addr, reg, 1)

    def add_to_register(self, addr, reg, delta):
        """Add delta to the register (for increment() and decrement()),
        with N and Z from the result."""
        self.set_result(reg, valuesets.rotate(self[reg].possible, delta))

        # Now we have a new value for the register, the address where we previously
        # loaded the current value no longer valid
        self[reg].previous_load_imm = None
        self[reg].previous_load     = None
        self[reg].previous_adjust   = BinaryAddr(addr)

    def load_immediate(self, addr, reg, v):
        """LDA, LDX or LDY #v at addr: the register is v, with N and Z from
        it, and the instruction at addr is where it was loaded."""
        # (The instruction's address: get_previous_load_imm_operand() gives
        # its operand's)
        addr = BinaryAddr(addr)

        self.set_result(reg, valuesets.exact(v))
        self[reg].previous_load_imm = addr
        self[reg].previous_load     = addr
        self[reg].previous_adjust   = addr


    def transfer(self, addr, src_reg, dest_reg):
        """A transfer (TAX, TXA etc.) at addr: dest_reg gets src_reg's value
        (as far as it's known), with N and Z from it, and the instruction at
        addr is where it was loaded."""
        addr = BinaryAddr(addr)
        self.set_result(dest_reg, self[src_reg].possible)

        # If we have a load address, keep it. This allows
        # the code (e.g. from basic4) to understand X and Y form an
        # address <const> here:
        #
        #    lda #<const>
        #    tay
        #    ldx #<const>
        #    jsr OSWORD
        #
        self[dest_reg].previous_load_imm = self[src_reg].previous_load_imm
        self[dest_reg].previous_load = addr
        self[dest_reg].previous_adjust = addr

    def update_transfer(self, addr, flag, flag_state):
        """A conditional branch at addr on 'flag' that isn't taken: the flag
        is flag_state (if it wasn't known already). And what that says about
        the rest:

        - after a compare, Z set means C is set, and C clear means Z is
          clear;
        - if Z is set, the registers whose result set it have the value
          that sets it (see z_from), and N is clear;
        - if Z is clear, they aren't that value;
        - the registers whose bit 7 N is (see n_from) have that bit known;
        - after a compare with an immediate n, if C is set the register is
          at least n, and if it's clear, less than n (see c_from).

        (Called by the update functions that Cpu6502.make_branch() makes.)"""
        if self[flag] is None or self[flag] == 'pending':
            self[flag] = flag_state

        if flag == 'z' and flag_state == True and self['c'] == 'pending':
            # We have 'BNE addr' with c == 'pending' from a previous compare instruction
            self['c'] = True
        if flag == 'z' and flag_state == True and self.z_from is not None:
            # We have 'BNE addr' after an instruction whose result set Z, so
            # the result was 0: e.g. Y is 0 after 'DEY : BNE addr', and A is
            # $7b after 'CMP #$7b : BNE addr'. (N is clear, being bit 7 of
            # that result.)
            regs, value, z_addr = self.z_from
            for reg in regs:
                if self[reg].value is None:
                    self.set_inferred(reg, valuesets.exact(value))
            if self['n'] is None:
                self['n'] = False
        if flag == 'z' and flag_state == False and self.z_from is not None:
            # We have 'BEQ addr' after an instruction whose result set Z, so
            # the registers aren't the value that sets it (e.g. A is 1 after
            # 'AND #1 : BEQ addr', and 1 to 9 after 'AND #$0f : CMP #10 :
            # BCS addr : CMP #0 : BEQ addr')
            regs, value, z_addr = self.z_from
            for reg in regs:
                self.set_inferred(reg, valuesets.FULL & ~valuesets.exact(value))
        if flag == 'n' and self.n_from is not None and self['n'] in (True, False):
            # We have 'BPL addr' or 'BMI addr' after an instruction whose
            # result set N, so bit 7 of the result is known
            for reg in self.n_from:
                self.set_inferred(reg, valuesets.HIGH_HALF if self['n'] else valuesets.LOW_HALF)
        if flag == 'c' and self.c_from is not None and self['c'] in (True, False):
            # We have 'BCC addr' or 'BCS addr' after a compare with an
            # immediate n: the register is at least n if C is set, else less
            # than n
            reg, n = self.c_from
            if self['c']:
                self.set_inferred(reg, valuesets.from_range(n, 0xff))
            elif n > 0:
                self.set_inferred(reg, valuesets.from_range(0, n - 1))
        if flag == 'c' and flag_state == False and self['z'] == 'pending':
            # We have 'BCS addr' with z == 'pending' from a previous compare instruction
            self['z'] = False

    def set_inferred(self, reg, possible):
        """The register can only have the values in 'possible' (a set: see
        valuesets.py), as well as what was known, from a branch that wasn't
        taken. (If that rules out every value it could have, the code can't
        be reached that way, and what was known is kept.) If that makes its
        value known, no instruction set it to that value: it's only that
        value after the branch, so comments on its use (e.g. a VDU command)
        go where it's used. The same goes for the registers known to be
        equal to it (see 'equal')."""
        regs = self.equal if self.equal is not None and reg in self.equal else (reg,)
        for reg in regs:
            r = self[reg]
            was_known = r.value is not None
            narrowed = r.possible & possible
            if narrowed == 0:
                continue
            r.possible = narrowed
            if r.value is not None and not was_known:
                r.previous_load_imm = None
                r.previous_load = None
                r.previous_adjust = None

    # The transfers between registers (source, destination), and the
    # instructions that load A and X with the same value (see update_equal())
    _TRANSFERS = {"tax": ("a", "x"), "tay": ("a", "y"), "txa": ("x", "a"), "tya": ("y", "a")}
    _LOADS_A_AND_X = ("lax", "lxa", "las")

    def forget_equal(self, regs):
        """The registers in 'regs' (a sequence of 'a', 'x' and 'y') have
        changed, so they're no longer known to equal the others (see
        'equal')."""
        if self.equal is not None and regs:
            rest = self.equal.difference(regs)
            self.equal = rest if len(rest) > 1 else None

    def update_equal(self, mnemonic, reg_changes):
        """Which registers are known to be equal after an instruction (see
        'equal'): a transfer (e.g. TAX) makes its destination equal to its
        source (and to any equal to that), LAX and the like make A and X
        equal, and otherwise each register that the instruction changes
        (see Opcode.reg_changes) is no longer known to equal the others."""
        if mnemonic in self._TRANSFERS:
            src, dest = self._TRANSFERS[mnemonic]
            self.forget_equal((dest,))
            if self.equal is not None and src in self.equal:
                self.equal = self.equal | {dest}
            else:
                self.equal = frozenset((src, dest))
        elif mnemonic in self._LOADS_A_AND_X:
            self.equal = frozenset(("a", "x"))
        elif self.equal is not None:
            self.forget_equal(tuple(reg for reg in "axy" if reg_changes[reg] in "AOT"))

    @staticmethod
    def merged_equal(first, second):
        """Two sets of registers known to be equal (see 'equal', either of
        them None) as one: both together if they share a register, otherwise
        whichever has more than one (with three registers, only one can)."""
        if first is None:
            return second
        if second is None:
            return first
        if first & second:
            return first | second
        return first if len(first) > 1 else second

    def show(self):
        """The state as text, e.g. 'A:05 X:-- Y:00 nvdIzc [70]:12 [71]:2-':
        '--' for a register that isn't known, each flag upper case if it's
        set, lower case if it's clear, '-' if it isn't known, or '?' if it's
        'pending', then each byte of zero page with a hex digit known (in
        brackets, by address)."""
        s = ""
        def reg(r):
            v = self._d[r].value
            if v is None:
                # (Each hex digit that's known, e.g. '0-' after 'and #$0f')
                text = valuesets.show(self._d[r].possible)
                return text if config.get_lower_case() else text.upper()
            return utils.plainhex2(v)
        s += "A:%s X:%s Y:%s" % (reg('a'), reg('x'), reg('y'))

        def flag(name):
            b = self._d[name]
            if b is None:
                return "-"
            if b == 'pending':
                return "?"
            return name.upper() if b else name.lower()
        s += " %s%s%s%s%s%s" % (flag('n'), flag('v'), flag('d'), flag('i'), flag('z'), flag('c'))

        # (Zero page, where a hex digit of a byte is known)
        for address in sorted(self.zp):
            value = valuesets.value(self.zp[address])
            text = utils.plainhex2(value) if value is not None else valuesets.show(self.zp[address])
            if text != "--":
                address_text = utils.plainhex2(address)
                if not config.get_lower_case():
                    text = text.upper()
                s += " [%s]:%s" % (address_text, text)
        return s

    def __repr__(self):
        """The state as text (see show())."""
        return self.show()
    def __str__(self):
        return self.__repr__()

class WrappedText(utils.LazyString):
    """A line of a note made of parts (strings, and labels that aren't named
    yet), word wrapped once the labels are named: lines after the first
    begin with 'indent', for a note whose lines begin with it (see
    Cpu6502.comment_subroutine_notes()). Lines end by the column other
    comments are word wrapped at (see utils.wrap_note_line()), unless a word
    is longer."""

    def __init__(self, parts, indent):
        super().__init__("%s" * len(parts), *parts)
        self.indent = indent

    def __str__(self):
        if self.resolved is None:
            self.resolved = utils.wrap_note_line(super().__str__(), self.indent)
        return self.resolved


class ZeroPageNoteLines(utils.LazyString):
    """The lines of a subroutine's note (see
    Cpu6502.comment_subroutine_notes()) about bytes of zero page, with the
    bytes of a variable of more than one byte named as the variable once
    the labels are named: e.g. 'ptr1' for 'ptr1_low' and 'ptr1_high', or
    'iac' for 'iac_low', 'iac_mid1', 'iac_mid2' and 'iac_high' (see
    variables()), in alphabetical order (see alphabetical()).

    'entries' is the bytes, in address order, as (address, name, value):
    the name a string or a label not named yet, and the value None, or
    (the value if it's known exactly, or None, and its text). With values,
    the lines are 'name: value' (a variable's value is the bytes' values
    as one number, low byte first, e.g. 'ptr1: $4000', if each is known
    exactly; otherwise its bytes are given one at a time); without, one line
    of the names, e.g. 'ptr1 and count are inputs', with 'singular' or
    'plural' after them, word wrapped as WrappedText is. Lines after the
    first begin with 'indent'. 'hex_number' gives a variable's value as
    text, from the value and how many bytes it has."""

    # The suffixes of a variable's bytes' names: its low byte's, its high
    # byte's (each in the same style), and the bytes between (in order)
    _NAME = re.compile(r"^(?P<base>.*?[^_.])(?P<sep>[_.]?)(?P<suffix>low|lo|l|high|hi|h|middle[0-9]*|mid[0-9]*|m[0-9]+)$", re.IGNORECASE)
    _LOW = {"low": "high", "lo": "hi", "l": "h"}

    def __init__(self, entries, indent, hex_number, singular=None, plural=None):
        super().__init__("%s" * len(entries), *[name for _, name, _ in entries])
        self.entries = entries
        self.indent = indent
        self.hex_number = hex_number
        self.singular = singular
        self.plural = plural

    @classmethod
    def variables(cls, items):
        """The items ((address, name text, value) in address order) with
        each run of the bytes of a variable as one: (address, the variable's
        name, the list of the bytes' values). A variable's bytes are at
        consecutive addresses, named with the same name and then a suffix
        (with '_' or '.' between, or nothing, the same for each): 'low',
        'lo' or 'l' for its first byte, 'high', 'hi' or 'h' (the same
        style) for its last, and 'mid' or 'middle' (perhaps numbered, e.g.
        'mid1'), or 'm1' etc., for those between, case aside. Others are
        (address, name, [value])."""
        result = []
        i = 0
        while i < len(items):
            addr, name, value = items[i]
            m = cls._NAME.match(name)
            end = None
            if m is not None and m.group("suffix").lower() in cls._LOW:
                high = cls._LOW[m.group("suffix").lower()]
                j = i + 1
                while j < len(items) and items[j][0] == addr + (j - i):
                    n = cls._NAME.match(items[j][1])
                    if n is None or n.group("base") != m.group("base") or n.group("sep") != m.group("sep"):
                        break
                    suffix = n.group("suffix").lower()
                    if suffix == high:
                        end = j
                        break
                    if not re.match(r"^(middle[0-9]*|mid[0-9]*|m[0-9]+)$", suffix):
                        break
                    j += 1
            if end is None:
                result.append((addr, name, [value]))
                i += 1
            else:
                result.append((addr, m.group("base"), [item[2] for item in items[i:end + 1]]))
                i = end + 1
        return result

    @staticmethod
    def alphabetical(names):
        """The names (or the (name, ...) tuples) in alphabetical order, case
        aside."""
        return sorted(names, key=lambda item: (item[0].lower(), item[0]) if isinstance(item, tuple) else (item.lower(), item))

    def __str__(self):
        if self.resolved is None:
            items = [(addr, str(name), value) for addr, name, value in self.entries]
            if self.singular is None:
                lines = []
                for addr, name, values in self.variables(items):
                    if len(values) > 1 and all(v[0] is not None for v in values):
                        n = sum(v[0] << (8 * k) for k, v in enumerate(values))
                        lines.append((name, self.hex_number(n, len(values))))
                    elif len(values) > 1:
                        # (Not all known exactly: a byte at a time)
                        lines.extend((item[1], item[2][1]) for item in items if addr <= item[0] < addr + len(values))
                    else:
                        lines.append((name, values[0][1]))
                self.resolved = ("\n" + self.indent).join("{0}: {1}".format(name, value) for name, value in self.alphabetical(lines))
            else:
                names = self.alphabetical([name for _, name, _ in self.variables(items)])
                if len(names) == 1:
                    text = names[0] + " " + self.singular
                else:
                    text = ", ".join(names[:-1]) + " and " + names[-1] + " " + self.plural
                self.resolved = utils.wrap_note_line(text, self.indent)
        return self.resolved


class SortedNoteLines(utils.LazyString):
    """Lines of a subroutine's note (see Cpu6502.comment_subroutine_notes()),
    each a name (a string or a label not named yet) and the rest of the
    line, in the alphabetical order of the names (case aside, see
    ZeroPageNoteLines.alphabetical()) once the labels are named. Lines
    with the same name keep their order. Lines after the first begin with
    'indent'."""

    def __init__(self, lines, indent):
        args = []
        for name, rest in lines:
            args += [name, rest]
        super().__init__("%s" * len(args), *args)
        self.lines = lines
        self.indent = indent

    def __str__(self):
        if self.resolved is None:
            lines = ZeroPageNoteLines.alphabetical([(str(name), str(rest)) for name, rest in self.lines])
            self.resolved = ("\n" + self.indent).join(name + rest for name, rest in lines)
        return self.resolved


class SubroutineSummary:
    """What a subroutine leaves behind, whoever calls it (see
    Cpu6502.subroutine_summaries()).

    entry is its binary address. body is the binary addresses of its
    instructions (following branches and jumps, but not on past a branch
    that's always taken, and stepping over the subroutines it calls),
    returns those of its RTSs, tail_calls the entries
    of the subroutines it jumps (or branches, or runs on) into,
    external_exits its jumps to code outside the binary, or through a vector
    (JMP (addr) or JMP (addr,X)), which is taken to return to its caller, as
    (binary address, target's runtime address or None), and calls
    (JSR binary address, callee entry or None) for the JSRs in it. written
    is the registers and flags ('axynvdizc') that may be different when it
    returns, with what its callees and tail calls change: one it saves on
    the stack and gets back before returning (e.g. 'pha : ... : pla', 'txa
    : pha : ... : pla : tax', 'php : ... : plp') isn't written. touches_stack
    is whether it (or a subroutine it calls) may write to what's already on
    the stack (see Cpu6502.subroutine_summaries()), so that what a caller
    saved there may not be what it gets back. zp_written is the addresses in
    zero page it (or a subroutine it calls) may write, as a set, or None if
    it may write anywhere there (e.g. through a pointer, or by calling code
    outside the binary). valid is False if what it does to the
    stack isn't understood (e.g. an RTS with something still pushed, or
    TXS), or if it calls such a subroutine or one with a hook, or runs
    into data; then nothing is known after a call to it."""

    def __init__(self, entry):
        self.entry = entry
        self.body = set()
        self.returns = []
        self.tail_calls = set()
        self.external_exits = []
        self.calls = []
        self.written = set()
        self.touches_stack = False
        self.zp_written = set()
        self.valid = True
        # (How many bytes it pushes, at most, and how many it has pushed at
        # each of its JSRs, by binary address: see Cpu6502.stack_use())
        self.pushes = 0
        self.call_depths = {}

    def __repr__(self):
        return "SubroutineSummary(%s, valid=%s, written=%s, returns=%s, tail_calls=%s)" % (
            hex(self.entry), self.valid, "".join(sorted(self.written)), [hex(r) for r in self.returns], [hex(t) for t in self.tail_calls])


def branch_target(binary_addr):
    """The target of the relative branch at binary_addr, without wrapping
    round the top or bottom of memory (so it can be below 0 or above $ffff)."""
    return movemanager.b2r(binary_addr) + 2 + utils.signed8(memorymanager.get_u8_binary(binary_addr + 1))

def branch_operand(mnemonic, binary_addr, target):
    """The output for the relative branch at binary_addr to the (wrapped)
    target: the target's label, or, for a branch that wraps round the top
    or bottom of memory, the assembler's way of writing that (see
    Assembler.wrapped_branch_operand()), or if it has none, data bytes with
    the branch in a comment."""
    label = disassembly.get_label(target, binary_addr, binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
    unwrapped = branch_target(binary_addr)
    if not 0 <= unwrapped < 0x10000:
        operand = config.get_assembler().wrapped_branch_operand(label, unwrapped - movemanager.b2r(binary_addr))
        if operand is None:
            # The assembler can't write a branch that wraps, so it's data
            # bytes, with the branch in a comment
            instruction = output.Instruction(mnemonic, label, form=output.Instruction.UNDOCUMENTED)
            offset = config.get_assembler().wrapped_branch_offset(label)
            instruction.data_items = [classification.get_constant8(binary_addr), classification.get_constant8(binary_addr + 1) if offset is None else offset]
            instruction.comment_text = utils.LazyString("%s %s (a branch that wraps round memory)", utils.force_case(mnemonic), label)
            instruction.wrapped_branch = True
            return instruction
        label = operand
    return output.Instruction(mnemonic, label)

class Cpu6502(arith6502.Arith6502, delays6502.Delays6502, idioms6502.Idioms6502, prints6502.Prints6502, routines6502.Routines6502, waitloops6502.WaitLoops6502, combineloops6502.CombineLoops6502, countloops6502.CountLoops6502, search6502.Search6502, random6502.Random6502, chains6502.Chains6502, cpu.Cpu):
    """Class representing a 6502 CPU (see the module's description).

    'opcodes' maps each documented opcode to an instance of one of the
    Opcode classes below. EMPTY_STATE is a CpuState with nothing known, used
    by the analysis where nothing is known (e.g. before code that follows
    data). The Cpu6510 and Cpu65C02
    classes add to the opcode table, and can add their own opcode classes.

    parse_instruction() and parse_instruction_template() are called on the
    class, without an instance (they have no 'self')."""

    # Addressing modes (an opcode's 'addr_mode'; also used by
    # jsonoutput.py): e.g. mode_offset is a branch's, mode_indexed_indirect
    # is (zp,X), mode_indirect_indexed is (zp),Y, mode_indirect_zp is the
    # 65C02's (zp), and mode_indirect_addr is JMP (addr)
    mode_implied           = 0
    mode_immediate         = 1
    mode_accumulator       = 2
    mode_offset            = 3
    mode_indexed_indirect  = 4
    mode_indirect_indexed  = 5
    mode_abs_indexed_x     = 6
    mode_zp_indexed_x      = 7
    mode_abs_indexed_y     = 8
    mode_zp_indexed_y      = 9
    mode_indirect_zp       = 10
    mode_indirect_addr     = 11
    mode_addr              = 12
    mode_zp                = 13
    mode_indexed_abs       = 14     # for the 65C02: JMP (addr,X)

    # Regex patterns that help identify the addressing modes (see
    # parse_instruction(), which tries them in this order). The mnemonic
    # must be three letters. Where zero page and absolute addressing are
    # written the same way (e.g. 'lda foo,x'), one pattern matches both.
    implied_pattern             = re.compile(r"([A-Z][A-Z][A-Z])$", re.IGNORECASE)
    immediate_pattern           = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+#(.+)$", re.IGNORECASE)
    accumulator_pattern         = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+A$", re.IGNORECASE)
    offset_pattern              = re.compile(r"(BPL|BMI|BVC|BVS|BCC|BCS|BNE|BEQ|BRA)[ \t]+(.+)$", re.IGNORECASE)
    indexed_indirect_pattern    = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+\((.*),X\)$", re.IGNORECASE)
    indirect_indexed_pattern    = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+\((.*)\),Y$", re.IGNORECASE)
    abs_or_zp_indexed_x_pattern = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+(.+),X$", re.IGNORECASE)
    abs_or_zp_indexed_y_pattern = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+(.+),Y$", re.IGNORECASE)
    indirect_pattern            = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+\((.*)\)$", re.IGNORECASE)
    zp_or_addr_pattern          = re.compile(r"([A-Z][A-Z][A-Z])[ \t]+(.+)$", re.IGNORECASE)

    # How instructions set the Z flag (see z_source()): the mnemonics that
    # don't change it, and those whose result (in the given registers) sets
    # it. (They include the 65C02's and the 6510's undocumented opcodes, and
    # some of other 65C02s, e.g. BBR0 and WAI, which py8dis doesn't trace.)
    Z_UNCHANGED = "unchanged"
    _Z_UNCHANGED_MNEMONICS = set("""
        sta stx sty stz sax sha shx shy tas jmp jsr bcc bcs beq bne bmi bpl bvc bvs bra
        nop pha php phx phy txs clc sec cli sei clv cld sed wai stp""".split()) | {
        "%s%d" % (op, bit) for op in ("bbr", "bbs", "rmb", "smb") for bit in range(8)}
    _Z_RESULT_REGISTERS = {
        "lda": ("a",), "pla": ("a",), "txa": ("a",), "tya": ("a",), "and": ("a",), "ora": ("a",),
        "eor": ("a",), "adc": ("a",), "sbc": ("a",), "anc": ("a",), "alr": ("a",), "arr": ("a",), "ane": ("a",),
        "ldx": ("x",), "tax": ("x",), "tsx": ("x",), "inx": ("x",), "dex": ("x",), "plx": ("x",), "sbx": ("x",),
        "ldy": ("y",), "tay": ("y",), "iny": ("y",), "dey": ("y",), "ply": ("y",),
        "slo": ("a",), "rla": ("a",), "sre": ("a",), "rra": ("a",), "isc": ("a",),
        "lax": ("a", "x"), "lxa": ("a", "x"), "las": ("a", "x"),
    }
    _Z_ACCUMULATOR_MNEMONICS = {"asl", "lsr", "rol", "ror", "inc", "dec"}
    _Z_COMPARE_REGISTERS = {"cmp": "a", "cpx": "x", "cpy": "y"}

    # How instructions change the C flag (see c_source()): those that don't
    # (including the 65C02's and the 6510's), and the compares
    _C_UNCHANGED_MNEMONICS = (_Z_UNCHANGED_MNEMONICS - {"clc", "sec"}) | set("""
        lda ldx ldy lax las tax tay txa tya tsx inx iny dex dey inc dec ora eor and bit
        trb tsb pla plx ply""".split())

    @staticmethod
    def c_source(opcode, binary_addr):
        """What the C flag says about a register after the instruction (see
        CpuStateDisposition.c_from): Z_UNCHANGED if it doesn't change C,
        (register, n) for a compare with an immediate n, otherwise None."""
        mnemonic = opcode.mnemonic.lower()
        if mnemonic in Cpu6502._C_UNCHANGED_MNEMONICS:
            return Cpu6502.Z_UNCHANGED
        if mnemonic in Cpu6502._Z_COMPARE_REGISTERS and opcode.addr_mode == Cpu6502.mode_immediate:
            return (Cpu6502._Z_COMPARE_REGISTERS[mnemonic], session.current().memory.binary[binary_addr + 1])
        return None

    @staticmethod
    def z_source(opcode, binary_addr):
        """What the Z flag says about the registers after the instruction
        (see CpuStateDisposition.z_from): Z_UNCHANGED if it doesn't change Z,
        (registers, 0, binary_addr) if Z is set by its result in those
        registers (e.g. DEY, LDA, AND), ((register,), n, binary_addr) for a
        compare with an immediate n, otherwise None."""
        mnemonic = opcode.mnemonic.lower()
        if mnemonic in Cpu6502._Z_UNCHANGED_MNEMONICS:
            return Cpu6502.Z_UNCHANGED
        binary_addr = BinaryAddr(binary_addr)
        if mnemonic in Cpu6502._Z_RESULT_REGISTERS:
            return (Cpu6502._Z_RESULT_REGISTERS[mnemonic], 0, binary_addr)
        if mnemonic in Cpu6502._Z_ACCUMULATOR_MNEMONICS and opcode.addr_mode == Cpu6502.mode_accumulator:
            return (("a",), 0, binary_addr)
        if mnemonic in Cpu6502._Z_COMPARE_REGISTERS and opcode.addr_mode == Cpu6502.mode_immediate:
            return ((Cpu6502._Z_COMPARE_REGISTERS[mnemonic],), session.current().memory.binary[binary_addr + 1], binary_addr)
        return None

    class CpuState:
        """What's known about the CPU after an instruction (see
        Cpu.cpu_states), in two versions (CpuStateDispositions):

        - 'pessimistic' is what's known for certain. It's forgotten at each
          label, since code can come there from elsewhere. It's used for
          what py8dis says as fact, e.g. 'Y=1' comments, 'ALWAYS branch'
          and config.set_show_cpu_state(True);
        - 'optimistic' takes the code to have run straight through from the
          instruction before, even past a label. It's used to find where
          registers were set up, e.g. for a call (subroutine()) or a
          constant (substitute_constants()).

        Both are forgotten after a jump, call or return (the subroutine
        could change anything), and after a branch that's always taken.

        'always_branch' is True after a conditional branch that's always
        taken (its flag is known to make it branch). 'next_instruction' and
        'next_use' are set for a subroutine's hook (see
        find_subroutine_calls())."""

        def __init__(self):
            """Nothing is known to start with."""
            self.optimistic  = CpuStateDisposition()
            self.pessimistic = CpuStateDisposition()
            self.always_branch = False
            self.next_instruction = None
            self.pessimistic_only = False

        @property
        def dispositions(self):
            """The versions of the state that an instruction's update changes:
            both, or (while join_states_at_labels() works out what's known
            for certain) just the pessimistic one, when 'optimistic' is the
            same object, so that it isn't changed twice."""
            return (self.pessimistic,) if self.pessimistic_only else (self.optimistic, self.pessimistic)

        def copy(self):
            """A fast copy (much faster than copy.deepcopy()). Any attribute
            with a copy() method (e.g. the dispositions, or a dict) is copied
            with it, others are immutable values."""
            result = type(self).__new__(type(self))
            d = self.__dict__.copy()
            for key, value in d.items():
                if value is not None and value is not True and value is not False and hasattr(value, "copy"):
                    d[key] = value.copy()
            result.__dict__ = d
            return result

        def clear(self, *, pessimistic_only):
            """Forget what's known: the pessimistic version only (e.g. at a
            label), or both."""
            self.pessimistic.clear()
            self.always_branch = False
            self.next_instruction = None
            if not pessimistic_only:
                self.optimistic.clear()

        def show(self):
            """The CPU state, for config.set_show_cpu_state(True): what's
            known for certain (i.e. pessimistically)."""
            return self.pessimistic.show()

    def memory_regions(self):
        """The 6502's zero page, stack and vectors."""
        # (The NMI, reset and IRQ/BRK vectors are at $fffa-$ffff.)
        return [(0x0000, 0x0100, "Zero page"),
                (0x0100, 0x0200, "Stack"),
                (0xfffa, 0x10000, "6502 vectors")]

    def __init__(self):
        """Make the opcode table, and add the code analysis functions."""
        super().__init__()

        self.EMPTY_STATE = self.CpuState()

        # The effect patterns' matches (see find_entry_points_from_effects()):
        # the latest for each snippet (by index), and the keys of those whose
        # pre-trace function has been called
        self.effect_matches = {}
        self.effect_matches_seen = set()

        # The binary addresses of the jumps (e.g. the RTS of the RTS trick)
        # whose jump tables find_jump_tables() has marked
        self.jump_tables_marked = set()

        # The jumps through tables that find_jump_tables() found but hasn't
        # marked, by binary address: (low table, high table, index register,
        # its possible values or None, offset, why it isn't marked)
        self.jump_table_candidates = {}

        # The zero page addresses each JSR's call may write (see
        # _note_call_zero_page())
        self.call_zero_page_written = {}

        # True while join_states_at_labels() works out the states (so the
        # opcodes' update_cpu_state() doesn't forget what's known at labels)
        self.joining_states = False

        # What instruction_info() and _instruction_effects() have worked out
        # for each instruction, by binary address, while
        # calculate_cpu_states() runs (otherwise None)
        self.instruction_info_cache = None
        self.instruction_effects_cache = None

        # What the CPU states were last worked out from (see _state_inputs()),
        # and the addresses that expressions named then
        self.state_inputs = None
        self.expression_addrs = set()

        # What's known for certain before each instruction, by binary
        # address, from join_states_at_labels() (or None if it isn't used)
        self.states_before = None

        # The subroutine each JSR calls (binary addresses; None if it's not
        # in the traced code), and what each subroutine leaves behind (see
        # join_states_at_labels())
        self.jsr_callees = {}
        # (The JSRs commented with what they print, see prints6502.py)
        self.print_calls_commented = set()
        self.subroutine_exits = {}
        # Where the code goes on after each JSR (binary addresses), as
        # tracing found it: after the JSR, or where a subroutine hook says
        # (e.g. after a string), or None if the subroutine doesn't return
        self.jsr_continuations = {}
        # The JSRs to subroutines with hooks (see subroutine_summaries())
        self._hooked_calls = set()
        # (What each subroutine reads, for comment_subroutine_notes(): see
        # _call_effects())
        self._callee_reads_cache = {}
        # (The subroutines each instruction is in, and where each set of
        # subroutines returns to: see _routines_containing() and
        # _return_sites())
        self._routines_at = None
        self._return_sites_cache = {}

        # The addresses the traced code writes to (see modified_addresses()),
        # worked out with the CPU states, or None before then
        self.modified = None

        # What a BRK does in parts of the binary, as (first binary address,
        # address after the last, what it does), for code that runs on
        # another machine than the rest (e.g. 1541 drive code in a C64
        # program: see commodore.drive1541_code()), in place of
        # config.get_brk_returns() (see brk_returns())
        self.brk_return_ranges = []

        # The routines that write characters, by runtime address (see
        # prints6502.Prints6502.add_print_routine()), and the loops that print
        # that comment_print_loops() commented, by the binary address of
        # their first instruction
        self.print_routines = {}
        self.print_loops_commented = set()

        self.code_analysis_fns.append(self.subroutine_argument_finder)  # For trace.subroutine_argument_finder_hooks (see subroutine_argument_finder())
        self.code_analysis_fns.append(self.substitute_constants)        # For the substitute_constants() command
        self.code_analysis_fns.append(self.find_subroutine_calls)       # For the subroutine() command
        self.code_analysis_fns.append(self.show_register_knowledge)     # Show places where we use an inferred value of a register.
        self.code_analysis_fns.append(self.find_redundant_instructions) # Comment instructions whose results are never used.
        self.code_analysis_fns.append(self.comment_delay_loops)         # 'Wait for 1279 cycles' for loops that only count (see delays6502.py)
        self.code_analysis_fns.append(self.comment_polling_loops)       # 'Wait until bit 6 of status is set' for loops that poll a byte (see delays6502.py)
        self.code_analysis_fns.append(self.comment_print_loops)         # 'Print "Hello"' for loops that print with the machine's routines (see prints6502.py)
        self.code_analysis_fns.append(self.comment_wait_loops)          # 'Wait for 25 vertical syncs' for loops that call a routine that waits (see waitloops6502.py)
        self.code_analysis_fns.append(self.comment_input_loops)         # 'Wait until 'Y' or 'N' is typed' for loops that read input until it's one of some values (see waitloops6502.py)
        self.code_analysis_fns.append(self.comment_key_tables)          # 'Test the 10 keys in the table at keys' for loops that test keys from a table, showing the table's bytes as keys (see waitloops6502.py)
        self.code_analysis_fns.append(self.comment_compare_chains)      # 'If A is 1, 3 or 5 go to x, otherwise go to y' for chains of compares (see chains6502.py)
        self.code_analysis_fns.append(self.comment_combine_loops)       # 'Exclusive-OR 8 bytes from sprite onto (l0070)' for loops that combine bytes of memory, or add them up (see combineloops6502.py)
        self.code_analysis_fns.append(self.comment_multiplication)      # 'Multiply A by 10' for shifts and additions that multiply by a constant (see arith6502.py)
        self.code_analysis_fns.append(self.comment_arithmetic)          # 'Add 40 to screen (16 bits)' for arithmetic on numbers in memory (see arith6502.py)
        self.code_analysis_fns.append(self.comment_idioms)              # 'Negate A', 'Convert A (0 to 15) to a hex digit', 'Copy X pages of memory' (see idioms6502.py)
        self.code_analysis_fns.append(self.comment_routines)            # 'Divide n by d, giving the quotient in q and the remainder in A' etc., found by running subroutines (see routines6502.py)
        self.code_analysis_fns.append(self.comment_inline_data)         # Notes on subroutines that use the data after the JSRs to them
        self.code_analysis_fns.append(self.comment_subroutine_notes)    # 'On Entry' and 'On Exit' notes for what subroutines read and leave
        self.code_analysis_fns.append(self.suggest_jump_tables)         # Control file lines for jump tables that weren't marked
        self.code_analysis_fns.append(self.find_data_tables)            # Tables of pointers, and the sizes of tables the code indexes
        self.code_analysis_fns.append(self.note_untraced_code)          # Notes for bytes that look like code that nothing traced reaches

        # For labelling rts instructions numerically (see label_maker()): the
        # last number used, and the number of each RTS, by binary address
        self.return_index = 0
        self.return_array = {}

        # indent_level_dict has binary addresses as the keys, and indent values as the values.
        self.indent_level_dict = collections.defaultdict(int)

        # The opcode table. Each opcode object is made from: the instruction
        # template (the operand is 'zp' for a zero page address, 'addr' for
        # an absolute one, 'imm' for an immediate value and 'offset' for a
        # branch's); how it affects A, X and Y (see below); its cycle count
        # (a letter at the end says how it can vary: see
        # Opcode.cycles_description()); whether there's also an absolute
        # version of a zero page instruction, or a zero page version of an
        # absolute one; and the function that updates the CPU state for its
        # effect on the flags and the registers' values (see
        # Opcode.update_cpu_state()). Jumps, calls and returns have none,
        # since nothing is known after them.
        #
        # Each opcode is categorised by how it affects A:
        #
        # (-) Does not touch A                   (e.g. CLC, PHP, LDX)
        # (U) Uses A, but doesn't change it      (e.g. CMP, STA, PHA)
        # (A) Adjusts A, via arithmetic/bitwise  (e.g. ASL, ADC, AND)
        # (O) Overwrites A completely.           (e.g. LDA, PLA)
        # (T) Overwrites A with another register (e.g. TXA, TYA)
        #
        # ...and similarly for the X and Y registers.
        self.opcodes = {
            0x00: self.OpcodeBrk(               "BRK",        "---", cycles="7"),
            0x01: self.OpcodeZp(                "ORA (zp,X)", "AU-", cycles="6", has_abs_version=False, update=self.update_ORA_memory),
            0x05: self.OpcodeZp(                "ORA zp",     "A--", cycles="3", update=self.update_ORA_memory),
            0x06: self.OpcodeZp(                "ASL zp",     "---", cycles="5", update=self.make_shift_memory("asl")),
            0x08: self.OpcodeImplied(           "PHP",        "---", cycles="3", update=self.neutral),
            0x09: self.OpcodeImmediate(         "ORA #imm",   "A--", cycles="2", update=self.update_ORA_immediate),
            0x0a: self.OpcodeImplied(           "ASL A",      "A--", cycles="2", update=self.make_shift_a("asl")),
            0x0d: self.OpcodeDataAbs(           "ORA addr",   "A--", cycles="4", update=self.update_ORA_memory),
            0x0e: self.OpcodeDataAbs(           "ASL addr",   "---", cycles="6", update=self.make_shift_memory("asl")),
            0x10: self.OpcodeConditionalBranch( "BPL offset", "---", cycles="2a", update=self.make_branch('n', True)),
            0x11: self.OpcodeZp(                "ORA (zp),Y", "A-U", cycles="5b", has_abs_version=False, update=self.update_ORA_memory),
            0x15: self.OpcodeZp(                "ORA zp,X",   "AU-", cycles="4",  update=self.update_ORA_memory),
            0x16: self.OpcodeZp(                "ASL zp,X",   "-U-", cycles="6",  update=self.make_shift_memory("asl")),
            0x18: self.OpcodeImplied(           "CLC",        "---", cycles="2",  update=self.make_update_flag('c', False)),
            0x19: self.OpcodeDataAbs(           "ORA addr,Y", "A-U", cycles="4f", has_zp_version=False, update=self.update_ORA_memory),
            0x1d: self.OpcodeDataAbs(           "ORA addr,X", "AU-", cycles="4f", update=self.update_ORA_memory),
            0x1e: self.OpcodeDataAbs(           "ASL addr,X", "-U-", cycles="7",  update=self.make_shift_memory("asl")),
            0x20: self.OpcodeJsr(               "JSR addr",   "---", cycles="6"),
            0x21: self.OpcodeZp(                "AND (zp,X)", "AU-", cycles="6",  has_abs_version=False, update=self.update_AND_memory),
            0x24: self.OpcodeZp(                "BIT zp",     "U--", cycles="3",  update=self.update_bit),
            0x25: self.OpcodeZp(                "AND zp",     "A--", cycles="3",  update=self.update_AND_memory),
            0x26: self.OpcodeZp(                "ROL zp",     "---", cycles="5",  update=self.make_shift_memory("rol")),
            0x28: self.OpcodeImplied(           "PLP",        "---", cycles="4",  update=self.update_all_flags),
            0x29: self.OpcodeImmediate(         "AND #imm",   "A--", cycles="2",  update=self.update_AND_immediate),
            0x2a: self.OpcodeImplied(           "ROL A",      "A--", cycles="2",  update=self.make_shift_a("rol")),
            0x2c: self.OpcodeDataAbs(           "BIT addr",   "U--", cycles="4",  update=self.update_bit),
            0x2d: self.OpcodeDataAbs(           "AND addr",   "A--", cycles="4",  update=self.update_AND_memory),
            0x2e: self.OpcodeDataAbs(           "ROL addr",   "---", cycles="6",  update=self.make_shift_memory("rol")),
            0x30: self.OpcodeConditionalBranch( "BMI offset", "---", cycles="2a", update=self.make_branch('n', False)),
            0x31: self.OpcodeZp(                "AND (zp),Y", "A-U", cycles="5b", has_abs_version=False, update=self.update_AND_memory),
            0x35: self.OpcodeZp(                "AND zp,X",   "AU-", cycles="4",  update=self.update_AND_memory),
            0x36: self.OpcodeZp(                "ROL zp,X",   "-U-", cycles="6",  update=self.make_shift_memory("rol")),
            0x38: self.OpcodeImplied(           "SEC",        "---", cycles="2",  update=self.make_update_flag('c', True)),
            0x39: self.OpcodeDataAbs(           "AND addr,Y", "A-U", cycles="4f", has_zp_version=False, update=self.update_AND_memory),
            0x3d: self.OpcodeDataAbs(           "AND addr,X", "AU-", cycles="4f", update=self.update_AND_memory),
            0x3e: self.OpcodeDataAbs(           "ROL addr,X", "-U-", cycles="7",  update=self.make_shift_memory("rol")),
            0x40: self.OpcodeReturn(            "RTI",        "---", cycles="6"),
            0x41: self.OpcodeZp(                "EOR (zp,X)", "AU-", cycles="6",  has_abs_version=False, update=self.update_clear_nza),
            0x45: self.OpcodeZp(                "EOR zp",     "A--", cycles="3",  update=self.update_clear_nza),
            0x46: self.OpcodeZp(                "LSR zp",     "---", cycles="5",  update=self.make_shift_memory("lsr")),
            0x48: self.OpcodeImplied(           "PHA",        "U--", cycles="3",  update=self.neutral),
            0x49: self.OpcodeImmediate(         "EOR #imm",   "A--", cycles="2",  update=self.update_EOR_immediate),
            0x4a: self.OpcodeImplied(           "LSR A",      "A--", cycles="2",  update=self.make_shift_a("lsr")),
            0x4c: self.OpcodeJmpAbs(            "JMP addr",   "---", cycles="3"),
            0x4d: self.OpcodeDataAbs(           "EOR addr",   "A--", cycles="4",  update=self.update_clear_nza),
            0x4e: self.OpcodeDataAbs(           "LSR addr",   "---", cycles="6",  update=self.make_shift_memory("lsr")),
            0x50: self.OpcodeConditionalBranch( "BVC offset", "---", cycles="2a", update=self.make_branch('v', True)),
            0x51: self.OpcodeZp(                "EOR (zp),Y", "A-U", cycles="5b", has_abs_version=False, update=self.update_clear_nza),
            0x55: self.OpcodeZp(                "EOR zp,X",   "AU-", cycles="4",  update=self.update_clear_nza),
            0x56: self.OpcodeZp(                "LSR zp,X",   "-U-", cycles="6",  update=self.make_shift_memory("lsr")),
            0x58: self.OpcodeImplied(           "CLI",        "---", cycles="2",  update=self.make_update_flag('i', False)),
            0x59: self.OpcodeDataAbs(           "EOR addr,Y", "A-U", cycles="4f", has_zp_version=False, update=self.update_clear_nza),
            0x5d: self.OpcodeDataAbs(           "EOR addr,X", "AU-", cycles="4f", update=self.update_clear_nza),
            0x5e: self.OpcodeDataAbs(           "LSR addr,X", "-U-", cycles="7",  update=self.make_shift_memory("lsr")),
            0x60: self.OpcodeReturn(            "RTS",        "---", cycles="6"),
            0x61: self.OpcodeZp(                "ADC (zp,X)", "AU-", cycles="6",  has_abs_version=False, update=self.update_adc_sbc),
            0x65: self.OpcodeZp(                "ADC zp",     "A--", cycles="3",  update=self.update_adc_sbc),
            0x66: self.OpcodeZp(                "ROR zp",     "---", cycles="5",  update=self.make_shift_memory("ror")),
            0x68: self.OpcodeImplied(           "PLA",        "O--", cycles="4",  update=self.update_clear_nz),
            0x69: self.OpcodeImmediate(         "ADC #imm",   "A--", cycles="2",  update=self.make_adc_sbc_immediate(False)),
            0x6a: self.OpcodeImplied(           "ROR A",      "A--", cycles="2",  update=self.make_shift_a("ror")),
            0x6c: self.OpcodeJmpInd(            "JMP (addr)", "---", cycles="5"),
            0x6d: self.OpcodeDataAbs(           "ADC addr",   "A--", cycles="4",  update=self.update_adc_sbc),
            0x6e: self.OpcodeDataAbs(           "ROR addr",   "---", cycles="6",  update=self.make_shift_memory("ror")),
            0x70: self.OpcodeConditionalBranch( "BVS offset", "---", cycles="2a", update=self.make_branch('v', False)),
            0x71: self.OpcodeZp(                "ADC (zp),Y", "A-U", cycles="5b", has_abs_version=False, update=self.update_adc_sbc),
            0x75: self.OpcodeZp(                "ADC zp,X",   "AU-", cycles="4",  update=self.update_adc_sbc),
            0x76: self.OpcodeZp(                "ROR zp,X",   "-U-", cycles="6",  update=self.make_shift_memory("ror")),
            0x78: self.OpcodeImplied(           "SEI",        "---", cycles="2",  update=self.make_update_flag('i', True)),
            0x79: self.OpcodeDataAbs(           "ADC addr,Y", "A-U", cycles="4f", has_zp_version=False, update=self.update_adc_sbc),
            0x7d: self.OpcodeDataAbs(           "ADC addr,X", "AU-", cycles="4f", update=self.update_adc_sbc),
            0x7e: self.OpcodeDataAbs(           "ROR addr,X", "-U-", cycles="7",  update=self.make_shift_memory("ror")),
            0x81: self.OpcodeZp(                "STA (zp,X)", "UU-", cycles="6",  has_abs_version=False, update=self.neutral),
            0x84: self.OpcodeZp(                "STY zp",     "--U", cycles="3",  update=self.neutral),
            0x85: self.OpcodeZp(                "STA zp",     "U--", cycles="3",  update=self.neutral),
            0x86: self.OpcodeZp(                "STX zp",     "-U-", cycles="3",  update=self.neutral),
            0x88: self.OpcodeImplied(           "DEY",        "--A", cycles="2",  update=self.make_decrement('y')),
            0x8a: self.OpcodeImplied(           "TXA",        "TU-", cycles="2",  update=self.make_transfer('x', 'a')),
            0x8c: self.OpcodeDataAbs(           "STY addr",   "--U", cycles="4",  update=self.neutral),
            0x8d: self.OpcodeDataAbs(           "STA addr",   "U--", cycles="4",  update=self.neutral),
            0x8e: self.OpcodeDataAbs(           "STX addr",   "-U-", cycles="4",  update=self.neutral),
            0x90: self.OpcodeConditionalBranch( "BCC offset", "---", cycles="2a", update=self.make_branch('c', True)),
            0x91: self.OpcodeZp(                "STA (zp),Y", "U-U", cycles="6",  has_abs_version=False, update=self.neutral),
            0x94: self.OpcodeZp(                "STY zp,X",   "-UU", cycles="4",  update=self.neutral),
            0x95: self.OpcodeZp(                "STA zp,X",   "UU-", cycles="4",  update=self.neutral),
            0x96: self.OpcodeZp(                "STX zp,Y",   "-UU", cycles="4",  update=self.neutral),
            0x98: self.OpcodeImplied(           "TYA",        "T-U", cycles="2",  update=self.make_transfer('y', 'a')),
            0x99: self.OpcodeDataAbs(           "STA addr,Y", "U-U", cycles="5",  has_zp_version=False, update=self.neutral),
            0x9a: self.OpcodeImplied(           "TXS",        "-U-", cycles="2",  update=self.neutral), # we don't model S at all
            0x9d: self.OpcodeDataAbs(           "STA addr,X", "UU-", cycles="5",  update=self.neutral),
            0xa0: self.OpcodeImmediate(         "LDY #imm",   "--O", cycles="2",  update=self.make_load_immediate('y')),
            0xa1: self.OpcodeZp(                "LDA (zp,X)", "OU-", cycles="6",  has_abs_version=False, update=self.update_clear_nz),
            0xa2: self.OpcodeImmediate(         "LDX #imm",   "-O-", cycles="2",  update=self.make_load_immediate('x')),
            0xa4: self.OpcodeZp(                "LDY zp",     "--O", cycles="3",  update=self.update_clear_nz),
            0xa5: self.OpcodeZp(                "LDA zp",     "O--", cycles="3",  update=self.update_clear_nz),
            0xa6: self.OpcodeZp(                "LDX zp",     "-O-", cycles="3",  update=self.update_clear_nz),
            0xa8: self.OpcodeImplied(           "TAY",        "U-T", cycles="2",  update=self.make_transfer('a', 'y')),
            0xa9: self.OpcodeImmediate(         "LDA #imm",   "O--", cycles="2",  update=self.make_load_immediate('a')),
            0xaa: self.OpcodeImplied(           "TAX",        "UT-", cycles="2",  update=self.make_transfer('a', 'x')),
            0xac: self.OpcodeDataAbs(           "LDY addr",   "--O", cycles="4",  update=self.update_clear_nz),
            0xad: self.OpcodeDataAbs(           "LDA addr",   "O--", cycles="4",  update=self.update_clear_nz),
            0xae: self.OpcodeDataAbs(           "LDX addr",   "-O-", cycles="4",  update=self.update_clear_nz),
            0xb0: self.OpcodeConditionalBranch( "BCS offset", "---", cycles="2a", update=self.make_branch('c', False)),
            0xb1: self.OpcodeZp(                "LDA (zp),Y", "O-U", cycles="5b", has_abs_version=False, update=self.update_clear_nz),
            0xb4: self.OpcodeZp(                "LDY zp,X",   "-UO", cycles="4",  update=self.update_clear_nz),
            0xb5: self.OpcodeZp(                "LDA zp,X",   "OU-", cycles="4",  update=self.update_clear_nz),
            0xb6: self.OpcodeZp(                "LDX zp,Y",   "-OU", cycles="4",  update=self.update_clear_nz),
            0xb8: self.OpcodeImplied(           "CLV",        "---", cycles="2",  update=self.make_update_flag('v', False)),
            0xb9: self.OpcodeDataAbs(           "LDA addr,Y", "O-U", cycles="4f", has_zp_version=False, update=self.update_clear_nz),
            0xba: self.OpcodeImplied(           "TSX",        "-O-", cycles="2",  update=self.update_clear_nz),
            0xbc: self.OpcodeDataAbs(           "LDY addr,X", "-UO", cycles="4f", update=self.update_clear_nz),
            0xbd: self.OpcodeDataAbs(           "LDA addr,X", "OU-", cycles="4f", update=self.update_clear_nz),
            0xbe: self.OpcodeDataAbs(           "LDX addr,Y", "-OU", cycles="4f", update=self.update_clear_nz),
            0xc0: self.OpcodeImmediate(         "CPY #imm",   "--U", cycles="2",  update=self.make_compare_immediate("y")),
            0xc1: self.OpcodeZp(                "CMP (zp,X)", "UU-", cycles="6",  has_abs_version=False, update=self.update_compare),
            0xc4: self.OpcodeZp(                "CPY zp",     "--U", cycles="3",  update=self.update_compare),
            0xc5: self.OpcodeZp(                "CMP zp",     "U--", cycles="3",  update=self.update_compare),
            0xc6: self.OpcodeZp(                "DEC zp",     "---", cycles="5",  update=self.update_clear_nz),
            0xc8: self.OpcodeImplied(           "INY",        "--A", cycles="2",  update=self.make_increment('y')),
            0xc9: self.OpcodeImmediate(         "CMP #imm",   "U--", cycles="2",  update=self.make_compare_immediate("a")),
            0xca: self.OpcodeImplied(           "DEX",        "-A-", cycles="2",  update=self.make_decrement('x')),
            0xcc: self.OpcodeDataAbs(           "CPY addr",   "--U", cycles="4",  update=self.update_compare),
            0xcd: self.OpcodeDataAbs(           "CMP addr",   "U--", cycles="4",  update=self.update_compare),
            0xce: self.OpcodeDataAbs(           "DEC addr",   "---", cycles="6",  update=self.update_clear_nz),
            0xd0: self.OpcodeConditionalBranch( "BNE offset", "---", cycles="2a", update=self.make_branch('z', True)),
            0xd1: self.OpcodeZp(                "CMP (zp),Y", "U-U", cycles="5b", has_abs_version=False, update=self.update_compare),
            0xd5: self.OpcodeZp(                "CMP zp,X",   "UU-", cycles="4",  update=self.update_compare),
            0xd6: self.OpcodeZp(                "DEC zp,X",   "-U-", cycles="6",  update=self.update_clear_nz),
            0xd8: self.OpcodeImplied(           "CLD",        "---", cycles="2",  update=self.make_update_flag('d', False)),
            0xd9: self.OpcodeDataAbs(           "CMP addr,Y", "U-U", cycles="4f", has_zp_version=False, update=self.update_compare),
            0xdd: self.OpcodeDataAbs(           "CMP addr,X", "UU-", cycles="4f", update=self.update_compare),
            0xde: self.OpcodeDataAbs(           "DEC addr,X", "-U-", cycles="7",  update=self.update_clear_nz),
            0xe0: self.OpcodeImmediate(         "CPX #imm",   "-U-", cycles="2",  update=self.make_compare_immediate("x")),
            0xe1: self.OpcodeZp(                "SBC (zp,X)", "AU-", cycles="6",  has_abs_version=False, update=self.update_adc_sbc),
            0xe4: self.OpcodeZp(                "CPX zp",     "-U-", cycles="3",  update=self.update_compare),
            0xe5: self.OpcodeZp(                "SBC zp",     "A--", cycles="3",  update=self.update_adc_sbc),
            0xe6: self.OpcodeZp(                "INC zp",     "---", cycles="5",  update=self.update_clear_nz),
            0xe8: self.OpcodeImplied(           "INX",        "-A-", cycles="2",  update=self.make_increment('x')),
            0xe9: self.OpcodeImmediate(         "SBC #imm",   "A--", cycles="2",  update=self.make_adc_sbc_immediate(True)),
            0xea: self.OpcodeImplied(           "NOP",        "---", cycles="2",  update=self.neutral),
            0xec: self.OpcodeDataAbs(           "CPX addr",   "-U-", cycles="4",  update=self.update_compare),
            0xed: self.OpcodeDataAbs(           "SBC addr",   "A--", cycles="4",  update=self.update_adc_sbc),
            0xee: self.OpcodeDataAbs(           "INC addr",   "---", cycles="6",  update=self.update_clear_nz),
            0xf0: self.OpcodeConditionalBranch( "BEQ offset", "---", cycles="2a", update=self.make_branch('z', False)),
            0xf1: self.OpcodeZp(                "SBC (zp),Y", "A-U", cycles="5b", has_abs_version=False, update=self.update_adc_sbc),
            0xf5: self.OpcodeZp(                "SBC zp,X",   "AU-", cycles="4",  update=self.update_adc_sbc),
            0xf6: self.OpcodeZp(                "INC zp,X",   "-U-", cycles="6",  update=self.update_clear_nz),
            0xf8: self.OpcodeImplied(           "SED",        "---", cycles="2",  update=self.make_update_flag('d', True)),
            0xf9: self.OpcodeDataAbs(           "SBC addr,Y", "A-U", cycles="4f", has_zp_version=False, update=self.update_adc_sbc),
            0xfd: self.OpcodeDataAbs(           "SBC addr,X", "AU-", cycles="4f", update=self.update_adc_sbc),
            0xfe: self.OpcodeDataAbs(           "INC addr,X", "-U-", cycles="7",  update=self.update_clear_nz),
        }

    def get_target_binary_addr_preferring_given_move_id(self, runtime_addr, specific_move_id):
        """The binary address for the runtime address, in the given move if
        that has the address, else in the one move that has it (or the
        active one, if more than one has it: see movemanager.r2b()), as a
        list (empty if neither is found). For where a JSR returns to."""
        binary_addr, _ = movemanager.r2b(runtime_addr, specific_move_id)
        if binary_addr is None:
            binary_addr, _ = movemanager.r2b(runtime_addr)
            if binary_addr is None:
                return []
        return [binary_addr]

    def parse_instruction(instruction):
        """Parse an instruction written in assembly language, e.g. 'sta
        $d020', 'jsr sprite_plot' (for SubConst) or 'LDA (zp),Y' (an opcode
        template), as (mnemonic, operand, operand length, prefix, suffix,
        addressing modes). The prefix and suffix are what's written around
        the operand (e.g. '(' and '),Y'). The addressing modes are a list of
        one, or of two where the operand could be zero page or absolute (the
        zero page one first): the operand length is then 1, to be decided
        later (except for 'operand,X', where it's [1, 2]).

        Stops with utils.die() if it can't parse it. (Called on the class,
        as Cpu6502.parse_instruction().)"""
        instruction = instruction.strip()
        r = re.match(Cpu6502.implied_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = ""
            operand_length  = 0
            prefix          = ""
            suffix          = ""
            addr_mode       = [Cpu6502.mode_implied]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.immediate_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1
            prefix          = "#"
            suffix          = ""
            addr_mode       = [Cpu6502.mode_immediate]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.accumulator_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = ""
            operand_length  = 0
            # (Some assemblers want 'asl a', others just 'asl': see
            # Assembler.explicit_a)
            if config.get_assembler().explicit_a:
                prefix = "A"
            else:
                prefix = ""
            suffix          = ""
            addr_mode       = [Cpu6502.mode_accumulator]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.offset_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1
            prefix          = ""
            suffix          = ""
            addr_mode       = [Cpu6502.mode_offset]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.indexed_indirect_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            prefix          = "("
            suffix          = ",X)"

            # (The 65C02's JMP (addr,X) has a two byte address, unlike (zp,X))
            if mnemonic == "JMP":
                operand_length = 2
                addr_mode      = [Cpu6502.mode_indexed_abs]
            else:
                operand_length  = 1
                addr_mode       = [Cpu6502.mode_indexed_indirect]

            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.indirect_indexed_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1
            prefix          = "("
            suffix          = "),Y"
            addr_mode       = [Cpu6502.mode_indirect_indexed]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.abs_or_zp_indexed_x_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = [1, 2]
            prefix          = ""
            suffix          = ",X"
            addr_mode       = [Cpu6502.mode_zp_indexed_x, Cpu6502.mode_abs_indexed_x]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.abs_or_zp_indexed_y_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1 # Could be two, updated later
            prefix          = ""
            suffix          = ",Y"
            addr_mode       = [Cpu6502.mode_zp_indexed_y, Cpu6502.mode_abs_indexed_y]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.indirect_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1 # Could be two, updated later
            prefix          = "("
            suffix          = ")"
            addr_mode       = [Cpu6502.mode_indirect_zp, Cpu6502.mode_indirect_addr]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        r = re.match(Cpu6502.zp_or_addr_pattern, instruction)
        if r:
            mnemonic        = r.groups(1)[0]
            operand         = r.groups(1)[1]
            operand_length  = 1 # Could be two, updated later
            prefix          = ""
            suffix          = ""
            addr_mode       = [Cpu6502.mode_zp, Cpu6502.mode_addr]
            return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

        utils.die("Could not understand instruction: %s" % (instruction))
        return None

    def parse_instruction_template(instruction):
        """Parse an opcode template from the opcode table (e.g. 'LDA zp,X'
        or 'JMP (addr)') as parse_instruction() does, but with one
        addressing mode and operand length: where it could be zero page or
        absolute, the operand's name says which ('zp', one byte, or 'addr',
        two). Stops with utils.die() if it's neither. (Called on the class,
        as Cpu6502.parse_instruction_template().)"""
        mnemonic, operand, operand_length, prefix, suffix, addr_mode = Cpu6502.parse_instruction(instruction)

        if len(addr_mode) == 1:
            addr_mode = addr_mode[0]
        elif len(addr_mode) > 1:
            # Resolve zp vs addr addressing modes
            if operand == "zp":
                operand_length = 1
                addr_mode = addr_mode[0]
            elif operand == "addr":
                operand_length = 2
                addr_mode = addr_mode[1]
            else:
                utils.warn("%s, %s, %s, %s, %s, %s" % (mnemonic, operand, operand_length, prefix, suffix, addr_mode))
                utils.die("Could not understand instruction template %s" % (instruction))

        return (mnemonic, operand, operand_length, prefix, suffix, addr_mode)

    # Data after a JSR (see cpu.Cpu.inline_data_hook())
    call_word = "JSR"

    def inline_touches(self, target):
        """Whether the subroutine at runtime address 'target' might use the
        data after the JSRs that call it: if it pulls its return address,
        or has a TSX (see inline6502.touches_return_address())."""
        return inline6502.touches_return_address(self, target, memo=self._touches_memo)

    def inline_follow(self, target, caller):
        """What following the subroutine at 'target' for the JSR at 'caller'
        finds (see inline6502.follow_call())."""
        return inline6502.follow_call(self, target, caller)

    def hook_subroutine(self, runtime_addr, name, hook):
        """Make runtime_addr an entry point, named 'name', and give it a
        subroutine hook (see commands.hook_subroutine()). When a JSR to it is
        traced, hook(target runtime address, JSR's runtime address) is
        called to say where the code goes on after the call: it returns a
        runtime address, or None if the subroutine doesn't return there
        (see OpcodeJsr.disassemble())."""
        runtime_addr = memorymanager.RuntimeAddr(runtime_addr)
        binary_loc = movemanager.r2b_checked(runtime_addr)
        self.add_entry(binary_loc.binary_addr, runtime_addr, binary_loc.move_id, name, explicit=True)
        self.subroutine_hooks[runtime_addr] = hook

    @staticmethod
    def is_private_register_description(description):
        """A register description in brackets, e.g. '(preserved)', is shown in
        the subroutine header but is not used to decorate calling code."""
        return description.startswith("(") and description.endswith(")")

    def default_subroutine_hook(self, runtime_addr, state, subroutine):
        """The hook used for a subroutine() that isn't given one, called by
        find_subroutine_calls() with the runtime address of a call to the
        subroutine (or of the subroutine itself, where code runs on into
        it), the CPU state before it, and the Subroutine.

        It comments the instruction that last set each register the
        subroutine takes (e.g. 'X=channel', from its on_entry), the call
        with the subroutine's title, and the next use after the call of each
        register it returns (from its on_exit). Descriptions in brackets
        aren't used (see is_private_register_description()), nor is a value
        on exit (e.g. '0': see declared_exits())."""
        # Look for where we set up registers before the subroutine call
        for reg in ('a', 'x', 'y'):
            reg_addr = state.optimistic[reg].previous_adjust
            if reg_addr is not None:
                com = subroutine.on_entry.get(reg)
                if com and not self.is_private_register_description(com):
                    disassembly.comment_binary(reg_addr, reg.upper() + "=" + com, align=Align.INLINE, word_wrap=False, auto_generated=True)

        # Add subroutine title comment
        if subroutine.title and subroutine.runtime_addr != runtime_addr:
            disassembly.comment(runtime_addr, subroutine.title, align=Align.INLINE, word_wrap=False, auto_generated=True)

        # After the subroutine, check for results in registers being used
        if subroutine.on_exit:
            if subroutine.runtime_addr != runtime_addr:
                for reg in ('a', 'x', 'y'):
                    # The register may be used after the call without the
                    # subroutine saying anything about it on exit.
                    com = subroutine.on_exit.get(reg)
                    if not com or self.is_private_register_description(com) or self._register_value(str(com)) is not None:
                        # (A value, e.g. '0', is what py8dis knows after the
                        # call, and its own comments say so: see
                        # declared_exits())
                        continue
                    next_use = state.next_use[reg]
                    if next_use is not None:
                        reg_runtime_addr = movemanager.b2r(next_use)
                        disassembly.comment(reg_runtime_addr, reg.upper() + "=" + com, align=Align.INLINE, auto_generated=True)



    class Opcode:
        """An opcode: the base class of the opcode classes. One object is
        made for each opcode in the table, and it's also the classification
        of every instruction with that opcode (see classification.py), so
        its methods take the instruction's binary address.

        The derived classes provide disassemble() (where the code goes after
        the instruction, for tracing: see Cpu.disassemble_instruction()),
        update_references() (the label it refers to, if any) and
        instruction() (how it's written, as an output.Instruction).

        'reg_changes' is {'a', 'x', 'y': how the instruction affects the
        register (see regular_update())}. 'update' is the function that
        updates the CPU state for its effect on the flags and the registers'
        values (or None if nothing is known after it). 'cycles' is its cycle
        count (see cycles_description()). 'operand' is the operand's name in
        the template (e.g. 'zp'), and 'prefix' and 'suffix' what's written
        around the operand. (indent_level isn't used: the indents are in the
        CPU's indent_level_dict.)"""

        def __init__(self, instruction_template, reg_change, update=None, cycles="???"):
            """'reg_change' is how the instruction affects A, X and Y, as three
            letters (e.g. 'AU-': see regular_update())."""

            self.instruction_template = instruction_template

            mnemonic, operand, operand_length, prefix, suffix, addr_mode = Cpu6502.parse_instruction_template(instruction_template)

            self.mnemonic       = mnemonic
            self.operand        = operand
            self.operand_length = operand_length
            self.addr_mode      = addr_mode
            self.prefix         = prefix
            self.suffix         = suffix

            self.reg_changes    = {
                'a': reg_change[0],
                'x': reg_change[1],
                'y': reg_change[2]
            }
            # (Those that change, for regular_update())
            self.reg_changes_items = tuple((reg, change) for reg, change in self.reg_changes.items() if change != '-')

            self.update         = update
            self.indent_level   = 0
            self.cycles         = cycles


        def length(self):
            """The instruction's length in bytes."""
            return 1 + self.operand_length

        def is_code(self, binary_addr):
            """True: an instruction is code."""
            return True

        def indent(self, binary_addr):
            """Indent the instruction at binary_addr one more level in the
            output (it's in a loop: see disassembly.suggest_label_name())."""
            session.current().cpu.indent_level_dict[binary_addr] += 1

        def regular_update(self, binary_addr, state):
            """
            Update state based on reg_changes: which instruction last loaded,
            changed and used each register (the RegState's previous_*), in
            both versions of the state. (The update function deals with the
            values and flags, after this.) Also clears state.always_branch.

            Each opcode is categorised in reg_changes['a'] by how it affects A:

            (-) Does not touch A                   (e.g. CLC, PHP, LDX)
            (U) Uses A, but doesn't change it      (e.g. CMP, STA, PHA)
            (A) Adjusts A, via arithmetic/bitwise  (e.g. ASL, ADC, AND)
            (O) Overwrites A completely.           (e.g. LDA, PLA)
            (T) Overwrites A with another register (e.g. TXA, TYA)

            ...and similarly for the X and Y registers.

            'O' and 'T' make the register's value unknown and this
            instruction the one that loaded it, 'A' makes this the one that
            last changed it (forgetting where it was loaded), and 'U' makes
            this its last use.
            """
            binary_addr = BinaryAddr(binary_addr)
            state.always_branch = False
            dispositions = state.dispositions
            for reg, c in self.reg_changes_items:
                if c == 'O' or c == 'T':
                    for d in dispositions:
                        r = d._d[reg]
                        r.possible           = valuesets.FULL   # Current value, if known (nothing)
                        r.previous_load_imm  = None             # The address of the previous load immediate instruction if no adjustments made since
                        r.previous_load      = binary_addr      # The address of the previous load (immediate or otherwise) instruction if no adjustments made since
                        r.previous_adjust    = binary_addr      # The address of the previous load or adjust instruction if present
                elif c == 'A':
                    for d in dispositions:
                        r = d._d[reg]
                        r.previous_load_imm  = None             # The address of the previous load immediate instruction if no adjustments made since
                        r.previous_load      = None             # The address of the previous load (immediate or otherwise) instruction if no adjustments made since
                        r.previous_adjust    = binary_addr      # The address of the previous load or adjust instruction if present
                elif c == 'U':
                    for d in dispositions:
                        d._d[reg].previous_use = binary_addr    # The address of the previous use of the register if present

        def clear_pessimistic_state_if_label_here(self, binary_addr, state):
            """Forget what's known for certain if the instruction has a label
            (whether or not anything refers to it)."""
            # if there's a label at this address, then we lose all known (pessimistic) state.
            # This is because somewhere will be jumping to the label with unknown state.
            if session.current().cpu.joining_states:
                # (Cpu6502.join_states_at_labels() works out what's known at
                # each label itself)
                return
            runtime_addr = movemanager.b2r(memorymanager.BinaryAddr(binary_addr))
            if runtime_addr is not None:
                if runtime_addr in session.current().labels.labels:
                    state.clear(pessimistic_only=True)

        def update_cpu_state(self, binary_addr, state):
            """Change 'state' (a CpuState) from what's known before the
            instruction at binary_addr to what's known after it (see
            Cpu.calculate_cpu_states()).

            At a label, what's known for certain is forgotten first. Then
            regular_update() and the update function change the state, and
            'z_from' says what Z now says about the registers (see
            z_source()). If code can start in the middle of the instruction
            (see is_entered_inside()), nothing is known for certain after
            it. Without an update function (a jump, call or return), nothing
            is known after the instruction."""
            # if there's a label at this address, then we lose all known pessimistic state.
            # This is because somewhere will be jumping to the label with unknown state.
            cpu = session.current().cpu
            if not cpu.joining_states:
                self.clear_pessimistic_state_if_label_here(binary_addr, state)
            if self.update is None:
                # (After a call to a subroutine whose subroutine() declares
                # what it leaves, that's known; otherwise nothing is)
                declared = cpu.declared_exits().get(self.target(binary_addr)) if isinstance(self, Cpu6502.OpcodeJsr) else None
                if declared is None:
                    state.clear(pessimistic_only=False)
                else:
                    for d in state.dispositions:
                        d.apply_exit(*declared)
                return

            # (What Z and C say afterwards, whether code starts inside it, and
            # whether code changes its immediate operand: see
            # Cpu6502.instruction_info())
            _, z_from, c_from, entered_inside, operand_modified = cpu.instruction_info(self, binary_addr)
            if operand_modified:
                # Code changes the operand (e.g. 'sta ldx_instruction+1'), so
                # its value isn't known: as for an operand from memory
                self.regular_update(binary_addr, state)
                for disposition in state.dispositions:
                    for reg in "axy":
                        if self.reg_changes[reg] == "A":
                            disposition[reg].value = None
                    for flag in "nvzc":
                        disposition[flag] = None
                    disposition.z_from = None
                    disposition.n_from = None
                    disposition.c_from = None
                    disposition.update_equal(self.mnemonic.lower(), self.reg_changes)
            else:
                self.regular_update(binary_addr, state)
                before = cpu.zero_page_snapshot(self, binary_addr, state)
                self.update(binary_addr, state)
                if z_from is not Cpu6502.Z_UNCHANGED:
                    for d in state.dispositions:
                        d.z_from = z_from
                    # (N is bit 7 of the same result, or of a compare with
                    # 0; on the 6502 an instruction that changes N changes Z)
                    n_from = z_from[0] if z_from is not None and z_from[1] == 0 else None
                    for d in state.dispositions:
                        d.n_from = n_from
                for disposition in state.dispositions:
                    # A 'pending' Z or C says something only while the other
                    # is from the same compare: e.g. after 'cmp #n : txa', Z
                    # is from TXA, so a BNE that isn't taken says nothing
                    # about C
                    if disposition['c'] == 'pending' and disposition['z'] != 'pending':
                        disposition['c'] = None
                    if disposition['z'] == 'pending' and disposition['c'] != 'pending':
                        disposition['z'] = None
                    if c_from is not Cpu6502.Z_UNCHANGED:
                        disposition.c_from = c_from
                    elif disposition.c_from is not None and self.reg_changes[disposition.c_from[0]] in "AOT":
                        # (The register compared has changed since)
                        disposition.c_from = None
                # What it reads from or writes to zero page
                cpu.update_zero_page(self, binary_addr, state, before)
                # Which registers are equal (e.g. after TAX)
                mnemonic = self.mnemonic.lower()
                for disposition in state.dispositions:
                    disposition.update_equal(mnemonic, self.reg_changes)
                # Code that jumps into the middle of this instruction (the
                # BIT trick, e.g. 'bit $02a9' skipping 'lda #2') runs another
                # instruction there, then continues after this one, so
                # nothing is known for certain after it
                if entered_inside:
                    state.clear(pessimistic_only=True)

        def is_block_end(self):
            """Whether the instruction ends a block of code, i.e. the code
            doesn't run on into the next instruction (e.g. a jump or
            return). A block end gets a blank line after it, and ends a
            straight run (see Cpu6502.straight_runs()). False here."""
            return False

        def target(self, binary_addr):
            """The runtime address the instruction at binary_addr refers to
            (its operand's address, or a branch's target), or None if it has
            none. None here."""
            return None

        def cycles_description(self, binary_addr):
            """The instruction's cycle count, as text for the output (see
            config.set_show_cycles()): e.g. '4', or '4/5' where it can take
            an extra cycle. 'cycles' ends with a letter that says how it can
            vary (see below), if it can."""
            # Letter suffix on self.cycles explains cycle adjustments:
            #
            # a: +1 if branch occurs to same page, +2 if branch occurs to different page
            # b: +1 if page boundary crossed (zero page, post indirect addressing)
            # f: +1 if page boundary crossed (absolute address)

            # These three are 65c02 only:
            # c: +1 cycle if in decimal mode, +1 more cycle if indexing across a page boundary
            # d: +1 if branch target is to a different page
            # e: +1 cycle if in decimal mode
            #
            # (Without a letter, e.g. '6', or the 6510's JAM's 'halts', the
            # count is shown as it is.)

            def branch_is_to_same_page():
                """Whether the branch's target is in the same page as the
                next instruction."""
                # A taken branch costs an extra cycle if the target is in a
                # different page to the *next* instruction (where the program
                # counter is when the branch is taken). Both are runtime
                # addresses, so this works for move()d code too.
                next_instruction_runtime_addr = movemanager.b2r(binary_addr) + 2
                return (self.target(binary_addr) // 256) == (next_instruction_runtime_addr // 256)

            letter = self.cycles[-1]
            if letter == "a":
                # A branch instruction
                result = int(self.cycles[:-1])

                # Check the target address to see if it is in the same page
                same_page = branch_is_to_same_page()

                if same_page:
                    return str(result) + "/" + str(result+1)
                return str(result) + "/" + str(result+2)

            if letter == "b":
                # zero page post indexed addressing
                result = int(self.cycles[:-1])
                return str(result) + "/" + str(result+1)

            if letter == "f":
                # absolute address indexed by X or Y
                # we only know the exact cycle count if it's on a page boundary
                # since then we know it can't cross a page boundary.
                result = int(self.cycles[:-1])

                # Check the target address to see if it is on a page boundary
                target = self.target(binary_addr)
                if (target & 255) == 0:
                    return str(result)
                return str(result) + "/" + str(result+1)

            if letter == "c":
                result = int(self.cycles[:-1])
                return str(result) + "/" + str(result+1) + "/" + str(result+2)

            if letter == "d":
                result = int(self.cycles[:-1])

                # Check the target address to see if it is in the same page
                same_page = branch_is_to_same_page()

                if same_page:
                    return str(result)
                return str(result+1)

            if letter == "e":
                result = int(self.cycles[:-1])
                return str(result) + "/" + str(result+1)

            result = self.cycles
            return result

        def could_be_call_to_subroutine(self):
            """Whether the instruction sends the code to its target (a JSR,
            JMP or branch), so that the target could be a subroutine it
            calls (see find_subroutine_calls()). Also used to tell a jump
            into the middle of an instruction (see is_entered_inside()) from
            a data reference. False here."""
            return False

        def is_unconditional_branch(self):
            """Whether the instruction always sends the code somewhere else
            first (JSR, JMP (addr) and the 65C02's BRA), which ends
            scan_ahead_for_post_exit_state()'s search. False here (and for
            JMP addr, which ends the search by ending a block)."""
            return False

        def as_lines(self, binary_loc, annotations):
            """The output for the instruction at binary_loc, as a list of
            line objects (see output.py): the instruction (with its extra
            indent, cycle count and annotations), and a blank line after the
            end of a block if config.get_blank_line_at_block_end()."""
            binary_addr = binary_loc.binary_addr
            result = [self.instruction(binary_addr).placed(binary_loc, self.length(), session.current().cpu.indent_level_dict.get(binary_addr, 0),
                                                           self.cycles_description(binary_addr), annotations)]
            if self.is_block_end() and config.get_blank_line_at_block_end():
                result.append(output.Blank())
            return result

        def __repr__(self):
            return "{0}{1} {2}ADDR{3}".format(utils.make_indent(1),
                utils.force_case(self.mnemonic),
                self.prefix,
                utils.force_case(self.suffix))

        def __str__(self):
            return self.__repr__()

    class OpcodeReturn(Opcode):
        """An instruction after which tracing stops, since where the code
        goes next isn't known from the instruction: RTS, RTI and BRK (and
        the 6510's JAM). It has no update function, so nothing is known
        after it."""

        def __init__(self, instruction_template, reg_change, cycles="???"):
            super().__init__(instruction_template, reg_change, cycles=cycles)

        def update_references(self, binary_loc):
            """Nothing: there's no operand."""
            pass

        def disassemble(self, binary_loc):
            """Nothing more to trace from here."""
            return [None]

        def is_block_end(self):
            """True: the code doesn't run on."""
            return True

        def instruction(self, binary_addr):
            """Just the mnemonic."""
            return output.Instruction(self.mnemonic)


    class OpcodeBrk(OpcodeReturn):
        """BRK: tracing stops here, unless a BRK returns where it is (see
        Cpu6502.brk_returns(), e.g. on the 1541, whose interrupt routine
        doesn't look for BRK): then the code goes on two bytes after it (the
        byte after it is data)."""

        def disassemble(self, binary_loc):
            """Two bytes on if the BRK returns, otherwise nothing."""
            if session.current().cpu.brk_returns(binary_loc.binary_addr) is True:
                following = binary_loc.binary_addr + 2
                if following < 0x10000 and memorymanager.is_data_loaded_at_binary_addr(following, 1):
                    return [following]
            return [None]


    class OpcodeImplied(Opcode):
        """An instruction with no operand (e.g. INX, CLC, PHA), or one that
        works on A (e.g. ASL A)."""

        def __init__(self, instruction_template, reg_change, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, cycles=cycles, update=update)

        def update_references(self, binary_loc):
            """Nothing: there's no operand."""
            pass

        def disassemble(self, binary_loc):
            """The next instruction, one byte on."""
            return [binary_loc.binary_addr + 1]

        def instruction(self, binary_addr):
            """The mnemonic, with ' A' after it for an instruction on A if
            the assembler wants that (Assembler.explicit_a)."""
            mnemonic = self.mnemonic
            if config.get_assembler().explicit_a and (self.addr_mode == Cpu6502.mode_accumulator):
                mnemonic += " A"
            return output.Instruction(mnemonic)


    class OpcodeImmediate(Opcode):
        """An instruction with an immediate operand (e.g. LDA #imm)."""

        def __init__(self, instruction_template, reg_change, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, cycles=cycles, update=update)

        def update_references(self, binary_loc):
            """Nothing: the operand isn't an address."""
            pass

        def disassemble(self, binary_loc):
            """The next instruction, two bytes on."""
            return [binary_loc.binary_addr + 2]

        def instruction(self, binary_addr):
            """The instruction, with its operand as a number, constant or
            expression (see classification.get_constant8()). If the operand
            is a printable character (in the session's text encoding) and
            isn't given an expression or a format, the character is shown in
            a comment too (see config.set_show_char_literals()). So is one
            that char() asks for, if the assembler can't write it as a
            character."""
            memory_binary = session.current().memory.binary
            operand = classification.get_constant8(binary_addr + 1)
            char_literal = None
            format_hint = session.current().disassembly.format_hint.get(binary_addr + 1)
            if format_hint is mainformatter.char_formatter and config.get_assembler().encoded_char_literal(memory_binary[binary_addr + 1], textencoding.current()) is None:
                # (char() asks for a character, but the assembler can't
                # write it as one, so it's a number, with the comment)
                format_hint = None
            if (binary_addr + 1) not in session.current().classifications.expressions and format_hint is None:
                c = memory_binary[binary_addr + 1]
                # (In the session's text encoding, see config.set_text_encoding())
                char = textencoding.current().char(c)
                if config.get_show_char_literals() and char is not None:
                    char_literal = "'%s'" % char
            return output.Instruction(self.mnemonic, operand, prefix="#", char_literal=char_literal)


    class OpcodeZp(Opcode):
        """An instruction with a zero page address as its operand (one
        byte): zp, zp,X, zp,Y, (zp,X), (zp),Y and the 65C02's (zp).
        has_abs_version says whether there's an absolute version of the
        instruction too (it isn't used)."""

        def __init__(self, instruction_template, reg_change, has_abs_version=True, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, update=update, cycles=cycles)
            self._has_abs_version = has_abs_version

        def abs_operand(self, binary_addr):
            """The operand: a zero page address, as a runtime address."""
            memory_binary = session.current().memory.binary
            return memorymanager.RuntimeAddr(memory_binary[binary_addr + 1])

        def target(self, binary_addr):
            """The operand's address."""
            return memorymanager.RuntimeAddr(self.abs_operand(binary_addr))

        def update_references(self, binary_loc):
            """The operand's address gets a label (if it hasn't one), which
            this instruction refers to."""
            session.current().labels.labels[self.abs_operand(binary_loc.binary_addr)].add_reference(binary_loc)

        def disassemble(self, binary_loc):
            """The next instruction, two bytes on."""
            return [binary_loc.binary_addr + 2]

        def instruction(self, binary_addr):
            """The instruction, with its operand as a label, expression or
            number (see classification.get_address8())."""
            # (A label used here must be defined before this instruction, or
            # the assembler would take it to be an absolute address: see
            # disassembly.define_forward_zero_page_labels_first())
            address_string = classification.get_address8(binary_addr + 1)
            return output.Instruction(self.mnemonic, address_string, prefix=self.prefix, suffix=self.suffix)


    class OpcodeAbs(Opcode):
        """An instruction with an absolute address as its operand (two
        bytes): the base class of OpcodeDataAbs, OpcodeJmpAbs, OpcodeJmpInd
        and OpcodeJsr. has_zp_version says whether there's a zero page
        version of the instruction, which an assembler would choose for an
        operand below $100 (see instruction())."""

        def __init__(self, instruction_template, reg_change, has_zp_version=True, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, cycles=cycles, update=update)
            self._has_zp_version = has_zp_version

        def abs_operand(self, binary_addr):
            """The operand: an address, as a runtime address."""
            return memorymanager.RuntimeAddr(memorymanager.get_u16_binary(binary_addr + 1))

        def target(self, binary_addr):
            """The operand's address."""
            return memorymanager.RuntimeAddr(self.abs_operand(binary_addr))

        def has_zp_version(self):
            """Whether there's a zero page version of the instruction."""
            return self._has_zp_version

        def instruction(self, binary_addr):
            """The instruction, with its operand as a label, expression or
            number (see classification.get_address16()), written so that it
            assembles to this opcode even if the operand is below $100: with
            the assembler's way of forcing absolute addressing, or else as
            data, with the instruction in a comment."""
            # We need to avoid misassembly of absolute instructions with zero-page
            # operands. (These are relatively rare in real code, but apart from the
            # fact we should still handle them even if they're rare, they can also
            # happen when the disassembly is imperfect and data is interpreted as
            # code. If we don't cope with them, bytes get lost and the disassembly
            # can't be correctly reassembled into a binary matching the input.)

            # (An expression for the operand must have the operand's value: see
            # classification.check_expr(). So the value decides it.)
            operand = classification.get_address16(binary_addr + 1)
            if not self.has_zp_version() or memorymanager.get_u16_binary(binary_addr + 1) >= 0x100:
                return output.Instruction(self.mnemonic, operand, prefix=self.prefix, suffix=self.suffix)

            # This is an absolute instruction with a zero-page operand which could
            # be misassembled. If the assembler has a way to explicitly request
            # absolute addressing, we use that.
            if config.get_assembler().can_force_absolute():
                return output.Instruction(self.mnemonic, operand, prefix=self.prefix, suffix=self.suffix, form=output.Instruction.FORCE_ABSOLUTE)

            # This assembler has no way to force absolute addressing, so emit the
            # instruction as data with a comment showing what it is.
            return output.Instruction(self.mnemonic, operand, prefix=self.prefix, suffix=self.suffix, form=output.Instruction.AS_DATA,
                                      data_byte=classification.get_constant8(binary_addr), listing_operand=operand)


    class OpcodeDataAbs(OpcodeAbs):
        """An instruction that reads or writes memory at an absolute address
        (e.g. LDA addr,X or INC addr), rather than going there."""

        def __init__(self, instruction_template, reg_change, has_zp_version=True, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, has_zp_version, cycles=cycles, update=update)

        def update_references(self, binary_loc):
            """The operand's address gets a label (if it hasn't one), which
            this instruction refers to."""
            ref = self.abs_operand(binary_loc.binary_addr)
            session.current().labels.labels[ref].add_reference(binary_loc)

        def disassemble(self, binary_loc):
            """The next instruction, three bytes on."""
            return [binary_loc.binary_addr + 3]


    class OpcodeJmpAbs(OpcodeAbs):
        """JMP addr: the code goes on at the target, not at the next
        instruction. It has no update function, so nothing is known after
        it. (A JMP to a subroutine counts as a call to it: see
        find_subroutine_calls().)"""

        def __init__(self, instruction_template, reg_change, cycles="???"):
            super().__init__(instruction_template, reg_change, has_zp_version=False, cycles=cycles)

        def update_references(self, binary_loc):
            """The target gets a label (if it hasn't one), which this
            instruction refers to."""
            session.current().labels.labels[self.target(binary_loc.binary_addr)].add_reference(binary_loc)

        def is_block_end(self):
            """True: the code doesn't run on."""
            return True

        def could_be_call_to_subroutine(self):
            """True: the target could be a subroutine (a tail call)."""
            return True

        def disassemble(self, binary_loc):
            """The target (see Cpu.jump_target()), and no next instruction."""
            # Get the destination location of the JMP
            return [None] + session.current().cpu.jump_target(self.target(binary_loc.binary_addr), binary_loc)


    class OpcodeJmpInd(OpcodeAbs):
        """JMP (addr): a jump to the address stored at addr (the vector).
        That isn't known until the code runs, so tracing stops here (the
        code it goes to can be given with entry(), or with code_ptr() on
        the vector, if that's in the binary). The vector gets a label."""

        def __init__(self, instruction_template, reg_change, cycles="???"):
            super().__init__(instruction_template, reg_change, has_zp_version=False, cycles=cycles)

        def abs_operand(self, binary_addr):
            """The vector's address."""
            return memorymanager.RuntimeAddr(memorymanager.get_u16_binary(binary_addr + 1))

        def update_references(self, binary_loc):
            """The vector gets a label (if it hasn't one), which this
            instruction refers to."""
            session.current().labels.labels[self.abs_operand(binary_loc.binary_addr)].add_reference(binary_loc)

        def is_block_end(self):
            """True: the code doesn't run on."""
            return True

        def is_unconditional_branch(self):
            """True: the code goes elsewhere."""
            return True

        def disassemble(self, binary_loc):
            """Nothing more to trace from here."""
            return [None]


    class OpcodeJsr(OpcodeAbs):
        """JSR addr: the subroutine at the target is traced, and so is the
        code after the JSR, where the subroutine returns to, unless a
        subroutine hook says otherwise (see disassemble()). It has no update
        function, so nothing is known after it (the subroutine could change
        anything)."""

        def __init__(self, instruction_template, reg_change, cycles="???"):
            super().__init__(instruction_template, reg_change, has_zp_version=False, cycles=cycles)

        def update_references(self, binary_loc):
            """The target gets a label (if it hasn't one), which this
            instruction refers to."""
            session.current().labels.labels[self.target(binary_loc.binary_addr)].add_reference(binary_loc)

        def could_be_call_to_subroutine(self):
            """True: it's a call."""
            return True

        def is_unconditional_branch(self):
            """True: the code goes to the subroutine first."""
            return True

        def disassemble(self, binary_loc):
            """Where the subroutine returns to (or None), then the target (see
            Cpu.jump_target()).

            Where it returns to is the next instruction, unless the target
            has a subroutine hook (see hook_subroutine()). The hook is called
            in the JSR's move, so its commands (e.g. stringz() for a string
            after the JSR) work on the right copy of the code. It returns the
            runtime address the code goes on at, or None if the subroutine
            doesn't return (or if it adds the entry points itself, with
            entry())."""
            assert isinstance(binary_loc.binary_addr, memorymanager.BinaryAddr)

            # Get the destination location of the JSR
            target_runtime_addr = self.target(binary_loc.binary_addr)
            target_binary_addrs = session.current().cpu.jump_target(target_runtime_addr, binary_loc)

            # A hook only gets to return the "straight line" address to continue
            # tracing from (if there is one; it can return None if it wishes). Some
            # subroutines (e.g. jsr is_yx_zero:equw target_if_true, target_if_false)
            # might have no "straight line" case and want to return some labelled
            # entry points. This is supported by having the hook simply return None
            # and call entry() itself for the labelled entry points.

            def simple_subroutine_hook(target_runtime_addr, caller_runtime_addr):
                """The hook for a subroutine without one: it returns to the
                instruction after the JSR."""
                assert isinstance(target_runtime_addr, memorymanager.RuntimeAddr)
                assert isinstance(caller_runtime_addr, memorymanager.RuntimeAddr)

                return caller_runtime_addr + 3

            cpu = session.current().cpu
            subroutine_hook = cpu.subroutine_hooks.get(target_runtime_addr)
            if subroutine_hook is None:
                # (One that uses the data after the call, found by following
                # it, see cpu.Cpu.inline_data_hook())
                subroutine_hook = cpu.inline_data_hook(target_runtime_addr) or simple_subroutine_hook
            caller_runtime_addr = movemanager.b2r(binary_loc.binary_addr)

            with session.current().moves.move_id_for_binary_addr[binary_loc.binary_addr]:
                return_runtime_addr = subroutine_hook(target_runtime_addr, caller_runtime_addr)

            if return_runtime_addr is not None:
                return_runtime_addr = memorymanager.RuntimeAddr(return_runtime_addr)
                result = session.current().cpu.get_target_binary_addr_preferring_given_move_id(return_runtime_addr, binary_loc.move_id)
                if len(result) == 0:
                    # The return runtime address could not be unambiguously converted into a binary
                    # address. It's highly likely the JSR is returning to the immediately following
                    # instruction, so if binary_addr+3 maps to the return runtime address, use that,
                    # otherwise give up and don't trace anything "after" the JSR.
                    simple_return_binary_addr = binary_loc.binary_addr + 3
                    if simple_return_binary_addr < 0x10000 and return_runtime_addr == movemanager.b2r(simple_return_binary_addr):
                        result = [simple_return_binary_addr]
                    else:
                        result = [None]
            else:
                result = [None]
            session.current().cpu.jsr_continuations[binary_loc.binary_addr] = result[0]
            return result + target_binary_addrs


    class OpcodeConditionalBranch(Opcode):
        """A conditional branch (BPL, BMI, BVC, BVS, BCC, BCS, BNE or BEQ):
        both the next instruction and the target are traced. Its update
        function (from make_branch()) sets the flag for the branch not being
        taken, since the CPU state goes on to the next instruction."""

        def __init__(self, instruction_template, reg_change, cycles="???", update=None):
            super().__init__(instruction_template, reg_change, cycles=cycles, update=update)

        def target(self, binary_addr):
            """The target's runtime address."""
            # (Like the 6502, wrapping round the top or bottom of memory)
            return memorymanager.RuntimeAddr(branch_target(binary_addr) & 0xffff)

        def abs_operand(self, binary_addr):
            """The target's runtime address."""
            return self.target(binary_addr)

        def update_references(self, binary_loc):
            """The target gets a label (if it hasn't one), which this
            instruction refers to."""
            session.current().labels.labels[self.target(binary_loc.binary_addr)].add_reference(binary_loc)

        def disassemble(self, binary_loc):
            """The next instruction, and the target, in the branch's own move
            if it has one there (see Cpu.jump_target())."""
            return [binary_loc.binary_addr + 2] + session.current().cpu.jump_target(self.target(binary_loc.binary_addr), binary_loc, prefer_own_move=True)

        def could_be_call_to_subroutine(self):
            """True: the target could be a subroutine (a tail call)."""
            return True

        # The flag each branch tests, and its value when the branch is taken
        TAKEN = {"bpl": ('n', False), "bmi": ('n', True), "bvc": ('v', False), "bvs": ('v', True),
                 "bcc": ('c', False), "bcs": ('c', True), "bne": ('z', False), "beq": ('z', True)}

        def taken_disposition(self, binary_addr, before):
            """What's known at the target when the branch is taken, from
            'before' (a CpuStateDisposition, before the branch): its flag has
            the value that makes it branch, and what follows from that (see
            CpuStateDisposition.update_transfer(), e.g. A is less than 7 at
            the target of 'cmp #7 : bcc target'). None if the flag is known
            not to make it branch (it's never taken)."""
            flag, value = self.TAKEN[self.mnemonic.lower()]
            known = before[flag]
            if known in (True, False, 0, 1) and bool(known) != value:
                return None
            result = before.copy()
            result.update_transfer(binary_addr, flag, value)
            return result

        def update_cpu_state(self, binary_addr, state):
            """Change 'state' for the branch (see Opcode.update_cpu_state()).

            If the flag is known for certain to make it branch, it's always
            taken ('ALWAYS branch'), and nothing is known after it. A branch
            to the next instruction says nothing. Otherwise the branch is
            taken not to have been taken, so its flag (and what follows from
            that: see CpuStateDisposition.update_transfer()) is known
            after it."""
            # if there's a label at this address, then we lose all known pessimistic state.
            # This is because somewhere will be jumping to the label with unknown state.
            self.clear_pessimistic_state_if_label_here(binary_addr, state)

            # Work out if ALWAYS branch is appropriate
            always_branch = False
            # if the state of the flag is known and will cause the instruction to branch, then 'ALWAYS branch' is output
            if self.mnemonic.upper() == "BCC" and state.pessimistic['c'] == False:
                always_branch = True
            elif self.mnemonic.upper() == "BCS" and state.pessimistic['c'] == True:
                always_branch = True
            elif self.mnemonic.upper() == "BVC" and state.pessimistic['v'] == False:
                always_branch = True
            elif self.mnemonic.upper() == "BVS" and state.pessimistic['v'] == True:
                always_branch = True
            elif self.mnemonic.upper() == "BNE" and state.pessimistic['z'] == False:
                always_branch = True
            elif self.mnemonic.upper() == "BEQ" and state.pessimistic['z'] == True:
                always_branch = True
            elif self.mnemonic.upper() == "BPL" and state.pessimistic['n'] == False:
                always_branch = True
            elif self.mnemonic.upper() == "BMI" and state.pessimistic['n'] == True:
                always_branch = True

            if always_branch:
                # Branch is always taken, so known state is cleared, and always_branch flag is set.
                state.clear(pessimistic_only=False)
                state.always_branch = True
            elif self.target(BinaryAddr(binary_addr)) == (movemanager.b2r(BinaryAddr(binary_addr)) + 2) & 0xffff:
                # A branch to the next instruction says nothing about its
                # condition (whether it's taken or not, the code continues
                # there)
                state.always_branch = False
            else:
                # Assume conditional branch is not taken, we continue tracing
                if self.update is not None:
                    self.regular_update(binary_addr, state)
                    self.update(binary_addr, state)
                else:
                    state.clear(pessimistic_only=False)

        def instruction(self, binary_addr):
            """The instruction, with the target's label (see
            branch_operand())."""
            return branch_operand(self.mnemonic, binary_addr, self.target(binary_addr))


    # ********************************************************************************************
    # The update functions for the opcode table: each is called as
    # update(binary address of the instruction, CpuState), after
    # Opcode.regular_update(), and changes both versions of the state

    def make_update_flag(self, flag, b):
        """An update function that sets 'flag' to b (e.g. CLC, SEI)."""
        def update_flag(addr, state):
            for d in state.dispositions:
                d[flag] = b
        return update_flag

    def make_decrement(self, reg):
        """An update function that decrements 'reg' (e.g. DEX: see
        CpuStateDisposition.decrement())."""
        def decrement(addr, state):
            for d in state.dispositions:
                d.decrement(addr, reg)
        return decrement

    def make_increment(self, reg):
        """An update function that increments 'reg' (e.g. INX)."""
        def increment(addr, state):
            for d in state.dispositions:
                d.increment(addr, reg)
        return increment

    def make_load_immediate(self, reg):
        """An update function that loads 'reg' with the instruction's
        operand (e.g. LDA #imm)."""
        # (The session's memory is looked up once, when the opcode table is
        # made)
        memory_binary = session.current().memory.binary
        def load_immediate(addr, state):
            v = memory_binary[addr+1]
            for d in state.dispositions:
                d.load_immediate(addr, reg, v)
        return load_immediate

    def make_transfer(self, src_reg, dest_reg):
        """An update function that copies src_reg to dest_reg (e.g. TAX)."""
        def transfer(addr, state):
            for d in state.dispositions:
                d.transfer(addr, src_reg, dest_reg)
        return transfer

    def make_branch(self, flag, flag_state):
        """An update function for a conditional branch on 'flag', which
        branches unless the flag is flag_state (e.g. for BNE, 'z' and True:
        see CpuStateDisposition.update_transfer())."""
        # If a flag state is not currently known, this sets the flag state *assuming the branch is
        # NOT taken*. e.g. if "BNE addr" then we set the Z flag assuming the branch is not taken
        # i.e. Z=1
        # This lets us continue tracing with appropriate state from the next instruction after
        # the branch.

        # This also helps detect a pair of opposite conditional branches, marking 'ALWAYS branch':
        #    BNE addr1
        #    BEQ addr2              ; ALWAYS branch
        def update_branch(addr, state):
            for d in state.dispositions:
                d.update_transfer(addr, flag, flag_state)

        return update_branch

    def neutral(self, binary_addr, state):
        """No flags or values change (e.g. STA, PHA, NOP)."""
        assert binary_addr is not None
        pass

    def update_clear_nz(self, binary_addr, state):
        """N and Z become unknown (e.g. LDA from memory, PLA, INC memory)."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_clear_nz(binary_addr)

    def update_clear_nza(self, binary_addr, state):
        """N, Z and A become unknown (e.g. EOR from memory)."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_clear_nza(binary_addr)

    def update_ORA_memory(self, binary_addr, state):
        """ORA from memory (see CpuStateDisposition.update_ORA_memory())."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_ORA_memory(binary_addr)

    def update_AND_memory(self, binary_addr, state):
        """AND from memory (see CpuStateDisposition.update_AND_memory())."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_AND_memory(binary_addr)

    def update_clear_nzc(self, binary_addr, state):
        """N, Z and C become unknown (shifts and rotates of memory)."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_clear_nzc(binary_addr)

    def update_clear_nzca(self, binary_addr, state):
        """N, Z, C and A become unknown (e.g. ASL A)."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_clear_nzca(binary_addr)

    def update_compare(self, binary_addr, state):
        """A compare (CMP, CPX, CPY): N becomes unknown, and Z and C
        'pending'."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_clear_nz_pending_c(binary_addr)

    def update_bit(self, binary_addr, state):
        """BIT: N, V and Z become unknown."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_bit(binary_addr)

    def update_adc_sbc(self, binary_addr, state):
        """ADC or SBC: A, N, V, Z and C become unknown."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_adc_sbc(binary_addr)

    def update_all_flags(self, binary_addr, state):
        """PLP: all the flags become unknown."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_all_flags(binary_addr)

    def make_shift_a(self, kind):
        """An update function for ASL, LSR, ROL or ROR A ('kind' is the
        mnemonic in lower case: see CpuStateDisposition.update_shift_a())."""
        def shift_a(binary_addr, state):
            for d in state.dispositions:
                d.update_shift_a(binary_addr, kind)
        return shift_a

    def make_shift_memory(self, kind):
        """An update function for ASL, LSR, ROL or ROR of memory (see
        CpuStateDisposition.update_shift_memory())."""
        def shift_memory(binary_addr, state):
            for d in state.dispositions:
                d.update_shift_memory(binary_addr, kind)
        return shift_memory

    def make_compare_immediate(self, reg):
        """An update function for CMP, CPX or CPY #imm, comparing 'reg' (see
        CpuStateDisposition.compare_immediate())."""
        def compare_immediate(binary_addr, state):
            for d in state.dispositions:
                d.compare_immediate(binary_addr, reg)
        return compare_immediate

    def make_adc_sbc_immediate(self, subtract):
        """An update function for ADC #imm, or SBC #imm if 'subtract' (see
        CpuStateDisposition.adc_sbc_immediate())."""
        def adc_sbc_immediate(binary_addr, state):
            for d in state.dispositions:
                d.adc_sbc_immediate(binary_addr, subtract)
        return adc_sbc_immediate

    def update_EOR_immediate(self, binary_addr, state):
        """EOR #imm (see CpuStateDisposition.update_EOR_immediate())."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_EOR_immediate(binary_addr)

    def update_AND_immediate(self, binary_addr, state):
        """AND #imm (see CpuStateDisposition.update_AND_immediate())."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_AND_immediate(binary_addr)

    def update_ORA_immediate(self, binary_addr, state):
        """ORA #imm (see CpuStateDisposition.update_ORA_immediate())."""
        assert binary_addr is not None
        for d in state.dispositions:
            d.update_ORA_immediate(binary_addr)

    # ********************************************************************************************
    # Analysis of the traced code

    def is_subroutine_call(self, binary_addr):
        """Whether the instruction at binary_addr is a JSR. (A label that
        only JSRs refer to is named 'sub_...': see
        disassembly.suggest_label_name().)"""
        assert binary_addr is not None
        c = classification.get_classification(binary_addr)
        result = isinstance(c, self.Opcode) and c.mnemonic == "JSR"
        return result

    def is_branch_to(self, binary_addr, target_runtime_addr):
        """Whether the instruction at binary_addr is a branch or JMP to
        target_runtime_addr. (A label that one backward branch refers to is
        named 'loop_...': see disassembly.suggest_label_name().)"""
        assert binary_addr is not None

        c = classification.get_classification(binary_addr)

        if isinstance(c, self.OpcodeConditionalBranch):
            return c.target(binary_addr) == target_runtime_addr
        if isinstance(c, self.OpcodeJmpAbs):
            return memorymanager.get_u16_binary(binary_addr + 1) == target_runtime_addr
        return False

    # Note that this does *not* check for labels breaking up a
    # sequence. We're not optimising code here, we are making an
    # inference from a series of straight line instructions - the fact
    # that the sequence might *also* be entered part-way through via a
    # label doesn't invalidate that inference.
    def subroutine_argument_finder(self):
        """Call each of the hooks in trace.subroutine_argument_finder_hooks
        for each JSR or JMP, with the target (a runtime address) and, for
        each of A, X and Y, the binary address of the immediate operand it
        was loaded from (e.g. the 'nn' of 'ldx #nn', so the hook can give it
        an expression), or None, from the optimistic state, until one
        returns something other than None. There's no command for these
        hooks: a control file can append them to the list (which older
        control files may do), and none do in the examples."""
        memory_binary = session.current().memory.binary
        if len(session.current().trace.subroutine_argument_finder_hooks) == 0:
            return

        binary_addr = 0
        state = None
        # (Only the loaded data can be classified, so just loop over that)
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = max(binary_addr, range_start)
            while binary_addr < range_end:
                c = classification.get_classification(binary_addr)
                if c is not None:
                    if state is None:
                        state = self.EMPTY_STATE

                    if isinstance(c, self.Opcode):
                        opcode = memory_binary[binary_addr]
                        if opcode in (OPCODE_JSR, OPCODE_JMP):
                            target = memorymanager.get_u16_binary(binary_addr + 1)
                            for hook in session.current().trace.subroutine_argument_finder_hooks:
                                if hook(memorymanager.RuntimeAddr(target),
                                    state.optimistic['a'].get_previous_load_imm_operand(),
                                    state.optimistic['x'].get_previous_load_imm_operand(),
                                    state.optimistic['y'].get_previous_load_imm_operand()) is not None:
                                    break
                    state = self.cpu_states[binary_addr]
                    binary_addr += c.length()
                else:
                    binary_addr += 1

    def scan_ahead_for_post_exit_state(self, binary_addr, state):
        """Find where the code after the JSR at binary_addr first uses each
        register, for a subroutine's hook (so a comment can say what the
        subroutine returned in it). Sets state.next_use to {'a', 'x', 'y':
        the binary address of that instruction, or None} and
        state.next_instruction to the binary address after the JSR.

        Each register's search stops at the first instruction that does
        anything with it: if that only uses it (e.g. STA, CMP, TAX), that's
        its next use; if it changes it (even after reading it, e.g. AND or
        INX), there's none. The whole search stops at the end of the
        straight line code: anything that isn't an instruction, the end of
        a block, or a JSR, JMP (addr) or BRA after the first instruction."""
        assert binary_addr is not None
        scanning_for_register_usage = {'a': True, 'x': True, 'y': True }

        state.next_instruction = None
        state.next_use = {'a': None, 'x': None, 'y': None }

        newstate = self.cpu_states[binary_addr]    # State after the JSR

        while binary_addr < 0x10000:
            c = classification.get_classification(binary_addr)

            # Must be classified
            if c is None:
                return

            # Stop at an address that wasn't traced as an instruction
            if binary_addr not in self.traced_entry_points:
                return

            # Stop at the end of a code block
            if not c.is_code(binary_addr) or c.is_block_end():
                return

            # Must have known state
            if newstate is None:
                return

            # Must be an opcode
            if not isinstance(c, self.Opcode):
                return

            if state.next_instruction is not None:
                # Beyond the first instruction (the call to the subroutine), a JSR/BRA is enough to end any register use knowledge
                if c.is_unconditional_branch():
                    return

            for reg in scanning_for_register_usage:
                if scanning_for_register_usage[reg]:
                    if c.reg_changes[reg] == 'U':
                        state.next_use[reg] = binary_addr

                    if c.reg_changes[reg] != '-':
                        scanning_for_register_usage[reg] = False
                        if not any(scanning_for_register_usage.values()):
                            return

            binary_addr += c.length()                               # Move to next instruction
            if state.next_instruction is None:
                state.next_instruction = binary_addr                # Set to the instruction address following the JSR
            newstate = self.cpu_states[binary_addr]            # State after instruction at addr has executed

    def show_register_knowledge(self):
        """Adds comments to show any known state of the processor (what's
        known for certain, from the pessimistic state): e.g. 'Y=1' on an
        instruction that changes a register to a known value (e.g. INY,
        TAX), 'Carry is set, so adding 6' or '+1 because carry is set' on an
        ADC (and the same for an SBC with carry clear), 'ALWAYS branch'
        on a conditional branch that's always taken (with a blank line
        after it), and 'Rotate in a set bit' etc. on a rotate or shift whose
        carry is known (see _shift_comment()). And where a register whose
        value is known was set far back (see _set_far_back()): the value
        stored, e.g. 'A=0' on 'sta table,y' in a loop that clears the table,
        and the index, e.g. 'Offset Y=$11' on 'sta (ptr),y'. A value isn't
        said again while it's the same, with no label in between (e.g.
        only the first of 'stx a : stx b' says 'X=0')."""
        binary_addr = 0
        prev_state = self.EMPTY_STATE
        state = self.EMPTY_STATE
        index_registers = {self.mode_indexed_indirect: "x", self.mode_abs_indexed_x: "x", self.mode_zp_indexed_x: "x",
                           self.mode_indirect_indexed: "y", self.mode_abs_indexed_y: "y", self.mode_zp_indexed_y: "y"}
        store_registers = {"sta": "a", "stx": "x", "sty": "y"}

        def value_text(reg, r):
            """e.g. 'Y=$11'."""
            return "{0}={1}".format(reg.upper(), config.get_assembler().hex(r) if r > 9 else r)

        # The value each register was last said to have, since the last
        # label (and while it hasn't changed), so it isn't said again
        said = {}

        # (Only the loaded data can be classified, so just loop over that)
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = max(binary_addr, range_start)
            while binary_addr < range_end:
                c = classification.get_classification(binary_addr)
                if c is not None:
                    prev_state = state
                    state = self.cpu_states[binary_addr]

                    # What's known just before the instruction: from
                    # join_states_at_labels(), or else what's known after the
                    # instruction before it, unless there's a label here
                    runtime_addr = movemanager.b2r(memorymanager.BinaryAddr(binary_addr))
                    if self.states_before is not None:
                        before = self.states_before.get(binary_addr) if isinstance(c, self.Opcode) else None
                    else:
                        before = prev_state.pessimistic if prev_state else None
                        if runtime_addr is not None and runtime_addr in session.current().labels.labels:
                            before = None
                    if before is None:
                        before = self.EMPTY_STATE.pessimistic
                    move_id = session.current().moves.move_id_for_binary_addr[binary_addr]
                    binary_loc = movemanager.BinaryLocation(binary_addr, move_id)
                    if not isinstance(c, self.Opcode) or (runtime_addr is not None and runtime_addr in session.current().labels.labels):
                        said = {}

                    # Say what a rotate or shift does with the carry, where
                    # that's known (e.g. 'sec : ror' rotates in a set bit)
                    if isinstance(c, self.Opcode):
                        text = self._shift_comment(c, binary_addr, before)
                        if text is not None:
                            disassembly.comment_binary(binary_loc, text, align=Align.INLINE, auto_generated=True)

                    # The value stored, and the index, if they're known and
                    # were set far back (e.g. 'A=0' on 'sta table,y' in a
                    # loop that clears it)
                    if isinstance(c, self.Opcode):
                        reg = store_registers.get(c.mnemonic.lower())
                        if (reg is not None and before[reg].value is not None and said.get(reg) != before[reg].value
                                and self._set_far_back(before[reg], binary_addr)):
                            disassembly.comment_binary(binary_loc, value_text(reg, before[reg].value), align=Align.INLINE, auto_generated=True)
                            said[reg] = before[reg].value
                        reg = index_registers.get(c.addr_mode)
                        if (reg is not None and c.mnemonic.lower() != "nop" and before[reg].value is not None
                                and said.get(reg) != before[reg].value and self._set_far_back(before[reg], binary_addr)):
                            disassembly.comment_binary(binary_loc, "Offset " + value_text(reg, before[reg].value), align=Align.INLINE, auto_generated=True)
                            said[reg] = before[reg].value

                    # Show the value of a register as an inline comment (if known) once they have been
                    # altered (e.g. for 'LDY #0:LDA (zp),Y:STA mem:INY' output '; Y=1' on the 'INY' line).

                    for reg in ['a', 'x', 'y']:
                        # If we know about the state of the register 'reg'
                        if state and state.pessimistic[reg]:
                            # If this instruction alters the register 'reg'
                            if c.reg_changes and ((c.reg_changes[reg] == 'A') or (c.reg_changes[reg] == 'T')):
                                # Get the value of the register
                                r = state.pessimistic[reg].value
                                if r is not None:
                                    disassembly.comment_binary(binary_loc, value_text(reg, r), align=Align.INLINE, auto_generated=True)
                                    said[reg] = r
                                else:
                                    said.pop(reg, None)

                    # Check for ADC or SBC with carry in its opposite to normal state: auto comment it
                    # (not an immediate operand that the code changes: see is_operand_modified())
                    if isinstance(c, self.Opcode) and not (c.addr_mode == self.mode_immediate and self.is_operand_modified(binary_addr)):
                        value = memorymanager.get_u8_binary(binary_addr)
                        if before['c'] == True:
                            if value == OPCODE_ADC_IMMEDIATE:
                                value = memorymanager.get_u8_binary(binary_addr+1)
                                disassembly.comment_binary(binary_loc, "Carry is set, so adding {0}".format((value + 1) & 255), align=Align.INLINE, auto_generated=True)
                            elif (value == OPCODE_ADC_INDEXED_INDIRECT) or (value == OPCODE_ADC_ZERO_PAGE) or (value == OPCODE_ADC_ABSOLUTE) or (value == OPCODE_ADC_INDIRECT_INDEXED) or (value == OPCODE_ADC_ZERO_PAGE_COMMA_X) or (value == OPCODE_ADC_ABSOLUTE_COMMA_Y) or (value == OPCODE_ADC_ABSOLUTE_COMMA_X):
                                disassembly.comment_binary(binary_loc, "+1 because carry is set", align=Align.INLINE, auto_generated=True)

                        elif before['c'] == False:
                            if value == OPCODE_SBC_IMMEDIATE:
                                value = memorymanager.get_u8_binary(binary_addr+1)
                                disassembly.comment_binary(binary_loc, "Carry is clear, so subtracting {0}".format((value + 1) & 255), align=Align.INLINE, auto_generated=True)
                            elif (value == OPCODE_SBC_INDEXED_INDIRECT) or (value == OPCODE_SBC_ZERO_PAGE) or (value == OPCODE_SBC_ABSOLUTE) or (value == OPCODE_SBC_INDIRECT_INDEXED) or (value == OPCODE_SBC_ZERO_PAGE_COMMA_X) or (value == OPCODE_SBC_ABSOLUTE_COMMA_Y) or (value == OPCODE_SBC_ABSOLUTE_COMMA_X):
                                disassembly.comment_binary(binary_loc, "-1 because carry is clear", align=Align.INLINE, auto_generated=True)

                    # Find "ALWAYS branch" instructions
                    if isinstance(c, self.OpcodeConditionalBranch):
                        if state.always_branch:
                            disassembly.comment_binary(binary_loc, "ALWAYS branch", align=Align.INLINE, auto_generated=True)
                            disassembly.add_raw_annotation(binary_loc, "", align=Align.AFTER_LINE)  # add a blank line after ALWAYS branch
                    binary_addr += c.length()
                else:
                    binary_addr += 1
                    prev_state = self.EMPTY_STATE

    # How many instructions back a register can have been set for its value
    # still to be obvious where it's used (see _set_far_back())
    SET_NEARBY_INSTRUCTIONS = 4

    def _set_far_back(self, r, binary_addr):
        """Whether the register (a RegState, before the instruction at
        binary_addr) was set far enough back for a comment on its value
        there to help: where it was set isn't known (e.g. it's known from
        the ways into a label agreeing, or a branch), or it was set after
        binary_addr (round a loop), or there's a label between there and
        here (including here), or more than SET_NEARBY_INSTRUCTIONS
        instructions. (So 'ldy #0 : lda (ptr),y' isn't commented.)"""
        setter = r.previous_adjust
        if setter is None or setter >= binary_addr:
            return True
        labels = session.current().labels.labels
        count = 0
        addr = setter
        while addr < binary_addr:
            c = classification.get_classification(addr)
            if not isinstance(c, self.Opcode):
                return True
            addr += c.length()
            count += 1
            if count > self.SET_NEARBY_INSTRUCTIONS or movemanager.b2r(BinaryAddr(addr)) in labels:
                return True
        return False

    def _shift_comment(self, c, binary_addr, before):
        """The comment for a rotate or shift (the opcode c, at binary_addr),
        from what's known before it ('before', a CpuStateDisposition), or
        None: a rotate with C known rotates in a set or clear bit, and a
        rotate or shift of A whose bit shifted out is known sets or clears
        C, if the carry is relied on afterwards (see _carry_used_after()).
        E.g. 'Rotate in a set bit' for 'sec : ror', and 'Rotate set bit out
        (sets carry)' for 'ora #$80 : rol : rol flags'."""
        mnemonic = c.mnemonic.lower()
        if mnemonic not in ("asl", "lsr", "rol", "ror"):
            return None
        parts = []
        if mnemonic in ("rol", "ror"):
            carry = before.carry()
            if carry is not None:
                parts.append("rotate in a {0} bit".format("set" if carry else "clear"))
        if c.addr_mode in (self.mode_accumulator, self.mode_implied):
            out = valuesets.bit(before['a'].possible, 7 if mnemonic in ("asl", "rol") else 0)
            if out is not None and self._carry_used_after(binary_addr, c):
                parts.append("{0} {1} bit out ({2} carry)".format("rotate" if mnemonic in ("rol", "ror") else "shift",
                                                                 "set" if out else "clear", "sets" if out else "clears"))
        if not parts:
            return None
        text = ", ".join(parts)
        return text[0].upper() + text[1:]

    def _carry_used_after(self, binary_addr, c):
        """Whether the carry that the instruction (the opcode c, at
        binary_addr) leaves is relied on: going on through the code that
        follows it (past labels, and past branches other than BCC and BCS,
        which are followed where they don't branch), an instruction reads C
        (ADC, SBC, ROL, ROR, BCC, BCS or PHP) before anything sets it. A
        jump, call or return (including the RTS of the RTS trick), or
        anything else that isn't known to read C, counts as not relying on
        it. (So the carry from the first two of 'asl : asl : asl' isn't
        relied on, nor that of the ASL in 'asl : tax : lda table+1,x : pha :
        lda table,x : pha : rts'.)"""
        binary_addr += c.length()
        for _ in range(64):
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                return False
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("bcc", "bcs"):
                return True
            if isinstance(c, self.OpcodeConditionalBranch):
                binary_addr += c.length()
                continue
            if mnemonic in ("adc", "sbc", "php") or (mnemonic in ("rol", "ror")):
                return True
            reads, writes, _ = self._instruction_effects(c, binary_addr)
            if c.is_block_end() or reads == self._ALL_RESOURCES:
                # (A jump or call, or an instruction whose effects aren't
                # known, e.g. one of the 6510's undocumented opcodes)
                return False
            if 'c' in writes:
                return False
            binary_addr += c.length()
        return False

    def find_subroutine_calls(self):
        """Finds calls to subroutines, and calls its hook function.

        Subroutines will have been registered previously with calls
        to the subroutine() command.

        A call is a JSR, JMP or branch to the subroutine's address. The
        hook is also called for the instruction at the subroutine's own
        address, since code may run on into it from the instruction before.

        The hook function receives the address, CPU state, and
        subroutine data and most likely uses it to label and/or comment
        the calling code. (The address is the runtime address of the call,
        or of the subroutine; the state is the one before that instruction.
        For a JSR, the state's next_use says where the code after it uses
        each register: see scan_ahead_for_post_exit_state().)
        """

        binary_addr = 0
        state = None

        # The binary address of each subroutine, by runtime address (cached,
        # since otherwise it's worked out for every instruction)
        sub_binary_addrs = {}

        # (Only the loaded data can be classified, so just loop over that)
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = max(binary_addr, range_start)
            while binary_addr < range_end:
                c = classification.get_classification(binary_addr)
                if c is not None:
                    if state is None:
                        state = self.EMPTY_STATE

                    if isinstance(c, self.Opcode):
                        could_be_call_to_subroutine = c.could_be_call_to_subroutine()
                        binary_addr = memorymanager.BinaryAddr(binary_addr)
                        target = c.target(binary_addr)

                        # check each subroutine
                        for subroutine in session.current().trace.subroutines_list:
                            if subroutine.hook_function is None:
                                continue

                            found = False
                            fall_through = False

                            # convert to binary address
                            if subroutine.runtime_addr not in sub_binary_addrs:
                                sub_binary_addrs[subroutine.runtime_addr], _ = movemanager.r2b(subroutine.runtime_addr)
                            sub_binary_addr = sub_binary_addrs[subroutine.runtime_addr]
                            if binary_addr == sub_binary_addr:
                                # We are at the subroutine address itself.
                                # We might have fallen through from above
                                # and so we count this as a match.
                                found = True
                                fall_through = True
                            elif could_be_call_to_subroutine and (target == subroutine.runtime_addr):
                                # If our instruction is a call to the
                                # address of the subroutine, then we have
                                # found a match.
                                found = True

                            if found:
                                state.next_instruction = None
                                state.next_use = {'a': None, 'x': None, 'y': None }

                                runtime_addr = movemanager.b2r(binary_addr)
                                if not fall_through and isinstance(c, self.OpcodeJsr):
                                    self.scan_ahead_for_post_exit_state(binary_addr, state)
                                subroutine.hook_function(runtime_addr, state, subroutine)

                    state = self.cpu_states[binary_addr]
                    binary_addr += c.length()
                else:
                    binary_addr += 1
                    state = self.EMPTY_STATE

    def substitute_constants(self):
        """Name the immediate values loaded into registers before the
        instructions given with substitute_constants() (each a SubConst in
        trace.substitute_constant_list).

        For each instruction that matches one (its opcode, and its operand's
        address and condition, if it has them), where the register's value
        is known and it was loaded with an immediate value (e.g. 'lda #5',
        or 'lda #5 : tax' for X), that operand is given the name or
        expression the SubConst's dictionary has for the value (if it has
        one), which is defined as a constant if the SubConst says so. This
        uses the optimistic state, so a label between the load and the
        instruction doesn't stop it."""
        memory_binary = session.current().memory.binary
        if len(session.current().trace.substitute_constant_list) == 0:
            return

        binary_addr = 0
        state = None

        # (Only the loaded data can be classified, so just loop over that)
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = max(binary_addr, range_start)
            while binary_addr < range_end:
                c = classification.get_classification(binary_addr)
                if c is None:
                    binary_addr += 1
                    continue

                if state is None:
                    state = self.EMPTY_STATE

                if isinstance(c, self.Opcode):
                    opcode = memory_binary[binary_addr]

                    # for each const_sub
                    for const_sub in session.current().trace.substitute_constant_list:
                        # check we have the right opcode
                        if opcode != const_sub.get_opcode(self.opcodes):
                            continue

                        # make sure we know the current value of the appropriate register
                        reg_value = state.optimistic[const_sub.reg].value
                        if reg_value is None:
                            continue

                        # check that we know where the register was set
                        where_reg_set = state.optimistic[const_sub.reg].get_previous_load_imm_operand()
                        if where_reg_set is None:
                            continue

                        # if we have an operand, make sure it matches too
                        if const_sub.operand and (const_sub.get_operand_value() != c.target(binary_addr)):
                            continue

                        if const_sub.condition is not None and not const_sub.condition(binary_addr):
                            continue

                        # check the const_sub dictionary has the current value as a key
                        if not reg_value in const_sub.constants_dict:
                            continue

                        # set the constant or expression at this address
                        const_or_expression = const_sub.constants_dict[reg_value]
                        classification.add_expression(where_reg_set, const_or_expression)

                        # define the constant, if desired
                        if const_sub.define_constant:
                            # is this a constant?
                            if disassembly.is_simple_name(const_or_expression):
                                # define the constant
                                disassembly.add_constant(reg_value, const_or_expression)

                state = self.cpu_states[binary_addr]
                binary_addr += c.length()

    def label_maker(self, lmd):
        """Name an auto-generated label on an RTS 'return_1', 'return_2' and
        so on (each RTS gets the next number the first time it's named), if
        config.get_label_return_instructions_numerically()."""
        # Label return_1, return_2 etc
        memory_binary = session.current().memory.binary
        if config.get_label_return_instructions_numerically():
            # Only if the current label is autogenerated
            if lmd.is_autogenerated:
                defined_at_binary_addr, _ = movemanager.r2b(lmd.defined_as_runtime_addr, lmd.defined_in_move_id)
                c = classification.get_classification(defined_at_binary_addr)
                if c is not None:
                    if isinstance(c, self.Opcode):
                        by = memory_binary[defined_at_binary_addr]
                        if by == OPCODE_RTS:
                            # (Keyed by runtime address too: the same byte can run at two
                            # addresses, e.g. at its load address and where a move() puts
                            # it, and each needs a name of its own)
                            return_key = (defined_at_binary_addr, lmd.defined_as_runtime_addr)
                            if not return_key in self.return_array:
                                self.return_index += 1
                                self.return_array[return_key] = self.return_index

                            lmd.name = "return_{0}".format(self.return_array[return_key])

    # ********************************************************************************************
    # What the code does: straight runs of code, and the memory they write

    # The instructions that store a register, with the register (SAX, the
    # 6510's, stores A AND X; STZ, the 65C02's, stores zero)
    _STORE_MNEMONICS = {"STA": 'a', "STX": 'x', "STY": 'y', "STZ": None, "SAX": None}

    # The instructions that write memory after reading it, or that write an
    # unknown value (the 6510's SHA etc, which are always indexed)
    _READ_MODIFY_WRITE_MNEMONICS = {"ASL", "LSR", "ROL", "ROR", "INC", "DEC", "TSB", "TRB",
                                    "SLO", "RLA", "SRE", "RRA", "DCP", "ISC", "SHA", "SHX", "SHY", "TAS"}

    # ********************************************************************************************
    # Redundant instructions: those whose results are never used

    # The registers and flags (d is the decimal flag, i the interrupt flag)
    _ALL_RESOURCES = frozenset("axynvdizc")

    # The instructions that can be redundant: they only change registers and
    # flags (and read memory, which mustn't be I/O), as (reads, writes).
    # (ASL, LSR, ROL, ROR, INC and DEC only with A as the operand.)
    _REDUNDANT_CANDIDATES = {
        "lda": ("", "anz"), "ldx": ("", "xnz"), "ldy": ("", "ynz"),
        "tax": ("a", "xnz"), "tay": ("a", "ynz"), "txa": ("x", "anz"), "tya": ("y", "anz"), "tsx": ("", "xnz"),
        "inx": ("x", "xnz"), "dex": ("x", "xnz"), "iny": ("y", "ynz"), "dey": ("y", "ynz"),
        "adc": ("acd", "anvzc"), "sbc": ("acd", "anvzc"),
        "and": ("a", "anz"), "ora": ("a", "anz"), "eor": ("a", "anz"),
        "cmp": ("a", "nzc"), "cpx": ("x", "nzc"), "cpy": ("y", "nzc"), "bit": ("a", "nvz"),
        "asl": ("a", "anzc"), "lsr": ("a", "anzc"), "rol": ("ac", "anzc"), "ror": ("ac", "anzc"),
        "inc": ("a", "anz"), "dec": ("a", "anz"),
        "clc": ("", "c"), "sec": ("", "c"), "clv": ("", "v"),
    }
    _ACCUMULATOR_ONLY = {"asl", "lsr", "rol", "ror", "inc", "dec"}

    # The other instructions that don't change the flow of control (which
    # aren't redundant, since they have other effects), as (reads, writes).
    # (Any other instruction is taken to read everything: e.g. JSR, whose
    # subroutine could use anything, or a branch, whose target could.)
    _OTHER_INSTRUCTIONS = {
        "sta": ("a", ""), "stx": ("x", ""), "sty": ("y", ""), "stz": ("", ""),
        "pha": ("a", ""), "phx": ("x", ""), "phy": ("y", ""), "php": ("nvdizc", ""),
        "pla": ("", "anz"), "plx": ("", "xnz"), "ply": ("", "ynz"), "plp": ("", "nvdizc"),
        "txs": ("x", ""), "nop": ("", ""),
        "cli": ("", "i"), "sei": ("", "i"), "cld": ("", "d"), "sed": ("", "d"),
        "asl": ("", "nzc"), "lsr": ("", "nzc"), "rol": ("c", "nzc"), "ror": ("c", "nzc"),
        "inc": ("", "nz"), "dec": ("", "nz"), "trb": ("a", "z"), "tsb": ("a", "z"),
    }

    def _memory_operand_range(self, c, binary_addr):
        """The runtime addresses the instruction might read or write (first,
        last), or None if it doesn't use memory, or 'unknown' for an indirect
        operand."""
        memory_binary = session.current().memory.binary
        mode = c.addr_mode
        if mode in (self.mode_implied, self.mode_immediate, self.mode_accumulator, self.mode_offset):
            return None
        if mode in (self.mode_indexed_indirect, self.mode_indirect_indexed, self.mode_indirect_zp, self.mode_indirect_addr, self.mode_indexed_abs):
            return "unknown"
        if mode in (self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y):
            base = memory_binary[binary_addr + 1]
            return (base, base) if mode == self.mode_zp else (0, 0xff)
        base = memorymanager.get_u16_binary(binary_addr + 1)
        if mode == self.mode_addr:
            return (base, base)
        return (base, base + 0xff)

    def _instruction_effects(self, c, binary_addr):
        """What the instruction does to the registers and flags, for
        find_redundant_instructions(): (reads, writes, whether it could be
        redundant), with reads and writes as sets of 'axynvdizc'. An index
        register counts as read.

        One of _REDUNDANT_CANDIDATES could be redundant, unless it reads I/O
        (see io_range()) or an address that isn't known (an indirect
        operand). Anything that isn't one of those or of
        _OTHER_INSTRUCTIONS (e.g. a JSR, a branch, or the end of a block)
        reads everything and writes nothing. (While calculate_cpu_states()
        works out the states, these are kept for each instruction.)"""
        cache = self.instruction_effects_cache
        if cache is not None:
            effects = cache.get(binary_addr)
            if effects is not None and effects[0] is c:
                return effects[1]
        effects = self._work_out_instruction_effects(c, binary_addr)
        if cache is not None:
            cache[binary_addr] = (c, effects)
        return effects

    def _work_out_instruction_effects(self, c, binary_addr):
        """_instruction_effects() worked out."""
        mnemonic = c.mnemonic.lower()
        mode = c.addr_mode
        index = {self.mode_indexed_indirect: "x", self.mode_abs_indexed_x: "x", self.mode_zp_indexed_x: "x",
                 self.mode_indirect_indexed: "y", self.mode_abs_indexed_y: "y", self.mode_zp_indexed_y: "y"}.get(mode, "")
        accumulator = mode in (self.mode_accumulator, self.mode_implied)
        if mnemonic in self._REDUNDANT_CANDIDATES and (accumulator or mnemonic not in self._ACCUMULATOR_ONLY):
            reads, writes = self._REDUNDANT_CANDIDATES[mnemonic]
            if mnemonic == "bit" and mode == self.mode_immediate:
                writes = "z"                    # (The 65C02's BIT #n only sets Z)
            # Reading I/O has side effects (e.g. acknowledging an interrupt)
            memory = self._memory_operand_range(c, binary_addr)
            io_ranges = session.current().disassembly.io_ranges
            candidate = memory is None or (memory != "unknown" and not any(start <= memory[1] and memory[0] < end for start, end in io_ranges))
            return frozenset(reads + index), frozenset(writes), candidate
        if mnemonic in self._OTHER_INSTRUCTIONS and not c.is_block_end():
            reads, writes = self._OTHER_INSTRUCTIONS[mnemonic]
            return frozenset(reads + index), frozenset(writes), False
        return self._ALL_RESOURCES, frozenset(), False

    def instruction_info(self, opcode, binary_addr):
        """What Opcode.update_cpu_state() needs to know about the
        instruction at binary_addr that doesn't depend on the state: (the
        opcode, what Z says afterwards (see z_source()), what C says (see
        c_source()), whether code can start inside it (see
        is_entered_inside()), and whether code changes its immediate
        operand (see is_operand_modified())). While calculate_cpu_states()
        works out the states, these are kept for each instruction (nothing
        they depend on changes then)."""
        cache = self.instruction_info_cache
        if cache is not None:
            info = cache.get(binary_addr)
            if info is not None and info[0] is opcode:
                return info
        info = (opcode, Cpu6502.z_source(opcode, binary_addr), Cpu6502.c_source(opcode, binary_addr),
                self.is_entered_inside(binary_addr, opcode.length()),
                opcode.addr_mode == self.mode_immediate and self.is_operand_modified(binary_addr))
        if cache is not None:
            cache[binary_addr] = info
        return info

    def is_entered_inside(self, binary_addr, length):
        """Whether code can start in the middle of the instruction at
        binary_addr (with the given length): there's an explicit entry
        point there (e.g. from entry(): see add_entry()), or a jump, branch
        or call goes there, to a byte that is an opcode. E.g. the BIT trick:
        'bit $02a9' hides 'lda #2' (a9 02), which other code jumps to, and
        code that comes to the BIT skips it. (A reference to its operand
        from data, or from code that modifies it, doesn't count.)"""
        labels = session.current().labels.labels
        memory_binary = session.current().memory.binary
        for i in range(1, length):
            inside = BinaryAddr(binary_addr + i)
            if inside in self.explicit_entry_points:
                return True
            label = labels.get(movemanager.b2r(inside))
            if label is None or memory_binary[inside] not in self.opcodes:
                # (Code can't run from there if it isn't an instruction, e.g.
                # where a branch's offset is changed before it's used, so
                # its target as it's loaded doesn't matter)
                continue
            for ref in label.references:
                c = classification.get_classification(ref.binary_addr)
                if isinstance(c, self.Opcode) and c.could_be_call_to_subroutine() and c.target(ref.binary_addr) == movemanager.b2r(inside):
                    return True
        return False

    def find_redundant_instructions(self):
        """Comment each instruction whose results are never used: in a
        straight run of code (see straight_runs()), each register and flag
        it changes is changed again before anything reads it, or is known
        for certain to have that value already (see _changed_by()). E.g.
        'lda foo' just before 'pla', or 'tay' when A and Y are both 0. Only instructions that just change registers
        and flags (e.g. not a store, or a read of I/O, which can have side
        effects) can be redundant, and not one that code jumps into the
        middle of (the BIT trick). The end of a run, a JSR or a branch counts
        as reading everything. (See config.set_redundant_instruction_comments().)

        One that would be redundant only because of what all the calls to
        its subroutine happen to agree on (see _changed_by()), e.g. 'tay'
        at the start of a subroutine with A just set to 0, when every call
        has Y 0 already, is commented 'Technically not needed, given the
        existing callers', and still counts as reading what it reads, since
        another call might need it."""
        if not config.get_redundant_instruction_comments():
            return
        # Go backwards through each run, keeping the registers and flags
        # that something after the instruction might read ('live')
        labels = session.current().labels.labels
        for run in self.straight_runs():
            live = set(self._ALL_RESOURCES)
            # (Whether the run starts where a JSR, JMP or BRA goes: what's
            # known there may only be what the calls to it happen to agree
            # on, see _changed_by())
            label = labels.get(movemanager.b2r(BinaryAddr(run[0])))
            jumped_to = label is not None and any(isinstance(classification.get_classification(ref.binary_addr), (self.OpcodeJsr, self.OpcodeJmpAbs)) or classification.get_classification(ref.binary_addr).mnemonic.lower() == "bra"
                                                  for ref in label.references if isinstance(classification.get_classification(ref.binary_addr), self.Opcode))
            for i in range(len(run) - 1, -1, -1):
                binary_addr = run[i]
                c = classification.get_classification(binary_addr)
                reads, writes, candidate = self._instruction_effects(c, binary_addr)
                # (What it writes that it changes: not a register or flag
                # that's known to be the value already, e.g. 'tay' with A and
                # Y both 0)
                changed = self._changed_by(c, binary_addr, writes, run[:i] if jumped_to else None) if candidate else writes
                if candidate and writes and not self.is_entered_inside(binary_addr, c.length()):
                    if not (changed & live):
                        disassembly.comment_binary(BinaryAddr(binary_addr), "Redundant instruction?", align=Align.INLINE, word_wrap=False, auto_generated=True)
                        # (Its reads don't count, since it could be removed)
                        continue
                    if jumped_to and not (self._changed_by(c, binary_addr, writes) & live):
                        # (Only because of what the calls agree on: it stays,
                        # so its reads count)
                        disassembly.comment_binary(BinaryAddr(binary_addr), "Technically not needed, given the existing callers", align=Align.INLINE, word_wrap=False, auto_generated=True)
                live = (live - writes) | reads

    def brk_returns(self, binary_addr):
        """What the BRK at binary_addr does: False if it doesn't return (e.g.
        on the BBC Micro, where it raises an error), True if it returns two
        bytes on (e.g. on the 1541), or None if that isn't known (see
        config.set_brk_returns(), and brk_return_ranges for code that runs
        on another machine than the rest)."""
        for start, end, returns in self.brk_return_ranges:
            if start <= binary_addr < end:
                return returns
        return config.get_brk_returns()

    def state_before(self, binary_addr):
        """What's known for certain (a CpuStateDisposition) just before the
        instruction at binary_addr: from join_states_at_labels() if it's
        used, otherwise what's known after the instruction before it, or
        nothing if there's a label at binary_addr."""
        if self.states_before is not None:
            state = self.states_before.get(binary_addr)
            return CpuStateDisposition() if state is None else state
        if movemanager.b2r(BinaryAddr(binary_addr)) in session.current().labels.labels:
            return CpuStateDisposition()
        for length in (1, 2, 3):
            c = classification.get_classification(binary_addr - length)
            if isinstance(c, self.Opcode) and c.length() == length and self.cpu_states[binary_addr - length] is not None:
                return self.cpu_states[binary_addr - length].pessimistic
        return CpuStateDisposition()

    # The flag each branch reads
    _BRANCH_FLAGS = {"bpl": "n", "bmi": "n", "bvc": "v", "bvs": "v", "bcc": "c", "bcs": "c", "bne": "z", "beq": "z"}

    # (What each push saves, and what each pull gets back: a register, or
    # the flags)
    _PUSHES = {"pha": "a", "phx": "x", "phy": "y", "php": "p"}
    _PULLS = {"pla": "a", "plx": "x", "ply": "y", "plp": "p"}
    _FLAGS = frozenset("nvdizc")

    # The registers and flags, in the order _reads_from() keeps what each
    # holds, and where each is in it
    _NAMES = "axynvdizc"
    _NAME_INDEX = {name: i for i, name in enumerate("axynvdizc")}
    _FLAG_INDEXES = tuple(range(3, 9))

    # (How deep _reads_from() looks into the subroutines that the code it
    # follows calls, and how many instructions it looks at, at most, over
    # all the ways it follows)
    _CALL_DEPTH = 3
    _READS_STEPS = 256

    # The instructions _reads_from() follows zero page through: loads (to
    # the register they load), stores (from the register they store, or
    # None for STZ), those that read memory, and those that read and change
    # it
    _ZP_LOADS = {"lda": "a", "ldx": "x", "ldy": "y"}
    _ZP_STORES = {"sta": "a", "stx": "x", "sty": "y", "stz": None}
    _ZP_READS = {"adc", "sbc", "and", "ora", "eor", "cmp", "cpx", "cpy"}
    _ZP_READ_MODIFY_WRITES = {"asl", "lsr", "rol", "ror", "inc", "dec", "trb", "tsb"}

    def _zero_page_operand(self, c, binary_addr):
        """The bytes of zero page that the instruction c at binary_addr uses
        through its operand, for _reads_from(): ('direct', addresses) for
        those it reads or writes (e.g. 'lda $70', or 'lda $70,x' with X 0 or
        1), or ('pointer', addresses) for the two bytes of a pointer it reads
        (e.g. 'lda ($70),y'), each as a tuple of (address, offset from the
        operand); or None if it doesn't use zero page through its operand,
        or which bytes isn't known well enough (an index that could be more
        than 8 values). The bytes it reads or writes through a pointer
        aren't known."""
        mode = c.addr_mode
        memory_binary = session.current().memory.binary

        def index_values(register):
            possible = self.state_before(binary_addr)[register].possible
            if possible == valuesets.FULL:
                return None
            values = valuesets.values(possible)
            return values if len(values) <= 8 else None

        if mode == self.mode_zp:
            return ("direct", ((memory_binary[binary_addr + 1], 0),))
        if mode in (self.mode_zp_indexed_x, self.mode_zp_indexed_y):
            values = index_values("x" if mode == self.mode_zp_indexed_x else "y")
            if values is None:
                return None
            base = memory_binary[binary_addr + 1]
            return ("direct", tuple(((base + v) & 0xff, v) for v in values))
        if mode in (self.mode_indirect_indexed, self.mode_indirect_zp):
            base = memory_binary[binary_addr + 1]
            return ("pointer", ((base, 0), ((base + 1) & 0xff, 1)))
        if mode == self.mode_indexed_indirect:
            values = index_values("x")
            if values is None or len(values) != 1:
                return None
            v = values[0]
            base = memory_binary[binary_addr + 1]
            return ("pointer", (((base + v) & 0xff, v), ((base + v + 1) & 0xff, v + 1)))
        if mode in (self.mode_addr, self.mode_abs_indexed_x, self.mode_abs_indexed_y, self.mode_indirect_addr):
            if c.length() != 3:
                return None
            base = memorymanager.get_u16_binary(binary_addr + 1)
            if base > 0xff:
                return None
            if mode == self.mode_addr:
                return ("direct", ((base, 0),))
            if mode == self.mode_indirect_addr:
                return ("pointer", ((base, 0), (base + 1, 1))) if base < 0xff else None
            values = index_values("x" if mode == self.mode_abs_indexed_x else "y")
            if values is None:
                return None
            return ("direct", tuple((base + v, v) for v in values if base + v <= 0xff))
        return None

    def _read_after(self, binary_addr, zero_page=False):
        """The registers and flags ('axynvdizc'), and the bytes of zero page
        (as addresses), that the code after the instruction at binary_addr
        (a JSR) reads before changing them (see _reads_from(): the bytes of
        zero page only with 'zero_page'), as a dict: for each, where it's
        read, as a tuple of
        binary addresses: the instruction that reads it, or a JSR and then
        where the subroutine it calls reads it (e.g. (jsr, lda)). For
        comment_subroutine_notes()."""
        c = classification.get_classification(binary_addr)
        move_id = session.current().moves.move_id_for_binary_addr[binary_addr]
        return self._reads_from(binary_addr + c.length(), move_id, 0, frozenset(), self._routines_containing(binary_addr), zero_page=zero_page)

    def _routines_containing(self, binary_addr):
        """The entries of the subroutines whose summaries are known (see
        subroutine_summaries()) whose code includes the instruction at
        binary_addr, as a frozenset."""
        if self._routines_at is None:
            routines_at = collections.defaultdict(set)
            for entry, (summary, _) in self.subroutine_exits.items():
                for b in summary.body:
                    routines_at[b].add(entry)
            self._routines_at = {b: frozenset(entries) for b, entries in routines_at.items()}
        return self._routines_at.get(binary_addr, frozenset())

    def _return_sites(self, routines):
        """Where the code goes on when it returns from one of 'routines'
        (entries of subroutines whose summaries are known): after each JSR
        to one of them, or to a subroutine that tail calls one (and so
        on), as a list of the JSRs' binary addresses."""
        result = self._return_sites_cache.get(routines)
        if result is None:
            tail_callers = collections.defaultdict(set)
            callers = collections.defaultdict(list)
            for entry, (summary, _) in self.subroutine_exits.items():
                for t in summary.tail_calls:
                    tail_callers[t].add(entry)
            for jsr, callee in self.jsr_callees.items():
                callers[callee].append(jsr)
            returning = set(routines)
            todo = list(routines)
            while todo:
                for caller in tail_callers[todo.pop()]:
                    if caller not in returning:
                        returning.add(caller)
                        todo.append(caller)
            result = sorted(jsr for entry in returning for jsr in callers[entry])
            self._return_sites_cache[routines] = result
        return result

    def _reads_from(self, binary_addr, move_id, depth, visiting, routines=frozenset(), only_moved=False, returned=None, zero_page=False):
        """The registers and flags ('axynvdizc') whose values at binary_addr
        (in move_id) the code from there reads, as for _read_after(): going
        on through the code that follows, past labels, both ways at a
        branch (which reads its flag), and on at the target of a JMP or BRA,
        until a return, a jump through a vector, a call that isn't
        understood, or an instruction whose effects aren't known, on each
        way (up to _READS_STEPS instructions in all). Where it stops, a value
        the code has moved is taken to be read (see stop()).

        'routines' is the subroutines (entries, see _routines_containing())
        that the code at binary_addr is in. An RTS returns from them, so the
        code goes on after each call to them (see _return_sites()), and
        what's read there is listed after the RTS (e.g. (rts, sta)): so
        'txa : rts' reads X if a caller reads A. With no 'routines', the code
        stops at an RTS; if 'returned' is given (a list of nine frozensets,
        for the code from the entry of a subroutine being stepped over), what
        each register and flag holds there (in _NAMES order) is added to it,
        e.g. {'x'} for A after 'txa : rts' (see _call_effects()). With
        'only_moved', only what has been moved into another register or
        flag goes on past an RTS: so for the code from a subroutine's entry,
        what it leaves as it was isn't taken to be read when a caller reads
        it after the call.

        What each register and flag holds is followed: a value copied
        (TAX, TXA etc.) is read when the copy is, and so is one pushed
        when it's pulled back and read (so 'pha : ... : pla : rts' doesn't
        read A, but 'txa : pha : ... : pla : sta' reads X). The N and Z
        flags that a copy or a pull sets hold what it copied: e.g. 'tax :
        beq' reads A. BIT doesn't read A, but the Z flag it sets holds A: so
        'bit flag : bvc' doesn't read A, but 'bit flag : beq' does. A PHP
        saves the flags, and a PLP gets back what it
        saved. After a TSX, an instruction that uses the stack through X,
        while X is still what the TSX gave it, uses what was pushed there:
        'tsx : lda $0102,x' after 'pha : txa : pha' gets what A held, as a
        pull would, and 'sta $0102,x' changes what a later pull gets back.
        Any other use of the stack with an index (or through X once it's
        changed) is taken to read, or change, everything pushed. After a
        TXS, a pull isn't matched to a push. A pull whose push isn't seen
        gets something else (e.g. a return address).

        A branch that's always taken (see
        OpcodeConditionalBranch.update_cpu_state()) reads its flag, and the
        code goes on at its target, not into what follows it (which may
        only be code because tracing runs on past such a branch); and one
        that's never taken, only into what follows it.

        A JSR is stepped over, if what the subroutine changes is known (see
        _call_effects()): what it reads (looked for in the same way from its
        entry, 'depth' calls deep, up to _CALL_DEPTH, and not in a
        subroutine in 'visiting', the ones being looked in already) is read
        at the JSR, and what it may change is changed. It leaves the stack
        as it found it, so pushes before it are matched with pulls after it
        (but a subroutine that may write to its caller's part of the stack
        changes what they get back).

        With 'zero_page', zero page is followed too: the result also has the
        bytes of zero page (as addresses) that the code reads before
        changing them. (This is separate, with its own limit on how many
        instructions it looks at, since there's more to follow: what it finds
        about the registers can be less than without it.) A load
        from zero page (e.g. 'lda $70', or 'lda $70,x' when X can only be a
        few values) puts what the byte holds in the register, so it's read
        where the register is; a store (e.g. 'sta $71') puts what the
        register holds in the byte, and reads the register as before; a
        compare, ADC, AND etc. reads the byte, as does an INC, ROL etc.
        (which changes it), and 'lda ($70),y' reads both bytes of the
        pointer. So 'lda $70 : pha : ... : pla : sta $70' doesn't read $70.
        A subroutine stepped over reads the bytes it reads (looked for in
        the same way), and changes those its summary says it may write (all
        of zero page, if it may write anywhere there); code outside the
        binary changes those its subroutine() says it may write, or all of
        zero page. Where the code stops, a byte that holds what was in
        another (e.g. after 'lda $70 : sta $71') is taken to be read, as a
        register is."""
        names = self._NAMES
        index = self._NAME_INDEX
        flag_indexes = self._FLAG_INDEXES
        empty = frozenset()
        cpu_states = self.cpu_states
        get_classification = classification.get_classification
        result = {}
        zp_self = {}

        def zp_get(zp_killed, zp_over, addr):
            """What the byte of zero page at addr holds (see the docstring):
            itself, unless it's been changed (or everything in zero page
            has: zp_killed), or what's been put in it (zp_over)."""
            held_names = zp_over.get(addr)
            if held_names is not None:
                return held_names
            if zp_killed:
                return empty
            held_names = zp_self.get(addr)
            if held_names is None:
                held_names = zp_self[addr] = frozenset([addr])
            return held_names

        def zp_state(zp_killed, zp_over):
            """zp_killed and zp_over, to keep (see zp_get())."""
            return (zp_killed, frozenset(zp_over.items()))

        def use(held_names, where):
            """The values in 'held_names' are read, at 'where'."""
            for name in held_names:
                if name not in result:
                    result[name] = where

        def slot_names(slot):
            """What a push saved (a register's: what it held; PHP's: what
            each flag held), all together."""
            if isinstance(slot, frozenset):
                return slot
            return empty.union(*slot)

        def do_return(held, pushed, here, zp_killed, zp_over):
            """A return (an RTS at 'here'): on after the calls to the
            subroutines the code is in, or what the caller gets back, or
            stop (see the docstring)."""
            if routines and not pushed:
                # (On after the calls)
                if only_moved:
                    held = [held_names - frozenset(name) for name, held_names in zip(names, held)]
                    # (A byte of zero page that holds itself is as it was)
                    zp = (True, frozenset((addr, held_names - frozenset([addr])) for addr, held_names in zp_over.items()))
                else:
                    zp = zp_state(zp_killed, zp_over)
                for jsr in self._return_sites(routines):
                    todo.append((jsr + get_classification(jsr).length(), tuple(held), (), None, here, self._routines_containing(jsr), zp))
            elif returned is not None and not pushed:
                # (What the caller gets back)
                for i, held_names in enumerate(held):
                    returned[i] = returned[i] | held_names
            else:
                stop(held, pushed, here, zp_over)

        def blank(slot):
            """A push's slot, with nothing known to be in it."""
            return empty if isinstance(slot, frozenset) else (empty,) * 6

        def stop(held, pushed, where, zp_over):
            """Stop at 'where', where what happens next isn't known (e.g. a
            call that isn't understood, or a return to code that isn't
            known): a value that the code has moved into another register,
            or onto the stack with PHA, PHX or PHY, is taken to be read there,
            since the code may have moved it for what comes next (e.g. 'tax :
            jsr unknown'). (Not one that a flag holds, e.g. Z after 'tax', nor
            the flags a PHP saved: they're read only where the code reads them
            after the PLP; nor a byte of zero page pushed, e.g. with 'lda $70 :
            pha', which saves it. A byte of zero page moved into a register,
            or into another byte, is.)"""
            use_moved(held, where)
            for slot in pushed:
                if isinstance(slot, frozenset):
                    # (But not a byte of zero page: e.g. 'lda $70 : pha' saves
                    # it, to get it back later)
                    use(frozenset(name for name in slot if not isinstance(name, int)), where)
            for addr, held_names in zp_over.items():
                # (A byte of zero page that holds what was in another)
                if held_names and held_names != zp_self.get(addr, frozenset([addr])):
                    use(held_names - frozenset([addr]), where)

        def use_moved(held, where):
            """A value that the code has moved into another register is
            taken to be read at 'where' (see stop())."""
            for name, held_names in zip(names[:3], held):
                if held_names and held_names != frozenset(name):
                    use(held_names - frozenset(name), where)

        start = tuple(frozenset(name) for name in names)
        # (Each way to follow: where, what each register and flag holds,
        # what each push saved, what had been pushed when a TSX put the
        # stack pointer in X (None if X isn't that), the returns on the way
        # there, the subroutines the code there is in, and what zero page
        # holds (see zp_get()))
        todo = collections.deque([(binary_addr, start, (), None, (), routines, (not zero_page, empty))])
        seen = set()
        steps = 0
        while todo and steps < self._READS_STEPS and (zero_page or len(result) < len(names)):
            binary_addr, held, pushed, stack_x, returns, routines, (zp_killed, zp_over) = todo.popleft()
            held = list(held)
            zp_over = dict(zp_over)
            while steps < self._READS_STEPS:
                key = (binary_addr, tuple(held), pushed, stack_x, routines, zp_killed, frozenset(zp_over.items()))
                if key in seen:
                    break
                seen.add(key)
                if not any(held) and not any(slot_names(slot) for slot in pushed) and zp_killed and not any(zp_over.values()):
                    # (Nothing left to find on this way)
                    break
                c = get_classification(binary_addr)
                if not isinstance(c, self.Opcode):
                    break
                steps += 1
                here = returns + (binary_addr,)
                mnemonic = c.mnemonic.lower()
                following = binary_addr + c.length()
                if mnemonic in self._BRANCH_FLAGS:
                    flag = self._BRANCH_FLAGS[mnemonic]
                    use(held[index[flag]], here)
                    target, _ = movemanager.r2b(memorymanager.RuntimeAddr(c.target(binary_addr)), move_id)
                    state = cpu_states[binary_addr]
                    if state is not None and state.always_branch:
                        # (Only on at the target)
                        if target is None:
                            stop(held, pushed, here, zp_over)
                            break
                        binary_addr = target
                        continue
                    known = self.state_before(binary_addr)[flag]
                    if target is not None and not (known in (True, False, 0, 1) and bool(known) != self.OpcodeConditionalBranch.TAKEN[mnemonic][1]):
                        # (The target, after the code that follows)
                        todo.append((target, tuple(held), pushed, stack_x, returns, routines, zp_state(zp_killed, zp_over)))
                    binary_addr = following
                    continue
                if isinstance(c, self.OpcodeJmpAbs) or mnemonic == "bra":
                    if isinstance(c, self.OpcodeJmpAbs) and self._outside_binary(c.target(binary_addr)):
                        # (A jump to code outside the binary, e.g. an OS
                        # routine, which returns to the caller: as a call to
                        # it, then an RTS, if its subroutine() says what it
                        # does)
                        effects = self._external_effects(c.target(binary_addr))
                        if effects is None:
                            stop(held, pushed, here, zp_over)
                            break
                        reads, writes = effects
                        if reads is None:
                            use_moved(held, here)
                        else:
                            for name, where in reads.items():
                                use(held[index[name]], here + where)
                        for name in writes:
                            held[index[name]] = empty
                        if "x" in writes:
                            stack_x = None
                        if zero_page:
                            zp_written = self._declared_zero_page(c.target(binary_addr))
                            if zp_written is None:
                                zp_killed, zp_over = True, {}
                            else:
                                for addr in zp_written:
                                    zp_over[addr] = empty
                        do_return(held, pushed, here, zp_killed, zp_over)
                        break
                    target, _ = movemanager.r2b(memorymanager.RuntimeAddr(c.target(binary_addr)), move_id)
                    if target is None:
                        stop(held, pushed, here, zp_over)
                        break
                    binary_addr = target
                    continue
                if isinstance(c, self.OpcodeJsr):
                    effects = self._call_effects(binary_addr, depth, visiting, zero_page)
                    if effects is None:
                        stop(held, pushed, here, zp_over)
                        break
                    reads, writes, touches_stack, gets_back, zp_written = effects
                    if reads is None:
                        # (What it reads isn't known: a value moved into
                        # another register may be for it, see stop())
                        use_moved(held, here)
                    else:
                        for name, where in reads.items():
                            if isinstance(name, int):
                                use(zp_get(zp_killed, zp_over, name), here + where)
                            else:
                                use(held[index[name]], here + where)
                    before_call = list(held)
                    if "x" in writes:
                        stack_x = None
                    for name in writes:
                        i = index[name]
                        if gets_back is None:
                            held[i] = empty
                        else:
                            # (What the subroutine returns there, e.g. what X
                            # held before the call, after 'txa : rts', or a
                            # byte of zero page, after 'lda $70 : rts')
                            held[i] = empty.union(*(zp_get(zp_killed, zp_over, n) if isinstance(n, int) else before_call[index[n]] for n in gets_back[i]))
                    if not zero_page:
                        pass
                    elif zp_written is None:
                        zp_killed, zp_over = True, {}
                    else:
                        for addr in zp_written:
                            zp_over[addr] = empty
                    if touches_stack:
                        # (What the pushes saved may have been changed)
                        pushed = tuple(blank(slot) for slot in pushed)
                    if binary_addr in self._hooked_calls:
                        # (On where the hook says, e.g. after a string, or
                        # nowhere if the subroutine doesn't return)
                        following = self.jsr_continuations.get(binary_addr, following)
                        if following is None:
                            break
                    binary_addr = following
                    continue
                if mnemonic in self._PUSHES:
                    what = self._PUSHES[mnemonic]
                    slot = tuple(held[i] for i in flag_indexes) if what == "p" else held[index[what]]
                    pushed = pushed + (slot,)
                    binary_addr = following
                    continue
                if mnemonic in self._PULLS:
                    what = self._PULLS[mnemonic]
                    if pushed:
                        slot = pushed[-1]
                        pushed = pushed[:-1]
                    else:
                        slot = empty
                    if what == "p":
                        for i, f in zip(flag_indexes, slot if isinstance(slot, tuple) else (slot,) * 6):
                            held[i] = f
                    else:
                        # (And N and Z are set from what's pulled)
                        got = slot_names(slot)
                        held[index[what]] = held[index["n"]] = held[index["z"]] = got
                        if what == "x":
                            stack_x = None
                    binary_addr = following
                    continue
                if mnemonic in self._TRANSFERS:
                    source, destination = self._TRANSFERS[mnemonic]
                    got = held[index[source]]
                    held[index[destination]] = held[index["n"]] = held[index["z"]] = got
                    if destination == "x":
                        stack_x = None
                    binary_addr = following
                    continue
                if mnemonic == "brk":
                    brk_returns = self.brk_returns(binary_addr)
                    if brk_returns is False:
                        # (It doesn't return: nothing more is read this way)
                        break
                    if brk_returns is True:
                        # (It returns two bytes on, with the registers and
                        # flags as they were, but not memory)
                        zp_killed, zp_over = True, {}
                        binary_addr += 2
                        continue
                    stop(held, pushed, here, zp_over)
                    break
                if mnemonic == "rts":
                    do_return(held, pushed, here, zp_killed, zp_over)
                    break
                if mnemonic == "txs":
                    pushed = ()
                reads, writes, _ = self._instruction_effects(c, binary_addr)
                zp_operand = self._zero_page_operand(c, binary_addr) if zero_page else None
                if zp_operand is not None:
                    if zp_operand[0] == "pointer":
                        for addr, _ in zp_operand[1]:
                            use(zp_get(zp_killed, zp_over, addr), here)
                if c.is_block_end() or reads == self._ALL_RESOURCES:
                    stop(held, pushed, here, zp_over)
                    break
                if mnemonic == "tsx":
                    # (X is the stack pointer: see the docstring)
                    for name in writes:
                        held[index[name]] = empty
                    stack_x = pushed
                    binary_addr = following
                    continue
                memory = self._memory_operand_range(c, binary_addr)
                if memory is not None and memory != "unknown" and memory[0] <= 0x1ff and memory[1] >= 0x100:
                    # The stack (see the docstring)
                    k = memory[0] - 0x100
                    store = mnemonic in ("sta", "stz")
                    if c.addr_mode == self.mode_abs_indexed_x and stack_x is not None and not 1 <= k <= len(stack_x):
                        # (Not what was pushed since the code was followed
                        # from: e.g. a return address)
                        pass
                    elif c.addr_mode == self.mode_abs_indexed_x and stack_x is not None:
                        # (What was pushed k pushes before the TSX, which a
                        # pull since may have taken off, but which is still
                        # there unless pushed over)
                        i = len(stack_x) - k
                        slot = pushed[i] if i < len(pushed) else stack_x[-k]
                        if mnemonic in ("lda", "ldy"):
                            got = slot_names(slot)
                            destination = mnemonic[2]
                            held[index[destination]] = held[index["n"]] = held[index["z"]] = got
                        else:
                            if store:
                                new_slot = held[index["a"]] if mnemonic == "sta" else empty
                            else:
                                use(slot_names(slot), here)
                                for name in reads - {"x"}:
                                    use(held[index[name]], here)
                                for name in writes:
                                    held[index[name]] = empty
                                new_slot = blank(slot) if mnemonic.upper() in self._READ_MODIFY_WRITE_MNEMONICS else None
                            if new_slot is not None and i < len(pushed):
                                pushed = pushed[:i] + (new_slot,) + pushed[i + 1:]
                        binary_addr = following
                        continue
                    elif c.addr_mode in (self.mode_abs_indexed_x, self.mode_abs_indexed_y):
                        # (Somewhere in what was pushed, or in what was
                        # there before)
                        if not store:
                            for slot in pushed:
                                use(slot_names(slot), here)
                        if store or mnemonic.upper() in self._READ_MODIFY_WRITE_MNEMONICS:
                            pushed = tuple(blank(slot) for slot in pushed)
                direct = None if zp_operand is None or zp_operand[0] != "direct" else [addr for addr, _ in zp_operand[1]]
                if mnemonic == "bit":
                    # (Z holds A: see the docstring; and N, V and Z hold the
                    # byte of zero page it reads, if it's that)
                    a = held[index["a"]]
                    for name in reads - {"a"}:
                        use(held[index[name]], here)
                    for name in writes:
                        held[index[name]] = empty
                    held[index["z"]] = a
                    if direct:
                        got = empty.union(*(zp_get(zp_killed, zp_over, addr) for addr in direct))
                        held[index["n"]] = held[index["v"]] = got
                        held[index["z"]] = a | got
                    binary_addr = following
                    continue
                if direct and mnemonic in self._ZP_STORES:
                    # (The byte of zero page holds what the register did, and
                    # the register is read, but not for what was in that
                    # byte: e.g. 'pla : sta $70' after 'lda $70 : pha')
                    register = self._ZP_STORES[mnemonic]
                    stored = empty if register is None else held[index[register]]
                    for name in reads:
                        use(held[index[name]] - frozenset(direct[:1]) if len(direct) == 1 else held[index[name]], here)
                    if len(direct) == 1:
                        zp_over[direct[0]] = stored
                    else:
                        # (It may or may not write each of them)
                        for addr in direct:
                            zp_over[addr] = zp_get(zp_killed, zp_over, addr) | stored
                    binary_addr = following
                    continue
                if direct and (mnemonic in self._ZP_READS or mnemonic in self._ZP_READ_MODIFY_WRITES):
                    for addr in direct:
                        use(zp_get(zp_killed, zp_over, addr), here)
                    if mnemonic in self._ZP_READ_MODIFY_WRITES and len(direct) == 1:
                        zp_over[direct[0]] = empty
                for name in reads:
                    use(held[index[name]], here)
                for name in writes:
                    held[index[name]] = empty
                if "x" in writes:
                    stack_x = None
                if direct and mnemonic in self._ZP_LOADS:
                    # (The register, and N and Z, hold what the byte did)
                    got = empty.union(*(zp_get(zp_killed, zp_over, addr) for addr in direct))
                    register = self._ZP_LOADS[mnemonic]
                    held[index[register]] = held[index["n"]] = held[index["z"]] = got
                binary_addr = following
        return result

    def _call_effects(self, jsr, depth, visiting, zero_page=False):
        """What the subroutine the JSR at binary address 'jsr' calls does,
        for _reads_from() to step over it: (what it reads, as a dict as
        _reads_from() gives it, what it may change, as a set of
        'axynvdizc', whether it may write to its caller's part of the
        stack, and what each register and flag may hold when it returns,
        as a tuple of nine sets of what they held at its entry, in _NAMES
        order, e.g. {'x'} for A after 'txa : rts', or None if that isn't
        known, and the bytes of zero page it may write, as a set, or None
        for any), or None if that isn't known. What it reads is None if that
        isn't known (see _external_effects()).

        For a subroutine in the code whose summary is known (see
        subroutine_summaries()), what it changes is its summary's, and what
        it reads and returns is looked for from its entry (unless that's too
        deep, or it's being looked in already, when it's taken to read
        nothing, and to return what it changes changed). For one that isn't
        understood, or that's outside the code, what its subroutine()
        declares (see declared_exits()): it changes all but what it
        preserves, and reads the registers its on_entry describes."""
        callee = self.jsr_callees.get(jsr)
        if callee is not None and callee in self.subroutine_exits:
            summary, _ = self.subroutine_exits[callee]
            if depth >= self._CALL_DEPTH or callee in visiting:
                reads, gets_back = {}, None
            else:
                cache = self._callee_reads_cache
                effects = cache.get((callee, zero_page))
                if effects is None:
                    move_id = session.current().moves.move_id_for_binary_addr[callee]
                    returned = [frozenset()] * len(self._NAMES)
                    reads = self._reads_from(callee, move_id, depth + 1, visiting | {callee}, returned=returned, zero_page=zero_page)
                    effects = cache[(callee, zero_page)] = (reads, tuple(returned))
                reads, gets_back = effects
            return reads, set(summary.written), summary.touches_stack, gets_back, summary.zp_written
        target = classification.get_classification(jsr).target(jsr)
        effects = self._external_effects(target)
        if effects is None:
            return None
        reads, writes = effects
        return reads, writes, False, None, self._declared_zero_page(target)

    def _external_effects(self, target):
        """What the subroutine at runtime address 'target' (one that isn't
        understood, or that's outside the code) does, as far as its
        subroutine() declares it (see declared_exits()), for _reads_from():
        (what it reads, as a dict as _reads_from() gives it: the registers
        its on_entry describes, or None if it has no on_entry, and what it may
        change: all but what it preserves), or None if it doesn't declare
        what it preserves."""
        declared = self.declared_exits().get(target)
        if declared is None:
            return None
        preserved, _, _ = declared
        on_entry = {}
        for subroutine in session.current().trace.subroutines_list:
            if subroutine.runtime_addr == target:
                on_entry.update(subroutine.on_entry)
        if not on_entry:
            # (What it reads isn't known)
            return None, set(self._ALL_RESOURCES) - preserved
        reads = {str(name).lower(): () for name in on_entry if str(name).lower() in "axy"}
        return reads, set(self._ALL_RESOURCES) - preserved

    def stack_use(self, entry, visiting=frozenset()):
        """How many bytes of the stack the subroutine at binary address
        'entry' (one whose summary is known, see subroutine_summaries())
        uses after its return address, at most, with the subroutines it
        calls (two bytes for each JSR's return address, and what the
        subroutine uses) and those it jumps into: as (bytes, whether that's
        all), where it isn't all if it calls code whose use isn't known
        (outside the binary, with a hook, or calling itself), when it's what
        it uses itself."""
        cache = self._stack_use_cache
        if entry in cache:
            return cache[entry]
        summary, _ = self.subroutine_exits[entry]
        used = summary.pushes
        complete = True
        for jsr, callee in summary.calls:
            depth = summary.call_depths.get(jsr, 0)
            if callee is None or jsr in self._hooked_calls or callee not in self.subroutine_exits or callee in visiting:
                used = max(used, depth + 2)
                complete = False
            else:
                callee_used, callee_complete = self.stack_use(callee, visiting | {entry})
                used = max(used, depth + 2 + callee_used)
                complete = complete and callee_complete
        for t in summary.tail_calls:
            if t not in self.subroutine_exits or t in visiting:
                complete = False
            else:
                t_used, t_complete = self.stack_use(t, visiting | {entry})
                used = max(used, t_used)
                complete = complete and t_complete
        if summary.external_exits:
            complete = False
        if not visiting:
            cache[entry] = (used, complete)
        return used, complete

    def comment_subroutine_notes(self):
        """Note, after each subroutine's label (indented, before the other
        comments there), what it relies on at its start and what it leaves
        behind that the code after a call to it relies on.

        'On Entry' notes list what the subroutine reads (see _reads_from():
        what it reads before changing it, as it goes on to the code after
        the calls when it returns), with what's known about it from all the
        calls (see join_states_at_labels()): e.g. 'Y: 0' if every call does
        'ldy #0' first, 'A: 1 to 3', 'C: set', and then, on one line, those
        about which nothing more is known, e.g. 'A and X are inputs'; and
        the same for the bytes of zero page it reads (named as the code
        names them), e.g. 'count: 3', with those about which nothing more is
        known on a line of their own, e.g. 'ptr and ptr+1 are inputs'. For
        a subroutine whose subroutine() gives on_entry, that's written
        instead (see commands.declared_note_sections()). A byte of zero page is named as the subroutine names it
        (see zp_name()), since the same byte can have different names in
        different parts of the code (e.g. a local label).

        'On Exit' notes list what it leaves behind (see
        subroutine_summaries()) that the code after a call to it reads, e.g.
        'C: clear' if it always returns with the carry clear and a caller
        branches on the carry, and, on one line after the others, 'X is
        preserved' if it doesn't change X and a caller uses X after the call
        (or e.g. 'X, Y and C are preserved'). A byte of zero page it writes
        is noted if it's known at all its returns and a caller reads it,
        e.g. 'count: 0' (one it doesn't write is as it was, which isn't
        noted). Something it leaves that no caller uses isn't noted, unless
        config.get_subroutine_notes_all(), when everything it leaves is
        noted, and how much of the stack it uses (see stack_use()), e.g.
        'Stack: 6 bytes'. For a subroutine whose subroutine() gives on_exit,
        that's written instead.

        With config.set_subroutine_exit_uses(True), the notes also say where
        each thing noted is read: for 'On Entry', the instruction that
        reads it (e.g. 'A: &3001 cmp'); for 'On Exit', each call to the
        subroutine and the first instruction after it that reads it (e.g.
        'X: &2005 -> &2009 txa'); or a call whose subroutine reads it, and
        where (e.g. 'X: &2005 -> &2009 jsr -> &3001 stx'), or a return,
        then where the code after a call reads it (e.g. 'A: &3005 rts ->
        &2010 sta'); so that the notes can be checked."""
        declared = {}
        for subroutine in session.current().trace.subroutines_list:
            declared[subroutine.runtime_addr] = subroutine
        callers = collections.defaultdict(list)
        for jsr, callee in self.jsr_callees.items():
            if callee is not None:
                callers[callee].append(jsr)
        # (What each subroutine reads, as worked out, see _call_effects(),
        # and the subroutines each instruction is in, and where they return
        # to)
        self._callee_reads_cache = {}
        self._routines_at = None
        self._return_sites_cache = {}
        self._stack_use_cache = {}
        notes_all = config.get_subroutine_notes_all()
        # (Where each byte of zero page is used, to name it by, see
        # zp_name(): {its address: {binary address: how it's used there: 0
        # for its address as the operand, 1 for the byte after a pointer's
        # (e.g. 'lda (ptr),y'), 2 for an indexed operand (e.g. 'lda
        # table,x', which may not use the byte itself at all)}})
        zp_uses = collections.defaultdict(dict)
        classifications = session.current().classifications.classifications
        pointer_modes = (self.mode_indirect_indexed, self.mode_indirect_zp, self.mode_indexed_indirect)
        for run in self.straight_runs():
            for b in run:
                c = classifications[b]
                if c.length() == 2 and c.addr_mode in (self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y) + pointer_modes:
                    addr = session.current().memory.binary[b + 1]
                elif c.length() == 3 and c.addr_mode in (self.mode_addr, self.mode_abs_indexed_x, self.mode_abs_indexed_y) and memorymanager.get_u16_binary(b + 1) <= 0xff:
                    addr = memorymanager.get_u16_binary(b + 1)
                else:
                    continue
                indexed = c.addr_mode in (self.mode_zp_indexed_x, self.mode_zp_indexed_y, self.mode_abs_indexed_x, self.mode_abs_indexed_y)
                zp_uses[addr][b] = 2 if indexed else 0
                if c.addr_mode in pointer_modes:
                    zp_uses[(addr + 1) & 0xff].setdefault(b, 1)
        assembler = config.get_assembler()
        indent = config.get_indent_string()

        def value_text(value):
            """A value, as the notes write it: e.g. '7' or '$7f'."""
            return assembler.hex(value) if value > 9 else str(value)

        def hex_number(value, size):
            """A value of 'size' bytes in hex, with all its digits, as the
            assembler writes numbers in comments, e.g. '$4000' (for the
            value of a variable of more than one byte)."""
            prefix = assembler.hex4_for_comment(0)[:-4]
            digits = ""
            for k in range(size - 2, -2, -2):
                chunk = (value >> (8 * max(k, 0))) & (0xffff if k >= 0 else 0xff)
                digits += assembler.hex4_for_comment(chunk)[-4:] if k >= 0 else assembler.hex4_for_comment(chunk)[-2:]
            return prefix + digits

        def possible_text(possible):
            """What a value could be, as the notes write it, e.g. '7', '1
            or 2', or '0 to 9', or None if that's not short."""
            if possible == valuesets.FULL:
                return None
            values = valuesets.values(possible)
            lo, hi = values[0], values[-1]
            if len(values) == 1:
                return value_text(lo)
            if len(values) <= 4:
                return ", ".join(value_text(v) for v in values[:-1]) + " or " + value_text(hi)
            if possible == valuesets.from_range(lo, hi):
                return value_text(lo) + " to " + value_text(hi)
            return None

        def joined(parts, separator=""):
            """The parts (strings, or labels not named yet) joined, as a
            LazyString if any of them is one."""
            parts = list(parts)
            if all(isinstance(part, str) for part in parts):
                return separator.join(parts)
            fmt_parts = []
            args = []
            for i, part in enumerate(parts):
                if i:
                    args.append(separator)
                    fmt_parts.append("%s")
                args.append(part)
                fmt_parts.append("%s")
            return utils.LazyString("".join(fmt_parts), *args)

        def names_line(names, singular, plural):
            """e.g. 'X is preserved' or 'X, Y and C are preserved' (word
            wrapped, when the names are known, see WrappedText)."""
            if len(names) == 1:
                return WrappedText([names[0], " " + singular], indent)
            parts = []
            for name in names[:-2]:
                parts += [name, ", "]
            return WrappedText(parts + [names[-2], " and ", names[-1], " " + plural], indent)

        def zp_name(addr, preferred=(), body=None, fallback=()):
            """The byte of zero page at addr, as the code names it where it's
            used (e.g. 'l0070', or 'ptr+1' for the high byte of the pointer
            in 'lda (ptr),y'), or its address. Since the same byte can have
            different names in different parts of the code (e.g. a local
            label, or an expression for an operand), the name is from the
            first of the instructions 'preferred' (binary addresses) that
            uses it, or else the first that uses it in 'body' (a set of
            binary addresses, the subroutine's instructions), or else the
            first of 'fallback' that uses it, or else the first in the code.
            In each, one that uses its address as the operand comes first,
            then one that uses the byte before it as a pointer (e.g. 'lda
            (ptr),y'). (One that indexes from it, e.g. 'lda table,x', only
            names it if nothing else does: it may not use the byte at
            all.)"""
            uses = zp_uses.get(addr, {})
            site = None
            own = list(preferred) + sorted(b for b in uses if body and b in body and b not in preferred)
            for group, kinds in ((own, (0, 1)), (fallback, (0, 1)), (sorted(uses), (0, 1, 2))):
                candidates = [(uses[b], i, b) for i, b in enumerate(group) if b in uses and uses[b] in kinds]
                if candidates:
                    kind, _, b = min(candidates)
                    site = (b, 1 if kind == 1 else 0)
                    break
            if site is None:
                return assembler.hex(addr)
            binary_addr, offset = site
            c = classification.get_classification(binary_addr)
            if offset == 1:
                own = high_byte_name(addr, binary_addr + 1)
                if own is not None:
                    return own
            name = classification.get_address8(binary_addr + 1) if c.length() == 2 else classification.get_address16(binary_addr + 1)
            return name if offset == 0 else joined([name, "+" + str(offset)])

        labels = session.current().labels.labels

        def local_name_at(addr, operand):
            """Whether a local label names the byte of zero page at addr
            where the operand at binary address 'operand' refers to it."""
            if addr not in labels:
                return False
            return any(local.start_addr <= operand < local.end_addr for locals_ in labels[addr].local_labels.values() for local in locals_)

        def first_text(addr):
            """The first name the byte at addr has (an explicit name, or
            else an expression written as text, or else its optional
            label's name), as text, or None."""
            if addr in labels:
                label = labels[addr]
                for names in label.explicit_names.values():
                    for name in names:
                        return name.text
                for expressions in label.expressions.values():
                    for e in expressions:
                        return e if isinstance(e, str) else None
            optional = session.current().disassembly.optional_labels.get(addr)
            return None if optional is None else optional.name

        def parts(text):
            """A name or expression as (name, offset), e.g. ('ptr', 1) for
            'ptr + 1', or None if it isn't one of those."""
            m = re.match(r"^\s*([A-Za-z_.@][A-Za-z0-9_.@]*)\s*(?:\+\s*([0-9]+))?\s*$", text)
            return None if m is None else (m.group(1), int(m.group(2) or 0))

        def high_byte_name(addr, operand):
            """The name of the byte at addr, the high byte of the pointer
            that the instruction whose operand is at binary address
            'operand' uses (e.g. 'lda (ptr),y'), if it has one of its own
            there; otherwise None, so that it's written as 'ptr+1', with the
            pointer's name there. Its own is a local label there, or a
            simple name given (e.g. with label(), or an optional label), or
            an expression that's the pointer's name plus one (e.g. 'ptr +
            1', as the control file gives it) - unless a local label or an
            expression names the pointer there (so that, e.g., 'lda
            (relbs),y' gives 'relbs+1', not 'point+1' from another name for
            the pointer)."""
            low = (addr - 1) & 0xff
            if not local_name_at(addr, operand):
                if local_name_at(low, operand) or operand in session.current().classifications.expressions:
                    return None
                label = labels[addr] if addr in labels else None
                optional = session.current().disassembly.optional_labels.get(addr)
                simple = ((label is not None and any(not name.is_autogenerated for names in label.explicit_names.values() for name in names))
                          or (optional is not None and optional.base_address is None))
                if label is not None and any(label.expressions.values()) or not simple:
                    # (An expression, or an optional label relative to
                    # another: only if it's the pointer's name plus one)
                    mine, theirs = first_text(addr), first_text(low)
                    mine, theirs = parts(mine) if mine else None, parts(theirs) if theirs else None
                    if mine is None or theirs is None or mine[0] != theirs[0] or mine[1] != theirs[1] + 1:
                        return None
            return disassembly.get_label(memorymanager.RuntimeAddr(addr), BinaryAddr(operand), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)

        def step(binary_addr):
            """An instruction where something is read, e.g. '&2009 txa'."""
            mnemonic = classification.get_classification(binary_addr).mnemonic
            return "{0} {1}".format(assembler.hex(movemanager.b2r(BinaryAddr(binary_addr))), mnemonic.lower() if config.get_lower_case() else mnemonic.upper())

        import commands
        for entry in sorted(set(callers) | set(self.subroutine_exits)):
            runtime_addr = movemanager.b2r(BinaryAddr(entry))
            subroutine = declared.get(runtime_addr)
            # (What its subroutine() gives for On Entry and On Exit, which
            # are given instead of what's worked out)
            declared_sections = commands.declared_note_sections(subroutine) if subroutine is not None else (None, None)
            move_id = session.current().moves.move_id_for_binary_addr[entry]
            sections = []
            use_sections = []
            # (The subroutine's instructions, if they're known, to name the
            # bytes of zero page as it does: see zp_name())
            body = self.subroutine_exits[entry][0].body if entry in self.subroutine_exits else None

            def entry_name(addr, where):
                """A byte of zero page the subroutine reads, named where it
                reads it ('where', the instructions on the way there, see
                _reads_from()), if it reads it itself, otherwise as it
                names it elsewhere, or else as the subroutine it calls that
                reads it does."""
                return zp_name(addr, where[:1], body, where[1:])

            # On Entry: what it reads, with what's known about it
            if subroutine is None or not subroutine.on_entry:
                routines = frozenset([entry]) if entry in self.subroutine_exits else frozenset()
                read = self._reads_from(entry, move_id, 0, frozenset([entry]), routines, only_moved=True)
                # (And zero page, followed separately)
                zp_found = self._reads_from(entry, move_id, 0, frozenset([entry]), routines, only_moved=True, zero_page=True)
                read.update((name, where) for name, where in zp_found.items() if isinstance(name, int))
                before = self.states_before.get(entry) if self.states_before is not None else None
                lines = []
                inputs = []
                zp_values = []
                zp_inputs = []
                zp_read = sorted(name for name in read if isinstance(name, int))
                for name in list("axyczvn") + zp_read:
                    if name not in read:
                        continue
                    text = None
                    if isinstance(name, int):
                        label = entry_name(name, list(read[name]))
                        if before is not None and name in before.zp:
                            text = possible_text(before.zp[name])
                        if text is not None:
                            zp_values.append((name, label, (valuesets.value(before.zp[name]), text)))
                        else:
                            zp_inputs.append((name, label, None))
                        continue
                    else:
                        label = name.upper()
                        if before is not None and name in "axy":
                            text = possible_text(before[name].possible)
                        elif before is not None and before[name] in (True, False, 0, 1):
                            text = "set" if before[name] else "clear"
                    if text is not None:
                        lines.append(joined([label, ": " + text]))
                    else:
                        inputs.append(label)
                # (The bytes of zero page after the registers, with those of
                # a variable of more than one byte named as it: see
                # ZeroPageNoteLines)
                if zp_values:
                    lines.append(ZeroPageNoteLines(zp_values, indent, hex_number))
                # (On a line after the others, e.g. 'A and X are inputs', and
                # those in zero page on a line of their own)
                if inputs:
                    lines.append(names_line(inputs, "is an input", "are inputs"))
                if zp_inputs:
                    lines.append(ZeroPageNoteLines(zp_inputs, indent, hex_number, "is an input", "are inputs"))
                if lines:
                    sections.append(joined(["On Entry:\n", joined([joined([indent, line]) for line in lines], "\n")]))
                    use_lines = [joined([name.upper(), ": " + " -> ".join(step(b) for b in read[name])]) for name in "axyczvn" if name in read]
                    # (Those in zero page after the registers, in the
                    # alphabetical order of their names)
                    zp_use_lines = [(entry_name(name, list(read[name])), ": " + " -> ".join(step(b) for b in read[name])) for name in zp_read]
                    if zp_use_lines:
                        use_lines.append(SortedNoteLines(zp_use_lines, indent))
                    use_sections.append(joined(["Used on entry:\n", joined([joined([indent, line]) for line in use_lines], "\n")]))
            else:
                # (As its subroutine() gives it)
                sections.append(declared_sections[0])

            # On Exit: what it leaves that the code after the calls reads
            if subroutine is not None and subroutine.on_exit:
                # (As its subroutine() gives it)
                sections.append(declared_sections[1])
            elif entry in self.subroutine_exits:
                summary, at_exit = self.subroutine_exits[entry]
                # What each call's code after it reads, and where
                uses = []
                for jsr in sorted(callers[entry]):
                    read = self._read_after(jsr)
                    read.update((name, where) for name, where in self._read_after(jsr, zero_page=True).items() if isinstance(name, int))
                    uses.append((jsr, read))
                relied_on = set()
                for _, read in uses:
                    relied_on |= set(read)
                lines = []
                preserved = []
                if notes_all:
                    # (Everything it leaves, whether or not a caller reads it)
                    relied_on = set(relied_on) | set("axyczvn")
                    if at_exit is not None:
                        relied_on |= {addr for addr in at_exit.zp if summary.zp_written is None or addr in summary.zp_written}
                zp_relied_on = sorted(name for name in relied_on if isinstance(name, int))
                for name in list("axyczvn") + zp_relied_on:
                    if name not in relied_on:
                        continue
                    if isinstance(name, int):
                        # (A byte of zero page it writes, if it's known at
                        # all its returns: one it doesn't write is as it was,
                        # which isn't noted)
                        if at_exit is not None and (summary.zp_written is None or name in summary.zp_written) and name in at_exit.zp:
                            value = valuesets.value(at_exit.zp[name])
                            if value is not None:
                                lines.append((name, value))
                    elif name not in summary.written:
                        preserved.append(name.upper())
                    elif at_exit is None:
                        continue
                    elif name in "axy":
                        value = at_exit[name].value
                        if value is not None:
                            lines.append((name, value_text(value)))
                    elif at_exit[name] in (True, False, 0, 1):
                        lines.append((name, "set" if at_exit[name] else "clear"))
                stack_line = None
                if notes_all:
                    used, complete = self.stack_use(entry)
                    stack_line = "Stack: {0} byte{1}{2}".format(used, "" if used == 1 else "s", "" if complete else ", and what the code it calls outside the program uses")
                if lines or preserved or stack_line:
                    text_lines = [joined([name.upper(), ": " + value]) for name, value in lines if not isinstance(name, int)]
                    # (The bytes of zero page after the registers, with those
                    # of a variable of more than one byte named as it: see
                    # ZeroPageNoteLines)
                    zp_lines = [(name, zp_name(name, (), body), (value, value_text(value))) for name, value in lines if isinstance(name, int)]
                    if zp_lines:
                        text_lines.append(ZeroPageNoteLines(zp_lines, indent, hex_number))
                    if preserved:
                        # (On one line after the others, e.g. 'X and C are preserved')
                        text_lines.append(names_line(preserved, "is preserved", "are preserved"))
                    if stack_line:
                        text_lines.append(WrappedText([stack_line], indent))
                    sections.append(joined(["On Exit:\n", joined([joined([indent, line]) for line in text_lines], "\n")]))
                    # Where each is used: e.g. 'X: &2005 -> &2009 txa' (the
                    # call, then the instruction after it that reads X), or
                    # for a subroutine called after the call that reads it,
                    # 'X: &2005 -> &2009 jsr -> &3001 stx'
                    use_lines = []
                    zp_use_lines = []
                    zp_at = None
                    for name in [name for name, _ in lines] + [name.lower() for name in preserved]:
                        for jsr, read in uses:
                            if name in read:
                                rest = ": {0} -> {1}".format(assembler.hex(movemanager.b2r(BinaryAddr(jsr))), " -> ".join(step(b) for b in read[name]))
                                if isinstance(name, int):
                                    if zp_at is None:
                                        zp_at = len(use_lines)
                                    zp_use_lines.append((zp_name(name, (), body), rest))
                                else:
                                    use_lines.append(name.upper() + rest)
                    # (Those in zero page where the first of them is, in the
                    # alphabetical order of their names)
                    if zp_use_lines:
                        use_lines.insert(zp_at, SortedNoteLines(zp_use_lines, indent))
                    if use_lines:
                        use_sections.append(joined(["Used after the calls (call -> use):\n", joined([joined([indent, line]) for line in use_lines], "\n")]))

            if not sections:
                continue
            text = joined(sections, "\n")
            if config.get_subroutine_exit_uses() and use_sections:
                text = joined([text, "\n\n", joined(use_sections, "\n")])
            # (After the subroutine's label, indented, before any other
            # comments there)
            binary_loc = movemanager.BinaryLocation(BinaryAddr(entry), move_id)
            disassembly.comment_binary(binary_loc, text, word_wrap=False, indent=1, align=Align.AFTER_LABEL, auto_generated=True, priority=-1)
            # (Its subroutine()'s On Entry and On Exit are done: see
            # cpu.Cpu.comment_declared_notes())
            self.declared_notes_done.add(runtime_addr)

    def _changed_by(self, c, binary_addr, writes, run_before=None):
        """Which of 'writes' (the registers and flags the instruction c at
        binary_addr writes, as 'axynvdizc') it can change: those not known
        for certain to have the same value before and after it (e.g. not Y
        for 'tay' when A and Y are both 0, nor C for 'clc' when the carry is
        known to be clear), for find_redundant_instructions(). Only for an
        instruction without an operand: for others, all of 'writes'.

        'run_before' is the instructions before it in its straight run, if
        the run starts where a JSR, JMP or BRA goes: then one that none of
        them writes counts as changed, since what's known about it is only
        what the calls happen to agree on (see join_states_at_labels()),
        e.g. 'clc' at the start of a subroutine that every caller calls
        with the carry clear, which another caller might not."""
        after_state = self.cpu_states[binary_addr]
        if after_state is None or c.addr_mode != self.mode_implied:
            # (Only an instruction without an operand, e.g. TAY or CLC, is a
            # plain no-op when its result is already there: a load of a
            # constant that's equal to the register by coincidence, e.g.
            # 'ldx #>handler' when X already is that page, says something
            # the code relies on if the constant changes)
            return writes
        before = self.state_before(binary_addr)
        after = after_state.pessimistic
        result = set()
        for w in writes:
            if run_before is not None and not any(w in self._instruction_effects(classification.get_classification(b), b)[1] for b in run_before):
                result.add(w)
                continue
            if w in "axy":
                same = before[w].value is not None and before[w].value == after[w].value
            else:
                b, a = before[w], after[w]
                same = b in (True, False, 0, 1) and a in (True, False, 0, 1) and bool(a) == bool(b)
            if not same:
                result.add(w)
        return result

    def straight_runs(self):
        """The code, as runs of instructions (lists of binary addresses, in
        address order) that the code runs straight through: each ends at
        the end of a block (e.g. RTS or JMP), or before an instruction that
        other code jumps or branches to (or an entry point), since that might
        come from code with other values in its registers and memory. (A JSR
        doesn't end a run. Strictly, a run ends before any instruction
        whose label something refers to, e.g. code that modifies it.)"""
        labels = session.current().labels.labels
        explicit_entry_points = self.explicit_entry_points
        # (Looked up directly, for speed)
        classifications = session.current().classifications.classifications
        b2r_int = movemanager.b2r_int
        inside = classification.INSIDE_A_CLASSIFICATION
        run = []
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if c is None or c is inside or not c.is_code(binary_addr):
                    if run:
                        yield run
                        run = []
                    binary_addr += 1 if c is None or c is inside else c.length()
                    continue
                label = labels.get(b2r_int(binary_addr))
                if run and ((label is not None and label.references) or binary_addr in explicit_entry_points):
                    yield run
                    run = []
                run.append(binary_addr)
                binary_addr += c.length()
                if c.is_block_end():
                    yield run
                    run = []
            if run:
                yield run
                run = []

    def memory_write(self, binary_addr):
        """The MemoryWrite for the instruction at binary_addr, if it writes
        memory (or might: a JSR, whose subroutine could write anywhere),
        otherwise None. A value is known only if it's known for certain
        (the pessimistic state)."""
        memory_binary = session.current().memory.binary
        c = classification.get_classification(binary_addr)
        if memory_binary[binary_addr] == 0x20:
            # JSR (see the docstring)
            return MemoryWrite(binary_addr, None)
        mnemonic = c.mnemonic.upper()
        is_store = mnemonic in self._STORE_MNEMONICS
        if not is_store and mnemonic not in self._READ_MODIFY_WRITE_MNEMONICS:
            return None
        if c.addr_mode == Cpu6502.mode_accumulator:
            return None
        if c.addr_mode == Cpu6502.mode_zp:
            target = memory_binary[binary_addr + 1]
        elif c.addr_mode == Cpu6502.mode_addr:
            target = memory_binary[binary_addr + 1] + 256 * memory_binary[binary_addr + 2]
        else:
            # Indexed or indirect: the address isn't known
            return MemoryWrite(binary_addr, None, read_modify_write=not is_store)
        if not is_store:
            return MemoryWrite(binary_addr, target, read_modify_write=True)
        state = self.cpu_states[binary_addr]
        pessimistic = None if state is None else state.pessimistic
        reg = self._STORE_MNEMONICS[mnemonic]
        if mnemonic == "STZ":
            return MemoryWrite(binary_addr, target, 0)
        if pessimistic is None:
            return MemoryWrite(binary_addr, target, reg=reg)
        if mnemonic == "SAX":
            a, x = pessimistic['a'].value, pessimistic['x'].value
            return MemoryWrite(binary_addr, target, None if a is None or x is None else a & x)
        # (A store doesn't change the register, so the state after it is
        # the state it stores)
        return MemoryWrite(binary_addr, target, pessimistic[reg].value, reg, pessimistic[reg].get_previous_load_imm_operand())

    def pointer_loads(self, binary_addr, ptr, value, limit=32):
        """Where the pointer at 'ptr' in zero page was set to 'value' (which
        what's known before the instruction at binary_addr says it is) with
        immediate loads, e.g. 'lda #<table : sta ptr : lda #>table : sta
        ptr+1': the binary addresses of the operands of the loads of its low
        and high bytes, as a pair, or None if they aren't both found. They're
        looked for in the code that runs on into the instruction, back as
        far as the first write whose address isn't known, or a JSR to a
        subroutine that may write a byte of the pointer not found yet (one
        that's known not to, e.g. OSWRCH, or a subroutine in the code that
        doesn't, is stepped over), or 'limit' instructions back, and the
        stores found last must have stored the bytes of 'value'. Giving the operands expressions, e.g. '<table',
        names the pointer's value."""
        memory_binary = session.current().memory.binary
        wanted = {ptr: value & 0xff, (ptr + 1) & 0xff: value >> 8}
        found = {}
        b = binary_addr
        for _ in range(limit):
            # (The instruction before, if it runs on into this one)
            for length in (1, 2, 3):
                before = b - length
                c = classification.get_classification(before) if before >= 0 else None
                if isinstance(c, self.Opcode) and c.length() == length:
                    break
            else:
                return None
            state = self.cpu_states[before]
            if c.is_block_end() or state is None or state.always_branch:
                return None
            b = before
            write = self.memory_write(b)
            if write is None:
                continue
            if write.target is None and memory_binary[b] == 0x20:
                # (A call that doesn't write the bytes still to be found is
                # stepped over, see _note_call_zero_page())
                written = self.call_zero_page_written.get(b)
                if written is not None and not any(address in written for address in wanted if address not in found):
                    continue
                return None
            if write.target is None:
                return None
            if write.target in wanted and write.target not in found:
                operand = write.value_operand
                if (write.value != wanted[write.target] or operand is None or memory_binary[operand] != wanted[write.target]
                        or self.is_operand_modified(operand - 1)):
                    return None
                found[write.target] = operand
                if len(found) == 2:
                    return found[ptr], found[(ptr + 1) & 0xff]
        return None

    def name_pointer_loads(self, binary_addr, ptr, value):
        """Write the immediate loads that set the pointer at 'ptr' to 'value'
        before the instruction at binary_addr (see pointer_loads()), if
        they're found, as the low and high bytes of the label there, e.g.
        'lda #<table' and 'lda #>table' (unless they have expressions
        already). Returns whether they were found."""
        loads = self.pointer_loads(binary_addr, ptr, value)
        if loads is None:
            return False
        for operand, make in zip(loads, (maker.make_lo, maker.make_hi)):
            label = disassembly.get_label(value, operand, binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            classification.add_expression(operand, make(label), force=False)
        return True

    def memory_writes(self, run):
        """The MemoryWrite for each instruction in the run (see
        straight_runs()) that writes memory, in order."""
        for binary_addr in run:
            write = self.memory_write(binary_addr)
            if write is not None:
                yield write

    # Regex searching (shared by the 6502, 6510 and 65C02)
    def pre_trace_with_regex(self):
        """Call the pre-trace function of each regex snippet (see
        snippets6502.py) for each of its matches in the loaded data, e.g. to
        add entry points for the code it recognises. A string in place of
        the function is an inline comment for the start of the match.

        The snippets are tried in order, and bytes one match covers aren't
        matched again. Each match's entry points are traced before the next
        match is looked at, so a match that turns out to start in the middle
        of an instruction can be rejected (SnippetRejected), and is then
        left for others to match, and ignored after tracing too (see
        rejected_snippet_matches). Effect patterns are left for
        find_entry_points_from_effects()."""
        # Make a byte array of memory
        memory_binary = session.current().memory.binary
        bytes_array = bytes([0 if x is None else x for x in memory_binary])
        loaded = memorymanager.loaded_ranges()

        # Remember which bytes are auto commented via a regex so we don't comment the same bytes again with a different regex.
        found_already = [False]*65536

        # for each snippet
        for index, details in enumerate(session.current().snippets):
            if details.pre_trace_function is None or getattr(details.pattern, "is_effect", False):
                continue

            # Find all matches (just in the loaded data)
            for match in (m for start, end in loaded for m in details.pattern.whole_pattern.finditer(bytes_array, start, end)):
                binary_addr = match.start()
                length = match.end() - match.start()

                # Check if any of the bytes are already commented on
                if any(found_already[binary_addr:binary_addr+length]):
                    continue

                move_id = session.current().moves.move_id_for_binary_addr[binary_addr]
                binary_loc = memorymanager.BinaryLocation(binary_addr, move_id)

                # Mark these bytes as True, already commented on
                found_already[binary_addr:binary_addr+length] = [True]*length
                helper = SnippetHelper(memory_binary, binary_loc, match, details.pattern.labels)
                if isinstance(details.pre_trace_function, str):
                    # A string means just add an inline comment
                    disassembly.comment_binary(helper.get_start_loc(), details.pre_trace_function, align=Align.INLINE, auto_generated=True)
                else:
                    try:
                        if details.pre_trace_parameter is None:
                            details.pre_trace_function(helper)
                        else:
                            details.pre_trace_function(helper, details.pre_trace_parameter)
                    except SnippetRejected:
                        # It starts in the middle of an instruction (or data),
                        # or the function rejected it, so the post trace
                        # function ignores it too, and other snippets can
                        # match its bytes
                        found_already[binary_addr:binary_addr+length] = [False]*length
                        self.rejected_snippet_matches.add((index, binary_addr))
                        continue

                # Trace from the match's entry points now, so the next match
                # is checked against the code they lead to
                self.trace_entry_points()

    def post_trace_with_regex(self):
        """Call the post-trace function of each regex snippet for each of its
        matches (except those rejected before tracing), once the code is
        traced and analysed, so it can use the CPU states (e.g. for comments
        and expressions). As before tracing, bytes one match covers aren't
        matched again. Then the same for the effect patterns
        (post_trace_effects()). Then comment the loops that copy or fill
        that nothing else has (comment_copy_loops()), and those that search
        (comment_search_loops()). (Before the snippets,
        the small counted loops, pushes of memory and loops forever, see
        comment_count_loops().)"""
        # First, loops that call subroutines or shift a number a number of
        # times, pushes and pulls of memory, and loops forever, that the
        # code analyses haven't commented (see countloops6502.py), before a
        # snippet says less (e.g. acornhelpers.py's 'print message')
        self.comment_count_loops()

        # Make a byte array of memory
        memory_binary = session.current().memory.binary
        bytes_array = bytes([0 if x is None else x for x in memory_binary])
        loaded = memorymanager.loaded_ranges()

        # Remember which bytes are auto commented via a regex so we don't comment the same bytes again with a different regex.
        found_already = [False]*65536

        # for each snippet
        for index, details in enumerate(session.current().snippets):
            if details.post_trace_function is None or getattr(details.pattern, "is_effect", False):
                continue

            # Find all matches (just in the loaded data)
            for match in (m for start, end in loaded for m in details.pattern.whole_pattern.finditer(bytes_array, start, end)):
                binary_addr = match.start()
                length = match.end() - match.start()

                # Ignore a match rejected before tracing
                if (index, binary_addr) in self.rejected_snippet_matches:
                    continue

                # Check if any of the bytes are already commented on
                if any(found_already[binary_addr:binary_addr+length]):
                    continue

                move_id = session.current().moves.move_id_for_binary_addr[binary_addr]
                binary_loc = memorymanager.BinaryLocation(binary_addr, move_id)

                # Mark these bytes as True, already commented on
                found_already[binary_addr:binary_addr+length] = [True]*length
                helper = SnippetHelper(memory_binary, binary_loc, match, details.pattern.labels)

                if isinstance(details.post_trace_function, str):
                    # A string means just add an inline comment
                    disassembly.comment_binary(helper.get_start_loc(), details.post_trace_function, align=Align.INLINE, auto_generated=True)
                else:
                    if details.post_trace_parameter is None:
                        details.post_trace_function(helper)
                    else:
                        details.post_trace_function(helper, details.post_trace_parameter)


        # Then the effect patterns' matches, as last found (see
        # find_entry_points_from_effects())
        self.post_trace_effects()

        # Then the loops that only copy or fill that none of those commented
        # (see combineloops6502.py)
        self.comment_copy_loops()

        # And loops that search that the snippets didn't, and ones that
        # compare two numbers of several bytes (see search6502.py)
        self.comment_search_loops()
        self.comment_compare_loops()

    def find_entry_points_from_effects(self):
        """Find the matches of the effect patterns (see effectpattern.py),
        and call each new match's pre-trace function (which can add entry
        points). The matches are kept for post_trace_effects(), so the last
        call's are those for the code as finally traced. Then find the jump
        tables (see find_jump_tables())."""
        self.find_effect_matches()
        self.find_jump_tables()

    def find_effect_matches(self):
        """Find the matches of the effect patterns, and call each new match's
        pre-trace function (see find_entry_points_from_effects())."""
        memory_binary = session.current().memory.binary
        bytes_array = None
        for index, details in enumerate(session.current().snippets):
            if not getattr(details.pattern, "is_effect", False):
                continue
            if bytes_array is None:
                bytes_array = bytes([0 if x is None else x for x in memory_binary])
            matches = effectpattern.find_matches(self, details.pattern, bytes_array)
            self.effect_matches[index] = matches
            if details.pre_trace_function is None:
                continue
            for match in matches:
                key = (index, match.key())
                if key in self.effect_matches_seen:
                    continue
                self.effect_matches_seen.add(key)
                helper = EffectHelper(memory_binary, match, matches)
                if isinstance(details.pre_trace_function, str):
                    disassembly.comment_binary(helper.get_start_loc(), details.pre_trace_function, align=Align.INLINE, auto_generated=True)
                    continue
                try:
                    if details.pre_trace_parameter is None:
                        details.pre_trace_function(helper)
                    else:
                        details.pre_trace_function(helper, details.pre_trace_parameter)
                except SnippetRejected:
                    self.rejected_snippet_matches.add(key)

    # ********************************************************************************************
    # What's known at labels: joining the states of the ways in

    # How many times the set of values of a register or a byte of zero page
    # can grow at a label before it's widened (see
    # CpuStateDisposition.widen(), so loops are worked out quickly: a loop
    # counter's values are exact if the loop runs fewer times than this)
    JOIN_WIDEN_AFTER = 32
    # (And after growing this many times, it's taken that the states there
    # are going round in a circle: see _join_states_once())
    JOIN_GOING_ROUND_AFTER = 2 * JOIN_WIDEN_AFTER

    # The instructions that write to an address they're given (zero page or
    # absolute, not indexed), for modified_addresses()
    _WRITE_MNEMONICS = {"sta", "stx", "sty", "stz", "inc", "dec", "asl", "lsr", "rol", "ror", "trb", "tsb",
                        "sax", "slo", "rla", "sre", "rra", "dcp", "isc"}

    def modified_addresses(self):
        """The runtime addresses that the traced code writes to directly (e.g.
        'sta $1234' or 'inc $70'; not indexed or indirect writes), as a set:
        e.g. the operand of an instruction that the code changes."""
        result = set()
        memory_binary = session.current().memory.binary
        for range_start, range_end in memorymanager.loaded_ranges():
            for b in range(range_start, range_end):
                c = classification.get_classification(b)
                if isinstance(c, self.Opcode) and c.mnemonic.lower() in self._WRITE_MNEMONICS:
                    if c.addr_mode == self.mode_zp:
                        result.add(memory_binary[b + 1])
                    elif c.addr_mode == self.mode_addr:
                        result.add(memorymanager.get_u16_binary(b + 1))
        return result

    def is_operand_modified(self, binary_addr, length=1):
        """Whether the traced code writes to any of the 'length' bytes of the
        operand of the instruction at binary_addr (see
        modified_addresses()), so the operand in the binary isn't
        necessarily its value when the instruction runs (self-modifying
        code)."""
        if self.modified is None:
            return False
        runtime_addr = movemanager.b2r(BinaryAddr(binary_addr))
        return any(((runtime_addr + 1 + i) & 0xffff) in self.modified for i in range(length))

    def calculate_cpu_states(self):
        """Work out what's known after each instruction (see
        Cpu.calculate_cpu_states(), which goes straight through the code,
        forgetting what's known for certain at each label). Then, unless
        config.set_join_states_at_labels(False), work out what's known for
        certain again, joining the ways into each label (see
        join_states_at_labels()). An immediate operand that the code writes
        to (see is_operand_modified()) is taken not to be known."""
        self.modified = self.modified_addresses()
        self._untracked_zero_page = self.untracked_zero_page()
        self.expression_addrs = self._addresses_in_expressions()
        # (Tracing again from the entry points found from what the code does
        # often finds nothing new, e.g. a vector's handler that's already
        # traced, and then the states would be worked out again just the
        # same)
        inputs = self._state_inputs()
        if inputs == self.state_inputs:
            return
        self.state_inputs = None
        self.instruction_info_cache = {}
        self.instruction_effects_cache = {}
        try:
            super().calculate_cpu_states()
            if config.get_join_states_at_labels():
                self.join_states_at_labels()
        finally:
            self.instruction_info_cache = None
            self.instruction_effects_cache = None
        self.state_inputs = inputs

    def _state_inputs(self):
        """Everything the CPU states depend on but the memory (which doesn't
        change once it's loaded), as a value that can be compared: where
        each classification is and what it is, each label and what refers
        to it, the entry points given, the addresses that expressions name,
        the moves, the code that writes to operands, the bytes of zero page
        that aren't tracked, what subroutines declare they leave, the
        subroutine hooks and the config. (See calculate_cpu_states(), which
        doesn't work out the states again if none of these has changed.)"""
        classifications = session.current().classifications.classifications
        b2r_int = movemanager.b2r_int
        placed = []
        code_addrs = set()      # The runtime addresses of the bytes of the code
        for range_start, range_end in memorymanager.loaded_ranges():
            b = range_start
            while b < range_end:
                c = classifications[b]
                if c is None or c is classification.INSIDE_A_CLASSIFICATION:
                    b += 1
                    continue
                length = c.length()
                is_code = c.is_code(b)
                placed.append((b, c if isinstance(c, self.Opcode) else type(c), length, is_code))
                if is_code:
                    for i in range(length):
                        code_addrs.add(b2r_int(b + i))
                b += length
        # (Only the labels in the code matter)
        labels = tuple((addr, tuple((int(ref.binary_addr), ref.move_id) for ref in label.references))
                       for addr, label in sorted(session.current().labels.labels.items()) if addr in code_addrs)
        declared = tuple(sorted((addr, tuple(sorted(preserved)), tuple(sorted(values.items())), None if zero_page is None else tuple(sorted(zero_page)))
                                for addr, (preserved, values, zero_page) in self.declared_exits().items()))
        return (tuple(placed), labels, frozenset(self.explicit_entry_points), frozenset(self.expression_addrs),
                len(session.current().moves.move_definitions), None if self.modified is None else frozenset(self.modified),
                frozenset(self._untracked_zero_page), tuple(session.current().disassembly.io_ranges), declared,
                tuple(sorted(getattr(self, "subroutine_hooks", {}).items())),
                config.get_join_states_at_labels(), config.get_subroutine_summaries(), config.get_subroutine_entry_states(),
                config.get_brk_returns(), tuple(self.brk_return_ranges))

    def known_before(self, run, j):
        """What's known for certain (a CpuStateDisposition) just before the
        instruction run[j] in a straight run (see straight_runs()): from
        join_states_at_labels() if it's used, otherwise what's known after
        the instruction before it in the run (nothing at the start of a
        run)."""
        if self.states_before is not None:
            state = self.states_before.get(run[j])
            return CpuStateDisposition() if state is None else state
        if j == 0:
            return CpuStateDisposition()
        return self.cpu_states[run[j - 1]].pessimistic

    _PUSH_MNEMONICS = {"pha", "php", "phx", "phy"}
    _PULL_MNEMONICS = {"pla", "plp", "plx", "ply"}
    # (Instructions that write nothing to the registers or flags, whose
    # _instruction_effects() are 'reads everything')
    _CONTROL_MNEMONICS = {"bpl", "bmi", "bvc", "bvs", "bcc", "bcs", "bne", "beq", "bra", "jmp", "jsr", "rts"}

    def _node_at(self, runtime_addr, move_id, node_set):
        """The instruction (binary address in node_set) that a jump, call or
        branch to runtime_addr from code in move_id reaches, or None."""
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr & 0xffff), move_id)
        if binary_addr is None:
            binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr & 0xffff))
        return binary_addr if binary_addr in node_set else None

    # ********************************************************************************************
    # What's known about zero page

    # The addresses in zero page whose values aren't tracked (I/O: see
    # untracked_zero_page())
    UNTRACKED_ZERO_PAGE = frozenset()

    # The mnemonics that read memory into a register, by register; those
    # that do arithmetic or a compare with it (as with an immediate operand:
    # see update_zero_page()); those that store a register (STZ stores 0);
    # and those that change memory that update_zero_page() works out
    _ZP_LOADS = {"lda": "a", "ldx": "x", "ldy": "y"}
    _ZP_OPERAND_UPDATES = {"and", "ora", "eor", "adc", "sbc", "cmp", "cpx", "cpy", "bit"}
    _ZP_STORES = {"sta": "a", "stx": "x", "sty": "y", "stz": None}
    _ZP_CHANGES = {"inc", "dec", "asl", "lsr", "rol", "ror"}

    def untracked_zero_page(self):
        """The addresses in zero page whose values aren't tracked, as a set:
        those in an I/O range (see io_range()), whose values can change by
        themselves, those in the session's extras["untracked_zero_page"]
        (e.g. the C64's processor port at 0 and 1, see commodore.py), and
        UNTRACKED_ZERO_PAGE."""
        result = set(self.UNTRACKED_ZERO_PAGE)
        result.update(session.current().extras.get("untracked_zero_page", ()))
        for start, end in session.current().disassembly.io_ranges:
            result.update(range(start, min(end, 0x100)))
        return result

    def _addresses_used(self, disposition, c, binary_addr):
        """The addresses the instruction at binary_addr (classification c)
        may read or write, as a set, worked out from what the disposition
        knows (the index, or the pointer in zero page), or 'any' if they
        could be anywhere (an indirect operand whose pointer isn't known),
        or None if it doesn't use memory."""
        memory_binary = session.current().memory.binary
        mode = c.addr_mode
        if mode in (self.mode_implied, self.mode_immediate, self.mode_accumulator, self.mode_offset):
            return None
        if c.mnemonic.lower() in ("jmp", "jsr"):
            return None

        def indexed(base, reg, wrap):
            possible = disposition[reg].possible
            if possible == valuesets.FULL:
                return set((base + v) & wrap for v in range(0x100))
            return set((base + v) & wrap for v in valuesets.values(possible))

        if mode == self.mode_zp:
            return {memory_binary[binary_addr + 1]}
        if mode == self.mode_zp_indexed_x:
            return indexed(memory_binary[binary_addr + 1], "x", 0xff)
        if mode == self.mode_zp_indexed_y:
            return indexed(memory_binary[binary_addr + 1], "y", 0xff)
        if mode == self.mode_indirect_indexed:
            pointer = disposition.pointer(memory_binary[binary_addr + 1])
            return "any" if pointer is None else indexed(pointer, "y", 0xffff)
        if mode == self.mode_indirect_zp:
            pointer = disposition.pointer(memory_binary[binary_addr + 1])
            return "any" if pointer is None else {pointer}
        if mode == self.mode_indexed_indirect:
            x = disposition["x"].value
            pointer = None if x is None else disposition.pointer((memory_binary[binary_addr + 1] + x) & 0xff)
            return "any" if pointer is None else {pointer}
        if mode in (self.mode_indirect_addr, self.mode_indexed_abs):
            return None
        base = memorymanager.get_u16_binary(binary_addr + 1)
        if mode == self.mode_abs_indexed_x:
            return indexed(base, "x", 0xffff)
        if mode == self.mode_abs_indexed_y:
            return indexed(base, "y", 0xffff)
        return {base}

    def _zero_page_opcode_info(self, c):
        """For update_zero_page() and zero_page_snapshot(), what they need
        to know about an opcode (kept on it): (its mnemonic in lower case,
        whether it reads its operand as a value, whether it writes its
        operand, whether zero_page_snapshot() is needed)."""
        try:
            return c.zero_page_info
        except AttributeError:
            pass
        mnemonic = c.mnemonic.lower()
        memory_operand = c.addr_mode not in (self.mode_accumulator, self.mode_implied)
        reads = mnemonic in self._ZP_LOADS or mnemonic in self._ZP_OPERAND_UPDATES
        writes = (mnemonic in self._ZP_STORES or mnemonic == "sax"
                  or (mnemonic.upper() in self._READ_MODIFY_WRITE_MNEMONICS and memory_operand))
        snapshot = mnemonic in self._ZP_OPERAND_UPDATES or (mnemonic in ("rol", "ror") and memory_operand)
        c.zero_page_info = (mnemonic, reads, writes, snapshot)
        return c.zero_page_info

    def zero_page_snapshot(self, c, binary_addr, state):
        """Copies of the versions of the state that the instruction's usual
        update changes (see CpuState.dispositions), before it, if
        update_zero_page() needs them: for arithmetic, compares and BIT,
        which need A or the register before the update, and ROL and ROR of
        memory, which need C, with a byte of zero page whose values are
        known. Otherwise None."""
        if not self._zero_page_opcode_info(c)[3]:
            return None
        dispositions = state.dispositions
        for d in dispositions:
            if d.zp:
                addresses = self._addresses_used(d, c, binary_addr)
                if addresses is not None and addresses != "any" and len(addresses) == 1 and next(iter(addresses)) in d.zp:
                    return tuple(d.copy() for d in dispositions)
        return None

    def _may_use_zero_page(self, c, binary_addr):
        """Whether the instruction could read or write zero page at all: a
        zero page operand, an absolute one that is (or, indexed, reaches)
        zero page, or a pointer (which could point there)."""
        mode = c.addr_mode
        if mode in (self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y,
                    self.mode_indirect_indexed, self.mode_indirect_zp, self.mode_indexed_indirect):
            return True
        if mode == self.mode_addr:
            return c.mnemonic.lower() not in ("jmp", "jsr") and memorymanager.get_u16_binary(binary_addr + 1) < 0x100
        if mode in (self.mode_abs_indexed_x, self.mode_abs_indexed_y):
            base = memorymanager.get_u16_binary(binary_addr + 1)
            return base < 0x100 or base + 0xff > 0xffff
        return False

    def update_zero_page(self, c, binary_addr, state, before=None):
        """What the instruction at binary_addr (classification c) does to
        what's known about zero page, and what it learns from it, in both
        versions of the state (see CpuStateDisposition.zp), after its usual
        update (see Opcode.update_cpu_state()):

        - a load (LDA, LDX, LDY) from a byte whose values are known gives
          the register those values, with N and Z from them;
        - AND, ORA, EOR, ADC, SBC, CMP, CPX, CPY and BIT with a byte whose
          value is known work as they do with an immediate operand (BIT also
          sets N and V from bits 7 and 6 of it);
        - a store (STA, STX, STY, STZ) to a known byte gives it the
          register's values (or 0), and INC, DEC, ASL, LSR, ROL and ROR
          change its values, with N, Z (and C) from the result;
        - any other write, and one whose address isn't known (e.g. 'sta
          table,x' with X not known, or through a pointer that isn't known),
          forgets the bytes it may write.

        Bytes in I/O aren't tracked (see untracked_zero_page()). 'before' is
        from zero_page_snapshot()."""
        mnemonic, reads, writes, _ = self._zero_page_opcode_info(c)
        if not (reads or writes) or not self._may_use_zero_page(c, binary_addr):
            return
        untracked = getattr(self, "_untracked_zero_page", None)
        if untracked is None:
            untracked = self.untracked_zero_page()
        for i, d in enumerate(state.dispositions):
            pre = None if before is None else before[i]
            # (What the instruction used: the state before it, as far as
            # the index and the pointer go, hasn't changed, since loads and
            # arithmetic don't change the index register they use)
            addresses = self._addresses_used(d, c, binary_addr)
            if addresses is None:
                continue
            zp_addresses = set(range(0x100)) if addresses == "any" else set(a for a in addresses if a < 0x100)
            single = next(iter(addresses)) if addresses != "any" and len(addresses) == 1 else None
            known = d.zp.get(single) if single is not None and single < 0x100 and single not in untracked else None
            if reads and known is not None:
                if mnemonic in self._ZP_LOADS:
                    d.set_result(self._ZP_LOADS[mnemonic], known)
                elif valuesets.value(known) is not None and pre is not None:
                    # (Worked out from before the instruction, as with an
                    # immediate operand, then put in place of what its
                    # usual update gave)
                    worked_out = pre.copy()
                    self._operand_update(worked_out, mnemonic, binary_addr, valuesets.value(known))
                    for reg in "axy":
                        d[reg].possible = worked_out[reg].possible
                    for flag in "nvzc":
                        d[flag] = worked_out[flag]
                    if mnemonic in ("cmp", "cpx", "cpy"):
                        d.z_from, d.n_from, d.c_from = worked_out.z_from, worked_out.n_from, worked_out.c_from
            if not writes:
                continue
            if mnemonic in self._ZP_STORES and single is not None and single < 0x100 and single not in untracked:
                reg = self._ZP_STORES[mnemonic]
                self._set_zero_page(d, single, valuesets.exact(0) if reg is None else d[reg].possible)
            elif mnemonic in self._ZP_CHANGES and known is not None:
                if mnemonic in ("inc", "dec"):
                    result = valuesets.rotate(known, 1 if mnemonic == "inc" else -1)
                    carry = d.carry()
                else:
                    carry_in = (pre if pre is not None else d).carry()
                    result, carry = {"asl": lambda: valuesets.asl(known), "lsr": lambda: valuesets.lsr(known),
                                     "rol": lambda: valuesets.rol(known, carry_in), "ror": lambda: valuesets.ror(known, carry_in)}[mnemonic]()
                self._set_zero_page(d, single, result)
                d['n'] = valuesets.n_flag(result)
                d['z'] = valuesets.z_flag(result)
                if mnemonic not in ("inc", "dec"):
                    d['c'] = carry
            elif not zp_addresses.isdisjoint(d.zp):
                d.zp = {a: possible for a, possible in d.zp.items() if a not in zp_addresses}

    @staticmethod
    def _set_zero_page(d, address, possible):
        """Say that the byte of zero page at 'address' has the set of values
        'possible' in d (leaving it out if it could be anything)."""
        if possible == valuesets.FULL:
            if address in d.zp:
                d.zp = {a: v for a, v in d.zp.items() if a != address}
        else:
            d.zp = dict(d.zp)
            d.zp[address] = possible

    def _operand_update(self, d, mnemonic, binary_addr, value):
        """AND, ORA, EOR, ADC, SBC, CMP, CPX, CPY or BIT with a byte of zero
        page whose value is known (see update_zero_page()), on 'd' (the
        state before the instruction): as with an immediate operand (BIT
        also setting N and V from it)."""
        if mnemonic == "and":
            d.update_AND_immediate(binary_addr, value)
        elif mnemonic == "ora":
            d.update_ORA_immediate(binary_addr, value)
        elif mnemonic == "eor":
            d.update_EOR_immediate(binary_addr, value)
        elif mnemonic in ("adc", "sbc"):
            d.adc_sbc_immediate(binary_addr, mnemonic == "sbc", value)
        elif mnemonic in ("cmp", "cpx", "cpy"):
            reg = {"cmp": "a", "cpx": "x", "cpy": "y"}[mnemonic]
            d.compare_immediate(binary_addr, reg, value)
            # (What the compare says about the register, as after CMP #n)
            d.z_from = ((reg,), value, BinaryAddr(binary_addr))
            d.n_from = (reg,) if value == 0 else None
            d.c_from = (reg, value)
        elif mnemonic == "bit":
            d.bit_immediate(binary_addr, value)
            d['n'] = bool(value & 0x80)
            d['v'] = bool(value & 0x40)

    # The descriptions in a subroutine()'s on_exit that declare what it
    # leaves: a register or flag it doesn't change, and a flag's value
    _PRESERVED_DESCRIPTION = "(preserved)"
    _FLAG_VALUE_DESCRIPTIONS = {"(clear)": False, "(set)": True}

    @staticmethod
    def _register_value(description):
        """The value an on_exit description gives a register (see
        declared_exits()), if it's just a number from 0 to 255: decimal
        (e.g. '0'), or hex with '$', '&' or '0x' (e.g. '$ff'); otherwise
        None."""
        value = utils.declared_number(description)
        return value if value is not None and value <= 0xff else None

    def declared_exits(self):
        """What the subroutines given with subroutine() (see
        trace.add_subroutine()) declare they leave behind, by runtime
        address: (the registers and flags it preserves, as a set of
        'axynvdizc', the values of the registers and flags it gives, as a
        dict, and the zero page addresses it may write, as a frozenset, or
        None if that isn't given), from on_exit descriptions of exactly
        '(preserved)' (for a register or a flag), '(clear)' or '(set)' (for
        a flag), or a number (for a register: its value, see
        _register_value()), e.g. on_exit={'x': '(preserved)', 'c':
        '(clear)', 'a': '0'}, and from its zero_page_written. (E.g. acorn.mos_labels() declares that OSWRCH
        preserves A, X and Y, clears D, and writes only the OS's part of
        zero page.) Only those that declare something are included. (Worked
        out again only when a subroutine has been added since.)"""
        subroutines = session.current().trace.subroutines_list
        cached = getattr(self, "_declared_exits", None)
        if cached is not None and cached[0] == len(subroutines):
            return cached[1]
        result = {}
        for sub in subroutines:
            preserved = set()
            values = {}
            for key, description in sub.on_exit.items():
                name = str(key).lower()
                description = str(description).strip().lower()
                if name not in self._ALL_RESOURCES:
                    continue
                if description == self._PRESERVED_DESCRIPTION:
                    preserved.add(name)
                elif name in "nvdizc" and description in self._FLAG_VALUE_DESCRIPTIONS:
                    values[name] = self._FLAG_VALUE_DESCRIPTIONS[description]
                elif name in "axy" and self._register_value(description) is not None:
                    values[name] = self._register_value(description)
            zero_page = sub.zero_page_written
            if preserved or values or zero_page is not None:
                old_preserved, old_values, old_zero_page = result.get(sub.runtime_addr, (set(), {}, None))
                if old_zero_page is not None:
                    zero_page = old_zero_page if zero_page is None else old_zero_page | zero_page
                result[sub.runtime_addr] = (old_preserved | preserved, dict(old_values, **values), zero_page)
        self._declared_exits = (len(subroutines), result)
        return result

    def _declared_zero_page(self, runtime_addr):
        """The zero page addresses that the subroutine at runtime_addr is
        declared to write (see declared_exits()), as a frozenset, or None if
        that isn't declared."""
        declared = self.declared_exits().get(runtime_addr)
        return None if declared is None else declared[2]

    def subroutine_summaries(self, nodes, node_set):
        """A SubroutineSummary for each subroutine (each instruction a traced
        JSR goes to), by its binary address: what it may change, and where
        it returns (see join_states_at_labels(), which carries what it
        leaves past each call to it)."""
        move_ids = session.current().moves.move_id_for_binary_addr
        hooks = getattr(self, "subroutine_hooks", {})
        everything = set(self._ALL_RESOURCES)

        # The subroutines, and the JSRs to each
        entries = {}
        callee_of = {}
        hooked_calls = set()
        # (Kept for _written_by_subroutine() and _reads_from())
        self._hooked_calls = hooked_calls
        for b in nodes:
            c = classification.get_classification(b)
            if isinstance(c, self.OpcodeJsr):
                target_runtime = c.target(b)
                target = self._node_at(target_runtime, move_ids[b], node_set)
                callee_of[b] = target
                if target_runtime in hooks:
                    # (The hook says where it goes on after the call)
                    hooked_calls.add(b)
                if target is not None:
                    summary = entries.setdefault(target, SubroutineSummary(target))
                    if target_runtime in hooks:
                        summary.valid = False

        # Each one's body, returns, tail calls and calls, where each of its
        # instructions goes next, and whether it may write to the stack
        edges = {}
        for entry, summary in entries.items():
            depth = {entry: 0}
            todo = [entry]
            edges[entry] = summary_edges = {}
            stack_writes = False
            unknown_writes = False
            tsx = False
            while todo and summary.valid:
                b = todo.pop()
                d = depth[b]
                c = classification.get_classification(b)
                mnemonic = c.mnemonic.lower()
                if b != entry and b in entries:
                    # (Into another subroutine: a tail call)
                    if d != 0:
                        summary.valid = False
                    summary.tail_calls.add(b)
                    continue
                summary.body.add(b)
                if mnemonic in self._PUSH_MNEMONICS:
                    d += 1
                elif mnemonic in self._PULL_MNEMONICS:
                    d -= 1
                    if d < 0:
                        summary.valid = False
                        break
                if mnemonic == "rts":
                    if d != 0:
                        summary.valid = False
                        break
                    summary.returns.append(b)
                    continue
                if mnemonic == "brk":
                    brk_returns = self.brk_returns(b)
                    if brk_returns is False:
                        # (It doesn't return: e.g. an error. The way ends here)
                        summary_edges[b] = []
                        continue
                    if brk_returns is True:
                        # (It returns two bytes on, having run an interrupt
                        # routine, which may write anywhere in zero page)
                        summary.zp_written = None
                        following = [b + 2] if b + 2 in node_set else [None]
                        summary_edges[b] = following
                        for f in following:
                            if f is None:
                                summary.valid = False
                            elif f not in depth:
                                depth[f] = d
                                todo.append(f)
                            elif depth[f] != d:
                                summary.valid = False
                        continue
                if isinstance(c, self.OpcodeJmpInd) or (mnemonic == "jmp" and c.addr_mode == self.mode_indexed_abs):
                    # (A jump through a vector, to code that isn't known,
                    # which is taken to return to the caller)
                    if d != 0:
                        summary.valid = False
                        break
                    summary.external_exits.append((b, None))
                    summary_edges[b] = []
                    continue
                if mnemonic in ("txs", "rti", "brk") or isinstance(c, self.OpcodeReturn) or c.addr_mode == self.mode_indexed_abs:
                    summary.valid = False
                    break
                if mnemonic == "tsx":
                    tsx = True
                if mnemonic not in self._CONTROL_MNEMONICS:
                    if self._effects_unknown(c, b):
                        stack_writes = True
                        summary.zp_written = None
                    else:
                        written_memory = self._memory_written(c, b)
                        if written_memory == "unknown":
                            unknown_writes = True
                        elif written_memory is not None and written_memory[0] <= 0x1ff and written_memory[1] >= 0x100:
                            stack_writes = True
                        # (The bytes of zero page it may write)
                        if written_memory == "unknown" or (written_memory is not None and written_memory[1] > 0xffff):
                            summary.zp_written = None
                        elif written_memory is not None and written_memory[0] < 0x100 and summary.zp_written is not None:
                            summary.zp_written.update(range(written_memory[0], min(written_memory[1], 0xff) + 1))
                # Where it goes next
                runtime = movemanager.b2r(BinaryAddr(b))
                following = []
                if isinstance(c, self.OpcodeConditionalBranch):
                    if self.cpu_states[b] is not None and self.cpu_states[b].always_branch:
                        # (Always taken, from what's known going straight
                        # through the code, so it never runs on: e.g. into
                        # another subroutine, with something still pushed)
                        following = [self._node_at(c.target(b), move_ids[b], node_set)]
                    else:
                        following = [b + c.length(), self._node_at(c.target(b), move_ids[b], node_set)]
                elif isinstance(c, self.OpcodeJmpAbs) or mnemonic == "bra":
                    following = [self._node_at(c.target(b), move_ids[b], node_set)]
                    if following == [None] and isinstance(c, self.OpcodeJmpAbs) and self._outside_binary(c.target(b)):
                        # (A jump to code outside the binary, e.g. an OS
                        # routine, which is taken to return to the caller)
                        if d != 0:
                            summary.valid = False
                            break
                        summary.external_exits.append((b, c.target(b)))
                        summary_edges[b] = []
                        continue
                elif isinstance(c, self.OpcodeJsr):
                    summary.calls.append((b, callee_of[b]))
                    if b in hooked_calls:
                        # (Where the hook says the code goes on: e.g. after a
                        # string. Nowhere if the subroutine doesn't return)
                        cont = self.jsr_continuations.get(b, b + c.length())
                        following = [] if cont is None else [cont]
                    else:
                        following = [b + c.length()]
                elif not c.is_block_end():
                    following = [b + c.length()]
                else:
                    summary.valid = False
                    break
                summary_edges[b] = following
                for f in following:
                    if f is None or f not in node_set:
                        summary.valid = False
                        break
                    if f in depth:
                        if depth[f] != d:
                            summary.valid = False
                            break
                    else:
                        depth[f] = d
                        todo.append(f)
            # (A write through a pointer could go to the stack only if the
            # subroutine has found out where the stack is)
            summary.touches_stack = stack_writes or (tsx and unknown_writes)
            summary.pushes = max(depth.values())
            summary.call_depths = {b: depth[b] for b, _ in summary.calls if b in depth}

        # Which are valid (a call to an invalid one, or a tail call to one,
        # makes the caller invalid), and which may write to the stack, with
        # their callees and tail calls (until it settles, for subroutines
        # that call each other). (A subroutine outside the code, e.g. an OS
        # routine, is taken not to write to its caller's part of the stack.)
        changed = True
        while changed:
            changed = False
            for summary in entries.values():
                valid = summary.valid
                touches_stack = summary.touches_stack
                zp_written = None if summary.zp_written is None else set(summary.zp_written)
                for jsr, callee in summary.calls:
                    if jsr in hooked_calls:
                        # (A subroutine with a hook, whose effects are what
                        # its subroutine() declares, as for one outside the
                        # binary)
                        callee = None
                    if callee is not None:
                        valid = valid and entries[callee].valid
                        touches_stack = touches_stack or entries[callee].touches_stack
                        callee_zp = entries[callee].zp_written
                    else:
                        # (Code outside the binary may write anywhere, unless
                        # its subroutine() says where)
                        callee_zp = self._declared_zero_page(classification.get_classification(jsr).target(jsr))
                    zp_written = None if zp_written is None or callee_zp is None else zp_written | callee_zp
                for t in summary.tail_calls:
                    valid = valid and entries[t].valid
                    touches_stack = touches_stack or entries[t].touches_stack
                    t_zp = entries[t].zp_written
                    zp_written = None if zp_written is None or t_zp is None else zp_written | t_zp
                for _, target in summary.external_exits:
                    t_zp = None if target is None else self._declared_zero_page(target)
                    zp_written = None if zp_written is None or t_zp is None else zp_written | t_zp
                # (No more than its own subroutine() says it may write)
                declared_zp = self._declared_zero_page(movemanager.b2r(BinaryAddr(summary.entry)))
                if declared_zp is not None:
                    zp_written = set(declared_zp) if zp_written is None else zp_written & declared_zp
                if valid != summary.valid or touches_stack != summary.touches_stack or zp_written != summary.zp_written:
                    summary.valid = valid
                    summary.touches_stack = touches_stack
                    summary.zp_written = zp_written
                    changed = True

        # What each may change, given what its callees and tail calls
        # change (until it settles)
        for summary in entries.values():
            summary.written = set() if summary.valid else set(everything)
        changed = True
        while changed:
            changed = False
            for summary in entries.values():
                if summary.valid:
                    written = self._written_by_subroutine(summary, edges[summary.entry], entries, callee_of)
                    if written != summary.written:
                        summary.written = written
                        changed = True
        self.jsr_callees = callee_of
        return entries

    def _outside_binary(self, runtime_addr):
        """Whether nothing is loaded at runtime_addr (e.g. an OS routine's
        address, for a program that calls the OS)."""
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr & 0xffff))
        return binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr, 1)

    # Where a register is copied to, by a transfer instruction
    _TRANSFERS = {"tax": ("a", "x"), "tay": ("a", "y"), "txa": ("x", "a"), "tya": ("y", "a")}
    _PUSHED = {"pha": "a", "phx": "x", "phy": "y", "pla": "a", "plx": "x", "ply": "y"}
    _FLAGS = frozenset("nvdizc")

    def _effects_unknown(self, c, binary_addr):
        """Whether what the instruction does isn't known (see
        _instruction_effects())."""
        reads, writes, _ = self._instruction_effects(c, binary_addr)
        return not writes and reads == self._ALL_RESOURCES

    def _memory_written(self, c, binary_addr):
        """The runtime addresses the instruction may write (first, last), or
        'unknown' for an indirect operand, or None if it doesn't write
        memory. Once what's known before each instruction has been worked
        out (see join_states_at_labels()), an index or a pointer that's known
        narrows it (see _narrowed_operand_range()): e.g. 'sta $c0,y' writes
        $c0 to $cb if Y is 0 to $0b."""
        mnemonic = c.mnemonic.lower()
        if mnemonic in ("sta", "stx", "sty", "stz", "sax") or (mnemonic.upper() in self._READ_MODIFY_WRITE_MNEMONICS and c.addr_mode not in (self.mode_accumulator, self.mode_implied)):
            result = self._memory_operand_range(c, binary_addr)
            if self.states_before is not None:
                narrowed = self._narrowed_operand_range(c, binary_addr)
                if narrowed is not None:
                    result = narrowed
            return result
        return None

    def _narrowed_operand_range(self, c, binary_addr):
        """The runtime addresses the instruction may use (first, last), from
        what's known before it (see state_before()), for an indexed or
        indirect operand: with an index whose possible values are known
        (e.g. 'sta $c0,y' with Y 0 to $0b uses $c0 to $cb; with zero page
        indexing, if it doesn't wrap round), or through a pointer in zero
        page whose value is known (e.g. 'sta ($70),y' with $70 and $71
        holding $0400 uses $0400 to $04ff, or less if Y is known); or None if
        that's no narrower than _memory_operand_range()."""
        mode = c.addr_mode
        before = self.state_before(binary_addr)
        memory_binary = session.current().memory.binary

        def index_range(register):
            possible = before[register].possible
            if possible == valuesets.FULL:
                return 0, 0xff
            values = valuesets.values(possible)
            return values[0], values[-1]

        if mode in (self.mode_zp_indexed_x, self.mode_zp_indexed_y):
            lo, hi = index_range("x" if mode == self.mode_zp_indexed_x else "y")
            base = memory_binary[binary_addr + 1]
            if (lo, hi) == (0, 0xff) or base + hi > 0xff:
                return None
            return (base + lo, base + hi)
        if mode in (self.mode_abs_indexed_x, self.mode_abs_indexed_y):
            lo, hi = index_range("x" if mode == self.mode_abs_indexed_x else "y")
            if (lo, hi) == (0, 0xff):
                return None
            base = memorymanager.get_u16_binary(binary_addr + 1)
            return (base + lo, base + hi)
        if mode == self.mode_indirect_indexed:
            ptr = before.pointer(memory_binary[binary_addr + 1])
            if ptr is None:
                return None
            lo, hi = index_range("y")
            return (ptr + lo, ptr + hi)
        if mode == self.mode_indirect_zp:
            ptr = before.pointer(memory_binary[binary_addr + 1])
            return None if ptr is None else (ptr, ptr)
        return None

    def _written_by_subroutine(self, summary, edges, entries, callee_of):
        """The registers and flags that may be different when the subroutine
        returns (see SubroutineSummary.written), given what its callees and
        tail calls change.

        Works out, at each of its instructions, which registers still hold
        the value they had at the entry (e.g. X after 'txa : pha : ... : pla
        : tax' does), which flags are still as they were, and what's in each
        thing it has pushed (a register's value at the entry, or the flags
        with those that were still as they were): until they don't change,
        taking at each instruction only what all the ways in agree on. One
        that isn't as it was at a return, or before a tail call, or that the
        tail call changes, is written. What it has pushed is forgotten (so
        pulling it gets nothing back) at a write to the stack, or a call to
        a subroutine that may write to it (see SubroutineSummary.touches_stack).
        A call to code outside the binary (e.g. an OS routine) changes
        everything but what its subroutine() declares it preserves (see
        declared_exits()), and what the subroutine itself is declared to
        preserve isn't written."""
        regs = "axy"
        flags_all = self._FLAGS
        everything = set(self._ALL_RESOURCES)
        declared = self.declared_exits()

        def join(s1, s2):
            holds = tuple(h1 if h1 == h2 else None for h1, h2 in zip(s1[0], s2[0]))
            stack = []
            for t1, t2 in zip(s1[2], s2[2]):
                if t1 == t2:
                    stack.append(t1)
                elif isinstance(t1, frozenset) and isinstance(t2, frozenset):
                    stack.append(t1 & t2)
                else:
                    stack.append(None)
            return (holds, s1[1] & s2[1], tuple(stack))

        def not_as_at_entry(state):
            return {r for r, h in zip(regs, state[0]) if h != r} | (flags_all - state[1])

        entry = summary.entry
        external_exits = dict(summary.external_exits)
        states = {entry: (tuple(regs), flags_all, ())}
        todo = [entry]
        written = set()
        while todo:
            b = todo.pop()
            holds, flags, stack = states[b]
            holds = dict(zip(regs, holds))
            flags = set(flags)
            stack = list(stack)
            c = classification.get_classification(b)
            mnemonic = c.mnemonic.lower()
            if mnemonic == "rts":
                written |= not_as_at_entry(states[b])
                continue
            if mnemonic in ("pha", "phx", "phy"):
                stack.append(holds[self._PUSHED[mnemonic]])
            elif mnemonic == "php":
                # (Flags are pushed as the set of those still as they were)
                stack.append(frozenset(flags))
            elif mnemonic in ("pla", "plx", "ply"):
                pulled = stack.pop()
                holds[self._PUSHED[mnemonic]] = pulled if isinstance(pulled, str) else None
                flags -= {"n", "z"}
            elif mnemonic == "plp":
                pulled = stack.pop()
                flags = set(pulled) if isinstance(pulled, frozenset) else set()
            elif mnemonic in self._TRANSFERS:
                source, dest = self._TRANSFERS[mnemonic]
                holds[dest] = holds[source]
                flags -= {"n", "z"}
            elif mnemonic == "brk":
                # (One that returns gives back the registers and flags, and
                # what's on the stack; one that doesn't has no way on)
                pass
            elif isinstance(c, self.OpcodeJsr):
                callee = None if b in self._hooked_calls else callee_of[b]
                if callee is None:
                    # (Outside the code: e.g. an OS routine, which may change
                    # anything it isn't declared to preserve. Or one with a
                    # hook, which is the same)
                    callee_written = everything - declared.get(c.target(b), (set(), {}, None))[0]
                else:
                    callee_written = entries[callee].written
                for r in regs:
                    if r in callee_written:
                        holds[r] = None
                flags -= callee_written
                if callee is not None and entries[callee].touches_stack:
                    stack = [None] * len(stack)
            elif mnemonic not in self._CONTROL_MNEMONICS:
                if self._effects_unknown(c, b):
                    holds = dict.fromkeys(regs)
                    flags = set()
                    stack = [None] * len(stack)
                else:
                    _, w, _ = self._instruction_effects(c, b)
                    for r in regs:
                        if r in w:
                            holds[r] = None
                    flags -= w
                    written_memory = self._memory_written(c, b)
                    if written_memory is not None and (written_memory == "unknown" or (written_memory[0] <= 0x1ff and written_memory[1] >= 0x100)):
                        if written_memory != "unknown" or summary.touches_stack:
                            stack = [None] * len(stack)
            after = (tuple(holds[r] for r in regs), frozenset(flags), tuple(stack))
            if b in external_exits:
                # (A jump out of the code, taken to return to the caller,
                # changing all but what the target is declared to preserve)
                target = external_exits[b]
                written |= not_as_at_entry(after) | (everything - (set() if target is None else declared.get(target, (set(), {}, None))[0]))
            for f in edges.get(b, []):
                if f != entry and f in entries:
                    # (A tail call)
                    written |= not_as_at_entry(after) | entries[f].written
                    continue
                old = states.get(f)
                new = after if old is None else join(old, after)
                if new != old:
                    states[f] = new
                    todo.append(f)
        # (Less what its subroutine() declares it preserves)
        return written - declared.get(movemanager.b2r(BinaryAddr(entry)), (set(), {}, None))[0]

    def _note_call_zero_page(self, summaries):
        """Keep, for each JSR (by binary address), the zero page addresses
        its call may write (see SubroutineSummary.zp_written, and what a
        subroutine outside the binary is declared to write: see
        _declared_zero_page()), as a set, or None if it could be anywhere:
        for pointer_loads(), after the states are worked out."""
        result = {}
        for jsr, callee in self.jsr_callees.items():
            if callee is not None and callee in summaries and summaries[callee].valid:
                result[jsr] = summaries[callee].zp_written
            else:
                target = movemanager.b2r(BinaryAddr(callee)) if callee is not None else classification.get_classification(jsr).target(jsr)
                result[jsr] = self._declared_zero_page(target)
        self.call_zero_page_written = result

    def _loop_zero_page(self, nodes, ways_in, summaries):
        """For each instruction that starts a loop (one that a branch from
        it or after it goes back to), the bytes of zero page that what's
        known about can be kept there, as a set (or None for all of them):
        those that the loop (the instructions from it to the last branch
        back to it) may write, or uses as a pointer ('(ptr),y', '(ptr)' or
        '(ptr,x)'). The others are forgotten (see join_states_at_labels()),
        since a loop that reads a byte that nothing in it writes is likely
        to be waiting for an interrupt to change it, e.g. 'loop: lda flag :
        bmi loop'. A call in the loop writes what its subroutine writes (see
        SubroutineSummary.zp_written), and one to code outside the binary
        (or one that's not understood) could write anything."""
        memory_binary = session.current().memory.binary
        result = {}
        node_list = list(nodes)
        index = {b: i for i, b in enumerate(node_list)}
        for b, ways in ways_in.items():
            back = [p for p, kind in (ways or []) if kind in ("taken", "jump") and p >= b
                    and not isinstance(classification.get_classification(p), self.OpcodeJsr)]
            if not back:
                continue
            keep = set()
            for p in node_list[index[b]:index[max(back)] + 1]:
                c = classification.get_classification(p)
                if isinstance(c, self.OpcodeJsr):
                    callee = self.jsr_callees.get(p)
                    if callee is not None and callee in summaries:
                        callee_zp = summaries[callee].zp_written
                    else:
                        # (Outside the binary: what its subroutine() says)
                        callee_zp = self._declared_zero_page(c.target(p)) if callee is None else None
                    if callee_zp is None:
                        keep = None
                        break
                    keep |= callee_zp
                    continue
                if c.mnemonic.lower() in self._CONTROL_MNEMONICS:
                    # (A branch or jump writes nothing)
                    continue
                if c.addr_mode in (self.mode_indirect_indexed, self.mode_indirect_zp, self.mode_indexed_indirect):
                    pointer = memory_binary[p + 1]
                    keep.update((pointer, (pointer + 1) & 0xff))
                    if c.addr_mode == self.mode_indexed_indirect:
                        keep = None
                        break
                if self._effects_unknown(c, p):
                    keep = None
                    break
                written = self._memory_written(c, p)
                if written == "unknown":
                    continue
                if written is not None and written[0] < 0x100:
                    keep.update(range(written[0], min(written[1], 0xff) + 1))
            result[b] = keep
        return result

    def join_states_at_labels(self):
        """Work out what's known for certain after each instruction, joining
        what's known at labels (see _join_states_once()). Then, with
        subroutine summaries, work out again what each subroutine may write
        (see subroutine_summaries()), now that indexes and pointers are known
        (see _memory_written()): e.g. that 'sta $c0,y' in a loop with Y 0 to
        $0b doesn't write to the stack, so that what a caller saved there
        is still there after the call. If that's narrower for any of them,
        work out what's known again, with that."""
        self.states_before = None
        nodes, node_set, summaries = self._join_states_once()
        if not config.get_subroutine_summaries():
            return

        def memory_effects(summaries):
            return {entry: (summary.valid, summary.touches_stack, None if summary.zp_written is None else frozenset(summary.zp_written))
                    for entry, summary in summaries.items()}

        narrowed = self.subroutine_summaries(nodes, node_set)
        if memory_effects(narrowed) != memory_effects(summaries):
            self._join_states_once(narrowed)

    def _join_states_once(self, summaries=None):
        """Work out what's known for certain (the pessimistic state) after
        each instruction again, so that at a label it's what all the ways in
        agree on, rather than nothing.

        The ways into an instruction are the instruction before it, if the
        code runs on from it, and, if the instruction has a label, the
        branches to it, and (with config.set_subroutine_entry_states(True),
        the default) the JSRs, JMPs and BRAs to it. What's known on a
        branch's way in is what's known before the branch, with its flag set
        as it is when it's taken (see
        OpcodeConditionalBranch.taken_disposition()): e.g. after 'cmp #7 :
        bcc ok', A is less than 7 at 'ok'. On a JSR's, JMP's or BRA's, it's
        what's known before it: so what's known at the start of a
        subroutine is what all the calls to it agree on (e.g. that Y is 0,
        if every call does 'ldy #0' first). (Each way in is found from the
        label's references.)

        Nothing is known for certain at an instruction where code can come
        from somewhere else: an entry point (e.g. from entry(), a vector or
        code_ptr()), a label that an expression names (its address could be
        used to get there), a label that something other than a branch (or a
        JSR, JMP or BRA) refers to, or one nothing refers to (e.g. from
        label()), a label reached from another move, or an instruction after
        data. So a subroutine that's also called from code that py8dis
        doesn't see (e.g. other programs calling a ROM's routines) needs an
        entry() for its address. With config.set_subroutine_entry_states(False),
        nothing is known at the target of a JSR, JMP or BRA either. Code
        after an instruction that code jumps into the middle of (the BIT
        trick) is handled as before: see Opcode.update_cpu_state().

        The states are worked out until they don't change (loops go round
        until the states at their labels settle), with growing sets of values
        widened after they've grown JOIN_WIDEN_AFTER times. The optimistic state isn't
        changed.

        'summaries' is what subroutines leave behind, if it's been worked
        out already (see subroutine_summaries()). Returns the instructions
        (binary addresses, in address order, and as a set) and the
        summaries."""
        labels = session.current().labels.labels
        move_ids = session.current().moves.move_id_for_binary_addr
        expression_addrs = self.expression_addrs

        # The instructions, in address order
        nodes = []
        for range_start, range_end in memorymanager.loaded_ranges():
            for b in range(range_start, range_end):
                if self.cpu_states[b] is not None:
                    c = classification.get_classification(b)
                    if isinstance(c, self.Opcode) and c.is_code(b):
                        nodes.append(BinaryAddr(b))
        node_set = set(nodes)

        # The ways into each instruction: (instruction, 'fall', 'taken' or
        # 'jump'), or None for an instruction where nothing is known. (With
        # config.set_subroutine_entry_states(True), a JSR, JMP or BRA to it
        # is a 'jump': see the docstring)
        entry_states = config.get_subroutine_entry_states()
        # A call to a subroutine with a hook goes on where the hook says,
        # e.g. after the string that follows it (or nowhere: None), as a
        # 'fall' from the JSR, so what's known after the call goes on there
        hooks = getattr(self, "subroutine_hooks", {})
        hooked_continuation = {}
        continued_from = collections.defaultdict(list)
        for b in nodes:
            c = classification.get_classification(b)
            if isinstance(c, self.OpcodeJsr) and c.target(b) in hooks and b in self.jsr_continuations:
                cont = self.jsr_continuations[b]
                hooked_continuation[b] = cont
                if cont is not None and cont in node_set:
                    continued_from[cont].append(b)
        ways_in = {}
        previous = None
        for b in nodes:
            ways = []
            if (previous is not None and previous + classification.get_classification(previous).length() == b and not classification.get_classification(previous).is_block_end()
                    and hooked_continuation.get(previous, b) == b):
                ways.append((previous, "fall"))
            elif previous is not None and previous + 2 == b and isinstance(classification.get_classification(previous), self.OpcodeBrk) and self.brk_returns(previous) is True:
                # (A BRK that returns two bytes on: see brk_returns())
                ways.append((previous, "brk"))
            for p in continued_from.get(b, ()):
                if (p, "fall") not in ways:
                    ways.append((p, "fall"))
            previous = b
            runtime_addr = movemanager.b2r(BinaryAddr(b))
            if runtime_addr in labels:
                label = labels[runtime_addr]
                if (b in self.explicit_entry_points or runtime_addr in expression_addrs or not label.references):
                    ways = None
                else:
                    for ref in label.references:
                        ref_addr = ref.binary_addr
                        c = classification.get_classification(ref_addr)
                        if isinstance(c, self.OpcodeConditionalBranch):
                            kind = "taken"
                        elif entry_states and (isinstance(c, (self.OpcodeJsr, self.OpcodeJmpAbs)) or c.mnemonic.lower() == "bra"):
                            kind = "jump"
                        else:
                            kind = None
                        if (ref_addr not in node_set or kind is None
                                or c.target(ref_addr) != runtime_addr or ref.move_id != move_ids[b]):
                            ways = None
                            break
                        if (ref_addr, kind) not in ways:
                            ways.append((ref_addr, kind))
            if ways is not None and len(ways) == 0:
                # (After data, or after a jump or return: e.g. code after a
                # subroutine hook's string)
                ways = None
            ways_in[b] = ways

        # The instructions each one leads to
        ways_out = collections.defaultdict(list)
        for b, ways in ways_in.items():
            for p, kind in ways or []:
                ways_out[p].append(b)

        empty = CpuStateDisposition()
        state_in = {}           # What's known before each instruction (None: no way in yet)
        state_after = {}        # The CpuState after it
        taken = {}              # What's known at its target if it's a branch that's taken (None: never)
        changes = collections.Counter()

        # What subroutines leave behind (see subroutine_summaries()), and
        # for each RTS, the JSRs whose way on it affects: those to the
        # subroutines it returns from, and to those that tail call them
        if summaries is None:
            summaries = self.subroutine_summaries(nodes, node_set) if config.get_subroutine_summaries() else {}
        loop_zp = self._loop_zero_page(nodes, ways_in, summaries)
        self._note_call_zero_page(summaries)
        jsrs_to = collections.defaultdict(list)
        for jsr, callee in self.jsr_callees.items():
            if callee is not None:
                jsrs_to[callee].append(jsr)
        tail_callers = collections.defaultdict(set)
        for summary in summaries.values():
            for t in summary.tail_calls:
                tail_callers[t].add(summary.entry)
        affected_by_return = collections.defaultdict(set)
        for summary in summaries.values():
            if not summary.valid:
                continue
            routines = {summary.entry}
            todo = [summary.entry]
            while todo:
                for caller in tail_callers[todo.pop()]:
                    if caller not in routines:
                        routines.add(caller)
                        todo.append(caller)
            for r in summary.returns + [b for b, _ in summary.external_exits]:
                for routine in routines:
                    affected_by_return[r].update(jsrs_to[routine])

        def exit_state(entry, visiting=()):
            """What's known at every return from the subroutine at entry (and
            the subroutines it tail calls), or None if none has been worked
            out yet."""
            summary = summaries[entry]
            result = None
            for r in summary.returns:
                s = state_in.get(r)
                if s is not None:
                    result = s if result is None else result.join(s)
            for t in summary.tail_calls:
                if t not in visiting:
                    s = exit_state(t, visiting + (entry,))
                    if s is not None:
                        result = s if result is None else result.join(s)
            for b, target in summary.external_exits:
                # (A jump out of the code, taken to return: what's known
                # before it, with what the target is declared to leave)
                s = state_in.get(b)
                if s is not None:
                    s = s.copy()
                    preserved, values, zero_page = declared.get(target, (set(), {}, None)) if target is not None else (set(), {}, None)
                    s.apply_exit(preserved, values, zero_page)
                    result = s if result is None else result.join(s)
            return result

        declared = self.declared_exits()

        def after_call(p):
            """What's known after the JSR at p returns, if what the subroutine
            leaves is known: what it doesn't change is as before the call,
            and the rest is what's known at all its returns. None if nothing
            has been worked out yet; 'unknown' if the subroutine isn't
            understood (see SubroutineSummary.valid)."""
            callee = self.jsr_callees.get(p)
            if callee is None or not summaries[callee].valid:
                return "unknown"
            before = state_in.get(p)
            at_exit = exit_state(callee)
            if before is None or at_exit is None:
                return None
            written = summaries[callee].written
            result = at_exit.copy()
            for reg in "axy":
                if reg not in written:
                    result[reg] = before[reg].copy()
            for flag in "nvdizc":
                if flag not in written:
                    value = before[flag]
                    result[flag] = None if value == "pending" else value
            # What a flag says about registers: if the subroutine sets the
            # flag, what it says at the returns; otherwise what it said
            # before the call, if the subroutine doesn't change them
            for name, flag, regs_of in (("z_from", "z", lambda v: v[0]), ("n_from", "n", lambda v: v), ("c_from", "c", lambda v: (v[0],))):
                if flag not in written:
                    value = getattr(before, name)
                    if value is not None and any(r in written for r in regs_of(value)):
                        value = None
                    setattr(result, name, value)
            # Registers known to be equal: those the subroutine doesn't
            # change that were equal before the call, and those equal at its
            # returns
            unwritten = before.equal.difference(written) if before.equal is not None else None
            result.equal = CpuStateDisposition.merged_equal(unwritten if unwritten is not None and len(unwritten) > 1 else None, at_exit.equal)
            # (And the registers and flags its subroutine() says it leaves
            # with values, e.g. C clear or A 0)
            for name, value in declared.get(movemanager.b2r(BinaryAddr(callee)), (set(), {}, None))[1].items():
                if name in "axy":
                    reg = RegState()
                    reg.value = value
                    result[name] = reg
                    result.forget_equal((name,))
                else:
                    result[name] = value
            # Zero page: what the subroutine writes is what's known at all its
            # returns (where only what it stored is known), and the rest is as
            # before the call
            zp_written = summaries[callee].zp_written
            if zp_written is not None:
                result.zp = {address: possible for address, possible in before.zp.items() if address not in zp_written}
                result.zp.update((address, possible) for address, possible in at_exit.zp.items() if address in zp_written)
            return result

        def way_state(p, kind):
            """What's known on the way from p (None: it never goes that way)."""
            if kind == "taken":
                return taken.get(p)
            if kind == "jump":
                # (A JSR, JMP or BRA changes nothing that's tracked)
                return state_in.get(p)
            if kind == "brk":
                # (A BRK that returns gives back the registers and flags,
                # but the interrupt routine it runs may write zero page)
                before = state_in.get(p)
                if before is None:
                    return None
                result = before.copy()
                result.zp = {}
                return result
            if p in self.jsr_callees:
                result = after_call(p)
                if result != "unknown":
                    return result
            after = state_after.get(p)
            if after is None or after.always_branch:
                return None
            return after.pessimistic

        def update(b):
            """Work out what's known after b, from what's known before it."""
            before = state_in[b]
            c = classification.get_classification(b)
            # (A CpuState made without its own empty dispositions, which
            # would only be replaced. Only what's known for certain is
            # worked out: 'optimistic' is the same object, and isn't used)
            state = self.CpuState.__new__(self.CpuState)
            state.pessimistic = before.copy()
            state.optimistic = state.pessimistic
            state.pessimistic_only = True
            state.always_branch = False
            state.next_instruction = None
            if isinstance(c, self.OpcodeConditionalBranch):
                taken[b] = c.taken_disposition(b, before)
            c.update_cpu_state(b, state)
            state_after[b] = state

        self.joining_states = True
        try:
            # (The lowest address first, so the code is mostly worked out
            # in order, after the ways into it)
            worklist = list(nodes)
            heapq.heapify(worklist)
            queued = set(nodes)
            first = set(nodes)
            going_round = set()     # The instructions whose states keep being widened and narrowed
            limit = 200 * len(nodes) + 1000
            unreached = iter(nodes)
            while True:
                if not worklist:
                    # An instruction that no way in reaches (e.g. after an
                    # 'ALWAYS branch', which tracing goes past anyway) is
                    # taken to start with nothing known, as code after data
                    # is, and the states are worked out on from there
                    b = next((b for b in unreached if b not in state_in), None)
                    if b is None:
                        break
                    ways_in[b] = None
                    heapq.heappush(worklist, b)
                    queued.add(b)
                limit -= 1
                if limit < 0:
                    utils.warn("working out what's known at labels didn't settle, so it's what's known going straight through")
                    # (The states worked out going straight through are kept:
                    # see calculate_cpu_states())
                    return nodes, node_set, summaries
                b = heapq.heappop(worklist)
                queued.discard(b)
                ways = ways_in[b]
                if ways is None:
                    new = empty
                else:
                    new = None
                    for p, kind in ways:
                        s = way_state(p, kind)
                        if s is not None:
                            # (The states aren't changed once they're
                            # worked out, so one way in's needn't be copied)
                            new = s if new is None else new.join(s)
                if new is None:
                    # (No way in reaches it yet)
                    continue
                if b in loop_zp and loop_zp[b] is not None:
                    # (At the start of a loop, only the bytes of zero page
                    # that the loop writes or uses as pointers are known: see
                    # _loop_zero_page())
                    new = new.copy()
                    new.zp = {address: possible for address, possible in new.zp.items() if address in loop_zp[b]}
                old = state_in.get(b)
                if b in first:
                    first.discard(b)
                elif old is not None:
                    if b in going_round:
                        # (Something here has kept growing long after it was
                        # widened, so the states here are going round in a
                        # circle: widened, then narrowed again the next time
                        # round by the branches out of a loop (e.g. 'cpy #$40
                        # : bcc loop : beq next : cpy #$80 : bcc loop'), then
                        # growing and widened again. So from now on what's
                        # new is joined with what was known, and what's
                        # known here only ever shrinks, so it settles.
                        # Elsewhere, a widened set is still narrowed the
                        # next time round, e.g. to the index's real range)
                        new = old.join(new, keep_pending=True)
                    if CpuStateDisposition.same(old, new):
                        # (Nothing has changed)
                        continue
                    # (Each register and byte of zero page is widened once
                    # its set has grown JOIN_WIDEN_AFTER times here, so one
                    # that keeps growing, e.g. a counter in zero page that an
                    # inner loop increments, doesn't widen the others)
                    widen = []
                    for resource in old.grown(new):
                        changes[b, resource] += 1
                        if changes[b, resource] > self.JOIN_WIDEN_AFTER:
                            widen.append(resource)
                    for resource in widen:
                        if changes[b, resource] > self.JOIN_GOING_ROUND_AFTER:
                            going_round.add(b)
                    if widen:
                        new = old.widen(new, widen)
                state_in[b] = new
                update(b)
                successors = ways_out[b]
                returns_to = affected_by_return.get(b)
                if returns_to:
                    # (A return whose state changed: the ways on from the
                    # calls to its subroutine)
                    successors = list(successors)
                    for jsr in returns_to:
                        successors.extend(ways_out[jsr])
                for successor in successors:
                    if successor not in queued:
                        queued.add(successor)
                        heapq.heappush(worklist, successor)
        finally:
            self.joining_states = False

        # What's known for certain before each instruction (see known_before())
        self.states_before = state_in

        # What subroutines leave behind, for their 'On Exit' notes (see
        # comment_subroutine_notes()): (summary, what's known at all its
        # returns), by its entry
        self.subroutine_exits = {entry: (summary, exit_state(entry)) for entry, summary in summaries.items() if summary.valid}

        # What's known for certain after each instruction (nothing, after
        # one that no way in reaches, e.g. after an 'ALWAYS branch')
        for b in nodes:
            after = state_after.get(b)
            if after is None:
                self.cpu_states[b].pessimistic = empty.copy()
                self.cpu_states[b].always_branch = False
            else:
                self.cpu_states[b].pessimistic = after.pessimistic
                self.cpu_states[b].always_branch = after.always_branch
                if b in self.jsr_callees:
                    # (What's known after the call returns)
                    returned = after_call(b)
                    if returned is not None and returned != "unknown":
                        self.cpu_states[b].pessimistic = returned
        return nodes, node_set, summaries

    # ********************************************************************************************
    # Jump tables

    # The instructions that use the stack, which mustn't come between the
    # pushes of the RTS trick and its RTS
    _STACK_MNEMONICS = {"pha", "php", "pla", "plp", "phx", "phy", "plx", "ply", "jsr", "txs", "rti", "brk"}

    def find_jump_tables(self):
        """Find the jump tables that the code uses with an index whose
        possible values are known (see CpuStateDisposition), and mark their
        entries as the addresses of code (as code_ptr() does: the code is
        traced, and each entry is written as its label). E.g. with
        'cmp #7 : bcs bad : asl : tax' before it, X is 0, 2, ... or 12, so
        the table has 7 entries. The ways the code can jump through a table:

        - the RTS trick: 'lda hi,x : pha : lda lo,x : pha : rts', where each
          entry is the address minus 1;
        - storing the address and jumping through it: 'lda lo,x : sta ptr :
          lda hi,x : sta ptr+1 : jmp (ptr)';
        - storing the address in the operand of a JSR or JMP that follows;
        - storing the address in a vector that a 'jmp (vector)' elsewhere
          jumps through (e.g. OS 1.20's 'lda lc4aa,x : sta l035d : lda
          lc4ab,x : sta l035e', for its 'jmp (l035d)'), if the code uses the
          vector for nothing else (see _vector_jump_tables());
        - the 65C02's 'jmp (table,x)'.

        The low and high bytes can be in tables of their own, or together
        as words (the high table one byte after the low one). Only code in
        one straight run counts (see straight_runs()), or for the RTS trick,
        the run before it too, if the code runs on from it (e.g. into an RTS
        that a branch also goes to, to return). A table isn't marked
        if any of its bytes is already classified, or has an expression
        (e.g. the control file marked it), if its entries overlap, if any
        entry points into the table, or inside an instruction or data, or if
        the index has more than MAX_JUMP_TABLE_ENTRIES possible values. Each
        table is marked only once (see jump_tables_marked). Turned off with
        config.set_find_jump_tables(False)."""
        if not config.get_find_jump_tables():
            return
        previous_run = None
        for run in self.straight_runs():
            # (The run before it, if the code runs on from it into this one,
            # past a label: e.g. into an RTS that's also a branch's target)
            previous_c = None if previous_run is None else classification.get_classification(previous_run[-1])
            runs_on = previous_c is not None and previous_run[-1] + previous_c.length() == run[0] and not previous_c.is_block_end()
            before = previous_run if runs_on else []
            previous_run = run
            for i, binary_addr in enumerate(run):
                c = classification.get_classification(binary_addr)
                if binary_addr in self.jump_tables_marked or not isinstance(c, self.Opcode):
                    continue
                mnemonic = c.mnemonic.lower()
                table = None
                if mnemonic == "rts":
                    table = self._rts_jump_table(run, i)
                    if table is None and before and self.states_before is not None:
                        # (The pushes can be in the run before, which runs on
                        # into this one: what's known before each
                        # instruction there is from all the ways in, so the
                        # index is as well known as in one run)
                        table = self._rts_jump_table(before + run, len(before) + i)
                elif mnemonic == "jmp" and c.addr_mode == self.mode_indirect_addr and not self.is_operand_modified(binary_addr, 2):
                    table = self._stored_jump_table(run, i, memorymanager.get_u16_binary(binary_addr + 1))
                elif mnemonic in ("jmp", "jsr") and c.addr_mode == self.mode_addr:
                    # (Its own operand, if code before it stores there)
                    table = self._stored_jump_table(run, i, (movemanager.b2r(BinaryAddr(binary_addr)) + 1) & 0xffff)
                elif mnemonic == "jmp" and c.addr_mode == self.mode_indexed_abs and not self.is_operand_modified(binary_addr, 2):
                    table = self._indexed_jump_table(run, i)
                if table is None:
                    continue
                lo_table, hi_table, reg, values, offset = table
                if values is None:
                    reason = "unknown index"
                elif len(values) > self.MAX_JUMP_TABLE_ENTRIES:
                    reason = "too many"
                else:
                    reason = self._mark_jump_table(binary_addr, lo_table, hi_table, values, offset)
                if reason is None:
                    self.jump_tables_marked.add(binary_addr)
                    self.jump_table_candidates.pop(binary_addr, None)
                else:
                    self.jump_table_candidates[binary_addr] = (lo_table, hi_table, reg, values, offset, reason)
        self._vector_jump_tables()

    def _jump_vectors(self):
        """The vectors that the code jumps through, and uses for nothing
        else, by runtime address: how many 'jmp (vector)'s there are through
        each. A vector is used for something else if an
        instruction does anything with either of its bytes other than store
        to it, or load or compare it (e.g. OS 1.20's 'ldy l035e : cpy #$c5'
        to see which code it points to): e.g. 'adc vector', 'inc
        vector+1' or 'lda vector,x', or using it as a pointer in zero page
        ('lda (vector),y'). (An access with an index from somewhere before
        it, or through another pointer, isn't looked at.)"""
        memory_binary = session.current().memory.binary
        # (What can be done with a vector, at its address)
        allowed = ("sta", "stx", "sty", "lda", "ldx", "ldy", "cmp", "cpx", "cpy", "bit")
        vectors = {}
        others = set()
        for binary_addr in sorted(self.traced_entry_points):
            if binary_addr > 0xffff:
                continue
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                continue
            mode = c.addr_mode
            mnemonic = c.mnemonic.lower()
            if mode in (self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y, self.mode_indexed_indirect,
                        self.mode_indirect_indexed, self.mode_indirect_zp):
                operand = memory_binary[binary_addr + 1]
            elif mode in (self.mode_addr, self.mode_abs_indexed_x, self.mode_abs_indexed_y, self.mode_indirect_addr, self.mode_indexed_abs):
                operand = memorymanager.get_u16_binary(binary_addr + 1)
            else:
                continue
            if mnemonic == "jmp" and mode == self.mode_indirect_addr:
                vectors[operand] = vectors.get(operand, 0) + 1
                continue
            if mnemonic in allowed and mode in (self.mode_zp, self.mode_addr):
                continue
            if mnemonic == "jmp" or mnemonic == "jsr":
                continue
            if mode in (self.mode_indexed_indirect, self.mode_indirect_indexed, self.mode_indirect_zp):
                # (A pointer in zero page: both its bytes are read)
                others.update(((operand - 1) & 0xff, operand, (operand + 1) & 0xff))
            else:
                others.update((operand, (operand - 1) & 0xffff))
        return {vector: n for vector, n in vectors.items() if vector not in others}

    def _vector_jump_tables(self):
        """Mark the jump tables whose entries the code stores in a vector
        that a 'jmp (vector)' jumps through (see find_jump_tables() and
        _jump_vectors()): the stores to both bytes of the vector are found
        as for a JMP through it in the same run (see _stored_jump_table()),
        from the second of them. Unlike the others, one that can't be marked
        isn't suggested (see suggest_jump_tables())."""
        vectors = self._jump_vectors()
        if not vectors:
            return
        memory_binary = session.current().memory.binary
        hex = config.get_assembler().hex
        for run in self.straight_runs():
            for i, binary_addr in enumerate(run):
                if binary_addr in self.jump_tables_marked:
                    continue
                c = classification.get_classification(binary_addr)
                if not isinstance(c, self.Opcode) or c.mnemonic.lower() not in ("sta", "stx", "sty"):
                    continue
                if c.addr_mode == self.mode_zp:
                    address = memory_binary[binary_addr + 1]
                elif c.addr_mode == self.mode_addr:
                    address = memorymanager.get_u16_binary(binary_addr + 1)
                else:
                    continue
                for vector in (address, (address - 1) & 0xffff):
                    if vector not in vectors:
                        continue
                    table = self._stored_jump_table(run, i + 1, vector)
                    if table is None:
                        continue
                    lo_table, hi_table, reg, values, offset = table
                    if values is None or len(values) > self.MAX_JUMP_TABLE_ENTRIES:
                        continue
                    how = " (for the {0} through {1})".format("JMP" if vectors[vector] == 1 else "JMPs", hex(vector))
                    if self._mark_jump_table(binary_addr, lo_table, hi_table, values, offset, how=how) is None:
                        self.jump_tables_marked.add(binary_addr)
                    break

    def _last_change(self, run, i, reg):
        """The index in the run of the last instruction before run[i] that
        changes 'reg' ('a', 'x' or 'y'), or None."""
        for j in range(i - 1, -1, -1):
            c = classification.get_classification(run[j])
            if c.reg_changes[reg] in "AOT":
                return j
        return None

    def _table_load(self, run, j):
        """If run[j] loads a register from a table, indexed by X or Y (e.g.
        'lda table,x'), (the table's runtime address, the index register),
        otherwise None."""
        c = classification.get_classification(run[j])
        if c.mnemonic.lower() not in ("lda", "ldx", "ldy") or c.addr_mode not in (self.mode_abs_indexed_x, self.mode_abs_indexed_y):
            return None
        if self.is_operand_modified(run[j], 2):
            # (Code changes the table's address)
            return None
        return memorymanager.get_u16_binary(run[j] + 1), "x" if c.addr_mode == self.mode_abs_indexed_x else "y"

    def _index_values(self, run, j, reg):
        """The values the index register 'reg' could have at run[j], if
        anything is known about it, otherwise None."""
        r = self.known_before(run, j)[reg]
        if r.possible == valuesets.FULL:
            return None
        values = r.possible_values()
        return values if values else None

    def _two_loads(self, run, j_lo, j_hi):
        """The table loads run[j_lo] (the low bytes) and run[j_hi] (the high
        bytes), as (low table, high table, index register, its possible
        values or None if they aren't known), if they're both loads from
        tables with the same index register, which doesn't change between
        them, otherwise None."""
        if j_lo is None or j_hi is None:
            return None
        lo_load = self._table_load(run, j_lo)
        hi_load = self._table_load(run, j_hi)
        if lo_load is None or hi_load is None or lo_load[1] != hi_load[1]:
            return None
        reg = lo_load[1]
        j, k = min(j_lo, j_hi), max(j_lo, j_hi)
        for m in range(j + 1, k):
            if classification.get_classification(run[m]).reg_changes[reg] in "AOT":
                return None
        return lo_load[0], hi_load[0], reg, self._index_values(run, j, reg)

    def _rts_jump_table(self, run, i):
        """The table of the RTS trick ending at the RTS run[i] (see
        find_jump_tables()), as (low table, high table, index register,
        index values or None, offset), or None. The high byte is pushed first."""
        pushes = []
        for j in range(i - 1, -1, -1):
            mnemonic = classification.get_classification(run[j]).mnemonic.lower()
            if mnemonic == "pha":
                pushes.append(j)
                if len(pushes) == 2:
                    break
            elif mnemonic in self._STACK_MNEMONICS:
                return None
        if len(pushes) != 2:
            return None
        push_lo, push_hi = pushes
        loads = self._two_loads(run, self._last_change(run, push_lo, "a"), self._last_change(run, push_hi, "a"))
        if loads is None:
            return None
        return loads + (1,)

    def _stored_jump_table(self, run, i, target):
        """The table whose entry the code before run[i] stores at target and
        target+1 (runtime addresses), for run[i] to jump through (see
        find_jump_tables()), as (low table, high table, index register,
        index values or None, offset), or None. Between each store and run[i] there mustn't be a
        JSR, or a store whose address isn't known (an indexed or indirect
        one)."""
        stores = {}
        for j in range(i - 1, -1, -1):
            c = classification.get_classification(run[j])
            mnemonic = c.mnemonic.lower()
            if mnemonic == "jsr":
                break
            if mnemonic in ("sta", "stx", "sty", "stz"):
                if c.addr_mode == self.mode_zp:
                    address = session.current().memory.binary[run[j] + 1]
                elif c.addr_mode == self.mode_addr:
                    address = memorymanager.get_u16_binary(run[j] + 1)
                else:
                    break
                for byte in (0, 1):
                    if address == (target + byte) & 0xffff and byte not in stores:
                        if mnemonic == "stz":
                            # (It stores 0, not an entry from a table)
                            return None
                        stores[byte] = (j, mnemonic[2])
                if len(stores) == 2:
                    break
        if len(stores) != 2:
            return None
        (j_lo, reg_lo), (j_hi, reg_hi) = stores[0], stores[1]
        loads = self._two_loads(run, self._last_change(run, j_lo, reg_lo), self._last_change(run, j_hi, reg_hi))
        if loads is None:
            return None
        return loads + (0,)

    def _indexed_jump_table(self, run, i):
        """The table of the 65C02's 'jmp (table,x)' at run[i], as (low table,
        high table, index register, index values or None, offset)."""
        table = memorymanager.get_u16_binary(run[i] + 1)
        return table, (table + 1) & 0xffff, "x", self._index_values(run, i, "x"), 0

    def _mark_jump_table(self, dispatch_binary_addr, lo_table, hi_table, values, offset, how=None):
        """Mark the jump table (see find_jump_tables()): the entries at
        lo_table + each of the values (the low bytes) and hi_table + each
        (the high bytes), with the code at each entry's address plus
        'offset'. Returns None if it was marked, otherwise why not: 'marked'
        (a byte of it is already classified or has an expression, e.g. from
        the control file), 'not loaded', 'overlaps' (an entry's bytes are
        another's), 'into table' or 'into data' (an entry points into the
        table, or inside an instruction or data). 'how' is what the comment
        before the table says it's for, if not the instruction at
        dispatch_binary_addr (e.g. ' (for the RTS at $1234)')."""
        import commands
        memory_binary = session.current().memory.binary
        entries = self._table_entries(lo_table, hi_table, values)
        if isinstance(entries, str):
            return entries
        table_bytes = set(binary_addr for entry in entries for _, binary_addr in entry)
        for (lo_runtime, lo_binary), (hi_runtime, hi_binary) in entries:
            code = ((memory_binary[hi_binary] << 8 | memory_binary[lo_binary]) + offset) & 0xffff
            code_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(code))
            if code_binary is not None and memorymanager.is_data_loaded_at_binary_addr(code_binary):
                c = classification.get_classification(code_binary)
                if code_binary in table_bytes:
                    return "into table"
                if not (c is None or c.is_code(code_binary)):
                    return "into data"
        for (lo_runtime, lo_binary), (hi_runtime, hi_binary) in entries:
            commands.code_ptr(lo_runtime, hi_runtime, offset=offset)

        # Say what the table is, before it
        dispatch = "{0} at {1}".format(classification.get_classification(dispatch_binary_addr).mnemonic.upper(),
                                       config.get_assembler().hex(movemanager.b2r(BinaryAddr(dispatch_binary_addr))))
        if how is None:
            how = " (each the address minus 1, for the {0})".format(dispatch) if offset else " (for the {0})".format(dispatch)
        n = len(entries)
        self._comment_address_table(entries, "a jump table of {0} {1}{2}".format(n, "entry" if n == 1 else "entries", how), "jump table")
        return None

    def suggest_jump_tables(self):
        """For each jump through a table that find_jump_tables() found but
        couldn't mark, print a note saying why, and if it can, the control
        file lines that would mark it.

        Where what the index can be isn't known (or it can be too many
        values), the note gives the entries the table seems to have, e.g.:

            note: &a99d: the RTS there jumps through a table (the low bytes at
            &a99e and the high bytes at &a9a7, indexed by X), but what X can be
            isn't known. It seems to have 9 entries; to mark them, put this in
            the control file:
                for i in range(9): rts_code_ptr(0xa99e + i, 0xa9a7 + i)

        The entries are those from the first index (0, or the first value
        the index can have) for as long as they look right (see
        _jump_table_entries()), and only if there are at least two: so
        nothing is suggested for a table whose first entry is already
        classified (e.g. the control file marks it, perhaps between the
        names in a command table).

        Where the index is known but the table wasn't marked because of an
        entry, the note says which, and why (see _jump_table_problem()):
        it points into data, inside an instruction, or into the table, or
        its bytes overlap another entry's. Then, if the entries before it
        look right (at least two of them), it gives the lines that would
        mark those, in case the index can't be that after all; or for a
        table of words whose index can be odd, those that would mark the
        entries for its even values.

        Nothing is said for a table that's already marked (e.g. by the
        control file), or that isn't loaded. Turned off with
        config.set_jump_table_suggestions(False)."""
        if not (config.get_find_jump_tables() and config.get_jump_table_suggestions()):
            return
        hex = config.get_assembler().hex
        for dispatch, (lo_table, hi_table, reg, values, offset, reason) in sorted(self.jump_table_candidates.items()):
            if dispatch in self.jump_tables_marked:
                continue
            where = hex(movemanager.b2r(BinaryAddr(dispatch)))
            how = self._jump_table_how(dispatch, lo_table, hi_table, reg)
            R = reg.upper()
            if reason in ("unknown index", "too many"):
                indexes = self._jump_table_entries(lo_table, hi_table, values, offset)
                if len(indexes) < 2:
                    continue
                if values is None:
                    known = "what {0} can be isn't known".format(R)
                else:
                    known = "{0} can be any of {1} values".format(R, len(values))
                utils.note("{0}: {1}, but {2}. It seems to have {3} entries; to mark them, put this in the control file:\n"
                           "    {4}".format(where, how, known, len(indexes), self._jump_table_lines(lo_table, hi_table, offset, indexes)))
            elif reason in ("overlaps", "into table", "into data"):
                problem = self._jump_table_problem(lo_table, hi_table, reg, values, offset)
                if problem is None:
                    continue
                bad, why = problem
                if values == list(range(values[0], values[-1] + 1)):
                    known = "{0} can be {1} to {2}".format(R, values[0], values[-1])
                else:
                    known = "{0} can be any of {1} values from {2} to {3}".format(R, len(values), values[0], values[-1])
                text = "{0}: {1}, and {2}, but it isn't marked: the entry for {3}={4} {5}.".format(where, how, known, R, bad, why)
                # The entries that could be marked, if the index can't be
                # what it seems
                even = [v for v in values if v % 2 == 0]
                before = [v for v in values if v < bad]
                if why.startswith("overlaps") and abs(hi_table - lo_table) == 1 and len(even) < len(values):
                    candidates, condition = even, "If {0} is always even, put this in the control file to mark the entries for its even values:".format(R)
                else:
                    candidates, condition = before, "If {0} can't be {1} or more, put this in the control file to mark the entries before it:".format(R, bad)
                if len(candidates) >= 2 and self._jump_table_entries(lo_table, hi_table, candidates, offset) == candidates:
                    text += " {0}\n    {1}".format(condition, self._jump_table_lines(lo_table, hi_table, offset, candidates))
                utils.note(text)

    def _jump_table_how(self, dispatch, lo_table, hi_table, reg):
        """How the jump at 'dispatch' (a binary address) goes through its
        table, for a note (see suggest_jump_tables()), e.g. 'the RTS there
        jumps through the table at &2097 (indexed by X)'."""
        hex = config.get_assembler().hex
        c = classification.get_classification(dispatch)
        if c.addr_mode == self.mode_indexed_abs:
            return "the JMP ({0},X) there jumps through a table".format(hex(lo_table))
        if hi_table == lo_table + 1:
            return "the {0} there jumps through the table at {1} (indexed by {2})".format(c.mnemonic.upper(), hex(lo_table), reg.upper())
        if lo_table == hi_table + 1:
            return "the {0} there jumps through the table at {1} (the high byte of each entry first, indexed by {2})".format(c.mnemonic.upper(), hex(hi_table), reg.upper())
        return "the {0} there jumps through a table (the low bytes at {1} and the high bytes at {2}, indexed by {3})".format(
            c.mnemonic.upper(), hex(lo_table), hex(hi_table), reg.upper())

    def _jump_table_problem(self, lo_table, hi_table, reg, values, offset):
        """Why a jump table whose index ('reg') can have the values given
        wasn't marked (see _mark_jump_table()), as (the index's value for the
        first entry that's wrong, and what's wrong with it, e.g. 'points to
        &2071, which is inside an instruction'), or None if no entry is (e.g.
        the table isn't loaded, or it's already marked). The entries' bytes
        are looked at first (one that overlaps an earlier entry), then where
        they point (into the table, into data, or inside an instruction or
        data), in the order of the index's values."""
        hex = config.get_assembler().hex
        memory_binary = session.current().memory.binary
        classifications = session.current().classifications.classifications
        expressions = session.current().classifications.expressions
        owners = {}
        entries = []
        for v in values:
            entry = []
            for table in (lo_table, hi_table):
                runtime_addr = table + v
                if runtime_addr > 0xffff:
                    return None
                binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
                if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    return None
                if classification.is_classified(binary_addr) or binary_addr in expressions:
                    return None
                if binary_addr in owners:
                    return v, "overlaps the one for {0}={1}".format(reg.upper(), owners[binary_addr])
                entry.append(binary_addr)
            for binary_addr in entry:
                owners[binary_addr] = v
            entries.append((v, entry))
        for v, (lo_binary, hi_binary) in entries:
            code = ((memory_binary[hi_binary] << 8 | memory_binary[lo_binary]) + offset) & 0xffff
            code_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(code))
            if code_binary is None or not memorymanager.is_data_loaded_at_binary_addr(code_binary):
                continue
            if code_binary in owners:
                return v, "points to {0}, which is in the table".format(hex(code))
            c = classifications[code_binary]
            if c is classification.INSIDE_A_CLASSIFICATION:
                start = code_binary
                while classifications[start] is classification.INSIDE_A_CLASSIFICATION:
                    start -= 1
                inside = "an instruction" if isinstance(classifications[start], self.Opcode) else "data"
                return v, "points to {0}, which is inside {1}".format(hex(code), inside)
            if c is not None and not c.is_code(code_binary):
                return v, "points to {0}, which is data".format(hex(code))
        return None

    # The documented instructions of the 6502 and the 65C02, other than BRK
    # (see _untraced_instruction())
    _DOCUMENTED_MNEMONICS = frozenset("""
        adc and asl bcc bcs beq bit bmi bne bpl bvc bvs clc cld cli clv cmp cpx cpy dec dex dey eor inc inx
        iny jmp jsr lda ldx ldy lsr nop ora pha php pla plp rol ror rti rts sbc sec sed sei sta stx sty tax
        tay tsx txa txs tya bra phx phy plx ply stz trb tsb""".split())

    # The bytes that could end the code before where other code starts (see
    # cpu.Cpu.note_untraced_code()): RTS, RTI or a zero (e.g. the end of an
    # error message after a BRK) just before it, or JMP three bytes before
    _UNTRACED_ENDS = {1: (0x60, 0x40, 0x00), 3: (0x4c, 0x6c, 0x7c)}

    def _untraced_instruction(self, binary_addr):
        """The instruction at binary_addr, for cpu.Cpu.note_untraced_code(),
        as (its length, its kind and the runtime address it goes to, or None)
        if it's a documented instruction other than BRK, otherwise None. The
        kind is 'call' (JSR), 'branch' (a conditional branch), 'branch_end'
        (BRA), 'jump' (JMP), 'end' (RTS, RTI or an indirect JMP) or
        'next'."""
        memory_binary = session.current().memory.binary
        opcode = self.opcodes.get(memory_binary[binary_addr])
        if opcode is None or memory_binary[binary_addr] == 0:
            return None
        mnemonic = opcode.mnemonic.lower()
        if mnemonic not in self._DOCUMENTED_MNEMONICS:
            return None
        length = opcode.length()
        if binary_addr + length > 0x10000 or any(memory_binary[binary_addr + i] is None for i in range(length)):
            return None
        if opcode.addr_mode == self.mode_offset:
            offset = memory_binary[binary_addr + 1]
            target = movemanager.b2r(BinaryAddr(binary_addr + 2 + (offset - 0x100 if offset >= 0x80 else offset)))
            return length, "branch_end" if mnemonic == "bra" else "branch", target
        if mnemonic == "jsr":
            return length, "call", memorymanager.get_u16_binary(binary_addr + 1)
        if mnemonic == "jmp" and opcode.addr_mode == self.mode_addr:
            return length, "jump", memorymanager.get_u16_binary(binary_addr + 1)
        if mnemonic in ("rts", "rti", "jmp"):
            return length, "end", None
        return length, "next", None

    def _call_target(self, c, binary_addr):
        """The runtime address the traced instruction c at binary_addr calls,
        if it's a JSR, otherwise None (see cpu.Cpu.note_untraced_code())."""
        if c.mnemonic.lower() == "jsr":
            return memorymanager.get_u16_binary(binary_addr + 1)
        return None

    # The kinds of instruction that just read or write memory, or change the
    # registers (see drop_traced_data())
    @property
    def _PLAIN_OPCODES(self):
        return (self.OpcodeImplied, self.OpcodeImmediate, self.OpcodeZp, self.OpcodeDataAbs)

    def _reached_other_way(self, binary_addr, length):
        """Whether code can come to any of the bytes from binary_addr some
        other way than running on into them: an entry point (see
        root_entry_points), or a jump, call or branch there (or anything but
        an instruction referring to it, e.g. a table of addresses). For
        drop_traced_data() and drop_overlaps_after_always_branches()."""
        classifications = session.current().classifications.classifications
        labels = session.current().labels.labels
        for i in range(length):
            b = binary_addr + i
            if b in self.root_entry_points or b in self.explicit_entry_points:
                return True
            runtime_addr = movemanager.b2r(BinaryAddr(b))
            label = labels.get(runtime_addr)
            if label is None:
                continue
            for ref in label.references:
                c = classifications[ref.binary_addr]
                if not isinstance(c, self.Opcode):
                    return True
                if c.could_be_call_to_subroutine() and c.target(ref.binary_addr) == runtime_addr:
                    return True
        return False

    def drop_overlaps_after_always_branches(self):
        """Take back the comments ('; overlapping: sty l0086') for the
        instructions that tracing found by running on past a conditional
        branch that's always taken (see
        OpcodeConditionalBranch.update_cpu_state()) into data that's already
        classified (e.g. a table the control file marks), since the code
        never gets there that way: e.g. the Atom kernel's 'dey : bne loop :
        beq cf6ab', then its table graphics_mode_end_pages. Called by trace()
        once the CPU states are known.

        The overlapping instructions are those from the instruction after
        each such branch, one after another, while there's one. Their comments
        are only taken back if each one's bytes are all data (not code), it
        just reads or writes memory, or changes the registers (not a branch,
        jump, call or return, whose target was traced), and code can't reach
        it some other way (see _reached_other_way()); otherwise they all
        stay."""
        classifications = session.current().classifications.classifications
        annotations = session.current().disassembly.annotations
        # The overlapping instructions' comments at each binary address
        overlaps = collections.defaultdict(list)
        for binary_loc, annotation_list in annotations.items():
            for annotation in annotation_list:
                if isinstance(annotation, OverlappingInstruction):
                    overlaps[binary_loc.binary_addr].append((binary_loc, annotation))
        if not overlaps:
            return

        def owner(binary_addr):
            """The classification the byte is part of (or None)."""
            while classifications[binary_addr] is classification.INSIDE_A_CLASSIFICATION:
                binary_addr -= 1
            return classifications[binary_addr]

        for b in sorted(self.traced_entry_points):
            c = classifications[b]
            state = self.cpu_states[b]
            if not isinstance(c, self.OpcodeConditionalBranch) or state is None or not state.always_branch:
                continue
            # The overlapping instructions after it, while there are any
            chain = []
            f = b + c.length()
            while f in overlaps:
                opcode = self.opcode_at(BinaryAddr(f))
                length = 0 if opcode is None else opcode.length()
                if (opcode is None or not isinstance(opcode, self._PLAIN_OPCODES) or opcode.is_block_end() or f + length > 0x10000
                        or any(isinstance(owner(f + i), self.Opcode) for i in range(length)) or self._reached_other_way(f, length)):
                    chain = None
                    break
                chain.append(f)
                f += length
            for f in chain or []:
                for binary_loc, annotation in overlaps.pop(f):
                    annotations[binary_loc].remove(annotation)

    def drop_traced_data(self):
        """Take back the code that tracing found by running on past a
        conditional branch that's always taken (see
        OpcodeConditionalBranch.update_cpu_state()), when it's clearly data:
        the code reads it as a table (see _table_uses()), and as code it runs
        straight into an opcode that doesn't exist (or, on the 6510, one
        that halts the CPU), all within the table. E.g. OS 1.20's 'tay : beq
        loop' (Y is 0), then 'a1 00 22 11 ...', which 'ora table,y' reads:
        'lda ($00,x)', then $22, which isn't an opcode. Called by trace() once
        the CPU states are known; returns whether any code was taken back
        (it's left unclassified, for find_data_tables() to mark as a table).

        Only instructions that just read or write memory, or change the
        registers (not a branch, jump, call or return) are taken back, and
        none that code can reach some other way: a jump, call or branch to
        any of their bytes, or an entry point there (see
        root_entry_points). Their references to labels are taken back too
        (a label left with no references and no name is removed).
        Turned off with config.set_find_data_tables(False)."""
        if not config.get_find_data_tables():
            return False
        uses, _ = self._table_uses()
        # The tables the code reads: (first, last) runtime addresses
        tables = [(base + values[0], base + values[-1]) for base, table_uses in uses.items()
                  for _, _, values, kind in table_uses if kind == "read"]
        if not tables:
            return False
        classifications = session.current().classifications.classifications
        memory_binary = session.current().memory.binary
        labels = session.current().labels.labels
        plain = self._PLAIN_OPCODES
        reached = self._reached_other_way

        dropped = []
        for b in sorted(self.traced_entry_points):
            c = classifications[b]
            state = self.cpu_states[b]
            if not isinstance(c, self.OpcodeConditionalBranch) or state is None or not state.always_branch:
                continue
            # The instructions after it, up to the opcode that doesn't exist
            # (or one that halts the CPU)
            chain = []
            f = b + c.length()
            while f < 0x10000:
                fc = classifications[f]
                if fc is None:
                    if memory_binary[f] is None or self.opcode_at(BinaryAddr(f)) is not None:
                        chain = None
                    break
                if isinstance(fc, self.Opcode) and getattr(fc, "cycles", None) == "halts":
                    chain.append(f)
                    f += fc.length() - 1
                    break
                if not isinstance(fc, plain) or fc.is_block_end() or f not in self.traced_entry_points:
                    chain = None
                    break
                chain.append(f)
                f += fc.length()
            if not chain or f >= 0x10000:
                continue
            # (All in a table the code reads, through the byte where it stops)
            first = movemanager.b2r(BinaryAddr(chain[0]))
            last = movemanager.b2r(BinaryAddr(f))
            if last < first or not any(lo <= first and last <= hi for lo, hi in tables):
                continue
            if any(reached(e, classifications[e].length()) for e in chain):
                continue
            dropped.extend(chain)
        if not dropped:
            return False

        # Take the instructions back, and their references
        dropped_set = set(dropped)
        for e in dropped:
            length = classifications[e].length()
            for i in range(length):
                classifications[e + i] = None
            self.traced_entry_points.discard(e)
            self.cpu_states[e] = None
        for runtime_addr in list(labels):
            label = labels[runtime_addr]
            references = [ref for ref in label.references if ref.binary_addr not in dropped_set]
            if len(references) != len(label.references):
                label.references[:] = references
                if not references and not any(label.explicit_names.values()) and not any(label.local_labels.values()):
                    del labels[runtime_addr]
        return True

    def find_data_tables(self):
        """Mark the tables of data that the code reads (or writes) with an
        index whose possible values are known, after tracing: first tables
        of pointers (see _find_pointer_tables()), then tables of bytes (see
        _size_data_tables()). Turned off with
        config.set_find_data_tables(False)."""
        if not config.get_find_data_tables():
            return
        self._find_pointer_tables()
        self._find_loaded_pointer_tables()
        self._size_data_tables()

    def _find_pointer_tables(self):
        """Mark the tables of pointers that the code copies an entry of into
        zero page, and then uses as a pointer, e.g. 'lda lo,x : sta ptr :
        lda hi,x : sta ptr+1 : ldy #0 : lda (ptr),y', with an index whose
        possible values are known: each entry as the address of the data it
        points to (see data_ptr()), written as its label, with a comment
        before the table. As for jump tables (see find_jump_tables()), the
        low and high bytes can be in tables of their own, or together as
        words; the code must be in one straight run, with no JSR between
        the stores and the use; and a table isn't marked if any of its bytes
        is already classified (e.g. the control file marked it) or has an
        expression, if its entries overlap, or if the index has more than
        MAX_JUMP_TABLE_ENTRIES possible values."""
        import commands
        memory_binary = session.current().memory.binary
        hex = config.get_assembler().hex
        uses = (self.mode_indirect_indexed, self.mode_indirect_zp)
        # (The tables marked, as (low table, high table), for
        # _find_loaded_pointer_tables() to comment each load from them)
        self.pointer_tables_marked = set()
        for run in self.straight_runs():
            for i, binary_addr in enumerate(run):
                c = classification.get_classification(binary_addr)
                if c.addr_mode not in uses or self.is_operand_modified(binary_addr):
                    continue
                table = self._stored_jump_table(run, i, memory_binary[binary_addr + 1])
                if table is None:
                    continue
                lo_table, hi_table, reg, values, offset = table
                if values is None or len(values) > self.MAX_JUMP_TABLE_ENTRIES:
                    continue
                entries = self._table_entries(lo_table, hi_table, values)
                if isinstance(entries, str):
                    continue
                for (lo_runtime, lo_binary), (hi_runtime, hi_binary) in entries:
                    commands.data_ptr(lo_runtime, hi_runtime)
                self.pointer_tables_marked.add((lo_table, hi_table))
                n = len(entries)
                user = "{0} at {1}".format(c.mnemonic.upper(), hex(movemanager.b2r(BinaryAddr(binary_addr))))
                self._comment_address_table(entries, "a table of {0} {1} (for the {2})".format(n, "pointer" if n == 1 else "pointers", user), "table of pointers")

    # The fewest and most entries of a table of pointers whose size is found
    # from what's in it (see _find_loaded_pointer_tables())
    MIN_INFERRED_POINTERS = 3
    MAX_INFERRED_POINTERS = 128

    def _find_loaded_pointer_tables(self):
        """Mark the tables of pointers that the code copies an entry of into
        a pointer used somewhere in the code (two bytes of zero page that an
        instruction uses as a pointer, e.g. 'lda (ptr),y', or the operand of
        an instruction that isn't a JMP or JSR, which the code changes), e.g.
        'lda lo,x : sta ptr : lda hi,x : sta ptr+1', where it isn't used
        straight after, or the index's possible values aren't known (see
        _find_pointer_tables()). The two stores (in either order) must be in
        one straight run with no JSR between them. With the index's
        possible values known (at most MAX_JUMP_TABLE_ENTRIES), the table's
        entries are those; otherwise its size is found from what's in it
        (see _inferred_pointer_entries()). Each entry is marked as the
        address of the data it points to (see data_ptr()), with a comment
        before the table, and the loads get a comment, e.g. 'Set ptr to the
        address at table+X' (as do loads from tables _find_pointer_tables()
        marked, from tables not marked, e.g. in memory the program fills,
        and into addresses the code jumps to: 'jmp (vector)', or the operand
        of a JMP or JSR the code changes)."""
        import commands
        memory_binary = session.current().memory.binary
        hex = config.get_assembler().hex
        pointers, addresses = self._pointer_places()
        for run in self.straight_runs():
            paired = set()
            for i, binary_addr in enumerate(run):
                store = self._plain_store(binary_addr)
                if store is None or binary_addr in paired:
                    continue
                low, low_reg = store
                k = self._paired_store(run, i, (low + 1) & 0xffff)
                if k is None:
                    continue
                high_reg = self._plain_store(run[k])[1]
                loads = self._two_loads(run, self._last_change(run, i, low_reg), self._last_change(run, k, high_reg))
                if loads is None:
                    continue
                lo_table, hi_table, reg, values = loads
                first_load = min(self._last_change(run, i, low_reg), self._last_change(run, k, high_reg))
                paired.update((binary_addr, run[k]))
                if self._copies_more(run, i, low, lo_table, hi_table, reg):
                    # (Part of a copy of more bytes, e.g. two vectors
                    # one after another, or a number of 24 bits: not one
                    # address)
                    continue
                if low not in pointers and low not in addresses:
                    # (Not a pointer the code uses, as far as it shows: a
                    # word from a table of words is still one, 'Set l0082 to
                    # the 16-bit value at l0979+Y')
                    if hi_table == (lo_table + 1) & 0xffff:
                        self._comment_pointer_load(run[first_load], binary_addr, lo_table, hi_table, reg, "16-bit value", run[k])
                    continue
                if (lo_table, hi_table) in self.pointer_tables_marked or low not in pointers:
                    # (Another load from a table that's marked already; or
                    # into an address the code jumps to, whose table isn't
                    # marked here: see find_jump_tables())
                    self._comment_pointer_load(run[first_load], binary_addr, lo_table, hi_table, reg, high_store=run[k])
                    continue
                entries = None
                if values is not None and len(values) <= self.MAX_JUMP_TABLE_ENTRIES:
                    entries = self._table_entries(lo_table, hi_table, values)
                    if isinstance(entries, str) or not self._pointers_plausible(entries):
                        entries = None
                    inferred = False
                if entries is None:
                    # (The size from what's in the table: also if the
                    # values the index could have make it run past it, e.g.
                    # multiples of 4 up to 252 after 'asl a : asl a : tax')
                    possible = self.known_before(run, first_load)[reg].possible
                    inferred = self._inferred_pointer_entries(lo_table, hi_table, possible, (run[first_load], run[max(self._last_change(run, i, low_reg), self._last_change(run, k, high_reg))]))
                    if inferred is None:
                        # (Not marked, e.g. a table in memory the program
                        # fills: the load is still commented)
                        self._comment_pointer_load(run[first_load], binary_addr, lo_table, hi_table, reg, high_store=run[k])
                        continue
                    entries, skipped = inferred
                for (lo_runtime, _), (hi_runtime, _) in entries:
                    commands.data_ptr(lo_runtime, hi_runtime)
                n = len(entries)
                where = hex(movemanager.b2r(BinaryAddr(run[first_load])))
                if not inferred:
                    how = ""
                elif skipped:
                    how = ", after an entry that isn't one; as many as point into the program"
                else:
                    how = "; as many as point into the program"
                what = "a table of {0} {1} (loaded at {2}{3})".format(n, "pointer" if n == 1 else "pointers", where, how)
                self._comment_address_table(entries, what, "table of pointers")
                self.pointer_tables_marked.add((lo_table, hi_table))
                self._comment_pointer_load(run[first_load], binary_addr, lo_table, hi_table, reg, high_store=run[k])

    def _copies_more(self, run, i, low, lo_table, hi_table, reg):
        """Whether the store at run[i] of an entry of a table of words into
        'low' (see _find_loaded_pointer_tables()) is part of a copy of more
        bytes: the byte before or after the two also stored in the run, from
        the byte before or after them in the table, indexed by the same
        register."""
        if hi_table != (lo_table + 1) & 0xffff:
            return False
        for address, table in (((low - 1) & 0xffff, (lo_table - 1) & 0xffff), ((low + 2) & 0xffff, (lo_table + 2) & 0xffff)):
            k = self._paired_store(run, i, address)
            if k is None:
                continue
            j = self._last_change(run, k, self._plain_store(run[k])[1])
            if j is not None and self._table_load(run, j) == (table, reg):
                return True
        return False

    def _pointer_places(self):
        """The runtime addresses of the low bytes of the pointers the code
        uses: zero page addresses an instruction uses as a pointer ('lda
        (ptr),y', 'sta (ptr,x)', 'lda (ptr)'), and the operands of absolute
        instructions other than JMP and JSR, if the code changes them (see
        is_operand_modified()); but not those the code also jumps through
        ('jmp (ptr)'); and as a second set, the addresses the code jumps to
        ('jmp (vector)', and the operands of JMPs and JSRs the code
        changes)."""
        memory_binary = session.current().memory.binary
        result = set()
        jumped_through = set()
        jumps = set()
        indirect = (self.mode_indirect_indexed, self.mode_indexed_indirect, self.mode_indirect_zp)
        for run in self.straight_runs():
            for binary_addr in run:
                c = classification.get_classification(binary_addr)
                if c.addr_mode in indirect:
                    result.add(memory_binary[binary_addr + 1])
                elif c.mnemonic.lower() == "jmp" and c.operand_length == 2 and "(" in c.instruction_template:
                    jumped_through.add(memorymanager.get_u16_binary(binary_addr + 1))
                elif c.operand_length == 2 and self.is_operand_modified(binary_addr, 2):
                    operand = (movemanager.b2r(BinaryAddr(binary_addr)) + 1) & 0xffff
                    (jumps if c.mnemonic.lower() in ("jmp", "jsr") else result).add(operand)
        # (Not one the code also jumps through, which could hold the address
        # of code: see find_jump_tables())
        return result - jumped_through, jumped_through | jumps

    def _plain_store(self, binary_addr):
        """If the instruction at binary_addr stores A, X or Y at a zero page
        or absolute address (not indexed), (the address, the register),
        otherwise None."""
        c = classification.get_classification(binary_addr)
        mnemonic = c.mnemonic.lower()
        if mnemonic not in ("sta", "stx", "sty"):
            return None
        if c.addr_mode == self.mode_zp:
            return session.current().memory.binary[binary_addr + 1], mnemonic[2]
        if c.addr_mode == self.mode_addr:
            return memorymanager.get_u16_binary(binary_addr + 1), mnemonic[2]
        return None

    def _paired_store(self, run, i, address):
        """The index in the run of the nearest store at 'address' (see
        _plain_store()) after or before run[i], with no JSR between them, or
        None."""
        for direction in (1, -1):
            k = i + direction
            while 0 <= k < len(run):
                c = classification.get_classification(run[k])
                if c.mnemonic.lower() == "jsr":
                    break
                store = self._plain_store(run[k])
                if store is not None and store[0] == address:
                    return k
                k += direction
        return None

    def _pointers_plausible(self, entries):
        """Whether each entry of a table (see _table_entries()) points into
        the program: at loaded memory, not into the table itself, nor inside
        an instruction."""
        memory_binary = session.current().memory.binary
        table_bytes = {binary_addr for entry in entries for _, binary_addr in entry}
        for (_, lo_binary), (_, hi_binary) in entries:
            if not self._plausible_pointer((memory_binary[hi_binary] << 8) | memory_binary[lo_binary], table_bytes):
                return False
        return True

    def _plausible_pointer(self, pointer, table_bytes):
        """Whether 'pointer' (a runtime address) points into the program (see
        _pointers_plausible())."""
        target, _ = movemanager.r2b(memorymanager.RuntimeAddr(pointer))
        if target is None or not memorymanager.is_data_loaded_at_binary_addr(target) or target in table_bytes:
            return False
        return classification.get_classification(target) is not classification.INSIDE_A_CLASSIFICATION

    def _inferred_pointer_entries(self, lo_table, hi_table, possible, loads):
        """The entries of a table of pointers whose size isn't known from
        its index (see _find_loaded_pointer_tables()), as _table_entries()
        gives them: from the least value the index could have ('possible',
        a value set), each value it could have in turn (every other one, for
        a table of words, if it could be any), up to the first entry that
        isn't loaded, is classified or has an expression, or overlaps
        another, or has a label that code other than the 'loads' (binary
        addresses) refers to (another table, after the first entry), or
        for low and high bytes in tables of their own, runs into the other
        table, or that doesn't point into the program (see
        _plausible_pointer()), but for the first entry, which may be a
        placeholder that doesn't point anywhere (for a value the index never
        has), as (the entries, whether the first was left out); or None if
        there are fewer than MIN_INFERRED_POINTERS."""
        memory_binary = session.current().memory.binary
        expressions = session.current().classifications.expressions
        labels = session.current().labels.labels
        candidates = list(valuesets.values(possible))
        words = hi_table == (lo_table + 1) & 0xffff
        if words and any(v + 1 in candidates for v in candidates):
            candidates = [v for v in candidates if (v - candidates[0]) % 2 == 0]
        entries = []
        table_bytes = set()
        skipped = False
        for v in candidates[:self.MAX_INFERRED_POINTERS]:
            entry = []
            for table, other in ((lo_table, hi_table), (hi_table, lo_table)):
                runtime_addr = table + v
                if runtime_addr > 0xffff or (not words and table < other <= runtime_addr):
                    break
                binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
                if (binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr)
                        or classification.is_classified(binary_addr) or binary_addr in expressions or binary_addr in table_bytes):
                    break
                label = labels.get(runtime_addr)
                if v != candidates[0] and label is not None and any(reference.binary_addr not in loads for reference in label.references):
                    break
                entry.append((runtime_addr, binary_addr))
            if len(entry) != 2:
                break
            pointer = (memory_binary[entry[1][1]] << 8) | memory_binary[entry[0][1]]
            if not self._plausible_pointer(pointer, table_bytes | {entry[0][1], entry[1][1]}):
                if v == candidates[0]:
                    # (The first entry may be a placeholder for a value the
                    # index never has, e.g. 0 for 'no sprite')
                    skipped = True
                    continue
                break
            table_bytes.update((entry[0][1], entry[1][1]))
            entries.append(entry)
        # (Nor if one points into the table, as it turns out)
        for (_, lo_binary), (_, hi_binary) in entries:
            target, _ = movemanager.r2b(memorymanager.RuntimeAddr((memory_binary[hi_binary] << 8) | memory_binary[lo_binary]))
            if target in table_bytes:
                return None
        return (entries, skipped) if len(entries) >= self.MIN_INFERRED_POINTERS else None

    def _comment_pointer_load(self, first_load, store, lo_table, hi_table, reg, what="address", high_store=None):
        """Comment the loads of an entry of a table of pointers into a pointer
        (see _find_loaded_pointer_tables()), before the first: 'Set ptr to
        the address at table+X' for a table of words, or 'Set ptr to the
        address at lo+X (low byte) and hi+X (high byte)' ('what' in place of
        'address', e.g. '16-bit value')."""
        c = classification.get_classification(store)
        pointer = classification.get_address8(BinaryAddr(store + 1)) if c.operand_length == 1 else classification.get_address16(BinaryAddr(store + 1))
        if high_store is not None:
            # (Its two bytes named as one, e.g. 'ptr' for 'ptr_low' and
            # 'ptr_high', see arith6502._name())
            low_byte = self._byte(store, c)
            high_byte = self._byte(high_store, classification.get_classification(high_store))
            if low_byte is not None and high_byte is not None:
                names, _ = arith6502._names([[low_byte, high_byte]], [low_byte, high_byte])
                pointer = names[0]
        lo = disassembly.get_label(memorymanager.RuntimeAddr(lo_table), BinaryAddr(first_load), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        if hi_table == (lo_table + 1) & 0xffff:
            text = utils.LazyString("Set %s to the %s at %s+%s", pointer, what, lo, reg.upper())
        else:
            hi = disassembly.get_label(memorymanager.RuntimeAddr(hi_table), BinaryAddr(first_load), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            text = utils.LazyString("Set %s to the %s at %s+%s (low byte) and %s+%s (high byte)", pointer, what, lo, reg.upper(), hi, reg.upper())
        disassembly.comment_binary(BinaryAddr(first_load), text, word_wrap=True, indent=1, align=Align.AFTER_LABEL, auto_generated=True)

    # How a data table is used, by mnemonic: those that write memory, and
    # those that change it (read it and write it back)
    _MEMORY_WRITES = {"sta", "stx", "sty", "stz"}
    _MEMORY_CHANGES = {"asl", "lsr", "rol", "ror", "inc", "dec", "trb", "tsb"}

    def _table_uses(self):
        """The instructions that use tables with an index whose possible
        values are known (at least two, and at most
        MAX_DATA_TABLE_INDEX_VALUES), for _size_data_tables(): (uses,
        pointer_uses), where uses is {the runtime address of the operand
        (or where the pointer points, for '(ptr),y'): [(the instruction's
        binary address, the index register, its possible values (a list),
        how it uses the table: 'read', 'written' or 'changed')]}, and
        pointer_uses is {where the pointer points: [(the instruction's binary
        address, the pointer's address)]} for those through a pointer."""
        memory_binary = session.current().memory.binary
        # Each use of a table: by its operand's runtime address, [(the
        # instruction's binary address, the index register, its possible
        # values, how it uses the table)]
        uses = collections.defaultdict(list)
        # The tables used through a pointer: by the runtime address it points
        # to, [(the instruction's binary address, the pointer's address)]
        pointer_uses = collections.defaultdict(list)
        for run in self.straight_runs():
            for j, binary_addr in enumerate(run):
                c = classification.get_classification(binary_addr)
                if c.addr_mode in (self.mode_abs_indexed_x, self.mode_abs_indexed_y):
                    if self.is_operand_modified(binary_addr, 2):
                        continue
                    reg = "x" if c.addr_mode == self.mode_abs_indexed_x else "y"
                    base = memorymanager.get_u16_binary(binary_addr + 1)
                elif c.addr_mode == self.mode_indirect_indexed:
                    # ('(ptr),y' with the pointer known, e.g. after 'lda
                    # #<table : sta ptr : lda #>table : sta ptr+1')
                    reg = "y"
                    base = self.known_before(run, j).pointer(memory_binary[binary_addr + 1])
                    if base is None or self.is_operand_modified(binary_addr):
                        continue
                else:
                    continue
                possible = self.known_before(run, j)[reg].possible
                if valuesets.value(possible) is not None or valuesets.count(possible) > self.MAX_DATA_TABLE_INDEX_VALUES:
                    continue
                if c.addr_mode == self.mode_indirect_indexed:
                    pointer_uses[base].append((binary_addr, memory_binary[binary_addr + 1]))
                mnemonic = c.mnemonic.lower()
                kind = "written" if mnemonic in self._MEMORY_WRITES else "changed" if mnemonic in self._MEMORY_CHANGES else "read"
                uses[base].append((binary_addr, reg, valuesets.values(possible), kind))

        return uses, pointer_uses

    def post_trace_effects(self):
        """Call the post-trace function of each effect pattern for each of
        its matches (see find_entry_points_from_effects())."""
        memory_binary = session.current().memory.binary
        for index, matches in sorted(self.effect_matches.items()):
            details = session.current().snippets[index]
            if details.post_trace_function is None:
                continue
            for match in matches:
                if (index, match.key()) in self.rejected_snippet_matches:
                    continue
                helper = EffectHelper(memory_binary, match, matches)
                if isinstance(details.post_trace_function, str):
                    disassembly.comment_binary(helper.get_start_loc(), details.post_trace_function, align=Align.INLINE, auto_generated=True)
                elif details.post_trace_parameter is None:
                    details.post_trace_function(helper)
                else:
                    details.post_trace_function(helper, details.post_trace_parameter)
