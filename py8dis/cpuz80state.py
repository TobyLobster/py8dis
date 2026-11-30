"""
What's known about the Z80's registers and flags (see CpuState), and how each
instruction changes it (see update_state()).

This is the Z80's CPU state: what's known for certain about the registers
and flags after each instruction, from the code before it, back to a label
(where the code can come from somewhere else). It's used for comments (e.g.
by a subroutine's hook, which is given the state before a call to it), and
shown with config.set_show_cpu_state(True) (see docs/cpus.md).

A register is an 8 bit number (SP a 16 bit one), or None if it's not known;
a flag is True or False, or None. What's known about an 8 bit register that
isn't known exactly can be the set of values it could have (see
valuesets.py, and CpuState.get_possible()): e.g. after 'and $0f', A is 0 to
15, and after 'cp 10 : jr nc,big', A is 0 to 9 if the jump isn't taken (see
CpuState.assume(), which knows which register the flags were set from). The register pairs are kept as their two
halves, so e.g. B can be known when C isn't, and BC is known when both are;
and a pair can be known to be one of a few 16 bit values (see
CpuState.get_pair_possible()), e.g. HL is $4000 or $5800 where two ways
into a label load each (see analysisz80.join()).
Memory isn't tracked, so a value read from memory (or an I/O port) isn't
known. Undocumented flag bits 3 and 5, R, the interrupt mode and the
interrupt flip-flops aren't tracked.

update_state() runs one instruction on a CpuState. It decodes the opcode
from its fields (x, y, z, p and q, as in cpuz80.py) in _main(), _cb() and
_ed(), which use a _Machine to read and write the registers by their numbers
in the opcode (with IX or IY in place of HL after a DD or FD prefix) and to
work out the flags. Anything that can't be known for certain becomes None:
e.g. a load from memory, or anything at all after a CALL or RST, since the
subroutine could change it. After a conditional jump or return that isn't
taken, its condition is known to be false, B is 0 after DJNZ, and BC after
LDIR.

cpuz80.py uses it: CpuZ80.Opcode.update_cpu_state() runs each instruction
when cpu.Cpu.calculate_cpu_states() works out the state after each one, and
CpuZ80._effects() runs an instruction on a state that notes what it reads
and writes, to find redundant instructions.
"""

import utils
import valuesets
from valuesets import FULL


# The registers: the main set, the index registers' halves, SP (16 bits), I,
# then the alternate set (swapped by EX AF,AF' and EXX)
MAIN_REGISTERS      = ("a", "b", "c", "d", "e", "h", "l")
REGISTERS           = MAIN_REGISTERS + ("ixh", "ixl", "iyh", "iyl", "sp", "i")
ALTERNATE_REGISTERS = tuple(r + "'" for r in MAIN_REGISTERS)

# The flags: S (sign), Z (zero), H (half carry, 'hc'), P/V (parity or
# overflow, 'pv'), N (subtract) and C (carry, 'cy')
FLAGS           = ("s", "z", "hc", "pv", "n", "cy")
ALTERNATE_FLAGS = tuple(f + "'" for f in FLAGS)

# The names of all the registers and flags tracked (the keys of
# CpuState.values)
ALL = REGISTERS + FLAGS + ALTERNATE_REGISTERS + ALTERNATE_FLAGS

# The 8 bit registers, which can be known as sets of values (see
# CpuState.get_possible())
REG8 = tuple(r for r in REGISTERS + ALTERNATE_REGISTERS if r != "sp")

# The register pairs, as their halves, which can be known as a few 16 bit
# values (see CpuState.get_pair_possible()), and the pair each half is in
PAIRS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl"),
         "bc'": ("b'", "c'"), "de'": ("d'", "e'"), "hl'": ("h'", "l'")}
PAIR_OF = {half: pair for pair, halves in PAIRS.items() for half in halves}

# The most values a register pair is known to be one of (more, and only
# what's known about its halves is kept)
MAX_PAIR_VALUES = 8


class CpuState:
    """What's known for certain about the registers and flags (see the module
    docs): CpuState()["a"] is A's value, or None if it's not known.

    'values' holds them all, by name (see ALL). 'possible' holds, for an 8
    bit register that isn't known exactly but is known to be one of a set of
    values, that set (see valuesets.py and get_possible()); and for a
    register pair (see PAIRS) known to be one of a few 16 bit values (2 to
    MAX_PAIR_VALUES), those values, as a frozenset, by the pair's name
    (e.g. "hl"), as well as what's known about its halves (see
    get_pair_possible()). 'flag_source'
    says what the flags were set from, so that a condition that's met (or
    not) says something about a register (see assume()): ('cp', register,
    n) after 'cp n' (or 'cp r' with r known), or ('result', register) after
    an instruction that sets S and Z from the register's new value (e.g.
    'and n', 'dec b'); or None. 'block_end' is True after an instruction the
    code can't continue from (see clear()). REGISTERS and FLAGS name the
    registers and flags, with the alternate set (e.g. jsonoutput.py writes
    the flags as True or False). There's only one state, unlike the 6502's
    optimistic and pessimistic ones."""

    REGISTERS = REGISTERS + ALTERNATE_REGISTERS
    FLAGS     = FLAGS + ALTERNATE_FLAGS

    def __init__(self):
        self.clear()

    def clear(self, *, pessimistic_only=False):
        """Forget everything. (There's only one state for the Z80, so
        'pessimistic_only' makes no difference.)"""
        self.values = dict.fromkeys(ALL)
        self.possible = {}
        self.flag_source = None

        # True after an instruction the following instruction can't be
        # reached from (e.g. JP or RET), so that it starts with nothing known
        self.block_end = False

    def copy(self):
        """A copy of the state (much faster than copy.deepcopy(), which
        cpu.Cpu.calculate_cpu_states() would use otherwise)."""
        result = type(self).__new__(type(self))
        result.values = dict(self.values)
        result.possible = dict(self.possible)
        result.flag_source = self.flag_source
        result.block_end = self.block_end
        return result

    def __getitem__(self, key):
        return self.values[key]

    def __setitem__(self, key, value):
        # (Only the registers and flags that are tracked can be set.
        # Setting one forgets any set of values known for it, and what the
        # flags were set from, if it's a flag or that register.)
        assert key in self.values
        self.values[key] = value
        if self.possible:
            self.possible.pop(key, None)
            # (And what's known about the pair it's half of)
            pair = PAIR_OF.get(key)
            if pair is not None:
                self.possible.pop(pair, None)
        source = self.flag_source
        if source is not None and (key in FLAGS or key == source[1]):
            self.flag_source = None

    def get_possible(self, name):
        """The set of values an 8 bit register could have (see valuesets.py):
        just its value, if it's known, or FULL if nothing is."""
        value = self[name]
        if value is not None:
            return valuesets.exact(value)
        return self.possible.get(name, FULL)

    def set_possible(self, name, s):
        """Set an 8 bit register to be one of the set of values s (its value,
        if s has just one)."""
        value = valuesets.value(s)
        self[name] = value
        if value is None and s != FULL:
            self.possible[name] = s

    def get_pair_possible(self, pair):
        """The 16 bit values a register pair (e.g. "hl", see PAIRS) could
        have, as a frozenset: just its value, if both halves are known, or
        the few values it's known to be one of; otherwise None."""
        hi, lo = PAIRS[pair]
        h, l = self.values[hi], self.values[lo]
        if h is not None and l is not None:
            return frozenset((h << 8 | l,))
        return self.possible.get(pair)

    def set_pair_possible(self, pair, values):
        """Set a register pair (see PAIRS) to be one of the 16 bit values
        (an iterable), or not known (None): each half to the set of its
        bytes, and the pair to the values, if there are 2 to
        MAX_PAIR_VALUES of them."""
        hi, lo = PAIRS[pair]
        if values is None:
            self[hi] = self[lo] = None
            return
        values = frozenset(v & 0xffff for v in values)
        self.set_possible(hi, valuesets.from_values(v >> 8 for v in values))
        self.set_possible(lo, valuesets.from_values(v & 0xff for v in values))
        if 2 <= len(values) <= MAX_PAIR_VALUES and (self.values[hi] is None or self.values[lo] is None):
            self.possible[pair] = values

    def assume(self, flag, value):
        """Record that a flag is True or False (e.g. because a conditional
        jump is taken), and what that says about the register the flags were
        set from (see flag_source): after 'cp n', the carry set means the
        register is less than n, and Z set that it's n; after a result, Z
        set means it's 0, and S set that it's $80 or more. (A set that would
        be empty, which can't be, is left as it was.)"""
        source = self.flag_source
        self[flag] = value
        if source is None:
            return
        register = source[1]
        s = self.get_possible(register)
        if source[0] == "cp":
            n = source[2]
            if flag == "cy":
                s &= valuesets.from_range(0, n - 1) if value else valuesets.from_range(n, 0xff)
            elif flag == "z":
                s &= valuesets.exact(n) if value else FULL ^ valuesets.exact(n)
        elif flag == "z":
            s &= 1 if value else FULL ^ 1
        elif flag == "s":
            s &= valuesets.HIGH_HALF if value else valuesets.LOW_HALF
        if s:
            self.set_possible(register, s)
        self.flag_source = source

    def show(self):
        """The CPU state, for config.set_show_cpu_state(True), e.g.
        'A:41 BC:12-- DE:---- HL:---- IX:---- IY:---- SP:---- sZh-nc': each
        register (or pair) in hex ('--' for a byte that's not known; a pair
        known to be one of up to 4 values gives them, e.g. 'HL:4000/5800'),
        then each flag (S, Z, H, P/V, N, C) as an upper case letter if set,
        lower case if clear, or '-' if not known. (The alternate set and I
        aren't shown, but are in the JSON.)"""
        def pair(name):
            """A register pair's four hex digits (see byte()), or the values
            it's known to be one of, e.g. '4000/5800'."""
            values = self.possible.get(name)
            if values is not None and len(values) <= 4:
                return "/".join(utils.plainhex4(v) for v in sorted(values))
            hi, lo = PAIRS[name]
            return byte(hi) + byte(lo)
        def byte(name):
            """A register's two hex digits, or '--' (or, for a set of
            values, e.g. '0-', with the digits they agree on: see
            valuesets.show())."""
            v = self.values[name]
            if v is None:
                return valuesets.show(self.possible[name]) if name in self.possible else "--"
            return utils.plainhex2(v)
        def flag(name, letter):
            """A flag's letter, or '-'."""
            v = self.values[name]
            return "-" if v is None else (letter.upper() if v else letter)
        sp = self.values["sp"]
        return "A:%s BC:%s DE:%s HL:%s IX:%s IY:%s SP:%s %s" % (
            byte("a"), pair("bc"), pair("de"), pair("hl"), pair("ix"), pair("iy"),
            "----" if sp is None else utils.plainhex4(sp),
            "".join(flag(name, letter) for name, letter in zip(FLAGS, "szhpnc")))


def _parity(value):
    """True if an 8 bit value has an even number of bits set."""
    return bin(value).count("1") % 2 == 0

# The odd values (bit 0 set), as a set
_ODD = sum(1 << v for v in range(1, 256, 2))

# The 8 bit registers as the opcodes number them (6 is (HL), in memory)
R = ("b", "c", "d", "e", "h", "l", None, "a")

# The condition codes, as (flag, value when the condition is true), as the
# opcodes number them: NZ, Z, NC, C, PO, PE, P and M
CONDITIONS = (("z", False), ("z", True), ("cy", False), ("cy", True),
              ("pv", False), ("pv", True), ("s", False), ("s", True))


class _Machine:
    """Runs one instruction on a CpuState, with HL replaced by IX or IY
    (index "ix" or "iy") after a DD or FD prefix. Its methods read and write
    the registers by their numbers in the opcode, and do the operations
    that set the flags, for _main(), _cb() and _ed(), with None for anything
    that isn't known."""

    def __init__(self, state, index=None):
        self.state = state
        self.index = index

    # Registers

    def reg_name(self, i, halves=True):
        """The name of 8 bit register i (None for (HL) or (IX+d)), with IXH
        or IXL for H or L after a prefix (unless not 'halves')."""
        if halves and self.index and i in (4, 5):
            return self.index + "hl"[i - 4]
        return R[i]

    def get8(self, i, halves=True):
        """The value of 8 bit register i (see reg_name()), or None (always
        for (HL) or (IX+d), which are in memory)."""
        name = self.reg_name(i, halves)
        return None if name is None else self.state[name]

    def set8(self, i, value, halves=True):
        """Set 8 bit register i (see reg_name()) to the value (None if not
        known). Nothing is done for (HL) or (IX+d), which are in memory."""
        name = self.reg_name(i, halves)
        if name is not None:
            self.state[name] = None if value is None else value & 0xff

    def possible8(self, i, halves=True):
        """The set of values 8 bit register i could have (see
        CpuState.get_possible()): FULL for (HL) or (IX+d)."""
        name = self.reg_name(i, halves)
        return FULL if name is None else self.state.get_possible(name)

    def set_possible8(self, i, s, halves=True):
        """Set 8 bit register i to be one of the set of values s (nothing is
        done for (HL) or (IX+d))."""
        name = self.reg_name(i, halves)
        if name is not None:
            self.state.set_possible(name, s)

    def narrow(self, name, unknown=False):
        """The set of values the 8 bit register could have, if it isn't known
        exactly but something is known (a set narrower than FULL), else
        None; or with 'unknown', FULL if nothing is known about it (for an
        operation whose result says something whatever it was, e.g. AND
        n, which leaves only the bits of n)."""
        state = self.state
        s = state.get_possible(name)
        if state[name] is None and (s != FULL or unknown):
            return s
        return None

    def pair_names(self, p, af=False):
        """The names of register pair p's high and low bytes: BC, DE, HL (or
        IX or IY after a prefix), then SP (just "sp", a 16 bit register of
        its own) or, if 'af' (for POP), AF (A, and None for the flags)."""
        if p == 2:
            return (self.index + "h", self.index + "l") if self.index else ("h", "l")
        return (("b", "c"), ("d", "e"), None, ("a", None) if af else "sp")[p]

    def get16(self, p):
        """The 16 bit value of register pair p (BC, DE, HL or SP, see
        pair_names()), or None if any of it isn't known."""
        names = self.pair_names(p)
        if names == "sp":
            return self.state["sp"]
        hi, lo = self.state[names[0]], self.state[names[1]]
        return None if hi is None or lo is None else (hi << 8) | lo

    def set16(self, p, value):
        """Set register pair p (BC, DE, HL or SP) to a value, which wraps
        round to 16 bits (e.g. after INC of $FFFF), or forget it if the
        value is None."""
        names = self.pair_names(p)
        if names == "sp":
            self.state["sp"] = None if value is None else value & 0xffff
        elif value is None:
            self.state[names[0]] = self.state[names[1]] = None
        else:
            self.state[names[0]] = (value >> 8) & 0xff
            self.state[names[1]] = value & 0xff

    def pair_key(self, p):
        """The name of register pair p (BC, DE, HL, or IX or IY after a
        prefix) as PAIRS names it, or None for SP."""
        if p == 3:
            return None
        if p == 2:
            return self.index or "hl"
        return ("bc", "de")[p]

    def get16_set(self, p):
        """The values register pair p could have (see
        CpuState.get_pair_possible()), or None if they aren't known."""
        key = self.pair_key(p)
        if key is None:
            sp = self.state["sp"]
            return None if sp is None else frozenset((sp,))
        return self.state.get_pair_possible(key)

    def set16_set(self, p, values):
        """Set register pair p to be one of the values (an iterable of 16 bit
        values, wrapping round), or not known (None)."""
        key = self.pair_key(p)
        if key is None:
            self.set16(p, None if values is None or len(values) != 1 else next(iter(values)))
        else:
            self.state.set_pair_possible(key, values)

    def forget_pair(self, names):
        """Forget the registers named (e.g. a pair's, from pair_names())."""
        for name in names:
            self.state[name] = None

    # Flags

    def set_flags(self, **flags):
        """Set the flags given as keywords (e.g. cy=True, z=None) to True
        or False (by the value's truth, so a value such as 'result & 0x80'
        can be given), or to None if not known."""
        for name, value in flags.items():
            self.state[name] = None if value is None else bool(value)

    def set_szp(self, value, parity=True):
        """S, Z and (if 'parity') P/V for an 8 bit result (None if not
        known)."""
        if value is None:
            self.set_flags(s=None, z=None)
            if parity:
                self.set_flags(pv=None)
        else:
            self.set_flags(s=value & 0x80, z=value == 0)
            if parity:
                self.set_flags(pv=_parity(value))

    # Instructions

    def alu(self, op, value, value_is_a=False):
        """ADD, ADC, SUB, SBC, AND, XOR, OR or CP (op 0 to 7, as y numbers
        them) of A with 'value' (None if not known; 'value_is_a' if it's A
        itself, so that e.g. XOR A is known to give 0 even if A isn't
        known), setting A (except for CP) and the flags, and what the flags
        were set from (see CpuState.flag_source). If A is one of a set of
        values (see CpuState.get_possible()), A and the flags are worked out
        from the set (see valuesets.py)."""
        state = self.state
        # (AND n, OR n and CP n say something about A even if nothing was
        # known about it: e.g. A is 0 to 15 after 'and $0f', and the carry
        # is clear after 'cp 0')
        s = self.narrow("a", unknown=value is not None and not value_is_a and op in (4, 6, 7))
        if s is not None and value is not None and not value_is_a:
            self.alu_set(op, s, value)
        elif s is not None and value_is_a and op in (4, 6):
            # (AND A and OR A leave A as it was)
            self.set_flags(cy=False, n=False, hc=op == 4, s=valuesets.n_flag(s), z=valuesets.z_flag(s), pv=None)
        else:
            self.alu_exact(op, value, value_is_a)
        if op != 7:
            state.flag_source = ("result", "a")
        elif value is not None and not value_is_a:
            state.flag_source = ("cp", "a", value)

    def alu_set(self, op, s, n):
        """alu() for A one of the set of values s, with the value n known."""
        state = self.state
        if op in (4, 5, 6):
            result = (valuesets.and_, valuesets.eor, valuesets.or_)[op - 4](s, n)
            state.set_possible("a", result)
            self.set_flags(cy=False, n=False, hc=op == 4, s=valuesets.n_flag(result), z=valuesets.z_flag(result), pv=None)
            return
        if op == 7:
            # (CP: the Z80's carry is a borrow, the 6502's carry's opposite)
            sign, zero, no_borrow = valuesets.compare(s, n)
            self.set_flags(s=sign, z=zero, cy=None if no_borrow is None else not no_borrow, n=True, hc=None,
                           pv=valuesets.overflow(s, n, True, subtracting=True))
            return
        carry = False
        if op in (1, 3):
            carry = state["cy"]
        if op in (0, 1):
            result, carry_out = valuesets.add(s, n, carry)
            overflow = valuesets.overflow(s, n, carry)
        else:
            # (SUB and SBC: the 6502's carry in and out are the opposite of
            # the Z80's borrow)
            no_borrow = None if carry is None else not carry
            result, carry_out = valuesets.subtract(s, n, no_borrow)
            carry_out = None if carry_out is None else not carry_out
            overflow = valuesets.overflow(s, n, no_borrow, subtracting=True)
        state.set_possible("a", result)
        self.set_flags(s=valuesets.n_flag(result), z=valuesets.z_flag(result), cy=carry_out, pv=overflow, n=op >= 2, hc=None)

    def alu_exact(self, op, value, value_is_a=False):
        """alu() for A known, or nothing known about it."""
        state = self.state
        a = state["a"]
        if op in (4, 5, 6):
            # AND, XOR, OR: the carry and N are cleared, H is set by AND
            self.set_flags(cy=False, n=False, hc=op == 4)
            if value_is_a and op == 5:
                result = 0                                  # (XOR A is 0)
            elif value_is_a:
                result = a                                  # (AND A and OR A leave A)
            elif a is None or value is None:
                result = None
            else:
                result = (a & value, a ^ value, a | value)[op - 4]
            state["a"] = result
            self.set_szp(result)
            return

        # ADD, ADC, SUB, SBC, CP: the carry in is CY for ADC and SBC. H is
        # the carry (or borrow) out of bit 3, P/V the overflow, and C the
        # carry (or borrow) out of bit 7.
        subtract = op in (2, 3, 7)
        carry_in = 0
        if op in (1, 3):
            carry_in = None if state["cy"] is None else int(state["cy"])
        if value_is_a and op in (2, 7):
            # (SUB A and CP A are 0, whatever A is)
            a = value = 0
        self.set_flags(n=subtract)
        if a is None or value is None or carry_in is None:
            if op != 7:
                state["a"] = None
            self.set_flags(s=None, z=None, hc=None, pv=None, cy=None)
            return
        if subtract:
            result = a - value - carry_in
            hc = (a & 0xf) - (value & 0xf) - carry_in < 0
            overflow = ((a ^ value) & (a ^ result) & 0x80) != 0
            cy = result < 0
        else:
            result = a + value + carry_in
            hc = (a & 0xf) + (value & 0xf) + carry_in > 0xf
            overflow = (~(a ^ value) & (a ^ result) & 0x80) != 0
            cy = result > 0xff
        result &= 0xff
        if op != 7:
            state["a"] = result
        self.set_szp(result, parity=False)
        self.set_flags(hc=hc, pv=overflow, cy=cy)

    def inc_dec(self, value, dec):
        """INC or DEC of an 8 bit value (None if not known), setting the
        flags (except the carry, which isn't changed). Returns the result."""
        self.set_flags(n=dec)
        if value is None:
            self.set_flags(s=None, z=None, hc=None, pv=None)
            return None
        result = (value + (-1 if dec else 1)) & 0xff
        self.set_szp(result, parity=False)
        if dec:
            self.set_flags(hc=(result & 0xf) == 0xf, pv=result == 0x7f)
        else:
            self.set_flags(hc=(result & 0xf) == 0, pv=result == 0x80)
        return result

    def inc_dec8(self, i, dec):
        """INC or DEC of 8 bit register i (see reg_name(); for (HL) or (IX+d),
        only the flags), with a set of values if that's what's known about
        it, and what the flags were set from."""
        name = self.reg_name(i)
        s = None if name is None else self.narrow(name)
        if s is not None:
            result = valuesets.rotate(s, -1 if dec else 1)
            edge = valuesets.exact(0x7f if dec else 0x80)
            self.set_flags(n=dec, hc=None, s=valuesets.n_flag(result), z=valuesets.z_flag(result),
                           pv=True if result == edge else False if not result & edge else None)
            self.state.set_possible(name, result)
        else:
            self.set8(i, self.inc_dec(self.get8(i), dec))
        if name is not None:
            self.state.flag_source = ("result", name)

    def rotate_set(self, op, s):
        """A rotate or shift (op as for rotate()) of each of the set of values
        s: (the set of results, the carry out), or None if it can't be worked
        out (RL or RR with the carry not known)."""
        low, high = s & valuesets.LOW_HALF, s & valuesets.HIGH_HALF
        cy_in = self.state["cy"]
        if op == 0:                                     # RLC
            return valuesets.asl(low)[0] | (valuesets.asl(high)[0] << 1 if high else 0), valuesets.bit(s, 7)
        if op == 1:                                     # RRC
            odd = s & _ODD
            return valuesets.lsr(s & ~_ODD & FULL)[0] | (valuesets.lsr(odd)[0] << 128 if odd else 0), valuesets.bit(s, 0)
        if op == 2:                                     # RL
            return valuesets.rol(s, cy_in)
        if op == 3:                                     # RR
            return valuesets.ror(s, cy_in)
        if op == 4:                                     # SLA
            return valuesets.asl(s)
        if op == 5:                                     # SRA (bit 7 kept)
            return (valuesets.lsr(low)[0] if low else 0) | (valuesets.lsr(high)[0] << 128 if high else 0), valuesets.bit(s, 0)
        if op == 6:                                     # SLL (bit 0 set)
            return valuesets.asl(s)[0] << 1, valuesets.bit(s, 7)
        return valuesets.lsr(s)                         # SRL

    def rotate8(self, op, i):
        """A rotate or shift (op as for rotate()) of 8 bit register i (for
        (HL) or (IX+d), in memory, only the flags), with a set of values if
        that's what's known about it, and what the flags were set from."""
        name = self.reg_name(i)
        # (A shift says something even if nothing was known about the
        # register: e.g. it's 0 to $7f after SRL, or even after SLA; as do
        # RL and RR with the carry known. RLC and RRC don't.)
        s = None if name is None else self.narrow(name, unknown=op >= 4 or (op in (2, 3) and self.state["cy"] is not None))
        if s is not None:
            result, cy = self.rotate_set(op, s)
            self.set_flags(hc=False, n=False, s=valuesets.n_flag(result), z=valuesets.z_flag(result), pv=None, cy=cy)
            self.state.set_possible(name, result)
        elif name is None:
            self.rotate(op, None)
        else:
            self.set8(i, self.rotate(op, self.get8(i)))
        if name is not None:
            self.state.flag_source = ("result", name)

    def rotate(self, op, value):
        """RLC, RRC, RL, RR, SLA, SRA, SLL or SRL (op 0 to 7, as CB
        numbers them) of a value (None if not known), setting the flags.
        Returns the result. (RLCA, RRCA, RLA and RRA are these on A, but
        leave S, Z and P/V alone: see _main().)"""
        self.set_flags(hc=False, n=False)
        cy_in = self.state["cy"]
        if value is None or (op in (2, 3) and cy_in is None):
            self.set_flags(s=None, z=None, pv=None, cy=None)
            return None
        if op == 0:
            cy, result = value >> 7, (value << 1) | (value >> 7)
        elif op == 1:
            cy, result = value & 1, (value >> 1) | ((value & 1) << 7)
        elif op == 2:
            cy, result = value >> 7, (value << 1) | int(cy_in)
        elif op == 3:
            cy, result = value & 1, (value >> 1) | (int(cy_in) << 7)
        elif op == 4:
            cy, result = value >> 7, value << 1
        elif op == 5:
            cy, result = value & 1, (value >> 1) | (value & 0x80)
        elif op == 6:
            cy, result = value >> 7, (value << 1) | 1
        else:
            cy, result = value & 1, value >> 1
        result &= 0xff
        self.set_szp(result)
        self.set_flags(cy=cy)
        return result

    def bit(self, b, value):
        """BIT b of a value (None if not known), which only sets the flags:
        Z, and P/V the same, if the bit is clear; S if it's bit 7 and set
        (so S is known to be clear for the other bits, even if the value
        isn't known)."""
        self.set_flags(hc=True, n=False)
        if value is None:
            self.set_flags(z=None, pv=None, s=None if b == 7 else False)
            return
        if not isinstance(value, int):
            # (A set of values: what bit b is, if they all agree)
            known = valuesets.bit(value[0], b)
            zero = None if known is None else not known
            self.set_flags(z=zero, pv=zero, s=known if b == 7 else False)
            return
        result = value & (1 << b)
        self.set_flags(z=result == 0, pv=result == 0, s=result & 0x80)

    def add16(self, p_dest, value, carry=None, subtract=False):
        """ADD (flags H, N and C), or ADC or SBC (all the flags, with
        'carry' as the carry in) of a 16 bit value to register pair
        p_dest. 'carry' is any value but None for ADC or SBC: the carry in
        is CY. H is the carry (or borrow) out of bit 11."""
        state = self.state
        full = carry is not None
        dest = self.get16(p_dest)
        carry_in = 0
        if full:
            carry_in = None if state["cy"] is None else int(state["cy"])
        self.set_flags(n=subtract)
        if dest is None or value is None or carry_in is None:
            self.set16(p_dest, None)
            self.set_flags(hc=None, cy=None)
            if full:
                self.set_flags(s=None, z=None, pv=None)
            return
        if subtract:
            result = dest - value - carry_in
            hc = (dest & 0xfff) - (value & 0xfff) - carry_in < 0
            overflow = ((dest ^ value) & (dest ^ result) & 0x8000) != 0
            cy = result < 0
        else:
            result = dest + value + carry_in
            hc = (dest & 0xfff) + (value & 0xfff) + carry_in > 0xfff
            overflow = (~(dest ^ value) & (dest ^ result) & 0x8000) != 0
            cy = result > 0xffff
        result &= 0xffff
        self.set16(p_dest, result)
        self.set_flags(hc=hc, cy=cy)
        if full:
            self.set_flags(s=result & 0x8000, z=result == 0, pv=overflow)

    def add16_sets(self, p_dest, p_source):
        """ADD HL,rp (or IX, IY), where either pair can be one of a few
        values (see CpuState.get_pair_possible()): the sums, with H and C
        known where every sum agrees on them; or as add16() if both are
        known exactly, or either isn't known at all."""
        dests, sources = self.get16_set(p_dest), self.get16_set(p_source)
        if dests is None or sources is None or (len(dests) == 1 and len(sources) == 1):
            self.add16(p_dest, self.get16(p_source))
            return
        results, hcs, cys = set(), set(), set()
        for dest in dests:
            for value in sources:
                results.add((dest + value) & 0xffff)
                hcs.add((dest & 0xfff) + (value & 0xfff) > 0xfff)
                cys.add(dest + value > 0xffff)
        self.set_flags(n=False, hc=hcs.pop() if len(hcs) == 1 else None, cy=cys.pop() if len(cys) == 1 else None)
        self.set16_set(p_dest, results if len(results) <= 4 * MAX_PAIR_VALUES else None)

    def daa(self):
        """DAA: adjust A to BCD after an addition or subtraction (N says
        which), as the Z80 does: add or subtract 6 if the low four bits are
        over 9 (or H), and $60 if A is over $99 (or C), which then sets C.
        Nothing is known unless A, N, H and C are."""
        state = self.state
        a, n, hc, cy = state["a"], state["n"], state["hc"], state["cy"]
        if a is None or n is None or hc is None or cy is None:
            state["a"] = None
            self.set_flags(s=None, z=None, hc=None, pv=None, cy=None)
            return
        correction = 0
        if hc or (a & 0xf) > 9:
            correction |= 0x06
        if cy or a > 0x99:
            correction |= 0x60
            cy = True
        if n:
            hc = hc and (a & 0xf) < 6
            result = (a - correction) & 0xff
        else:
            hc = (a & 0xf) > 9
            result = (a + correction) & 0xff
        state["a"] = result
        self.set_szp(result)
        self.set_flags(hc=hc, cy=cy)

    def condition(self, y, met):
        """Record that condition y (see CONDITIONS) is (if 'met') or isn't
        met, e.g. Z is set if NZ isn't met, and what that says about the
        register the flags were set from (see CpuState.assume())."""
        flag, value = CONDITIONS[y]
        self.state.assume(flag, value if met else not value)

    def swap(self, names):
        """Swap each register or flag named with its alternate (e.g. "a"
        with "a'"), for EX AF,AF' and EXX (with the sets of values known for
        the registers)."""
        state = self.state
        for name in names:
            other = name + "'"
            if name in FLAGS:
                state[name], state[other] = state[other], state[name]
            else:
                mine, theirs = state.get_possible(name), state.get_possible(other)
                state.set_possible(name, theirs)
                state.set_possible(other, mine)


def update_state(state, key, operands, next_addr=None):
    """Update what's known about the CPU (a CpuState) for the instruction
    whose opcode is 'key' (as cpuz80.opcode_specs() gives it: its prefix and
    opcode bytes) with the given bytes after its opcode (for DD CB d op and
    FD CB d op, the displacement), so that it's what's known once the
    instruction has run, assuming it continues to the next instruction (a
    conditional jump or return not taken, or a repeated block instruction
    finished). 'next_addr' is the runtime address of the next instruction,
    if known: a conditional jump to it says nothing about its condition.

    Called by cpuz80.CpuZ80.Opcode.update_cpu_state() (and, with a state
    that notes what's read and written, by CpuZ80._effects())."""

    if key[0] == 0xcb:
        _cb(_Machine(state), key[1], memory=key[1] & 7 == 6)
    elif key[0] == 0xed:
        _ed(_Machine(state), key[1])
    elif len(key) == 3:
        # DD CB d op or FD CB d op: on (IX+d) or (IY+d), in memory, also
        # copying the result to a register (except for BIT), unless its
        # register field is 6
        _cb(_Machine(state), key[2], memory=True)
        if key[2] >> 6 != 1 and key[2] & 7 != 6:
            state[R[key[2] & 7]] = None
    elif key[0] in (0xdd, 0xfd) and len(key) == 1:
        pass                                # (A prefix with no effect)
    elif key[0] in (0xdd, 0xfd):
        _main(_Machine(state, "ix" if key[0] == 0xdd else "iy"), key[1], operands, next_addr)
    else:
        _main(_Machine(state), key[0], operands, next_addr)


def _main(m, op, operands, next_addr):
    """An unprefixed opcode (or, with m.index, after DD or FD), with the
    bytes after it (for (IX+d), starting with the displacement: an immediate
    byte is always the last, and a 16 bit value never follows one). It's
    decoded by the same fields as cpuz80._main()'s."""
    state = m.state
    x, y, z = op >> 6, (op >> 3) & 7, op & 7
    p, q = y >> 1, y & 1
    imm8 = operands[-1] if operands else None
    imm16 = (operands[0] | (operands[1] << 8)) if len(operands) >= 2 else None

    if x == 0:
        if z == 0:
            if y == 1:                                  # EX AF,AF'
                m.swap(("a",) + FLAGS)
            elif y == 2:                                # DJNZ (not taken: B is now 0)
                if imm8 == 0:
                    # (To the next instruction anyway)
                    state["b"] = None if state["b"] is None else (state["b"] - 1) & 0xff
                else:
                    state["b"] = 0
            elif y == 3:                                # JR
                state.block_end = True
            elif y >= 4 and imm8 != 0:                  # JR cc (not taken)
                # (An offset of 0 is a jump to the next instruction, which
                # says nothing about the condition)
                m.condition(y - 4, False)
        elif z == 1:
            if q == 0:                                  # LD rp,nn
                m.set16(p, imm16)
            else:                                       # ADD HL,rp
                m.add16_sets(2, p)
        elif z == 2:
            # (The stores, LD (BC),A, LD (DE),A, LD (nn),HL and LD (nn),A,
            # change nothing tracked)
            if q == 1:
                if p == 2:                              # LD HL,(nn)
                    m.set16(2, None)
                else:                                   # LD A,(BC), (DE) or (nn)
                    state["a"] = None
        elif z == 3:                                    # INC rp, DEC rp
            # (No flags are changed)
            vs = m.get16_set(p)
            step = 1 if q == 0 else -1
            m.set16_set(p, None if vs is None else {(v + step) & 0xffff for v in vs})
        elif z in (4, 5):                               # INC r, DEC r
            m.inc_dec8(y, z == 5)
        elif z == 6:                                    # LD r,n
            m.set8(y, imm8)
        elif y < 4:                                     # RLCA, RRCA, RLA, RRA
            # (As the CB rotates of A, but S, Z and P/V are kept)
            flags = {k: state[k] for k in ("s", "z", "pv")}
            # (RLA and RRA with the carry known say something even if
            # nothing was known about A)
            narrow = m.narrow("a", unknown=y in (2, 3) and state["cy"] is not None)
            if narrow is not None:
                result, cy = m.rotate_set(y, narrow)
                state.set_possible("a", result)
                m.set_flags(hc=False, n=False, cy=cy)
            else:
                state["a"] = m.rotate(y, state["a"])
            m.set_flags(**flags)
        elif y == 4:
            m.daa()
        elif y == 5:                                    # CPL
            state.set_possible("a", valuesets.eor(state.get_possible("a"), 0xff))
            m.set_flags(hc=True, n=True)
        elif y == 6:                                    # SCF
            m.set_flags(cy=True, hc=False, n=False)
        else:                                           # CCF
            cy = state["cy"]
            m.set_flags(hc=cy, cy=None if cy is None else not cy, n=False)

    elif x == 1:
        if y == 6 and z == 6:                           # HALT
            pass
        elif y == 6:                                    # LD (HL),r
            pass
        elif z == 6:                                    # LD r,(HL): (H and L stay H and L)
            m.set8(y, None, halves=False)
        else:                                           # LD r,r'
            m.set_possible8(y, m.possible8(z))

    elif x == 2:                                        # ADD ... CP
        if z == 6:
            m.alu(y, None)
        else:
            m.alu(y, m.get8(z), value_is_a=z == 7)

    # x == 3
    elif z == 0:                                        # RET cc (not taken)
        m.condition(y, False)
    elif z == 1:
        if q == 0:                                      # POP rp
            names = m.pair_names(p, af=True)
            if p == 3:
                state["a"] = None
                m.set_flags(**dict.fromkeys(FLAGS))
            else:
                m.forget_pair(names)
            state["sp"] = None if state["sp"] is None else (state["sp"] + 2) & 0xffff
        elif p == 0:                                    # RET
            state.block_end = True
        elif p == 1:                                    # EXX
            pairs = {pair: state.possible.get(pair) for pair in ("bc", "de", "hl", "bc'", "de'", "hl'")}
            m.swap(("b", "c", "d", "e", "h", "l"))
            # (And the few values each pair could be)
            for pair in ("bc", "de", "hl"):
                for mine, theirs in ((pair, pair + "'"), (pair + "'", pair)):
                    if pairs[theirs] is not None:
                        state.possible[mine] = pairs[theirs]
        elif p == 2:                                    # JP (HL)
            state.block_end = True
        else:                                           # LD SP,HL
            state["sp"] = m.get16(2)
    elif z == 2:                                        # JP cc,nn (not taken)
        # (Unless it's a jump to the next instruction)
        if next_addr is not None and imm16 != next_addr:
            m.condition(y, False)
    elif z == 3:
        if y == 0:                                      # JP nn
            state.block_end = True
        elif y == 3:                                    # IN A,(n)
            state["a"] = None
        elif y == 4:                                    # EX (SP),HL
            m.set16(2, None)
        elif y == 5:                                    # EX DE,HL (never IX or IY)
            de, hl = state.possible.get("de"), state.possible.get("hl")
            for a, b in (("d", "h"), ("e", "l")):
                sa, sb = state.get_possible(a), state.get_possible(b)
                state.set_possible(a, sb)
                state.set_possible(b, sa)
            # (And the few values each pair could be)
            if hl is not None:
                state.possible["de"] = hl
            if de is not None:
                state.possible["hl"] = de
        # (OUT (n),A, DI, EI change nothing tracked)
    elif z == 4 or (z == 5 and q == 1) or z == 7:
        # CALL cc,nn, CALL nn, RST: the subroutine could change anything
        state.clear()
    elif z == 5:                                        # PUSH rp
        state["sp"] = None if state["sp"] is None else (state["sp"] - 2) & 0xffff
    else:                                               # ADD A,n ... CP n
        m.alu(y, imm8)


def _cb(m, op, memory):
    """CB op (on (HL) if 'memory', in which case the value isn't known), or
    DD CB d op, FD CB d op: a rotate or shift (x = 0), BIT (1), RES (2) or
    SET (3) of register z. Memory isn't tracked, so a rotate or shift of it
    only changes the flags, and RES and SET of it change nothing."""
    x, y, z = op >> 6, (op >> 3) & 7, op & 7
    value = None if memory else m.get8(z)
    # (RES and SET say what the bit is even if nothing was known about the
    # register)
    narrow = None if memory else m.narrow(R[z], unknown=x >= 2)
    if x == 0:
        if memory:
            m.rotate(y, None)
        else:
            m.rotate8(y, z)
    elif x == 1:
        m.bit(y, (narrow,) if narrow is not None else value)
    elif not memory:                                    # RES, SET
        mask = 1 << y
        if narrow is not None:
            m.set_possible8(z, valuesets.and_(narrow, ~mask & 0xff) if x == 2 else valuesets.or_(narrow, mask))
        else:
            m.set8(z, None if value is None else (value & ~mask if x == 2 else value | mask))


def _ed(m, op):
    """ED op, decoded by the same fields as cpuz80._ed()'s: x = 1 is IN and
    OUT with (C), 16 bit ADC and SBC, the 16 bit loads with (nn), NEG, RETN,
    RETI, IM, the loads of I and R, RRD and RLD; x = 2 the block
    instructions."""
    state = m.state
    x, y, z = op >> 6, (op >> 3) & 7, op & 7
    p, q = y >> 1, y & 1
    if x == 1:
        if z == 0:                                      # IN r,(C), IN F,(C)
            if y != 6:
                state[R[y]] = None
            m.set_flags(s=None, z=None, pv=None, hc=False, n=False)
        elif z == 2:                                    # SBC HL,rp, ADC HL,rp
            m.add16(2, m.get16(p), carry=True, subtract=q == 0)
        elif z == 3 and q == 1:                         # LD rp,(nn)
            m.set16(p, None)
        elif z == 4:                                    # NEG
            narrow = m.narrow("a")
            if narrow is not None:
                # (0 - A, as the complement of A, plus 1: the carry is set
                # unless A is 0, and P/V if A is $80)
                result = valuesets.rotate(valuesets.eor(narrow, 0xff), 1)
                state.set_possible("a", result)
                edge = valuesets.exact(0x80)
                m.set_flags(s=valuesets.n_flag(result), z=valuesets.z_flag(result), hc=None, n=True,
                            cy=False if narrow == 1 else True if not narrow & 1 else None,
                            pv=True if narrow == edge else False if not narrow & edge else None)
                state.flag_source = ("result", "a")
            else:
                a = state["a"]
                state["a"] = 0
                m.alu(2, a)
        elif z == 5:                                    # RETN, RETI
            state.block_end = True
        elif z == 7:
            if y == 0:                                  # LD I,A
                state["i"] = state["a"]
            elif y == 2:                                # LD A,I (P/V is IFF2)
                state["a"] = state["i"]
                m.set_szp(state["i"], parity=False)
                m.set_flags(hc=False, n=False, pv=None)
            elif y == 3:                                # LD A,R
                state["a"] = None
                m.set_flags(s=None, z=None, hc=False, n=False, pv=None)
            elif y in (4, 5):                           # RRD, RLD
                state["a"] = None
                m.set_flags(s=None, z=None, pv=None, hc=False, n=False)
        # (OUT (C),r, LD (nn),rp, IM n, LD R,A change nothing tracked)
    elif x == 2 and z <= 3 and y >= 4:
        # The block instructions: y is 4 for LDI etc. (HL, and DE, go up), 5
        # for LDD etc. (they go down), and 6 and 7 for the repeating ones
        # (LDIR, LDDR etc.); z is LD, CP, IN or OUT. A repeating one is
        # taken to have finished, since the code goes on to the next
        # instruction.
        repeat = y >= 6
        step = 1 if y in (4, 6) else -1
        bc, hl, de = m.get16(0), m.get16(2), m.get16(1)
        if z == 0:                                      # LDI, LDD, LDIR, LDDR
            if repeat:
                # (Finished: BC is 0, and HL and DE have moved by what it was)
                count = None if bc is None else (bc or 0x10000)
                m.set16(0, 0)
                m.set16(2, None if hl is None or count is None else hl + step * count)
                m.set16(1, None if de is None or count is None else de + step * count)
                m.set_flags(pv=False)
            else:
                m.set16(0, None if bc is None else bc - 1)
                m.set16(2, None if hl is None else hl + step)
                m.set16(1, None if de is None else de + step)
                m.set_flags(pv=None if bc is None else bc != 1)
            m.set_flags(hc=False, n=False)
        elif z == 1:                                    # CPI, CPD, CPIR, CPDR
            if repeat:
                # (Finished: when BC reached 0 or a byte matched)
                m.set16(0, None)
                m.set16(2, None)
                m.set_flags(pv=None)
            else:
                m.set16(0, None if bc is None else bc - 1)
                m.set16(2, None if hl is None else hl + step)
                m.set_flags(pv=None if bc is None else bc != 1)
            m.set_flags(s=None, z=None, hc=None, n=True)
        else:                                           # INI, OUTI, IND, OUTD and repeating
            b = state["b"]
            if repeat:
                count = None if b is None else (b or 0x100)
                state["b"] = 0
                m.set16(2, None if hl is None or count is None else hl + step * count)
                m.set_flags(z=True, s=False)
            else:
                state["b"] = None if b is None else (b - 1) & 0xff
                m.set16(2, None if hl is None else hl + step)
                m.set_szp(state["b"], parity=False)
            m.set_flags(hc=None, pv=None, n=None, cy=None)
    # (The other ED opcodes do nothing)
