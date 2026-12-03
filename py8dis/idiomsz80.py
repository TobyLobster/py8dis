"""
Small idioms: hex digits, negating A, absolute values, and A from the carry
(Z80)

IdiomsZ80, which cpuz80.CpuZ80 inherits, comments (see comment_idioms()),
on a line before the first instruction:

- code that turns a number into the character of its hex digit, e.g.

    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and $0f
    cp 10
    jr c,skip
    add a,7
  skip:
    add a,'0'

  found by following the code for each number (see _hex_trace(), and
  idiomhelpers.hex_conversion()) from a 'cp n', or up to three instructions
  before it that it runs on from ('and n', 'or n', 'add a,n', 'scf', 'and
  a', 'or a'). It follows DAA, so 'add a,$90 : daa : adc a,$40 : daa' and
  'or $f0 : daa : add a,$a0 : adc a,$40' are found too (from the
  instructions before a DAA).

- negating A: 'cpl : inc a' is 'Negate A', and 'cpl : add a,n' is 'Set A to
  n-1 - A' (e.g. 'Set A to 9 - A'); 'xor a : sub b' is 'Set A to -B'. (NEG
  says it itself.)

- 'sbc a,a', which sets A to $ff if the carry is set, otherwise 0, with
  where the carry comes from if the instruction before sets it (see
  _carry_condition()): e.g. 'Set A to $ff if bit 7 of B is set, otherwise
  0' for 'ld a,b : rla : sbc a,a' (bit 6 after two RLAs), or 'Set A to $ff if B < 3, otherwise 0'
  for 'ld a,b : cp 3 : sbc a,a'. Instructions after it that change A by a
  constant are taken in: 'sbc a,a : and $0f' is 'Set A to $0f if ...,
  otherwise 0'. 'ld a,e : rla : sbc a,a : ld d,a' is 'Sign-extend E into
  DE'.

- absolute values and differences: a jump that skips negating A ('neg', or
  'cpl : inc a'). 'and a' or 'or a' then 'jp p', 'bit 7,a' then 'jr z', or
  'rlca : rrca' then 'jr nc' is 'Set A to its absolute value' (or 'of B'
  after 'ld a,b'); 'sub c : jr nc' is 'Set A to the difference between A
  and C'. With only 'cpl', it's one less for a negative number ('..., less
  1 if the first is smaller').

None of these is commented if other code comes in part way (see
idiomhelpers.joined()).
"""

import analysisz80
import classification
import disassembly
import idiomhelpers
import memorymanager
import movemanager
import session
import utils
from align import Align
from memorymanager import BinaryAddr

# What can come before the 'cp n' of a hex digit
_HEX_STARTERS = (("and", "N"), ("or", "N"), ("add", "a,N"), ("scf", ""), ("and", "a"), ("or", "a"))

# The 8-bit registers, and how a comment names each of the 8-bit operands
# that read memory through a register pair
_REGISTERS = ("a", "b", "c", "d", "e", "h", "l")
_POINTED = {"(hl)": "the byte at HL", "(de)": "the byte at DE", "(bc)": "the byte at BC"}

# The bit of a register each shift or rotate moves into the carry
_SHIFT_BITS = {"rla": 7, "rlca": 7, "rra": 0, "rrca": 0, "rl": 7, "rlc": 7, "sla": 7, "sll": 7, "sl1": 7,
               "rr": 0, "rrc": 0, "srl": 0, "sra": 0}

# The register pairs whose low register sign-extends into the high one
_PAIR_HIGH = {"e": "d", "l": "h", "c": "b"}


class IdiomsZ80:
    """Comments for small idioms (see the module's docs)."""

    def comment_idioms(self):
        """Comment hex digits, negating A, and 'sbc a,a' (see the module's
        docs)."""
        classifications = session.current().classifications.classifications
        done = set(getattr(self, "multiplied", ()))
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if binary_addr not in done:
                    mnemonic, operands = c.mnemonic, self._idiom_operands(c)
                    match = None
                    if mnemonic == "cp" and operands == "N":
                        match = self._hex_digit(binary_addr)
                    elif mnemonic == "daa":
                        match = self._hex_digit(binary_addr, False)
                    elif mnemonic in ("cpl", "xor") and operands in ("", "a"):
                        match = self._negation(binary_addr, mnemonic)
                    elif mnemonic == "sbc" and operands == "a,a":
                        match = self._carry_mask(binary_addr)
                    elif mnemonic in ("jr", "jp") and operands in ("nc,N", "p,N", "z,N"):
                        match = self._absolute(binary_addr, c, operands[:-2])
                    if match is not None:
                        start, end, text = match
                        if not set(range(start, end)) & done:
                            disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                                       align=Align.AFTER_LABEL, auto_generated=True)
                            done |= set(range(start, end))
                binary_addr += c.length()

    # ********************************************************************************************
    # Instructions

    @staticmethod
    def _idiom_operands(c):
        """An instruction's operands as text, with 'N' for an immediate value
        or address and 'IDX' for an index register's displacement (as
        arithz80.ArithZ80._operand_text() has them)."""
        import cpuz80
        return "".join(x if isinstance(x, str) else ("IDX" if isinstance(x, cpuz80.Index) else "N") for x in c.operands)

    def _idiom_instruction(self, binary_addr):
        """The instruction at binary_addr: (its Opcode, mnemonic, operands
        (see _idiom_operands())), or None if it isn't one."""
        if binary_addr < 0:
            return None
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode):
            return None
        return c, c.mnemonic, self._idiom_operands(c)

    def _idiom_before(self, binary_addr):
        """The binary address of the instruction just before binary_addr, if
        it runs on into it and other code doesn't come into binary_addr,
        else None."""
        if idiomhelpers.joined(self, binary_addr):
            return None
        for length in (1, 2, 3, 4):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                return None if c.is_block_end() else before
        return None

    @staticmethod
    def _idiom_immediate(binary_addr, c):
        """An instruction's 8-bit immediate operand (its last byte)."""
        return session.current().memory.binary[binary_addr + c.length() - 1]

    # ********************************************************************************************
    # Hex digits

    def _hex_digit(self, binary_addr, here=True):
        """If the 'cp n' at binary_addr (perhaps with up to three
        instructions before it, see the module's docs) turns A into the
        character of its hex digit: (the binary address of the first
        instruction, the binary address where it's done, the comment), else
        None. For a DAA ('here' False), it's the instructions before it
        only."""
        starts = [binary_addr]
        while len(starts) < 4:
            before = self._idiom_before(starts[0])
            instruction = None if before is None else self._idiom_instruction(before)
            if instruction is None or instruction[1:] not in _HEX_STARTERS:
                break
            starts.insert(0, before)
        if not here:
            starts.pop()
        for start in starts:
            match = idiomhelpers.hex_conversion(self._hex_trace, start)
            if match is not None:
                end, text = match
                return start, end, text
        return None

    def _hex_trace(self, start, value):
        """Follow the code from start with A holding 'value' (see
        idiomhelpers.hex_conversion()): (its trace, a list of (binary address, A
        before the instruction there), up to the first instruction it can't
        follow; no binary addresses, as the Z80 has no decimal mode). It
        follows 8-bit arithmetic and logic with immediate values, DAA, SCF,
        CCF, CPL, NOP and jumps (other than DJNZ)."""
        import cpuz80
        flags = {"z": None, "cy": None, "s": None, "pv": None, "h": None, "n": None}
        a = value
        trace = []
        binary_addr = start
        for _ in range(idiomhelpers.MAX_HEX_STEPS):
            instruction = self._idiom_instruction(binary_addr)
            if instruction is None:
                break
            c, mnemonic, operands = instruction
            trace.append((binary_addr, a))
            after = binary_addr + c.length()
            if c.kind in (cpuz80.FLOW_JR, cpuz80.FLOW_JP, cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
                if mnemonic == "djnz":
                    break
                if c.kind in (cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
                    flag, taken_value = analysisz80.condition(c)
                    if flags.get(flag) is None:
                        break
                    if flags[flag] != taken_value:
                        binary_addr = after
                        continue
                target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if target is None:
                    break
                binary_addr = target
                continue
            if c.kind != cpuz80.FLOW_NEXT:
                break
            n = self._idiom_immediate(binary_addr, c)
            if (mnemonic, operands) in (("add", "a,N"), ("adc", "a,N"), ("sub", "N"), ("sbc", "a,N"), ("cp", "N")):
                carry = 0
                if mnemonic in ("adc", "sbc"):
                    if flags["cy"] is None:
                        break
                    carry = int(flags["cy"])
                if mnemonic in ("add", "adc"):
                    total = a + n + carry
                    flags["h"] = (a & 0x0f) + (n & 0x0f) + carry > 0x0f
                    flags["n"] = False
                    flags["cy"] = total > 0xff
                else:
                    total = a - n - carry
                    flags["h"] = (a & 0x0f) < (n & 0x0f) + carry
                    flags["n"] = True
                    flags["cy"] = total < 0
                flags["z"], flags["s"], flags["pv"] = (total & 0xff) == 0, bool(total & 0x80), None
                if mnemonic != "cp":
                    a = total & 0xff
            elif (mnemonic, operands) in (("and", "N"), ("or", "N"), ("xor", "N"), ("and", "a"), ("or", "a")):
                n = a if operands == "a" else n
                a = a & n if mnemonic == "and" else a | n if mnemonic == "or" else a ^ n
                flags.update(z=a == 0, s=bool(a & 0x80), pv=None, h=mnemonic == "and", n=False, cy=False)
            elif mnemonic == "daa":
                if flags["cy"] is None or flags["h"] is None or flags["n"] is None:
                    break
                a, flags["cy"], flags["h"] = _daa(a, flags["cy"], flags["h"], flags["n"])
                flags.update(z=a == 0, s=bool(a & 0x80), pv=None)
            elif mnemonic == "scf":
                flags.update(cy=True, h=False, n=False)
            elif mnemonic == "ccf":
                if flags["cy"] is None:
                    break
                flags.update(h=flags["cy"], cy=not flags["cy"], n=False)
            elif mnemonic == "cpl":
                a ^= 0xff
                flags.update(h=True, n=True)
            elif mnemonic != "nop":
                break
            binary_addr = after
        return trace, set()

    # ********************************************************************************************
    # Negating A

    def _negation(self, binary_addr, mnemonic):
        """If the 'cpl' or 'xor a' at binary_addr starts negating A (see the
        module's docs): (binary_addr, the binary address after it, the
        comment), else None."""
        at = binary_addr + 1
        instruction = self._idiom_instruction(at)
        if instruction is None or idiomhelpers.joined(self, at):
            return None
        c, next_mnemonic, operands = instruction
        end = at + c.length()
        if mnemonic == "cpl":
            if (next_mnemonic, operands) == ("inc", "a"):
                return binary_addr, end, "Negate A"
            if (next_mnemonic, operands) == ("add", "a,N"):
                # ~A + n is (n - 1) - A
                k = (self._idiom_immediate(at, c) - 1) & 0xff
                return binary_addr, end, "Negate A" if k == 0 else "Set A to {0} - A".format(idiomhelpers.number(k))
            return None
        if next_mnemonic == "sub" and operands in _REGISTERS and operands != "a":
            return binary_addr, end, "Set A to -{0}".format(operands.upper())
        return None

    # ********************************************************************************************
    # Absolute values and differences

    def _absolute(self, binary_addr, c, condition):
        """If the 'jr' or 'jp' at binary_addr (if 'condition', 'nc', 'p' or
        'z') skips negating A (see the module's docs), making it an absolute
        value or a difference: (the binary address of the first
        instruction, the binary address after the negation, where the jump
        goes, the comment), else None."""
        target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
        at = binary_addr + c.length()
        instruction = self._idiom_instruction(at)
        if instruction is None or idiomhelpers.joined(self, at):
            return None
        if instruction[1] == "neg":
            end, exact = at + 2, True
        elif instruction[1] == "cpl":
            end, exact = at + 1, False
            following = self._idiom_instruction(end)
            if following is not None and following[1:] == ("inc", "a") and not idiomhelpers.joined(self, end):
                end, exact = end + 1, True
        else:
            return None
        if target != end:
            return None
        # What sets the flag
        before = self._idiom_before(binary_addr)
        instruction = None if before is None else self._idiom_instruction(before)
        if instruction is None:
            return None
        flag_c, flag_mnemonic, flag_operands = instruction
        absolute = False
        if condition == "p" and (flag_mnemonic, flag_operands) in (("and", "a"), ("or", "a")):
            absolute, first = True, before
        elif condition == "z" and (flag_mnemonic, flag_operands) == ("bit", "7,a"):
            absolute, first = True, before
        elif condition == "nc" and flag_mnemonic == "rrca":
            earlier = self._idiom_before(before)
            instruction = None if earlier is None else self._idiom_instruction(earlier)
            if instruction is None or instruction[1] != "rlca":
                return None
            absolute, first = True, earlier
        elif condition == "nc" and flag_mnemonic == "sub" and (flag_operands in ("N",) + _REGISTERS or flag_operands in _POINTED) and flag_operands != "a":
            first = before
        else:
            return None
        start, name, _ = self._loaded_a(first)
        if absolute:
            if name == "A":
                text = "Set A to its absolute value"
            else:
                text = utils.LazyString("Set A to the absolute value of %s", name)
            if not exact:
                text = utils.LazyString("%s, less 1 if it's negative", text)
            return start, end, text
        if flag_operands == "N":
            other = classification.get_constant8(BinaryAddr(before + flag_c.length() - 1))
        else:
            other = _POINTED.get(flag_operands, flag_operands.upper())
        text = utils.LazyString("Set A to the difference between %s and %s", name, other)
        if not exact:
            text = utils.LazyString("%s, less 1 if the first is smaller", text)
        return start, end, text

    # ********************************************************************************************
    # A from the carry

    def _carry_mask(self, binary_addr):
        """The comment for the 'sbc a,a' at binary_addr (see the module's
        docs): (the binary address of the first instruction it's for, the
        binary address after the last, the comment), or None if the CPU
        state knows the carry."""
        if self.state_before(binary_addr)["cy"] is not None:
            return None
        start, condition, rotated = self._carry_condition(binary_addr)
        # What A is if the carry is set, and if it's clear, after the
        # instructions after it that change A by a constant
        if_set, if_clear = 0xff, 0
        end = binary_addr + 1
        while not idiomhelpers.joined(self, end):
            instruction = self._idiom_instruction(end)
            if instruction is None:
                break
            c, mnemonic, operands = instruction
            step = _constant_step(mnemonic, operands, self._idiom_immediate(end, c))
            if step is None:
                break
            if_set, if_clear = step(if_set) & 0xff, step(if_clear) & 0xff
            end += c.length()
        if if_set == if_clear:
            return None
        # 'ld a,e : rla : sbc a,a : ld d,a', which sign-extends E into DE
        if rotated in _PAIR_HIGH and (if_set, if_clear) == (0xff, 0) and not idiomhelpers.joined(self, end):
            instruction = self._idiom_instruction(end)
            if instruction is not None and instruction[1:] == ("ld", _PAIR_HIGH[rotated] + ",a"):
                return start, end + 1, "Sign-extend {0} into {1}{0}".format(rotated.upper(), _PAIR_HIGH[rotated].upper())
        return start, end, utils.LazyString("Set A to %s if %s, otherwise %s", idiomhelpers.number(if_set), condition,
                                            idiomhelpers.number(if_clear))

    def _carry_condition(self, binary_addr):
        """When the carry is set before the 'sbc a,a' at binary_addr, from
        the instruction before it (see the module's docs): (the binary
        address of the first instruction the comment is for, the condition
        as text, e.g. 'bit 7 of B is set', and the register whose bit 7 is
        the carry, if it's 'ld r,a : rla' or 'rlca', for sign-extending,
        else None)."""
        fallback = binary_addr, "the carry is set", None
        before = self._idiom_before(binary_addr)
        instruction = None if before is None else self._idiom_instruction(before)
        if instruction is None:
            return fallback
        c, mnemonic, operands = instruction
        # Shifts and rotates of A (one or more, the same way), which can
        # come after loading A: each moves the bit that ends up in the carry
        # along one
        if mnemonic in ("rla", "rlca", "rra", "rrca"):
            left = mnemonic in ("rla", "rlca")
            first = before
            rotations = 1
            while rotations < 8:
                earlier = self._idiom_before(first)
                instruction = None if earlier is None else self._idiom_instruction(earlier)
                if instruction is None or instruction[1] not in (("rla", "rlca") if left else ("rra", "rrca")):
                    break
                first = earlier
                rotations += 1
            bit = 8 - rotations if left else rotations - 1
            start, name, register = self._loaded_a(first)
            text = utils.LazyString("bit %d of %s is set", bit, name)
            return start, text, register if bit == 7 else None
        # Shifts and rotates of other registers, which change them
        if mnemonic in _SHIFT_BITS and (operands in _REGISTERS or operands in _POINTED):
            name = _POINTED.get(operands, operands.upper())
            return binary_addr, "bit {0} of {1} was set".format(_SHIFT_BITS[mnemonic], name), None
        # Compares and subtractions: the carry is set if A is less than
        # what's taken away
        if (mnemonic in ("cp", "sub") and (operands in ("N",) + _REGISTERS or operands in _POINTED)) or (mnemonic, operands) == ("add", "a,N"):
            start, name, _ = self._loaded_a(before)
            loaded = self._loaded_a_value(before)
            if mnemonic == "add":
                n = self._idiom_immediate(before, c)
                if n == 0 or loaded is not None:
                    return fallback
                return start, utils.LazyString("%s >= %s", name, idiomhelpers.number(256 - n)), None
            if operands == "N":
                if loaded is not None:
                    return fallback
                other = classification.get_constant8(BinaryAddr(before + c.length() - 1))
            else:
                other = _POINTED.get(operands, operands.upper())
                if operands == "a":
                    return fallback
            if loaded is not None:
                return self._idiom_before(before), utils.LazyString("%s > %s", other, loaded), None
            return start, utils.LazyString("%s < %s", name, other), None
        return fallback

    def _loaded_a(self, binary_addr):
        """How a comment names A before the instruction at binary_addr: if
        the instruction before loads it from a register or memory, (that
        instruction's binary address, its name, e.g. 'B' or 'the byte at
        HL' or a label, and the register, if it's one), otherwise
        (binary_addr, 'A', None)."""
        import cpuz80
        before = self._idiom_before(binary_addr)
        instruction = None if before is None else self._idiom_instruction(before)
        if instruction is not None and instruction[1] == "ld" and instruction[2].startswith("a,"):
            c, _, operands = instruction
            source = operands[2:]
            if source in _REGISTERS and source != "a":
                return before, source.upper(), source
            if source in _POINTED:
                return before, _POINTED[source], None
            if source == "(N)":
                return before, classification.get_address16(BinaryAddr(before + c.part(cpuz80.Addr).offset)), None
        return binary_addr, "A", None

    def _loaded_a_value(self, binary_addr):
        """If the instruction before binary_addr is 'ld a,n': n as a comment
        shows it (e.g. a constant's name), else None."""
        before = self._idiom_before(binary_addr)
        instruction = None if before is None else self._idiom_instruction(before)
        if instruction is not None and instruction[1:] == ("ld", "a,N"):
            return classification.get_constant8(BinaryAddr(before + instruction[0].length() - 1))
        return None


def _constant_step(mnemonic, operands, n):
    """For an instruction that changes A by a constant (e.g. 'and n', 'inc
    a', 'cpl'): a function from A before it to A after it (which may need
    masking to a byte); else None."""
    steps = {
        ("and", "N"): lambda a: a & n,
        ("or", "N"): lambda a: a | n,
        ("xor", "N"): lambda a: a ^ n,
        ("add", "a,N"): lambda a: a + n,
        ("sub", "N"): lambda a: a - n,
        ("inc", "a"): lambda a: a + 1,
        ("dec", "a"): lambda a: a - 1,
        ("cpl", ""): lambda a: a ^ 0xff,
        ("neg", ""): lambda a: -a,
    }
    return steps.get((mnemonic, operands))


def _daa(a, carry, half, subtract):
    """DAA on A, with the C, H and N flags: (A after, C after, H after)."""
    correction = 0
    if half or (a & 0x0f) > 9:
        correction |= 0x06
    carry_out = carry or a > 0x99
    if carry_out:
        correction |= 0x60
    if subtract:
        half_out = half and (a & 0x0f) < 6
        a = (a - correction) & 0xff
    else:
        half_out = (a & 0x0f) > 9
        a = (a + correction) & 0xff
    return a, carry_out, half_out
