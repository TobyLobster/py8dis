"""
16-bit arithmetic: compares and subtractions, numbers in memory, and
multiplying by a constant (Z80)

ArithZ80, which cpuz80.CpuZ80 inherits, comments (see comment_arithmetic()):

- 'sbc hl,de : add hl,de' with the carry clear (e.g. after 'and a' or 'or
  a'), or 'push hl : and a : sbc hl,de : pop hl', which compare HL with DE
  (or BC, or SP) and leave HL as it was:

    ; Compare HL with DE (carry set if less, zero set if equal)
    and a
    sbc hl,de
    add hl,de

- 'sbc hl,de' (or BC, or SP) with the carry known, which subtracts:
  'Subtract DE from HL', or 'Subtract DE + 1 from HL' after 'scf'; or with
  'ex de,hl' before and after, from DE. What's subtracted is a value if the
  CPU state knows it ('Subtract 5 from HL'), shown as the operand of the 'ld
  rr,nn' just before that loaded it if there is one (e.g. a label, 'Subtract
  kstate from HL', see _value_text()), and a value in HL makes it
  e.g. 'Set HL to $8000 - BC' ('Set HL to -DE' for 0). 'sbc hl,hl' is 'Set
  HL to 0', or $ffff, or with the carry not known, 'Set HL to $ffff if the
  carry is set, otherwise 0'.

- a register pair loaded from memory, changed, and stored back, which is
  arithmetic on a number in memory:

    ; Increment frames (16 bits)
    ld hl,(frames)
    inc hl
    ld (frames),hl

  The pair (HL, DE, BC, IX or IY) can be changed by INC and DEC, by ADD (and
  ADC and SBC with the carry known) with another pair: its value if the CPU
  state knows it ('Subtract 5 from stkend (16 bits)'), or a number in memory
  if it was loaded from there in the run ('Add membot+12 to membot+10 (16
  bits)'), otherwise the register ('Add DE to pc (16 bits)'). Stored
  somewhere else, it's e.g. 'Set dest to source + 5 (16 bits)'. Other
  instructions can come between, if they don't change the pair or write to
  memory (other than PUSH), and don't jump.

- code that multiplies by a constant, with doublings, copies and additions
  (see comment_multiplication(), and linear.py): e.g. 'Multiply HL by 10',
  or 'Set HL to A * 8 + BC'.

The comment is for the code run from its first instruction (another path
may come into it part way). (16-bit arithmetic on the 6502 is in
arith6502.py.)
"""

import classification
import config
import disassembly
import linear
import memorymanager
import movemanager
import re
import session
import utils
from align import Align
from memorymanager import BinaryAddr

# The most instructions from loading a pair from memory to storing it
_MAX_MEMORY_RUN = 8

# The registers of each register pair (as cpuz80state names them)
_PAIR_REGISTERS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl"), "sp": ("sp",)}


class ArithZ80:
    """Comments for 16-bit arithmetic on the Z80 (see the module's docs)."""

    def comment_arithmetic(self):
        """Comment 16-bit compares and subtractions, and arithmetic on
        numbers in memory (see the module's docs), on a line before the
        first instruction (after its label, if it has one)."""
        classifications = session.current().classifications.classifications
        done = set()
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if binary_addr not in done:
                    match = self._memory_arithmetic(binary_addr, range_end)
                    if match is None and c.mnemonic == "sbc" and self._operand_text(c).startswith("hl,"):
                        match = self._subtraction(binary_addr, c)
                    if match is not None:
                        start, used, text = match
                        if text is not None and not (used & done):
                            disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                                       align=Align.AFTER_LABEL, auto_generated=True)
                        done |= used
                binary_addr += c.length()

    # ********************************************************************************************
    # Instructions

    @staticmethod
    def _operand_text(c):
        """An instruction's operands as text, with 'N' for an immediate value
        or address and 'IDX' for an index register's displacement (see
        loopsz80.Z80Loops._instruction_text())."""
        import cpuz80
        return "".join(x if isinstance(x, str) else ("IDX" if isinstance(x, cpuz80.Index) else "N") for x in c.operands)

    def _instruction(self, binary_addr, end=None):
        """The instruction at binary_addr: (its Opcode, mnemonic, operand text
        (see _operand_text())), or None if it isn't one (or isn't before
        end)."""
        if binary_addr < 0 or (end is not None and binary_addr >= end):
            return None
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode):
            return None
        return c, c.mnemonic, self._operand_text(c)

    def _before(self, binary_addr):
        """The binary address of the instruction just before the one at
        binary_addr, if there is one that runs on into it, else None."""
        for length in (1, 2, 3, 4):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                return None if c.is_block_end() else before
        return None

    def _address(self, binary_addr, c):
        """The address an instruction's 16-bit address operand holds, and how
        it's shown (a lazy string, e.g. 'frames' or 'membot+10')."""
        import cpuz80
        part = c.part(cpuz80.Addr)
        operand_addr = binary_addr + part.offset
        value = memorymanager.get_u16_binary(operand_addr)
        return value, classification.get_address16(operand_addr)

    def _immediate(self, binary_addr, c):
        """The value of an instruction's 16-bit immediate operand, and how
        it's shown."""
        import cpuz80
        part = c.part(cpuz80.Imm16)
        operand_addr = binary_addr + part.offset
        return memorymanager.get_u16_binary(operand_addr), classification.get_constant16(operand_addr)

    def _pair_value(self, binary_addr, pair):
        """The value of a register pair before the instruction at
        binary_addr, if the CPU state knows it, else None."""
        state = self.state_before(binary_addr)
        registers = _PAIR_REGISTERS[pair]
        if len(registers) == 1:
            return None
        high, low = state[registers[0]], state[registers[1]]
        return None if high is None or low is None else high << 8 | low

    def _value_text(self, binary_addr, pair, value):
        """How a comment shows the value a register pair holds before the
        instruction at binary_addr: as the operand of the 'ld rr,nn' just
        before that loaded it (e.g. a label), if there is one (following
        'ex de,hl'), otherwise as a number."""
        at = binary_addr
        for _ in range(6):
            at = self._before(at)
            instruction = None if at is None else self._instruction(at)
            if instruction is None:
                break
            c, mnemonic, operands = instruction
            if mnemonic == "ld" and operands == pair + ",N":
                loaded, text = self._immediate(at, c)
                return text if loaded == value else _number(value)
            if mnemonic == "ex" and operands == "de,hl" and pair in ("de", "hl"):
                pair = "hl" if pair == "de" else "de"
                continue
            _, writes, _ = self._effects(c, at)
            if writes & set(_PAIR_REGISTERS[pair]):
                break
        return _number(value)

    def _carry(self, binary_addr):
        """The carry before the instruction at binary_addr: True, False or
        None (not known)."""
        carry = self.state_before(binary_addr)["cy"]
        return None if carry is None else bool(carry)

    # ********************************************************************************************
    # Numbers in memory

    def _memory_arithmetic(self, start, end):
        """If the instruction at start loads a register pair from memory,
        which the run after it changes and stores (see the module's docs):
        (start, the binary addresses of the run's instructions, its comment
        or None), else None."""
        import cpuz80
        first = self._instruction(start, end)
        if first is None:
            return None
        c, mnemonic, operands = first
        m = re.fullmatch(r"(hl|de|bc|ix|iy),\(N\)", operands)
        if mnemonic != "ld" or m is None:
            return None
        pair = m.group(1)
        address, address_text = self._address(start, c)
        # The pair's value: the number at address, plus terms (each (sign,
        # text, key)) and constants (each (value, text or None))
        terms = [(1, address_text, ("mem", address))]
        constants = []
        changed = False
        # The pairs loaded from memory in the run: {pair: (address, text)}
        loaded = {}
        used = {start}
        binary_addr = start + c.length()
        for _ in range(_MAX_MEMORY_RUN):
            instruction = self._instruction(binary_addr, end)
            if instruction is None:
                return None
            c, mnemonic, operands = instruction
            used.add(binary_addr)
            if c.kind != cpuz80.FLOW_NEXT:
                return None
            if mnemonic == "ld" and operands == "(N),{0}".format(pair):
                if not changed:
                    return None
                store, store_text = self._address(binary_addr, c)
                text = _memory_text(address, address_text, store, store_text, terms, constants)
                return start, used, text
            if mnemonic in ("inc", "dec") and operands == pair:
                constants.append((1 if mnemonic == "inc" else -1, None))
                changed = True
            elif mnemonic in ("add", "adc", "sbc") and operands.startswith(pair + ","):
                other = operands[len(pair) + 1:]
                if other not in _PAIR_REGISTERS or other == pair or other in ("ix", "iy"):
                    return None
                sign = -1 if mnemonic == "sbc" else 1
                if mnemonic != "add":
                    carry = self._carry(binary_addr)
                    if carry is None:
                        return None
                    if carry:
                        constants.append((sign, None))
                value = self._pair_value(binary_addr, other)
                if other in loaded:
                    other_address, other_text = loaded[other]
                    terms.append((sign, other_text, ("mem", other_address)))
                elif value is not None:
                    constants.append((sign * value, self._value_text(binary_addr, other, value)))
                else:
                    terms.append((sign, other.upper(), ("reg", other)))
                changed = True
            else:
                # Anything else mustn't change the pair, write memory (other
                # than PUSH), or use the carry the arithmetic leaves
                reads, writes, harmless = self._effects(c, binary_addr)
                if not harmless and mnemonic != "push":
                    return None
                if writes & set(_PAIR_REGISTERS[pair]):
                    return None
                for other, registers in _PAIR_REGISTERS.items():
                    if writes & set(registers):
                        loaded.pop(other, None)
                m = re.fullmatch(r"(hl|de|bc|ix|iy|sp),\(N\)", operands)
                if mnemonic == "ld" and m is not None:
                    loaded[m.group(1)] = self._address(binary_addr, c)
            binary_addr += c.length()
        return None

    # ********************************************************************************************
    # Compares and subtractions

    def _subtraction(self, binary_addr, c):
        """The comment for 'sbc hl,rr' at binary_addr (see the module's
        docs): (the binary address of the first instruction it's for, the
        binary addresses of those instructions, the comment), or None."""
        other = self._operand_text(c)[3:]
        if other not in _PAIR_REGISTERS:
            return None
        carry = self._carry(binary_addr)
        start = binary_addr
        used = {binary_addr}
        after = binary_addr + c.length()
        if other == "hl":
            if carry is None:
                return start, used, "Set HL to $ffff if the carry is set, otherwise 0".replace("$ffff", _number(0xffff))
            return start, used, "Set HL to {0}".format(_number(0xffff if carry else 0))
        if carry is None:
            return None
        # (and a, or a or scf just before it, which the comment covers)
        before = self._before(binary_addr)
        instruction = None if before is None else self._instruction(before)
        if instruction is not None and (instruction[1], instruction[2]) in (("and", "a"), ("or", "a"), ("scf", "")):
            start = before
            used.add(before)
            before = self._before(before)
            instruction = None if before is None else self._instruction(before)
        next_instruction = self._instruction(after)
        value = self._pair_value(binary_addr, other)
        other_text = other.upper() if value is None else self._value_text(binary_addr, other, value)
        # Compares: sbc hl,rr : add hl,rr, or push hl : sbc hl,rr : pop hl
        if not carry and next_instruction is not None:
            compare = None
            if next_instruction[1:] == ("add", "hl," + other):
                compare = (start, used | {after})
            elif (next_instruction[1:] == ("pop", "hl") and instruction is not None
                  and instruction[1:] == ("push", "hl")):
                compare = (before, used | {before, after})
            if compare is not None:
                return compare[0], compare[1], utils.LazyString("Compare HL with %s (carry set if less, zero set if equal)", other_text)
        # Subtractions: from HL, or from DE with 'ex de,hl' before and after
        result = "HL"
        if (instruction is not None and instruction[1:] == ("ex", "de,hl") and next_instruction is not None
                and next_instruction[1:] == ("ex", "de,hl")):
            result = "DE"
            start = before
            used |= {before, after}
        hl = self._pair_value(binary_addr, "hl")
        if hl is not None and result == "HL":
            if value is not None:
                return None             # (The CPU state knows the result)
            # e.g. 'Set HL to $8000 - BC', or 'Set HL to -DE' for 0
            if hl == 0:
                text = utils.LazyString("-%s", other_text)
            else:
                text = utils.LazyString("%s - %s", self._value_text(binary_addr, "hl", hl), other_text)
            return start, used, utils.LazyString("Set HL to %s%s", text, " - 1" if carry else "")
        if value is not None and carry:
            other_text = _number((value + 1) & 0xffff)
        elif carry:
            other_text = utils.LazyString("%s + 1", other_text)
        return start, used, utils.LazyString("Subtract %s from %s", other_text, result)


    # ********************************************************************************************
    # Multiplying by a constant

    def comment_multiplication(self):
        """Comment each straight run of code that multiplies a byte or a
        register pair by a constant (see _multiplication()): e.g. 'Multiply
        HL by 10' before 'add hl,hl : ld d,h : ld e,l : add hl,hl : add
        hl,hl : add hl,de', or 'Set HL to crctab + A * 4 (16 bits)'. Only if
        the constant isn't a power of two, or the result is 16 bits from a
        byte times 4 or more (see linear.multiply_text())."""
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if self._doublings_ahead(binary_addr, range_end):
                    limit = _MAX_MULTIPLY_RUN
                    match = self._multiplication(binary_addr, range_end, limit)
                    if match is not None and match[5]:
                        # (Cut short: what it says may be part way through.
                        # Follow it further, to the last result in the same
                        # place, and if that's cut short too, say nothing.)
                        limit = _MAX_LONG_MULTIPLY_RUN
                        match = self._multiplication(binary_addr, range_end, limit, match[2][2])
                        if match is not None and match[5]:
                            match = None
                    if match is not None:
                        # (Starting later, if the instructions before don't
                        # change what it says)
                        start = binary_addr
                        while True:
                            later = start + classification.get_classification(start).length()
                            match_later = self._multiplication(later, range_end, limit, match[2][2]) if later < match[0] else None
                            if match_later is None or match_later[0] != match[0] or match_later[2] != match[2]:
                                break
                            if match[3] & match_later[4]:
                                break           # (It sets something the rest reads)
                            start, match = later, match_later
                        end, text = match[:2]
                        disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                                   align=Align.AFTER_LABEL, auto_generated=True)
                        binary_addr = end
                        continue
                binary_addr += c.length()

    def _doublings_ahead(self, start, end):
        """Whether two or more doublings ('add hl,hl', 'add a,a' or 'sla r')
        come in the next few instructions (a quick check)."""
        doublings = 0
        binary_addr = start
        for _ in range(_MAX_MULTIPLY_RUN):
            instruction = self._instruction(binary_addr, end)
            if instruction is None:
                break
            c, mnemonic, operands = instruction
            if (mnemonic, operands) in (("add", "hl,hl"), ("add", "a,a")) or mnemonic == "sla":
                doublings += 1
                if doublings == 2:
                    return True
            elif mnemonic not in _MULTIPLY_MNEMONICS:
                break
            binary_addr += c.length()
        return False

    def _multiplication(self, start, end, limit=None, place=None):
        """Follow the code from start, one instruction after another, with
        what's in the registers as linear forms (see linear.Lin) of what's
        in them before (its inputs): LD between registers, or of an
        immediate value; ADD HL,rr, INC rr, DEC rr, EX DE,HL; ADD A,r or n,
        SUB r or n, SLA r, INC r and DEC r; and AND A and OR A (which only
        set the flags) and PUSH. Before the first doubling, an input changed by a
        constant becomes an input of its own (see linear.adjusted()). It
        stops at anything else, at an instruction that other code comes
        into, or after 'limit' (_MAX_MULTIPLY_RUN) instructions. Numbers
        are whole numbers, as the code means them (nothing overflows).
        Returns (the binary address after the longest run that multiplies by
        a constant, its comment, and what it does, the registers its first
        instruction sets, and those it reads from before it, to compare with
        a run that starts later, and whether the run was cut short by the
        limit), or None (see linear.multiply_text()). With 'place' (a
        result's register or pair, from its signature), the longest run
        whose result is there."""
        import cpuz80
        labels = session.current().labels.labels
        state = self.state_before(start)
        regs = {}           # each register: ('b', Lin) for a byte, or ('w', _Wide, 0 or 1) for a byte of a pair's value
        inputs = {}         # each input's key: how it's shown
        wides = []
        candidates = []

        class Stop(Exception):
            pass

        read_constants = set()      # registers read from the state, with a value it knows

        def get(register):
            if register not in regs:
                value = state[register]
                if value is not None:
                    read_constants.add(register)
                    regs[register] = ("b", linear.Lin.constant(value))
                else:
                    key = ("reg", register)
                    inputs[key] = register.upper()
                    regs[register] = ("b", linear.Lin.input(key))
            return regs[register]

        def put(register, descriptor):
            regs[register] = descriptor
            for wide in wides:
                for part, place in wide.locs.items():
                    if place == register and not (descriptor[0] == "w" and descriptor[1] is wide and descriptor[2] == part):
                        wide.locs[part] = None
            if descriptor[0] == "w" and descriptor[1].locs.get(descriptor[2]) is None:
                descriptor[1].locs[descriptor[2]] = register

        def byte_form(register):
            descriptor = get(register)
            if descriptor[0] != "b":
                raise Stop()
            return descriptor[1]

        def get_pair(pair):
            high, low = _PAIR_REGISTERS[pair]
            h, l = get(high), get(low)
            if h[0] == "w" and l[0] == "w" and h[1] is l[1] and h[2] == 1 and l[2] == 0:
                return h[1].lin
            if h[0] == "b" and l[0] == "b":
                return h[1].times(256).plus(l[1])
            raise Stop()

        def set_pair(pair, lin):
            high, low = _PAIR_REGISTERS[pair]
            wide = _Wide(lin, {0: low, 1: high})
            wides.append(wide)
            regs[low] = regs[high] = None
            put(low, ("w", wide, 0))
            put(high, ("w", wide, 1))

        def immediate(binary_addr, c):
            part = c.part(cpuz80.Imm8) or c.part(cpuz80.Imm16)
            operand_addr = binary_addr + part.offset
            if isinstance(part, cpuz80.Imm8):
                value = session.current().memory.binary[operand_addr]
                return linear.Lin.constant(value, (operand_addr, 0, 1))
            return linear.Lin.constant(memorymanager.get_u16_binary(operand_addr), (operand_addr, 0, 2))

        def adjusted(form, delta, amount_text):
            return linear.adjusted(form, delta, amount_text, inputs, Stop)

        doubled = False
        first_writes = frozenset()
        binary_addr = start
        capped = False
        try:
            for count in range(limit or _MAX_MULTIPLY_RUN):
                instruction = self._instruction(binary_addr, end)
                if instruction is None:
                    break
                c, mnemonic, operands = instruction
                if count > 0:
                    label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
                    if label is not None and label.references or binary_addr in self.explicit_entry_points:
                        break
                after = binary_addr + c.length()
                result = None
                m = re.fullmatch(r"([abcdehl]),([abcdehl]|N)", operands)
                if mnemonic == "ld" and m is not None:
                    put(m.group(1), get(m.group(2)) if m.group(2) != "N" else ("b", immediate(binary_addr, c)))
                    result = m.group(1)
                elif mnemonic == "ld" and re.fullmatch(r"(bc|de|hl),N", operands):
                    set_pair(operands[:2], immediate(binary_addr, c))
                    result = operands[:2]
                elif mnemonic == "add" and operands in ("hl,bc", "hl,de", "hl,hl"):
                    if operands == "hl,hl":
                        doubled = True
                    set_pair("hl", get_pair("hl").plus(get_pair(operands[3:])))
                    result = "hl"
                elif mnemonic in ("inc", "dec") and operands in ("bc", "de", "hl"):
                    delta = 1 if mnemonic == "inc" else -1
                    lin = get_pair(operands)
                    set_pair(operands, adjusted(lin, delta, "1") if not doubled else lin.plus_constant(delta))
                    result = operands
                elif mnemonic == "ex" and operands == "de,hl":
                    d, e, h, l = get("d"), get("e"), get("h"), get("l")
                    for register in "dehl":
                        regs[register] = None
                    for wide in wides:
                        wide.locs = {part: {"d": "h", "e": "l", "h": "d", "l": "e"}.get(place, place) for part, place in wide.locs.items()}
                    regs.update({"d": h, "e": l, "h": d, "l": e})
                    result = "de"
                elif mnemonic == "add" and re.fullmatch(r"a,([abcdehl]|N)", operands):
                    other = operands[2:]
                    if other == "a":
                        doubled = True
                    form = immediate(binary_addr, c) if other == "N" else byte_form(other)
                    if not doubled and other == "N":
                        put("a", ("b", adjusted(byte_form("a"), form.const, classification.get_constant8(binary_addr + 1))))
                    else:
                        put("a", ("b", byte_form("a").plus(form)))
                    result = "a"
                elif mnemonic == "sub" and re.fullmatch(r"[abcdehl]|N", operands):
                    form = immediate(binary_addr, c) if operands == "N" else byte_form(operands)
                    if not doubled and operands == "N":
                        put("a", ("b", adjusted(byte_form("a"), -form.const, classification.get_constant8(binary_addr + 1))))
                    else:
                        put("a", ("b", byte_form("a").plus(form, -1)))
                    result = "a"
                elif mnemonic == "sla" and re.fullmatch(r"[abcdehl]", operands):
                    doubled = True
                    put(operands, ("b", byte_form(operands).times(2)))
                    result = operands
                elif mnemonic in ("inc", "dec") and re.fullmatch(r"[abcdehl]", operands):
                    delta = 1 if mnemonic == "inc" else -1
                    form = byte_form(operands)
                    put(operands, ("b", adjusted(form, delta, "1") if not doubled else form.plus_constant(delta)))
                    result = operands
                elif (mnemonic, operands) in (("and", "a"), ("or", "a")) or mnemonic == "push":
                    pass
                else:
                    break
                binary_addr = after
                if count == 0:
                    first_writes = frozenset(_PAIR_REGISTERS.get(result, (result,))) if result is not None else frozenset()
                if result is not None:
                    if len(result) == 2:
                        candidates.append((after, result, get_pair(result), True))
                    else:
                        descriptor = get(result)
                        if descriptor[0] == "b":
                            candidates.append((after, result, descriptor[1], False))
            else:
                capped = True       # (It might go on)
        except Stop:
            pass

        def pair_name(high, low):
            if high[0] == "reg" and low[0] == "reg":
                for pair, (h, l) in _PAIR_REGISTERS.items():
                    if (h, l) == (high[1], low[1]):
                        return pair.upper()
            return None

        for after, result, form, wide in reversed(candidates):
            if place is not None and result != place:
                continue
            if wide:
                high, low = _PAIR_REGISTERS[result]
                output = (result.upper(), (("reg", low), ("reg", high)))
            else:
                output = (result.upper(), (("reg", result),))
            text = linear.multiply_text(form, wide, output, inputs, pair_name, bits=False)
            if text is not None:
                signature = (tuple(sorted(form.terms.items(), key=repr)), form.const, result)
                return after, text, signature, first_writes, linear.places_read(form) | read_constants, capped
        return None


class _Wide:
    """A register pair's value (see ArithZ80._multiplication()): 'lin' (a
    linear.Lin), and the registers its bytes are in, 'locs' ({0: low byte,
    1: high byte})."""

    def __init__(self, lin, locs):
        self.lin = lin
        self.locs = dict(locs)


# The mnemonics ArithZ80._multiplication() follows, and the most
# instructions it follows
_MULTIPLY_MNEMONICS = {"ld", "add", "sub", "inc", "dec", "ex", "sla", "and", "or", "push"}
_MAX_MULTIPLY_RUN = 16
# ... and for a run cut short at that, to see where it ends
_MAX_LONG_MULTIPLY_RUN = 48


# ************************************************************************************************
# What they say

def _number(value):
    """A number as a comment shows it: e.g. 5, or $0140."""
    if value < 10:
        return str(value)
    if value <= 0xff:
        return config.get_assembler().hex2(value)
    return config.get_assembler().hex4(value)


def _memory_text(address, address_text, store, store_text, terms, constants):
    """The comment for a number in memory at 'address' that's loaded into a
    register pair, changed, and stored at 'store': its value is the sum of
    'terms' (each (sign, text, key), the first the number itself) and
    'constants' (each (value, text or None)). None if it's unchanged."""
    constant = sum(value for value, _ in constants) & 0xffff
    if constant >= 0xff00:
        constant -= 0x10000
    only = constants[0] if len(constants) == 1 else None

    def show(value):
        """How a constant is shown (its absolute value): as the instruction
        that loaded it shows it, if it's from one (e.g. a name)."""
        if only is not None and only[1] is not None and abs(only[0]) == abs(value):
            return only[1]
        return _number(abs(value) & 0xffff)

    rest = terms[1:]
    if store == address:
        if not rest:
            if constant == 0:
                return None
            if constant == 1:
                return utils.LazyString("Increment %s (16 bits)", address_text)
            if constant == -1:
                return utils.LazyString("Decrement %s (16 bits)", address_text)
            if constant > 0:
                return utils.LazyString("Add %s to %s (16 bits)", show(constant), address_text)
            return utils.LazyString("Subtract %s from %s (16 bits)", show(constant), address_text)
        if len(rest) == 1 and constant in (-1, 0, 1):
            sign, text, _ = rest[0]
            if constant == 0:
                term = text
            elif constant == sign:
                term = utils.LazyString("%s + 1", text)
            else:
                term = utils.LazyString("%s - 1", text)
            if sign > 0:
                return utils.LazyString("Add %s to %s (16 bits)", term, address_text)
            return utils.LazyString("Subtract %s from %s (16 bits)", term, address_text)
    parts = []
    for sign, text, _ in terms:
        parts.append(" - " if sign < 0 else " + ")
        parts.append(text)
    if constant:
        parts.append(" - " if constant < 0 else " + ")
        parts.append(show(constant))
    if parts[0] == " + ":
        parts = parts[1:]
    else:
        parts[0] = "-"
    return utils.LazyString("Set %s to " + "%s" * len(parts) + " (16 bits)", store_text, *parts)
