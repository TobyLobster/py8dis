"""
Loops that search (6502)

A loop that reads a run of bytes, each in turn, and leaves when one is what
it looks for:

    ; Search 6 bytes from table for which
        ldy #0
    loop
        lda table,y
        cmp which
        beq found
        iny
        cpy #6
        bne loop

    ; Search the bytes from (ptr) (every 3rd byte) for key, up to a 0
        ldy #0
    loop
        lda (ptr),y
        beq not_found
        cmp key
        beq found
        iny
        iny
        iny
        bne loop

snippets6502's search loop comments the simplest of these (one register, a
compare with A, 0 or a value); Search6502, which cpu6502.Cpu6502 inherits,
comments the others that nothing has commented (comment_search_loops(),
called at the end of Cpu6502.post_trace_with_regex()):

- The loop (see Prints6502._loops_calling(): the code comes into it only at
  its first instruction, and runs on into it) reads the bytes with an LDA or
  a CMP indexed by X or Y, or through a pointer, '(ptr),y', with nothing
  else changing memory (no stores, no JSR).
- It tests each byte, with a CMP (with a value, a byte of memory, or A the
  loop leaves alone), an AND with a value, or the flags of the load, and a
  branch out of the loop (BEQ, BNE, BCC, BCS, BMI or BPL); or the branch back
  is the test, so that it runs on out when the byte is what it looks for.
- It steps the index (INX, INY, DEX or DEY, perhaps several times: 'every
  3rd byte'), and goes round again: counting, perhaps with CPX or CPY with a
  value, and a branch back (worked out from the index's value coming in,
  which must be known: 'Search 6 bytes from table'), or a JMP back (or a
  branch back that's always taken), when it stops only at what it tests
  ('Search the bytes from (ptr)').
- With two tests, one for a value or byte of memory and one for a byte
  that's always the same (0, &0d, a byte with bit 7 set...), the second is
  the end of the bytes: 'for key, up to a 0'; two for values: 'for &41 or
  &42'.

It also comments loops that compare two numbers of several bytes, a byte
of each at a time ('lda score,x : cmp hiscore,x : bcc smaller : bne
larger : dex : bpl loop'), with the indexes known coming in
(comment_compare_loops()): 'Compare the 3-byte numbers at score and
hiscore (high byte last): go to smaller if score is smaller, larger if
it's larger'.
"""

import classification
import config
import disassembly
import memorymanager
import movemanager
import session
import utils
from binaryaddrtype import BinaryAddrType
from combineloops6502 import _mode
from memorymanager import BinaryAddr, RuntimeAddr

# The longest loop (in bytes) that's looked at
MAX_SEARCH_LOOP = 48

# The most bytes a search that stops only at what it tests is followed for
MAX_UNBOUNDED = 256

# The branches, and what each says about a compare (of a with b), or a
# value (compared with 0), when it's taken
_CONDITIONS = {
    "beq": "equal", "bne": "not equal", "bcc": "less", "bcs": "not less",
    "bmi": "bit 7 set", "bpl": "bit 7 clear",
}

# The opposite of each condition, for a branch back that's a test
_OPPOSITE = {
    "equal": "not equal", "not equal": "equal", "less": "not less", "not less": "less",
    "bit 7 set": "bit 7 clear", "bit 7 clear": "bit 7 set",
}

# The index steps
_STEPS = {"inx": ("x", 1), "iny": ("y", 1), "dex": ("x", -1), "dey": ("y", -1)}
# The longest numbers comment_compare_loops() takes
MAX_COMPARE_BYTES = 16


class Search6502:
    """Comments for loops that search (see the module's docs)."""

    def comment_search_loops(self):
        """Comment the loops that search that nothing has commented (see
        the module's docs)."""
        for start, end in sorted(set(self._loops_calling(None, MAX_SEARCH_LOOP, needs_call=False))):
            instructions = self._instructions(start, end)
            if instructions is None or any(self.cpu_states[b] is None for b, _ in instructions):
                continue
            first = start
            for _ in range(3):
                before = self._instruction_before(first)
                if before is None or before[1].mnemonic.lower() not in ("lda", "ldx", "ldy"):
                    break
                first = before[0]
            if any(disassembly.is_loop_commented(BinaryAddr(b)) for b in range(first, end + 1)):
                continue
            if self._state_coming_in(start) is None:
                continue
            text = self._search_text(start, end, instructions)
            if text is not None:
                where, runs_on = self._comment_place(start, instructions, True)
                disassembly.comment_loop(where, text, runs_on)

    def comment_compare_loops(self):
        """Comment each loop that compares two numbers of several bytes, a
        byte of each at a time, that nothing has commented: 'lda a,x : cmp
        b,y : bcc smaller : bne larger', then stepping each index (the same
        way), perhaps 'cpx #n', and a branch back (BNE or BPL), with the
        indexes known coming in. E.g. 'Compare the 3-byte numbers at score
        and hiscore (high byte last): go to c1d2f if score is smaller,
        c1d33 if it's larger', or '(high byte first)' when the indexes go
        up. The numbers are named by their lowest addresses (or as '(ptr)+n'
        for '(ptr),y')."""
        for start, end in sorted(set(self._loops_calling(None, MAX_SEARCH_LOOP, needs_call=False))):
            instructions = self._instructions(start, end)
            if instructions is None or any(self.cpu_states[b] is None for b, _ in instructions):
                continue
            if any(disassembly.is_loop_commented(BinaryAddr(b)) for b in range(start, end + 1)):
                continue
            text = self._compare_text(start, end, instructions)
            if text is not None:
                where, runs_on = self._comment_place(start, instructions, True)
                disassembly.comment_loop(where, text, runs_on, word_wrap=True)

    def _compare_text(self, start, end, instructions):
        """The comment for a loop that compares two numbers of several bytes
        (see comment_compare_loops()), or None."""
        memory_binary = session.current().memory.binary
        mnemonics = [c.mnemonic.lower() for _, c in instructions]
        if len(instructions) < 6 or mnemonics[:4] != ["lda", "cmp", "bcc", "bne"]:
            return None
        operands = []
        for binary_addr, c in instructions[:2]:
            template = c.instruction_template.upper()
            if template.endswith((",X", ",Y")) and "(" not in template and c.operand_length in (1, 2):
                if self.is_operand_modified(binary_addr, c.operand_length):
                    return None
                base = memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8 if c.operand_length == 2 else 0)
                operands.append(("abs", base, template[-1].lower(), binary_addr, c.operand_length))
            elif template.endswith("),Y") and c.operand_length == 1:
                operands.append(("ptr", memory_binary[binary_addr + 1], "y", binary_addr, 1))
            else:
                return None
        inside = {b for b, _ in instructions}
        exits = []
        for binary_addr, c in instructions[2:4]:
            target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
            if target is None or target in inside or start <= target <= end:
                return None
            exits.append((binary_addr, target))
        # The steps, the same way for each register, perhaps a compare, and
        # the branch back
        rest = instructions[4:]
        steps = {}
        k = 0
        while k < len(rest) and mnemonics[4 + k] in _STEPS:
            register, step = _STEPS[mnemonics[4 + k]]
            if register in steps:
                return None
            steps[register] = step
            k += 1
        registers = {operand[2] for operand in operands}
        if set(steps) != registers or len(set(steps.values())) != 1:
            return None
        compare = None
        if k < len(rest) and mnemonics[4 + k] in ("cpx", "cpy"):
            b, c = rest[k]
            if "#" not in c.instruction_template or mnemonics[4 + k][2] not in steps:
                return None
            compare = (mnemonics[4 + k][2], memory_binary[b + 1])
            k += 1
        if k != len(rest) - 1 or mnemonics[-1] not in ("bne", "bpl") or (compare is not None and mnemonics[-1] != "bne"):
            return None
        # How many bytes: from the indexes coming in
        state = self._state_coming_in(start)
        if state is None:
            return None
        values = {register: state[register].value for register in steps}
        if any(value is None for value in values.values()):
            return None
        counting = compare[0] if compare is not None else rest[k - 1][1].mnemonic.lower()[2]
        step = steps[counting]
        seen = {register: [] for register in steps}
        current = dict(values)
        for _ in range(MAX_COMPARE_BYTES + 1):
            for register in steps:
                seen[register].append(current[register])
                current[register] = (current[register] + step) & 0xff
            value = current[counting]
            if compare is not None:
                again = value != compare[1]
            elif mnemonics[-1] == "bpl":
                again = value < 0x80
            else:
                again = value != 0
            if not again:
                break
        else:
            return None
        count = len(seen[counting])
        if count < 2:
            return None
        if any(max(indexes) - min(indexes) != count - 1 for indexes in seen.values()):
            return None         # (An index that wraps)
        names = []
        for kind, base, register, binary_addr, length in operands:
            lowest = min(seen[register])
            if kind == "abs":
                runtime_addr = base + lowest
                if length == 1 and runtime_addr > 0xff:
                    return None
                names.append(disassembly.get_label(RuntimeAddr(runtime_addr), BinaryAddr(binary_addr),
                                                   binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE))
            else:
                pointer = classification.get_address8(binary_addr + 1)
                names.append(utils.LazyString("(%s)+%d", pointer, lowest) if lowest else utils.LazyString("(%s)", pointer))
        order = "high byte last" if step < 0 else "high byte first"
        smaller, larger = [disassembly.get_label(movemanager.b2r(BinaryAddr(target)), BinaryAddr(b),
                                                 binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                           for b, target in exits]
        if exits[0][1] == exits[1][1]:
            return utils.LazyString("Compare the %d-byte numbers at %s and %s (%s): go to %s if they differ",
                                    count, names[0], names[1], order, smaller)
        return utils.LazyString("Compare the %d-byte numbers at %s and %s (%s): go to %s if %s is smaller, %s if it's larger",
                                count, names[0], names[1], order, smaller, names[0], larger)

    def _search_text(self, start, end, instructions):
        """The comment for a loop that searches (see the module's docs), or
        None."""
        parsed = self._parse_search(start, end, instructions)
        if parsed is None:
            return None
        read, tests, steps, ending = parsed
        kind, base, register, read_binary, offset = read
        state = self._state_coming_in(start)
        value = state[register].value
        if value is None:
            return None
        read_steps = [s for r, s in steps if r == register]
        step = sum(read_steps)
        if step == 0 or any((s > 0) != (step > 0) for s in read_steps):
            return None
        counter = ending[3] if ending[0] == "count" else register
        counter_steps = [s for r, s in steps if r == counter]
        counter_step = sum(counter_steps)
        if counter_step == 0 or any((s > 0) != (counter_step > 0) for s in counter_steps):
            return None
        counter_value = state[counter].value
        if counter_value is None:
            return None

        # The index each time round as the read sees it, while it goes round
        times = self._search_times(counter_value, counter_step, ending)
        if times is None:
            return None
        indexes = [(value + offset + i * step) & 0xff for i in range(times)]
        if ending[0] == "count" and any((b - a) != step for a, b in zip(indexes, indexes[1:])):
            # (Round past the end of the index: if a byte ends what's
            # searched, it's that that stops it)
            if len(tests) == 2 and any(test[2] for test in tests):
                ending = ("unbounded",)
            else:
                return None
        stride = abs(step)
        last_first = step < 0
        if ending[0] == "unbounded":
            # (From the first, which way it goes)
            lowest = indexes[0]
        else:
            # (No wrapping round within the bytes)
            if any((b - a) != step for a, b in zip(indexes, indexes[1:])):
                return None
            lowest = min(indexes)

        # What it looks for, and what ends it
        byte_tests = [test for test in tests if test[0] == "byte"]
        if not byte_tests or len(byte_tests) > 2 or len(tests) != len(byte_tests):
            return None
        # (A coming in, if a test compares it with each byte, by its value
        # if that's known, as the 'lda #' that set it writes it)
        self._a_coming_in = "A"
        a_state = state["a"]
        if a_state.value is not None:
            operand = a_state.get_previous_load_imm_operand()
            self._a_coming_in = classification.get_constant8(BinaryAddr(operand)) if operand is not None else _number(a_state.value)
        texts = [self._looked_for(test) for test in byte_tests]
        if any(text is None for text in texts):
            return None
        constant = [test[2] for test in byte_tests]
        if len(texts) == 1:
            target, upto = texts[0], None
        elif constant[0] and not constant[1]:
            target, upto = texts[1], self._end_text(byte_tests[0], texts[0])
        elif constant[1] and not constant[0]:
            target, upto = texts[0], self._end_text(byte_tests[1], texts[1])
        elif byte_tests[0][3] and byte_tests[1][3]:
            # (Two values, each that it looks for: or one, and those more or
            # less than it, e.g. 'bcc found : beq found' after 'cmp table,y'
            # is 'a byte of A or more', not 'a byte more than A or A')
            # (Not 'or_equal or ...': that would ask the LazyString its
            # length, naming labels before the trace is done)
            or_equal = self._or_equal(byte_tests)
            target = or_equal if or_equal is not None else utils.LazyString("%s or %s", texts[0], texts[1])
            upto = None
        else:
            target, upto = texts[1], self._end_text(byte_tests[0], texts[0])

        if kind == "ptr":
            at = utils.LazyString("(%s)%s", classification.get_address8(BinaryAddr(read_binary + 1)), "+{0}".format(lowest) if lowest else "")
        else:
            at = disassembly.get_label(RuntimeAddr((base + lowest) & 0xffff), BinaryAddr(read_binary),
                                       binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        if ending[0] == "unbounded":
            where = utils.LazyString("the bytes from %s", at)
            if last_first:
                where = utils.LazyString("the bytes from %s down", at)
                last_first = False
        else:
            where = utils.LazyString("%s %s from %s", len(indexes), "byte" if len(indexes) == 1 else "bytes", at)
        # (Not for one byte: 'Search 1 byte from table for A')
        extras = []
        if stride > 1 and len(indexes) > 1:
            extras.append("every {0} byte".format(_ordinal(stride)))
        if last_first and len(indexes) > 1:
            extras.append("last byte first")
        extras = " ({0})".format(", ".join(extras)) if extras else ""
        text = utils.LazyString("Search %s%s for %s%s", where, extras, target,
                                "" if upto is None else utils.LazyString(", up to %s", upto))
        return text

    def _parse_search(self, start, end, instructions):
        """The parts of a loop that searches (see the module's docs), as
        (the read: ('abs' or 'ptr', the table's address or the pointer's,
        the index register, the read's binary address, how many steps
        before it), [the tests: ('byte', the condition, whether what it's
        tested against is always the same, whether it's a value it looks
        for (a compare), what it's compared with)], [the steps: (the
        register, +1 or -1)], the ending: ('count', the condition the branch
        back is taken on, the compare's value or None, the register that
        counts, which may be another than the read's) or ('unbounded',)), or
        None."""
        read = None
        tests = []
        steps = []
        flags = None
        a = ("in",)
        mask = None
        memory_binary = session.current().memory.binary
        body = instructions[:-1]
        last_binary, last = instructions[-1]
        for b, c in body:
            mnemonic = c.mnemonic.lower()
            mode = _mode(c)
            if mnemonic in ("sta", "stx", "sty", "stz", "jsr", "inc", "dec", "asl", "lsr", "rol", "ror", "pha", "php", "pla", "plp", "rts", "rti", "brk", "jmp"):
                return None
            if mnemonic in _STEPS:
                register, step = _STEPS[mnemonic]
                steps.append((register, step))
                flags = ("index", register)
                continue
            if mnemonic in ("lda", "cmp") and (mode in ("x", "y") or mode == "indy") and not self.is_operand_modified(b, c.operand_length):
                if read is not None:
                    return None
                register = "y" if mode == "indy" else mode
                if mode == "indy":
                    read = ("ptr", memory_binary[b + 1], register, b, sum(s for r, s in steps if r == register))
                else:
                    operand = memory_binary[b + 1] | ((memory_binary[b + 2] << 8) if c.operand_length == 2 else 0)
                    read = ("abs", operand, register, b, sum(s for r, s in steps if r == register))
                if mnemonic == "lda":
                    a = ("byte",)
                    mask = None
                    flags = ("value", None)
                else:
                    if a[0] == "byte":
                        return None
                    flags = ("against", a)
                continue
            if mnemonic == "lda" and mode in ("imm", "plain") and not self.is_operand_modified(b, c.operand_length):
                a = ("imm", b) if mode == "imm" else ("mem", b, c.operand_length)
                flags = None
                continue
            if mnemonic == "and" and mode == "imm" and a[0] == "byte":
                mask = memory_binary[b + 1]
                flags = ("value", mask)
                continue
            if mnemonic == "cmp" and mode in ("imm", "plain") and a[0] == "byte" and not self.is_operand_modified(b, c.operand_length):
                flags = ("compare", ("imm", b) if mode == "imm" else ("mem", b, c.operand_length), mask)
                continue
            if mnemonic in ("cpx", "cpy") and mode == "imm":
                flags = ("index compare", memory_binary[b + 1], mnemonic[2])
                continue
            if mnemonic in _CONDITIONS:
                target = c.target(BinaryAddr(b))
                target_binary, _ = movemanager.r2b(target)
                if target_binary is not None and start <= target_binary <= end:
                    return None
                if flags is None:
                    return None
                test = self._test(flags, _CONDITIONS[mnemonic])
                if test is None:
                    return None
                tests.append(test)
                continue
            if mnemonic in ("clc", "sec", "nop"):
                continue
            return None
        if read is None or not any(r == read[2] for r, _ in steps):
            return None
        mnemonic = last.mnemonic.lower()
        if mnemonic == "jmp":
            ending = ("unbounded",)
        elif mnemonic in _CONDITIONS and flags is not None and flags[0] == "index":
            ending = ("count", _CONDITIONS[mnemonic], None, flags[1])
        elif mnemonic in _CONDITIONS and flags is not None and flags[0] == "index compare":
            ending = ("count", _CONDITIONS[mnemonic], flags[1], flags[2])
        elif mnemonic in _CONDITIONS and flags is not None and flags[0] in ("value", "compare", "against"):
            # (The branch back is a test: it runs on out when the byte is
            # what it looks for)
            test = self._test(flags, _OPPOSITE[_CONDITIONS[mnemonic]])
            if test is None:
                return None
            tests.append(test)
            ending = ("unbounded",)
        else:
            return None
        return read, tests, steps, ending

    def _test(self, flags, condition):
        """A test of the byte read (see _parse_search()), from what the flags
        say and the condition a branch is taken on, or None."""
        if flags[0] == "value":
            return ("byte", condition, True, False, ("value", flags[1]))
        if flags[0] == "compare":
            against, mask = flags[1], flags[2]
            return ("byte", condition, against[0] == "imm", True, ("compare", against, mask))
        if flags[0] == "against":
            a = flags[1]
            if a[0] not in ("in", "imm", "mem"):
                return None
            return ("byte", condition, a[0] == "imm", True, ("against", a))
        return None

    def _looked_for(self, test):
        """What a test of the byte read takes the loop out on, as a comment
        says it: '0', '$0d', 'key', 'A' (or what it holds coming in, if
        that's known: see _search_text()), 'a byte other than $20', 'a byte
        with bit 7 set', 'a byte with bits $c0 clear', or None."""
        _, condition, _, _, how = test
        if how[0] == "value":
            mask = how[1]
            if mask is None:
                return {"equal": "0", "not equal": "a non-zero byte", "bit 7 set": "a byte with bit 7 set",
                        "bit 7 clear": "a byte with bit 7 clear"}.get(condition)
            bits = _number(mask)
            return {"equal": utils.LazyString("a byte with bits %s clear", bits),
                    "not equal": utils.LazyString("a byte with any of bits %s set", bits)}.get(condition)
        if how[0] == "compare":
            against, mask = how[1], how[2]
            name = classification.get_constant8(BinaryAddr(against[1] + 1)) if against[0] == "imm" else (
                classification.get_address8(BinaryAddr(against[1] + 1)) if against[2] == 1 else classification.get_address16(BinaryAddr(against[1] + 1)))
            if mask is not None:
                if condition == "equal":
                    return utils.LazyString("a byte whose bits %s are %s", _number(mask), name)
                return None
            return {"equal": name, "not equal": utils.LazyString("a byte other than %s", name),
                    "less": utils.LazyString("a byte less than %s", name),
                    "not less": utils.LazyString("a byte of %s or more", name)}.get(condition)
        if how[0] == "against":
            a = how[1]
            if a[0] == "in":
                name = self._a_coming_in
            elif a[0] == "imm":
                name = classification.get_constant8(BinaryAddr(a[1] + 1))
            else:
                name = classification.get_address8(BinaryAddr(a[1] + 1)) if a[2] == 1 else classification.get_address16(BinaryAddr(a[1] + 1))
            # (A compared with the byte: 'less' is the byte being more)
            return {"equal": name, "not equal": utils.LazyString("a byte other than %s", name),
                    "less": utils.LazyString("a byte more than %s", name),
                    "not less": utils.LazyString("a byte of %s or less", name)}.get(condition)
        return None

    def _or_equal(self, byte_tests):
        """What two tests of the byte read take the loop out on together, if
        they're one compare taken two ways, less and equal: 'a byte of A or
        more' (A compared with each byte), 'a byte of $20 or less' (each
        byte compared with a value); otherwise None."""
        how = byte_tests[0][4]
        if how != byte_tests[1][4] or {test[1] for test in byte_tests} != {"less", "equal"}:
            return None
        equal = self._looked_for(byte_tests[0] if byte_tests[0][1] == "equal" else byte_tests[1])
        if how[0] == "against":
            return utils.LazyString("a byte of %s or more", equal)
        if how[0] == "compare" and how[2] is None:
            return utils.LazyString("a byte of %s or less", equal)
        return None

    def _end_text(self, test, text):
        """What ends the bytes searched (a test that's always the same, see
        _search_text()), as a comment says it after 'up to': 'a 0', 'a $0d',
        'a byte with bit 7 set'."""
        how = test[4]
        if how[0] == "value" and how[1] is None and test[1] == "equal":
            return "a 0"
        if how[0] in ("compare", "against") and test[1] == "equal":
            return utils.LazyString("a %s", text)
        return text

    def _search_times(self, value, step, ending):
        """How many times the loop goes round if it doesn't find what it
        looks for, from the counter's value coming in and its step each time
        round: for a count, until the branch back isn't taken (or None, if
        that's more than 256 times); for one that stops only at what it
        tests, MAX_UNBOUNDED."""
        if ending[0] == "unbounded":
            return MAX_UNBOUNDED
        _, condition, compare, _ = ending
        v = value
        for times in range(1, 258):
            v = (v + step) & 0xff
            if compare is None:
                result, carry = v, None
            else:
                result, carry = (v - compare) & 0xff, v >= compare
            taken = {"equal": result == 0, "not equal": result != 0, "bit 7 set": result >= 0x80,
                     "bit 7 clear": result < 0x80, "less": carry is False, "not less": carry is True}[condition]
            if not taken:
                return times
        return None


def _ordinal(n):
    """'2nd', '3rd', '4th'."""
    return "{0}{1}".format(n, {1: "st", 2: "nd", 3: "rd"}.get(n if n < 20 else n % 10, "th"))


def _number(value):
    """A value as a comment shows it: decimal up to 9, otherwise hex."""
    return str(value) if value < 10 else config.get_assembler().hex2(value)
