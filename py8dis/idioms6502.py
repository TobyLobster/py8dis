"""
Small idioms: hex digits, negating A, absolute values, and copying whole pages
(6502)

Idioms6502, which cpu6502.Cpu6502 inherits, comments (see comment_idioms()),
on a line before the first instruction:

- code that turns a number into the character of its hex digit, e.g.

    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')
    cmp #10
    bcc skip
    adc #6
  skip:
    adc #'0'

  found by following the code for each number (see _hex_trace(), and
  idiomhelpers.hex_conversion()) from a CMP immediate, or up to three
  instructions before it that it runs on from (SED, CLD, CLC, SEC, or AND,
  ORA or ADC immediate). An 'and #$0f' before it makes it 'Convert the low
  4 bits of A ...'. Decimal mode works too: 'sed : cmp #10 : adc #'0''
  gets ', using decimal mode'.

- negating A: 'eor #$ff : clc : adc #1' is 'Negate A'. Adding another
  number, or with SEC, it's e.g. 'Set A to 9 - A' ('eor #$ff : sec : adc
  #9'), or 'Set A to count - A' ('eor #$ff : sec : adc count'). Without
  CLC or SEC, the CPU state must know the carry. (An 'eor #$ff' that
  starts arithmetic on a number in memory is in that comment instead, see
  arith6502.py, e.g. 'Set volume to -A (16 bits)'.)

- loops that copy or set whole pages of memory through pointers in zero
  page, with Y 0 coming in, e.g.

    ; Copy X pages of memory from the address in src to the address in dest
    ldy #0
  loop:
    lda (src),y
    sta (dest),y
    iny
    bne loop
    inc src+1
    inc dest+1
    dex
    bne loop

  The count can be X (its value if the CPU state knows it coming in, e.g.
  'Copy 4 pages') or a byte of memory ('dec count', 'Copy N pages ..., N
  being count (0 for 256)'); the inner BNE can go
  to the outer one instead. Setting is 'lda #n' in the loop, or A known
  coming in: 'Set X pages of memory at the address in dest to $20', or
  'Clear ...' for 0.

- absolute values and differences: a BPL or BCS that skips negating A. 'bpl
  skip : eor #$ff : clc : adc #1 : skip:' after something that sets the N
  flag from A without changing it ('lda n', TXA, TYA, PLA, or 'cmp #0') is
  e.g. 'Set A to the absolute value of n'; 'sec : sbc m : bcs skip :
  eor #$ff : adc #1 : skip:' (the carry's clear) is 'Set A to the
  difference between A and m' (or 'between n and m' after 'lda n'). With
  only 'eor #$ff', it's one less for a negative number, e.g. 'Set A to the
  difference between x and temp10, less 1 if the first is smaller' (as
  Starship uses for distances).

None of these is commented if other code comes in part way (see
idiomhelpers.joined()).
"""

import classification
import disassembly
import idiomhelpers
import memorymanager
import movemanager
import session
import utils
from align import Align
from memorymanager import BinaryAddr

# The flag each conditional branch tests, and its value when the branch is
# taken
_BRANCH_FLAGS = {"bcc": ("c", False), "bcs": ("c", True), "beq": ("z", True), "bne": ("z", False),
                 "bmi": ("n", True), "bpl": ("n", False)}

# What can come before the CMP of a hex digit (AND, ORA and ADC immediate)
_HEX_STARTERS = ("sed", "cld", "clc", "sec", "and", "ora", "adc")


class Idioms6502:
    """Comments for small idioms (see the module's docs)."""

    def comment_idioms(self):
        """Comment hex digits, negating A, and copying or setting whole pages
        (see the module's docs)."""
        classifications = session.current().classifications.classifications
        done = set(getattr(self, "arithmetic_done", ()))
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if self.cpu_states[binary_addr] is not None and binary_addr not in done:
                    mnemonic = c.mnemonic.lower()
                    match = None
                    loop = False
                    if mnemonic == "cmp" and self._idiom_immediate(binary_addr, c) is not None:
                        match = self._hex_digit(binary_addr)
                    elif mnemonic == "eor" and self._idiom_immediate(binary_addr, c) == 0xff:
                        match = self._negation(binary_addr)
                    elif mnemonic == "bne":
                        match = self._page_loop(binary_addr, c)
                        loop = True
                    elif mnemonic in ("bpl", "bcs"):
                        match = self._absolute(binary_addr, c, mnemonic)
                    if match is not None:
                        start, end, text = match
                        if not set(range(start, end)) & done:
                            if loop:
                                disassembly.comment_loop(BinaryAddr(start), text, True, word_wrap=True)
                            else:
                                disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                                           align=Align.AFTER_LABEL, auto_generated=True)
                            done |= set(range(start, end))
                binary_addr += c.length()

    # ********************************************************************************************
    # Instructions

    def _idiom_instruction(self, binary_addr):
        """The instruction at binary_addr: (its Opcode, mnemonic), or None if
        it isn't one, or isn't traced."""
        if binary_addr < 0:
            return None
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
            return None
        return c, c.mnemonic.lower()

    def _idiom_before(self, binary_addr):
        """The binary address of the instruction just before binary_addr, if
        it runs on into it (it isn't a JMP, say), else None."""
        for length in (1, 2, 3):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                state = self.cpu_states[before]
                if c.is_block_end() or state is None or state.always_branch:
                    return None
                return before
        return None

    @staticmethod
    def _idiom_immediate(binary_addr, c):
        """An instruction's immediate operand, or None if it hasn't one."""
        if "#" not in c.instruction_template:
            return None
        return session.current().memory.binary[binary_addr + 1]

    @staticmethod
    def _idiom_target(binary_addr, c):
        """The binary address a branch or JMP goes to, or None."""
        target = c.target(BinaryAddr(binary_addr))
        if target is None:
            return None
        return movemanager.r2b(target)[0]

    # ********************************************************************************************
    # Hex digits

    def _hex_digit(self, binary_addr):
        """If the CMP at binary_addr (perhaps with up to three instructions
        before it, see the module's docs) turns A into the character of its
        hex digit: (the binary address of the first instruction, the binary
        address where it's done, the comment), else None."""
        starts = [binary_addr]
        while len(starts) < 4 and not idiomhelpers.joined(self, starts[0]):
            before = self._idiom_before(starts[0])
            instruction = None if before is None else self._idiom_instruction(before)
            if instruction is None:
                break
            c, mnemonic = instruction
            if mnemonic not in _HEX_STARTERS:
                break
            if mnemonic in ("and", "ora", "adc") and self._idiom_immediate(before, c) is None:
                break
            starts.insert(0, before)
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
        follow; the binary addresses of the ADCs and SBCs it did in decimal
        mode). It follows CMP, ADC, SBC (not in decimal mode), AND, ORA and
        EOR immediate, CLC, SEC, SED, CLD, NOP, branches and JMP; the D flag
        coming in is set if the CPU state knows it's set."""
        # (A D flag that isn't known to be set is taken to be clear, as
        # arith6502 takes it)
        flags = {"c": None, "z": None, "n": None, "d": self.state_before(start)["d"] in (True, 1)}
        a = value
        trace = []
        decimal = set()
        binary_addr = start
        for _ in range(idiomhelpers.MAX_HEX_STEPS):
            instruction = self._idiom_instruction(binary_addr)
            if instruction is None:
                break
            c, mnemonic = instruction
            trace.append((binary_addr, a))
            after = binary_addr + c.length()
            immediate = self._idiom_immediate(binary_addr, c)
            if mnemonic in ("clc", "sec", "sed", "cld"):
                flags["c" if mnemonic in ("clc", "sec") else "d"] = mnemonic in ("sec", "sed")
            elif mnemonic == "nop":
                pass
            elif immediate is not None and mnemonic == "cmp":
                flags["c"] = a >= immediate
                flags["z"] = a == immediate
                flags["n"] = bool((a - immediate) & 0x80)
            elif immediate is not None and mnemonic in ("and", "ora", "eor"):
                a = a & immediate if mnemonic == "and" else a | immediate if mnemonic == "ora" else a ^ immediate
                flags["z"], flags["n"] = a == 0, bool(a & 0x80)
            elif immediate is not None and mnemonic in ("adc", "sbc"):
                if flags["c"] is None or (flags["d"] and mnemonic == "sbc"):
                    break
                if flags["d"]:
                    a, flags["c"] = _decimal_add(a, immediate, int(flags["c"]))
                    decimal.add(binary_addr)
                elif mnemonic == "adc":
                    total = a + immediate + int(flags["c"])
                    a, flags["c"] = total & 0xff, total > 0xff
                else:
                    total = a - immediate - (1 - int(flags["c"]))
                    a, flags["c"] = total & 0xff, total >= 0
                flags["z"], flags["n"] = a == 0, bool(a & 0x80)
            elif mnemonic in _BRANCH_FLAGS or (mnemonic == "jmp" and "(" not in c.instruction_template):
                if mnemonic != "jmp":
                    flag, taken_value = _BRANCH_FLAGS[mnemonic]
                    if flags[flag] is None:
                        break
                    if flags[flag] != taken_value:
                        binary_addr = after
                        continue
                target = self._idiom_target(binary_addr, c)
                if target is None:
                    break
                binary_addr = target
                continue
            else:
                break
            binary_addr = after
        return trace, decimal

    # ********************************************************************************************
    # Negating A

    def _negation(self, binary_addr):
        """If the 'eor #$ff' at binary_addr starts negating A (see the
        module's docs): (binary_addr, the binary address after the ADC, the
        comment), else None."""
        at = binary_addr + 2
        carry = None
        instruction = self._idiom_instruction(at)
        if instruction is not None and instruction[1] in ("clc", "sec") and not idiomhelpers.joined(self, at):
            carry = instruction[1] == "sec"
            at += 1
            instruction = self._idiom_instruction(at)
        if instruction is None or instruction[1] != "adc" or idiomhelpers.joined(self, at):
            return None
        c = instruction[0]
        if carry is None:
            carry = self.state_before(at)["c"]
            if carry not in (True, False, 0, 1):
                return None
            carry = bool(carry)
        end = at + c.length()
        immediate = self._idiom_immediate(at, c)
        if immediate is not None:
            # ~A + n + carry is (n + carry - 1) - A
            k = (immediate + int(carry) - 1) & 0xff
            if k == 0:
                return binary_addr, end, "Negate A"
            return binary_addr, end, "Set A to {0} - A".format(idiomhelpers.number(k))
        operand = self._idiom_operand(at, c)
        if operand is None:
            return None
        return binary_addr, end, utils.LazyString("Set A to %s - A%s", operand, "" if carry else " - 1")

    def _idiom_operand(self, binary_addr, c):
        """A zero page or absolute operand (perhaps indexed by X or Y) as a
        comment shows it, e.g. 'count' or 'table,X' (a lazy string), or None
        for any other (or one the code changes)."""
        template = c.instruction_template.upper()
        if c.operand_length not in (1, 2) or "(" in template or "#" in template:
            return None
        if self.is_operand_modified(binary_addr, c.operand_length):
            return None
        if c.operand_length == 1:
            operand = classification.get_address8(binary_addr + 1)
        else:
            operand = classification.get_address16(binary_addr + 1)
        for index in (",X", ",Y"):
            if template.endswith(index):
                return utils.LazyString("%s%s", operand, index)
        return operand

    # ********************************************************************************************
    # Absolute values and differences

    def _absolute(self, binary_addr, c, mnemonic):
        """If the BPL or BCS at binary_addr skips negating A (see the
        module's docs), making it an absolute value or a difference: (the
        binary address of the first instruction, the binary address after
        the negation, where the branch goes, the comment), else None."""
        target = self._idiom_target(binary_addr, c)
        at = binary_addr + 2
        instruction = self._idiom_instruction(at)
        if instruction is None or instruction[1] != "eor" or self._idiom_immediate(at, instruction[0]) != 0xff or idiomhelpers.joined(self, at):
            return None
        # (A BCS not taken leaves the carry clear)
        end = at + 2
        carry = False if mnemonic == "bcs" else None
        exact = False
        instruction = self._idiom_instruction(end)
        if instruction is not None and instruction[1] in ("clc", "sec") and not idiomhelpers.joined(self, end):
            carry = instruction[1] == "sec"
            instruction = self._idiom_instruction(end + 1)
            if instruction is not None and instruction[1] == "adc":
                end += 1
        if instruction is not None and instruction[1] == "adc" and not idiomhelpers.joined(self, end):
            immediate = self._idiom_immediate(end, instruction[0])
            if carry is None:
                carry = self.state_before(end)["c"]
                carry = bool(carry) if carry in (True, False, 0, 1) else None
            if immediate is None or carry is None or immediate + int(carry) != 1:
                return None
            exact = True
            end += 2
        if target != end:
            return None
        # What sets the flag
        before = self._idiom_before(binary_addr)
        instruction = None if before is None or idiomhelpers.joined(self, binary_addr) else self._idiom_instruction(before)
        if instruction is None:
            return None
        flag_c, flag_mnemonic = instruction
        if mnemonic == "bpl":
            # (N from A: a load, a transfer, or 'cmp #0', 'ora #0' or 'and
            # #$ff', which don't change A)
            immediate = self._idiom_immediate(before, flag_c)
            if flag_mnemonic in ("txa", "tya"):
                start, name = before, flag_mnemonic[1].upper()
            elif flag_mnemonic == "lda" and immediate is None:
                name = self._idiom_operand(before, flag_c)
                if name is None:
                    return None
                start = before
            elif flag_mnemonic == "pla" or (flag_mnemonic, immediate) in (("cmp", 0), ("ora", 0), ("and", 0xff)):
                start, name = before, "A"
            else:
                return None
            if name == "A":
                text = "Set A to its absolute value"
            else:
                text = utils.LazyString("Set A to the absolute value of %s", name)
            if not exact:
                text = utils.LazyString("%s, less 1 if it's negative", text)
            return start, end, text
        # 'sec : sbc m : bcs' (perhaps after 'lda n'): the difference
        if flag_mnemonic != "sbc" or idiomhelpers.joined(self, before):
            return None
        immediate = self._idiom_immediate(before, flag_c)
        other = idiomhelpers.number(immediate) if immediate is not None else self._idiom_operand(before, flag_c)
        if other is None:
            return None
        start = before
        earlier = self._idiom_before(start)
        instruction = None if earlier is None else self._idiom_instruction(earlier)
        if instruction is not None and instruction[1] == "sec":
            start = earlier
        elif self.state_before(before)["c"] not in (True, 1):
            return None
        name = "A"
        if not idiomhelpers.joined(self, start):
            earlier = self._idiom_before(start)
            instruction = None if earlier is None else self._idiom_instruction(earlier)
            if instruction is not None and instruction[1] == "lda" and self._idiom_immediate(earlier, instruction[0]) is None:
                loaded = self._idiom_operand(earlier, instruction[0])
                if loaded is not None:
                    start, name = earlier, loaded
        text = utils.LazyString("Set A to the difference between %s and %s", name, other)
        if not exact:
            text = utils.LazyString("%s, less 1 if the first is smaller", text)
        return start, end, text

    # ********************************************************************************************
    # Copying and setting whole pages

    def _page_loop(self, binary_addr, c):
        """If the BNE at binary_addr ends a loop that copies or sets whole
        pages of memory (see the module's docs): (the loop's first binary
        address, the binary address after the BNE, the comment), else
        None."""
        memory_binary = session.current().memory.binary
        start = self._idiom_target(binary_addr, c)
        if start is None or start >= binary_addr or binary_addr - start > 16:
            return None
        # The loop's instructions
        instructions = []
        at = start
        while at <= binary_addr:
            instruction = self._idiom_instruction(at)
            if instruction is None:
                return None
            instructions.append((at, instruction[0], instruction[1]))
            at += instruction[0].length()
        if at != binary_addr + 2:
            return None
        mnemonics = [mnemonic for _, _, mnemonic in instructions]
        templates = [i.instruction_template.upper() for _, i, _ in instructions]
        # [lda (src),y | lda #n] sta (dest),y : iny : bne : inc ... : dex|dec m : bne
        i = 0
        source = None
        value = None
        if mnemonics[0] == "lda":
            if templates[0] == "LDA (ZP),Y":
                source = memory_binary[start + 1]
            elif "#" in templates[0]:
                value = memory_binary[start + 1]
            else:
                return None
            i = 1
        if len(instructions) < i + 6 or templates[i] != "STA (ZP),Y" or mnemonics[i + 1] != "iny" or mnemonics[i + 2] != "bne":
            return None
        dest = memory_binary[instructions[i][0] + 1]
        inner = self._idiom_target(instructions[i + 2][0], instructions[i + 2][1])
        if inner not in (start, binary_addr):
            return None
        increments = []
        j = i + 3
        while j < len(instructions) and templates[j] == "INC ZP":
            increments.append(memory_binary[instructions[j][0] + 1])
            j += 1
        pointers = [dest] if source is None else [dest, source]
        if sorted(increments) != sorted((p + 1) & 0xff for p in pointers) or len(set(pointers)) != len(pointers):
            return None
        if j != len(instructions) - 2:
            return None
        count_at, count, count_mnemonic = instructions[j]
        if count_mnemonic not in ("dex", "dec") or (count_mnemonic == "dec" and count.instruction_template.upper() not in ("DEC ZP", "DEC ADDR")):
            return None
        # Nothing else comes in, and Y is 0 coming in
        inside = {b for b, _, _ in instructions}
        labels = session.current().labels.labels
        for b in inside:
            if b in self.explicit_entry_points:
                return None
            label = labels.get(movemanager.b2r(BinaryAddr(b)))
            if label is not None and any(reference.binary_addr not in inside for reference in label.references) and b != start:
                return None
        state = self._idiom_coming_in(start)
        if state is None or state["y"].value != 0:
            return None
        if source is None and value is None:
            value = state["a"].value
            if value is None:
                return None
        # How many pages
        if count_mnemonic == "dex":
            pages = state["x"].value
            if pages is None:
                count_text = "X pages"
            else:
                count_text = utils.count_with_units(pages or 256, "page", "pages")
        else:
            count_text = "N pages"
            count_name = self._idiom_operand(count_at, count)
            if count_name is None:
                return None
        dest_text = classification.get_address8(instructions[i][0] + 1)
        if source is not None:
            source_text = classification.get_address8(start + 1)
            text = utils.LazyString("Copy %s of memory from the address in %s to the address in %s",
                                    count_text, source_text, dest_text)
        elif value == 0:
            text = utils.LazyString("Clear %s of memory at the address in %s", count_text, dest_text)
        else:
            text = utils.LazyString("Set %s of memory at the address in %s to %s", count_text, dest_text,
                                    idiomhelpers.number(value))
        if count_mnemonic == "dec":
            # (e.g. 'Copy N pages ..., N being count (0 for 256)', as
            # delays6502 says it)
            text = utils.LazyString("%s, N being %s (0 for 256)", text, count_name)
        return start, binary_addr + 2, text

    def _idiom_coming_in(self, start):
        """What's known for certain coming into the loop at start from the
        instruction before it (a CpuStateDisposition), or None if the code
        doesn't run on into it."""
        before = self._idiom_before(start)
        if before is None:
            return None
        return self.cpu_states[before].pessimistic


def _decimal_add(a, m, carry):
    """A plus m plus the carry in decimal mode, as an NMOS 6502 does it, even
    for digits above 9: (the result, the carry out)."""
    low = (a & 0x0f) + (m & 0x0f) + carry
    if low >= 0x0a:
        low = ((low + 0x06) & 0x0f) + 0x10
    total = (a & 0xf0) + (m & 0xf0) + low
    if total >= 0xa0:
        total += 0x60
    return total & 0xff, total >= 0x100
