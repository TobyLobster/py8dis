"""
16-bit arithmetic on memory (6502)

Arith6502, which cpu6502.Cpu6502 inherits, comments the runs of instructions
that add to, subtract from, increment or decrement a number of two (or more)
bytes in memory, low byte first (see comment_arithmetic()), e.g.

    ; Increment ptr (16 bits)
    inc ptr
    bne skip
    inc ptr+1
skip:

    ; Add $28 to screen (16 bits)
    clc
    lda screen
    adc #40
    sta screen
    bcc skip
    inc screen+1
skip:

The shapes it knows are:
- 'inc lo : bne L : inc hi : L:', an increment (and so on for more bytes,
  each 'bne' going to L);
- 'lda lo : bne L : dec hi : L: dec lo', a decrement (or 'ldx lo' or 'ldy
  lo');
- 'clc : lda a : adc b : sta c', then 'bcc L : inc c+1 : L:', or one or
  more of 'lda a+1 : adc b+1 : sta c+1' for the higher bytes: an addition
  (the 'clc' can come after the 'lda', and either can be left out: without
  the 'lda', what's added is A, or X or Y after 'txa' or 'tya' just before,
  or the register's value if the CPU state knows it; without the 'clc',
  the carry must be known from the CPU state);
- the same with 'sec', 'sbc', and 'bcs L : dec c+1 : L:', a subtraction.
The comment is for the code run from the first instruction (another path
may come into it part way, e.g. at the high byte).

The comment says which number changes, e.g. 'Add $28 to screen (16 bits)',
'Subtract dest from ptr (16 bits)', or 'Set total to ptr - dest (16 bits)'
if the result goes somewhere else, with the carry coming in taken into
account ('Add Y + 1 to ptr'). Adding 1 is 'Increment', adding a number with
a high byte of $ff (e.g. $fff8) is subtracting a small one ('Subtract 8
from ptr'), and the other way round for subtracting; '0 - ptr' into ptr is
'Negate ptr'. For an addition, the numbers are in the order that reads best
(see _score()), e.g. 'table + the byte at count'.

A number is named by its low byte's operand, e.g. 'ptr' or 'l1010,X', if
its bytes are next to each other, low byte first; otherwise by each byte's,
high byte first, e.g. 'highs:lows', or 'ptr+1:A' for A and ptr+1 (as after
'asl a : rol ptr+1'). If every number of three or more bytes in the comment
is high byte first, each is named by its high byte, and the comment ends
'(24 bits, high byte first)'. But if its bytes' labels are one name with
e.g. '_low' and '_high' after it, it's called by the name, e.g.
'starship_velocity' (see _NumberName); the control file can add words for
which byte is which with byte_names(), e.g. byte_names("fraction",
"pixels", "screens"). An immediate number is its value (e.g.
'$0140'), or the operand as it's written for one byte (e.g. a constant's
name), or a label if its bytes are e.g. '#<table' and '#>table'. A number
of one byte added to a longer one is 'the byte at count' (or 'Y', or e.g.
'3').

It doesn't comment code in decimal mode (if the CPU state knows the D flag
is set), with an operand that the code changes or that's indirect, with the
carry not known, or with the same byte twice in a number (e.g. 'adc ptr :
sta ptr : bcc L : inc ptr').
"""

import classification
import config
import disassembly
import expression
import labelmanager
import memorymanager
import movemanager
import re
import session
import utils
from align import Align
from memorymanager import BinaryAddr

# The most instructions a run can have
_MAX_RUN = 24


class _Byte:
    """One byte of a number: an immediate value ('imm', with the binary
    address of the instruction, or None for a register's value that the CPU
    state knows), a byte of memory ('mem', with its runtime address and
    index register, 'x', 'y' or None, and the binary address of the
    instruction), or a register ('reg', A, X or Y as it was before the
    run)."""

    def __init__(self, kind, value, binary_addr, index=None):
        self.kind = kind
        self.value = value
        self.binary_addr = binary_addr
        self.index = index

    def same(self, other):
        """Whether it's the same byte of memory as 'other'."""
        return (self.kind == "mem" and other.kind == "mem" and self.value == other.value
                and self.index == other.index)

    def next_to(self, other, n):
        """Whether it's the byte of memory n bytes after 'other'."""
        return (self.kind == "mem" and other.kind == "mem" and self.value == other.value + n
                and self.index == other.index)

    def text(self):
        """Its operand as a comment shows it: e.g. 'ptr' or 'l1010,X' (a
        lazy string), or for an immediate value, its constant (see
        classification.get_constant8())."""
        if self.kind == "reg":
            return self.value.upper()
        if self.kind == "imm":
            if self.binary_addr is None:
                return str(self.value) if self.value < 10 else config.get_assembler().hex2(self.value)
            return classification.get_constant8(self.binary_addr + 1)
        c = classification.get_classification(self.binary_addr)
        if c.operand_length == 1:
            operand = classification.get_address8(self.binary_addr + 1)
        else:
            operand = classification.get_address16(self.binary_addr + 1)
        if self.index is None:
            return operand
        return utils.LazyString("%s,%s", operand, self.index.upper())


class Arith6502:
    """Comments for 16-bit arithmetic on memory (see the module's docs)."""

    def comment_arithmetic(self):
        """Comment each run of instructions that does arithmetic on a number
        in memory (see the module's docs), on a line before its first
        instruction (after its label, if it has one)."""
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if self.cpu_states[binary_addr] is not None:
                    run = self._arithmetic_run(binary_addr, range_end)
                    match = self._match_arithmetic(run) if run else None
                    if match is not None:
                        end, text = match
                        if text is not None:
                            disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                                       align=Align.AFTER_LABEL, auto_generated=True)
                        binary_addr = end
                        continue
                binary_addr += c.length()

    # ********************************************************************************************
    # Finding them

    def _arithmetic_run(self, start, end):
        """The instructions from start, one after another, as [(binary
        address, Opcode, mnemonic)], up to _MAX_RUN of them, stopping after
        one that ends a block (e.g. JMP or RTS), or at end (the end of the
        loaded range)."""
        run = []
        binary_addr = start
        while len(run) < _MAX_RUN and binary_addr < end:
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
                break
            run.append((binary_addr, c, c.mnemonic.lower()))
            if c.is_block_end():
                break
            binary_addr += c.length()
        return run

    def _byte(self, binary_addr, c):
        """The _Byte an instruction's operand is: immediate, or zero page or
        absolute (indexed or not); or None for any other (indirect, none, or
        one that the code changes)."""
        template = c.instruction_template.upper()
        if c.operand_length not in (1, 2) or "(" in template:
            return None
        if self.is_operand_modified(binary_addr, c.operand_length):
            return None
        memory_binary = session.current().memory.binary
        if "#" in template:
            return _Byte("imm", memory_binary[binary_addr + 1], binary_addr)
        address = memory_binary[binary_addr + 1]
        if c.operand_length == 2:
            address |= memory_binary[binary_addr + 2] << 8
        index = "x" if template.endswith(",X") else "y" if template.endswith(",Y") else None
        return _Byte("mem", address, binary_addr, index)

    def _memory_byte(self, run, i, mnemonics):
        """The _Byte of memory that run[i]'s operand is, if it's one of the
        mnemonics, else None."""
        if i >= len(run) or run[i][2] not in mnemonics:
            return None
        byte = self._byte(run[i][0], run[i][1])
        return byte if byte is not None and byte.kind == "mem" else None

    def _branch_to(self, run, i, mnemonic, target):
        """Whether run[i] is a branch 'mnemonic' to the binary address
        'target'."""
        if i >= len(run) or run[i][2] != mnemonic:
            return False
        binary_addr, c, _ = run[i]
        branch_target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
        return branch_target == target

    def _after(self, run, i):
        """The binary address after run[i]."""
        binary_addr, c, _ = run[i]
        return binary_addr + c.length()

    def _match_arithmetic(self, run):
        """If 'run' starts with arithmetic on a number in memory, (the binary
        address after it, its comment or None), else None."""
        for match in (self._match_increment, self._match_decrement, self._match_add):
            result = match(run)
            if result is not None:
                return result
        return None

    def _match_increment(self, run):
        """'inc lo : bne L : inc hi : L:' (and so on for more bytes)."""
        number = []
        i = 0
        while True:
            byte = self._memory_byte(run, i, ("inc",))
            if byte is None:
                return None
            number.append(byte)
            if i + 1 < len(run) and run[i + 1][2] == "bne" and self._memory_byte(run, i + 2, ("inc",)) is not None:
                i += 2
                continue
            break
        if len(number) < 2:
            return None
        end = self._after(run, i)
        if not all(self._branch_to(run, j, "bne", end) for j in range(1, i, 2)):
            return None
        if self._decimal(run[0][0]):
            return None
        return end, _increment_text("Increment", number)

    def _match_decrement(self, run):
        """'lda lo : bne L : dec hi : L: dec lo' (or ldx or ldy)."""
        low = self._memory_byte(run, 0, ("lda", "ldx", "ldy"))
        high = self._memory_byte(run, 2, ("dec",))
        low_again = self._memory_byte(run, 3, ("dec",))
        if low is None or high is None or low_again is None or not low.same(low_again):
            return None
        if not self._branch_to(run, 1, "bne", run[3][0]):
            return None
        return self._after(run, 3), _increment_text("Decrement", [low, high])

    def _match_add(self, run):
        """An addition or subtraction (see the module's docs)."""
        i = 0
        source = None
        carry = None
        if run[0][2] in ("txa", "tya"):
            source = self._register(run[0][0], run[0][2][1])
            i = 1
        # The low byte: [clc|sec] [lda a] [clc|sec] adc|sbc b : sta c
        first = None
        while i < len(run) and run[i][2] in ("clc", "sec", "lda"):
            mnemonic = run[i][2]
            if mnemonic == "lda":
                if first is not None or source is not None:
                    return None
                first = self._byte(run[i][0], run[i][1])
                if first is None:
                    return None
            else:
                if carry is not None:
                    return None
                carry = mnemonic == "sec"
            i += 1
        if i >= len(run) or run[i][2] not in ("adc", "sbc"):
            return None
        op = run[i][2]
        operation_addr = run[i][0]
        second = self._byte(run[i][0], run[i][1])
        result = self._memory_byte(run, i + 1, ("sta",))
        if second is None or result is None:
            return None
        if first is None:
            if op == "sbc":
                return None
            first = source if source is not None else self._register(run[0][0], "a")
        i += 2
        firsts, seconds, results = [first], [second], [result]
        # The higher bytes: lda a+n : adc|sbc b+n : sta c+n, or bcc|bcs L :
        # inc|dec c+1 : L:
        branch, step = ("bcc", "inc") if op == "adc" else ("bcs", "dec")
        if i + 1 < len(run) and run[i][2] == branch:
            high = self._memory_byte(run, i + 1, (step,))
            if high is None or not self._branch_to(run, i, branch, self._after(run, i + 1)):
                return None
            firsts.append(high)
            seconds.append(None)
            results.append(high)
            i += 2
        else:
            while i + 2 < len(run) and run[i][2] == "lda" and run[i + 1][2] == op and run[i + 2][2] == "sta":
                byte_first = self._byte(run[i][0], run[i][1])
                byte_second = self._byte(run[i + 1][0], run[i + 1][1])
                byte_result = self._memory_byte(run, i + 2, ("sta",))
                if byte_first is None or byte_second is None or byte_result is None:
                    break
                firsts.append(byte_first)
                seconds.append(byte_second)
                results.append(byte_result)
                i += 3
        if len(results) < 2:
            return None
        if carry is None:
            carry = self.state_before(operation_addr)["c"]
            if carry not in (True, False, 0, 1):
                return None
            carry = bool(carry)
        if self._decimal(run[0][0]):
            return None
        end = self._after(run, i - 1)
        return end, _add_text(op, carry, firsts, seconds, results)

    def _register(self, binary_addr, register):
        """The _Byte for a register as it is before the instruction at
        binary_addr: its value, if the CPU state knows it, otherwise the
        register."""
        value = self.state_before(binary_addr)[register].value
        if value is not None:
            return _Byte("imm", value, None)
        return _Byte("reg", register, binary_addr)

    def _decimal(self, binary_addr):
        """Whether the CPU state knows the D flag is set before the
        instruction at binary_addr."""
        return self.state_before(binary_addr)["d"] in (True, 1)


# ************************************************************************************************
# What they say

def _increment_text(verb, number):
    """The comment for incrementing or decrementing ('verb') a number in
    memory (a list of _Byte, low byte first), or None if a byte of it is
    there twice."""
    if _repeats(number):
        return None
    names, suffix = _names([number], number)
    return utils.LazyString("%s %s %s", verb, names[0], suffix)


def _add_text(op, carry, firsts, seconds, results):
    """The comment for an addition ('adc') or subtraction ('sbc') of the
    number 'seconds' to or from 'firsts' (lists of _Byte, low byte first),
    with the carry ('carry', True or False) coming in, the result going to
    'results'; or None if there's nothing useful to say. A None in
    'seconds' is a byte of 0 (from 'bcc L : inc c+1 : L:'), and its byte of
    'firsts' is the result's."""
    if _repeats(results) or _repeats(firsts) or _repeats(seconds):
        return None
    add = op == "adc"
    if add:
        # (Adding, either number can be either, in each byte: the order that
        # reads best, e.g. with the result's bytes first, see _score())
        orders = [list(zip(*[(b, a) if swap & (1 << n) else (a, b) for n, (a, b) in enumerate(zip(firsts, seconds))]))
                  for swap in range(1 << len(firsts))]
        firsts, seconds = max(orders, key=lambda order: _score(order[0], order[1], results))
        firsts, seconds = list(firsts), list(seconds)
    in_place = _same(firsts, results)
    bits = 8 * len(results)
    mask = (1 << bits) - 1
    # (What the carry adds, or for a subtraction takes off: 1 if it's set
    # for an addition, or clear for a subtraction)
    extra = int(carry) if add else 1 - int(carry)
    second_value = _immediate_value(seconds)
    first_value = _immediate_value(firsts)
    if second_value is not None:
        second_value = (second_value + extra) & mask
        if second_value == 0:
            return None
        negative = (1 << bits) - second_value
        if negative <= 256:
            # (e.g. adding $fff8 is subtracting 8)
            add = not add
            second_value = negative
        if in_place and second_value == 1:
            return _increment_text("Increment" if add else "Decrement", results)
        second = _value_text(seconds, second_value, second_value == _immediate_value(seconds))
        first = None if first_value is None else _value_text(firsts, first_value, True)
    elif first_value is not None:
        if in_place:
            return None
        first_value = (first_value + extra if add else first_value - extra) & mask
        first = _value_text(firsts, first_value, extra == 0)
        if not add and first_value == 0:
            if _same(seconds, results):
                return _increment_text("Negate", results)
            first = ""
        second = None
    else:
        first = second = None
        if extra:
            second = "+ 1" if add or in_place else "- 1"
    names, suffix = _names([results, firsts, seconds], results)
    result_text, first_text, second_text = names
    first_text = first if first is not None else first_text
    if second is not None and _immediate_value(seconds) is not None:
        second_text = second
    elif second is not None:
        second_text = utils.LazyString("%s %s", second_text, second)
    if in_place:
        if add:
            return utils.LazyString("Add %s to %s %s", second_text, result_text, suffix)
        return utils.LazyString("Subtract %s from %s %s", second_text, result_text, suffix)
    if first_text == "":
        return utils.LazyString("Set %s to -%s %s", result_text, second_text, suffix)
    return utils.LazyString("Set %s to %s %s %s %s", result_text, first_text, "+" if add else "-", second_text, suffix)


def _score(firsts, seconds, results):
    """How well an addition reads with its numbers in this order (see
    _add_text()): best with the result's bytes first, then with each number
    making sense on its own (see _coherent()), and with the second being
    one byte (and the first not), or immediate: e.g. 'table + Y' and 'ptr +
    3'."""
    score = 0
    if _same(firsts, results):
        score += 100
    for number in (firsts, seconds):
        if _coherent(number):
            score += 5
        elif not _split(number):
            score -= 20
    if _immediate_value(seconds) is not None:
        score += 20
    if len(_core(seconds)) == 1 and len(_core(firsts)) > 1:
        score += 30
    return score


def _coherent(number):
    """Whether a number makes sense on its own: all immediate, or one byte
    (and bytes of 0), or bytes of memory next to each other (see
    _layout())."""
    core = _core(number)
    return _immediate_value(number) is not None or len(core) == 1 or _layout(core) is not None


def _split(number):
    """Whether a number's bytes are all in memory, each indexed by the same
    register (or none), but not next to each other: e.g. a table of low
    bytes and one of high bytes."""
    return all(byte is not None and byte.kind == "mem" and byte.index == number[0].index for byte in number)


def _core(number):
    """A number without its high bytes of 0 (immediate 0, or None), but at
    least its low byte."""
    core = list(number)
    while len(core) > 1 and (core[-1] is None or (core[-1].kind == "imm" and core[-1].value == 0)):
        core.pop()
    return core


def _layout(number):
    """'up' if a number's bytes are in memory next to each other, low byte
    first, or 'down' if they are high byte first; None for a single byte, or
    any other number."""
    if len(number) < 2 or any(byte is None for byte in number):
        return None
    if all(byte.next_to(number[0], n) for n, byte in enumerate(number)):
        return "up"
    if all(byte.next_to(number[0], -n) for n, byte in enumerate(number)):
        return "down"
    return None


def _names(numbers, results):
    """How a comment shows each of the numbers (see _name()), and the
    '(16 bits)' at its end, with ', high byte first' if every number of
    two or more bytes of memory has three or more, high byte first (see
    _layout()). (Two bytes high byte first are shown as e.g.
    'l002f:l0030'.)"""
    cores = [_core(number) for number in numbers if _immediate_value(number) is None and len(_core(number)) > 1]
    down = bool(cores) and all(_layout(core) == "down" and len(core) > 2 for core in cores)
    suffix = "({0} bits{1})".format(8 * len(results), ", high byte first" if down else "")
    return [_name(number, len(results), down) for number in numbers], suffix


def _name(number, width, down):
    """How a comment shows a number (a list of _Byte, low byte first) in an
    operation on 'width' bytes: its low byte's operand, if its bytes are in
    memory next to each other (e.g. 'ptr'), or with 'down', its high
    byte's, if they're high byte first; otherwise each byte's, high byte
    first (e.g. 'l00a5:l00a2'). But if its bytes' labels are a name with
    e.g. '_low' and '_high' after it, it's that name (see _NumberName). Its
    high bytes of 0 are left out: one byte of memory is e.g. 'the byte at
    count', and a register its name (e.g. 'Y'), and a shorter number has
    e.g. ' (16 bits)' after it (unless it's shown as each of its bytes)."""
    core = _core(number)
    if len(core) == 1:
        byte = core[0]
        if byte.kind == "mem" and width > 1:
            return utils.LazyString("the byte at %s", byte.text())
        return byte.text()
    bits = "" if len(core) == width else " ({0} bits)".format(8 * len(core))
    layout = _layout(core)
    if layout == "up" and not down:
        text = utils.LazyString("%s%s", core[0].text(), bits)
    elif layout == "down" and down:
        text = utils.LazyString("%s%s", core[-1].text(), bits)
    else:
        parts = ["0" if byte is None else byte.text() for byte in reversed(core)]
        text = utils.LazyString(":".join(["%s"] * len(parts)), *parts)
    if all(byte.kind == "mem" for byte in core):
        return _NumberName([byte.text() for byte in core], text, bits, core[0].value)
    return text


class _NumberName(utils.LazyString):
    """A number's name in a comment (see _name()): if its bytes' operands
    (the texts 'parts', low byte first, worked out when it's output) are
    the same name with something after it, or before it, that says which
    byte each is, and the same after that (e.g. ',X'), it's the name, e.g.
    'velocity' for 'velocity_low' and 'velocity_high', or 'ptr' for
    'ptr_lo' and 'ptr_hi', or 'stack-1,X' for 'stack_low-1,X',
    'stack_mid-1,X' and 'stack_high-1,X' (with 'bits', e.g. ' (16 bits)',
    after it). (See _common_name(). Not if the name is a label somewhere
    else, though.) Otherwise it's 'otherwise'."""

    def __init__(self, parts, otherwise, bits, address):
        # (The parts are the arguments, so that output.label_refs() finds
        # the labels in them)
        super().__init__("%s" * (len(parts) + 1), otherwise, *parts)
        self.parts = parts
        self.otherwise = otherwise
        self.bits = bits
        self.address = address

    def __str__(self):
        if self.resolved is None:
            name = _common_name([str(part) for part in self.parts])
            if name is not None:
                label = re.match(_NAME, name).group(0)
                at = labelmanager.addr(label)
                if at is not None and at != self.address:
                    name = None
            self.resolved = str(self.otherwise) if name is None else name + self.bits
        return self.resolved

    def __add__(self, other):
        return utils.LazyString("%s%s", self, other)

    def __radd__(self, other):
        return utils.LazyString("%s%s", other, self)


# What the end (or start) of a byte's name can be, to say which byte of a
# number it is: the low byte (first), the high byte (last), and those in
# between (see _common_name()); and byte_names() can add more
_LOW_NAMES = ("low", "lo", "lsb", "l")
_HIGH_NAMES = ("high", "hi", "msb", "h")
_MIDDLE_NAME = r"mid[0-9]*|middle"
_NAME = r"[A-Za-z_][A-Za-z0-9_]*"


def add_byte_names(words):
    """Add words that say which byte of a number a label is, low byte first
    (see commands.byte_names() and _common_name())."""
    session.current().extras.setdefault("arith6502.byte_names", []).append(tuple(words))


def _word_sets():
    """Each way of saying which byte of a number a label is, as (the low
    byte's word, a function saying whether a word says the byte is the nth
    of 'count' (low byte first)): those from byte_names(), then _LOW_NAMES
    etc."""
    sets = []
    for words in session.current().extras.get("arith6502.byte_names", []):
        def fits(word, n, count, words=words):
            return count <= len(words) and word.lower() == words[n].lower()
        sets.append((words[0], fits))

    def fits(word, n, count):
        word = word.lower()
        if n == 0:
            return word in _LOW_NAMES
        if re.fullmatch(_MIDDLE_NAME, word):
            return True
        return n == count - 1 and word in _HIGH_NAMES
    sets.extend((low, fits) for low in _LOW_NAMES)
    return sets


def _common_name(texts):
    """The name the texts of a number's bytes (low byte first, e.g.
    'velocity_low', 'velocity_high') share, with whatever comes after it in
    each (e.g. ',X'), or None. Each must be the name and the same thing
    after it, with a word at its end saying which byte it is (e.g.
    'velocity_low', 'ptrlo', 'PTR_L'), or at its start (e.g. 'lo_ptr'): the
    low byte's one of _LOW_NAMES, the high byte's one of _HIGH_NAMES (or
    _MIDDLE_NAME, e.g. 'mid2' for a number that's the low bytes of a longer
    one), and any in between _MIDDLE_NAME; or the words from a call to
    byte_names(), in order, from the first (so 'x_fraction' and 'x_pixels',
    with byte_names("fraction", "pixels", "screens"), are 'x'). A single
    letter needs '_' between it and the name."""
    names, rests = [], []
    for text in texts:
        m = re.match(r"({0})(.*)$".format(_NAME), text, re.DOTALL)
        if m is None:
            return None
        names.append(m.group(1))
        rests.append(m.group(2))
    if any(rest != rests[0] for rest in rests):
        return None
    count = len(names)

    for low, fits in _word_sets():
        for separator in ("_", ""):
            if separator == "" and len(low) == 1:
                continue
            word = (separator + low).lower()
            # The name, then which byte it is: e.g. 'velocity_low'
            if names[0].lower().endswith(word) and len(names[0]) > len(word):
                stem = names[0][:-len(word)]
                if stem.endswith("_"):
                    continue
                if all(name[:len(stem)] == stem and len(name) > len(stem) + len(separator)
                       and name[len(stem):len(stem) + len(separator)] == separator
                       and fits(name[len(stem) + len(separator):], n, count) for n, name in enumerate(names)):
                    if separator == "" and not all(len(name) - len(stem) > 1 for name in names):
                        continue
                    return stem + rests[0]
            # Which byte it is, then the name: e.g. 'lo_ptr'
            if separator == "_" and names[0].lower().startswith(low.lower() + "_") and len(names[0]) > len(low) + 1:
                stem = names[0][len(low) + 1:]
                ok = True
                for n, name in enumerate(names):
                    word_end = len(name) - len(stem) - 1
                    if word_end <= 0 or name[word_end:] != "_" + stem or not fits(name[:word_end], n, count):
                        ok = False
                        break
                if ok:
                    return stem + rests[0]
    return None


def _repeats(number):
    """Whether a byte of memory is in a number twice."""
    return any(a is not None and b is not None and a.same(b) for n, a in enumerate(number) for b in number[n + 1:])


def _same(number, other):
    """Whether two numbers (lists of _Byte, or None for a byte of 0) are
    the same bytes of memory."""
    return all(a is not None and b is not None and a.same(b) for a, b in zip(number, other))


def _immediate_value(number):
    """The value of a number whose bytes are all immediate (or None, for a
    byte of 0), else None."""
    value = 0
    for n, byte in enumerate(number):
        if byte is None:
            continue
        if byte.kind != "imm":
            return None
        value |= byte.value << (8 * n)
    return value


def _value_text(number, value, as_written):
    """How a comment shows an immediate number (see _immediate_value()),
    whose value (perhaps with the carry added, or negated) is 'value': e.g.
    '40' or '$0140', or if it's 'as_written', a label if its bytes are e.g.
    '#<table' and '#>table', or a one byte immediate operand as the
    instruction shows it (e.g. a name for the constant)."""
    if as_written:
        label = _label_from_bytes(number)
        if label is not None:
            return label
        if len(_core(number)) == 1:
            return number[0].text()
    if value < 10:
        return str(value)
    if value <= 0xff:
        return config.get_assembler().hex2(value)
    return config.get_assembler().hex4(value)


def _label_from_bytes(number):
    """The label that a two byte immediate number's bytes are the low and
    high bytes of (expressions such as '<table' and '>table'), or None."""
    if len(number) != 2 or any(byte is None or byte.kind != "imm" or byte.binary_addr is None for byte in number):
        return None
    expressions = session.current().classifications.expressions
    low = expressions.get(number[0].binary_addr + 1)
    high = expressions.get(number[1].binary_addr + 1)
    if not (isinstance(low, expression.Unary) and isinstance(high, expression.Unary)):
        return None
    if low.op != "<" or high.op != ">":
        return None
    low_name, high_name = low.operand, high.operand
    if isinstance(low_name, expression.LazyLeaf) and isinstance(high_name, expression.LazyLeaf):
        low_addr = getattr(low_name.lazy_string, "runtime_addr", None)
        if low_addr is not None and low_addr == getattr(high_name.lazy_string, "runtime_addr", None):
            return low_name.lazy_string
    if isinstance(low_name, expression.Name) and isinstance(high_name, expression.Name) and low_name.name == high_name.name:
        return low_name.name
    return None
