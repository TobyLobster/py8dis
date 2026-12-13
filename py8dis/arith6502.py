"""
16-bit arithmetic on memory, and multiplying by a constant (6502)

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

An addition or subtraction in decimal mode (after SED, or where the CPU
state knows the D flag is set) is of numbers in binary-coded decimal, two
digits a byte, and can be of one byte (see _bcd_text()), e.g.

    ; Add 25 to score (6 digits, BCD)
    sed
    clc
    lda score
    adc #$25
    sta score
    lda score+1
    adc #0
    sta score+1
    lda score+2
    adc #0
    sta score+2
    cld

with a CLD just after it as part of it (but not 'bcc L : inc c+1 : L:',
since INC isn't decimal). It doesn't comment other code in decimal mode (an
increment or decrement), code with an operand that the code changes or
that's indirect, with the carry not known, or with the same byte twice in a
number (e.g. 'adc ptr : sta ptr : bcc L : inc ptr').

It also comments code that multiplies by a constant, with shifts, copies
and additions (see comment_multiplication(), and linear.py), e.g. 'Multiply
A by 10' before 'sta t : asl a : asl a : adc t : asl a', or 'Set ptr to A *
4 + table (16 bits)'. An addition inside such a run isn't commented as
well.
"""

import classification
import config
import disassembly
import expression
import labelmanager
import linear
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
        instruction (after its label, if it has one); but not one inside a
        run that comment_multiplication() has commented."""
        classifications = session.current().classifications.classifications
        multiplied = getattr(self, "multiplied", set())
        # (The binary addresses of the runs commented, which
        # idioms6502.Idioms6502 leaves alone)
        self.arithmetic_done = set()
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if self.cpu_states[binary_addr] is not None and binary_addr not in multiplied:
                    run = self._arithmetic_run(binary_addr, range_end)
                    match = self._match_arithmetic(run) if run else None
                    if match is not None:
                        end, text = match
                        if text is not None:
                            disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                                       align=Align.AFTER_LABEL, auto_generated=True)
                            self.arithmetic_done |= set(range(binary_addr, end))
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
        address after it, its comment or None), else None. An addition or
        subtraction in decimal mode (see _match_add()) is in binary-coded
        decimal (see _bcd_text()); other code in decimal mode isn't
        commented."""
        if run[0][2] == "sed" or self._decimal(run[0][0]):
            return self._match_add(run)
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
        """An addition or subtraction (see the module's docs). In decimal
        mode (with the CPU state knowing the D flag is set at the start, or
        a SED among the CLC, SEC and LDA before the ADC or SBC, where an SEI
        or CLI can be too), it's in binary-coded decimal (see _bcd_text()),
        can be of one byte, but not 'bcc L : inc c+1 : L:' (INC isn't
        decimal), and a CLD just after it is part of it."""
        decimal = self._decimal(run[0][0])
        i = 0
        source = None
        carry = None
        # ('eor #$ff' first: what's added is ~A, see _negated_text())
        negated = False
        if run[0][2] == "eor":
            byte = self._byte(run[0][0], run[0][1])
            if byte is None or byte.kind != "imm" or byte.value != 0xff:
                return None
            negated = True
            i = 1
        elif run[0][2] in ("txa", "tya"):
            source = self._register(run[0][0], run[0][2][1])
            i = 1
        # The low byte: [clc|sec] [lda a] [clc|sec] adc|sbc b : sta c
        first = None
        while i < len(run) and run[i][2] in ("clc", "sec", "lda", "sed", "sei", "cli"):
            mnemonic = run[i][2]
            if mnemonic in ("sed", "sei", "cli"):
                decimal = decimal or mnemonic == "sed"
            elif mnemonic == "lda":
                if first is not None or source is not None or negated:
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
            if decimal:
                return None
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
        if len(results) < (1 if decimal else 2):
            return None
        if carry is None:
            carry = self.state_before(operation_addr)["c"]
            if carry not in (True, False, 0, 1):
                return None
            carry = bool(carry)
        end = self._after(run, i - 1)
        if decimal:
            if negated:
                return None
            if i < len(run) and run[i][2] == "cld":
                end = self._after(run, i)
            return end, _bcd_text(op, carry, firsts, seconds, results)
        if negated:
            text = _negated_text(op, carry, firsts, seconds, results)
            return None if text is None else (end, text)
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

    # ********************************************************************************************
    # Multiplying by a constant

    def comment_multiplication(self):
        """Comment each straight run of code that multiplies a byte (or a
        16-bit number) by a constant, with shifts, copies and additions (see
        _multiplication()): e.g. 'Multiply A by 10' before 'sta t : asl a :
        asl a : adc t : asl a', or 'Set read to A * 4 + spritetable (16
        bits)'. Only if the constant isn't a power of two, or the result is
        16 bits from a byte (see linear.multiply_text()). Notes the binary
        addresses of the instructions in 'multiplied', so that
        comment_arithmetic() (which comes after) doesn't comment an addition
        in the run too."""
        self.multiplied = set()
        for range_start, range_end in memorymanager.loaded_ranges():
            self._comment_multiplications(range_start, range_end)

    def _comment_multiplications(self, range_start, range_end):
        """comment_multiplication() for the runs between range_start and
        range_end. A comment that goes later than where its run starts (see
        _latest_start()) leaves the code before it to look at again, for
        runs that end there."""
        classifications = session.current().classifications.classifications
        binary_addr = range_start
        while binary_addr < range_end:
            c = classifications[binary_addr]
            if not isinstance(c, self.Opcode):
                binary_addr += 1
                continue
            if self.cpu_states[binary_addr] is not None and self._shifts_ahead(binary_addr, range_end):
                limit = _MAX_MULTIPLY_RUN
                match = self._multiplication(binary_addr, range_end, limit)
                if match is not None and match[5]:
                    # (Cut short: what it says may be part way through,
                    # e.g. two shifts of three. Follow it further, to the
                    # last result in the same place, and if that's cut
                    # short too, say nothing.)
                    limit = _MAX_LONG_MULTIPLY_RUN
                    match = self._multiplication(binary_addr, range_end, limit, match[2][2])
                    if match is not None and match[5]:
                        match = None
                if match is not None:
                    start, match = self._latest_start(binary_addr, match, range_end, limit)
                    if start > binary_addr:
                        self._comment_multiplications(binary_addr, start)
                    end, text = match[:2]
                    disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                               align=Align.AFTER_LABEL, auto_generated=True)
                    self.multiplied.update(range(start, end))
                    binary_addr = end
                    continue
            binary_addr += c.length()

    def _latest_start(self, start, match, range_end, limit):
        """Where a comment on a run that multiplies (match, from
        _multiplication(start, ...)) goes: at the latest instruction from
        which the run ends at the same place with the same result, if the
        instructions before it don't set anything the run from there reads
        (e.g. leaving out an unrelated INY, or 'sta l0070 : lda l0c20,y' before
        'lda #0 : asl l0072 : rol a ...'). Returns (start, its match)."""
        best = (start, match)
        written = set()
        binary_addr = start
        while True:
            written |= self._places_written(binary_addr)
            binary_addr += classification.get_classification(binary_addr).length()
            if binary_addr >= match[0]:
                break
            later = self._multiplication(binary_addr, range_end, limit, match[2][2])
            if later is None or later[0] != match[0] or later[2] != match[2]:
                continue
            reads = {place if isinstance(place, str) else place[1:3] for place in later[4]}
            if written & reads:
                continue        # (Something before sets what it reads)
            best = (binary_addr, later)
        return best

    def _places_written(self, binary_addr):
        """The places an instruction writes, as _latest_start() compares
        them: 'a', 'x', 'y', or (address, index) for memory (its operand,
        as _byte() sees it). Anything it can't place counts as writing A, X
        and Y."""
        c = classification.get_classification(binary_addr)
        mnemonic = c.mnemonic.lower()
        if mnemonic in _WRITES_REGISTER:
            return {_WRITES_REGISTER[mnemonic]}
        if mnemonic in ("asl", "rol", "lsr", "ror") and c.operand_length == 0:
            return {"a"}
        if mnemonic in ("sta", "stx", "sty", "stz", "inc", "dec", "asl", "rol", "lsr", "ror"):
            byte = self._byte(binary_addr, c)
            if byte is not None and byte.kind == "mem":
                return {(byte.value, byte.index)}
            return {"a", "x", "y"}
        if mnemonic in ("clc", "sec", "cld", "sed", "cli", "sei", "clv", "nop", "cmp", "cpx", "cpy", "bit",
                        "pha", "php", "bcc"):
            return set()
        return {"a", "x", "y"}

    def _shifts_ahead(self, start, end):
        """Whether two or more ASLs and ROLs come in the next few
        instructions that _multiplication() follows (a quick check)."""
        shifts = 0
        binary_addr = start
        for _ in range(_MAX_MULTIPLY_RUN):
            if binary_addr >= end:
                break
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode) or c.mnemonic.lower() not in _MULTIPLY_MNEMONICS:
                break
            if c.mnemonic.lower() in ("asl", "rol"):
                shifts += 1
                if shifts == 2:
                    return True
            binary_addr += c.length()
        return False

    def _multiplication(self, start, end, limit=None, places=None):
        """Follow the code from start, one instruction after another, with
        what's in A, X, Y and memory as linear forms (see linear.Lin) of what
        it reads before writing (its inputs): LDA, LDX, LDY, STA, STX, STY
        (zero page or absolute, indexed or not), TAX, TAY, TXA, TYA, INX,
        INY, DEX, DEY, CLC, SEC, ASL and ROL (of A or memory), ADC, SBC, and
        'bcc L : inc m : L:'. Before the first ASL or ROL, an input changed
        by a constant (INX etc., or ADC or SBC of an immediate value, with
        the carry known) becomes an input of its own (see adjusted()), so
        that it's e.g. '(X - 1) * 32'. It stops at anything else, at an
        instruction that other code comes into, or after 'limit'
        (_MAX_MULTIPLY_RUN) instructions.

        Numbers are whole numbers, as the code means them: the carry an
        addition or shift leaves is 0, unless ROL takes it into another byte
        ('asl a : rol hi', making a 16-bit number of hi and A), or ADC into
        the high byte of a 16-bit addition (after the low byte's stored and
        another byte loaded). Returns (the binary address after the longest
        run that multiplies by a constant, its comment, and what it does,
        the place its first instruction sets, and those it reads from before
        it, to compare with a run that starts later, and whether the run was
        cut short by the limit less than _MAX_MULTIPLY_RUN instructions
        after the result), or None (see linear.multiply_text()). With
        'places' (a result's, from its signature), the longest run whose
        result is there."""
        labels = session.current().labels.labels
        locs = {}           # what's in each place: 'a', 'x', 'y', or ('m', address, index, version)
        inputs = {}         # each input's key: how a comment shows it
        texts = {}          # how a comment shows each place in memory
        versions = {"x": 0, "y": 0}
        state = self.state_before(start)
        carry = state["c"]
        carry = None if carry not in (True, False, 0, 1) else int(carry)
        candidates = []     # (the binary address after an instruction, its result's place, what's there)
        read_constants = set()      # registers read from the state, with a value it knows
        first_writes = frozenset()

        class Stop(Exception):
            pass

        def get(loc):
            """What's in a place, as a descriptor: ('b', Lin) for a byte;
            ('w', Wide, 0 or 1) for the low or high byte of a 16-bit number;
            ('pl', Lin) for the low byte of a 16-bit sum whose high byte is
            still to be added; ('half', Wide) for the low byte of one shifted
            left, before ROL of its high byte."""
            if loc not in locs:
                if isinstance(loc, str):
                    value = state[loc].value
                    if value is not None:
                        read_constants.add(loc)
                        locs[loc] = ("b", linear.Lin.constant(value))
                    else:
                        key = ("reg", loc)
                        inputs[key] = loc.upper()
                        locs[loc] = ("b", linear.Lin.input(key))
                else:
                    inputs[loc] = texts[loc]
                    locs[loc] = ("b", linear.Lin.input(loc))
            return locs[loc]

        def memory_loc(binary_addr, c):
            """The place an instruction's memory operand is."""
            byte = self._byte(binary_addr, c)
            if byte is None or byte.kind != "mem":
                raise Stop()
            loc = ("m", byte.value, byte.index, versions[byte.index] if byte.index else 0)
            if loc not in texts:
                texts[loc] = byte.text()
            return loc

        def operand(binary_addr, c):
            """What an instruction's operand is (a descriptor, see get())."""
            byte = self._byte(binary_addr, c)
            if byte is None:
                raise Stop()
            if byte.kind == "imm":
                return ("b", linear.Lin.constant(byte.value, (binary_addr + 1, 0, 1)))
            return get(memory_loc(binary_addr, c))

        wides = []

        def put(loc, descriptor):
            """Put a descriptor in a place (noting where a 16-bit number's
            byte goes, and that a byte that was there is gone)."""
            locs[loc] = descriptor
            for wide in wides:
                for part, place in wide.locs.items():
                    if place == loc and not (descriptor[0] == "w" and descriptor[1] is wide and descriptor[2] == part):
                        wide.locs[part] = None
            if descriptor[0] == "w":
                # (Where the byte is, for the comment: in memory rather than
                # a register, if it's in both)
                wide, part = descriptor[1], descriptor[2]
                if wide.locs.get(part) is None or not isinstance(loc, str):
                    wide.locs[part] = loc

        def adjusted(loc, delta, amount_text):
            """Before the first shift, a byte that's an input, changed by a
            constant, becomes an input of its own (see linear.adjusted())."""
            descriptor = get(loc)
            if descriptor[0] != "b":
                raise Stop()
            return ("b", linear.adjusted(descriptor[1], delta, amount_text, inputs, Stop))

        def new_wide(lin, low, high):
            wide = _Wide(lin, {0: low, 1: high})
            wides.append(wide)
            return wide

        def byte_form(descriptor):
            if descriptor[0] != "b":
                raise Stop()
            return descriptor[1]

        def written(register):
            if register in versions:
                versions[register] += 1

        def low_places(descriptor):
            """The places that hold a descriptor (the low byte of a sum), the
            last stored first."""
            places = [loc for loc, d in locs.items() if d is descriptor]
            return sorted(places, key=lambda loc: isinstance(loc, str))

        def complete(total, high_place, low_descriptor):
            """A 16-bit sum, 'total', whose high byte is at high_place, and
            low byte wherever low_descriptor is."""
            places = low_places(low_descriptor)
            if not places:
                raise Stop()
            wide = new_wide(total, places[0], high_place)
            for loc in reversed(places):
                put(loc, ("w", wide, 0))
            put(high_place, ("w", wide, 1))

        binary_addr = start
        shifted = False
        capped = False
        visited = []        # (Each instruction followed)
        try:
            for count in range(limit or _MAX_MULTIPLY_RUN):
                visited.append(binary_addr)
                if binary_addr >= end:
                    break
                c = classification.get_classification(binary_addr)
                if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
                    break
                if count > 0:
                    label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
                    if label is not None and label.references or binary_addr in self.explicit_entry_points:
                        break
                mnemonic = c.mnemonic.lower()
                if not shifted and mnemonic not in _BEFORE_SHIFTS:
                    break
                shifted = shifted or mnemonic in ("asl", "rol")
                if self.is_operand_modified(binary_addr, c.operand_length) if c.operand_length else False:
                    break
                template = c.instruction_template.upper()
                on_a = c.operand_length == 0
                after = binary_addr + c.length()
                result = None
                if mnemonic in ("clc", "sec"):
                    carry = int(mnemonic == "sec")
                elif mnemonic in ("lda", "ldx", "ldy"):
                    register = mnemonic[2]
                    put(register, operand(binary_addr, c))
                    written(register)
                    result = register
                elif mnemonic in ("sta", "stx", "sty"):
                    loc = memory_loc(binary_addr, c)
                    put(loc, get(mnemonic[2]))
                    result = loc
                elif mnemonic in ("tax", "tay", "txa", "tya"):
                    source, register = mnemonic[1], mnemonic[2]
                    put(register, get(source))
                    written(register)
                    result = register
                elif mnemonic in ("inx", "iny", "dex", "dey"):
                    register = mnemonic[2]
                    sign = 1 if mnemonic[0] == "i" else -1
                    if not shifted:
                        put(register, adjusted(register, sign, "1"))
                    else:
                        put(register, ("b", byte_form(get(register)).plus_constant(sign)))
                    written(register)
                    result = register
                elif mnemonic in ("adc", "sbc") and not shifted:
                    # (Adding a constant to an input before the first shift)
                    byte = self._byte(binary_addr, c)
                    if byte is None or byte.kind != "imm" or carry not in (0, 1):
                        raise Stop()
                    extra = carry if mnemonic == "adc" else 1 - carry
                    amount = byte.value + extra
                    amount_text = byte.text() if extra == 0 else linear.number(amount)
                    put("a", adjusted("a", amount if mnemonic == "adc" else -amount, amount_text))
                    carry = "out"
                    result = "a"
                elif mnemonic == "asl":
                    loc = "a" if on_a else memory_loc(binary_addr, c)
                    descriptor = get(loc)
                    if descriptor[0] == "b":
                        new = ("b", descriptor[1].times(2))
                        put(loc, new)
                        carry = ("shift", loc, new, descriptor[1])
                    elif descriptor[0] == "w" and descriptor[2] == 0:
                        new = ("half", descriptor[1])
                        put(loc, new)
                        carry = ("wshift", descriptor[1], loc, new)
                    else:
                        raise Stop()
                    result = loc
                elif mnemonic == "rol":
                    loc = "a" if on_a else memory_loc(binary_addr, c)
                    descriptor = get(loc)
                    if isinstance(carry, tuple) and carry[0] == "shift" and carry[1] != loc and locs.get(carry[1]) is carry[2] and descriptor[0] == "b":
                        # (asl lo : rol hi, making a 16-bit number)
                        wide = new_wide(descriptor[1].times(256).plus(carry[3]).times(2), carry[1], loc)
                        put(carry[1], ("w", wide, 0))
                        put(loc, ("w", wide, 1))
                        carry = "out"
                    elif (isinstance(carry, tuple) and carry[0] == "wshift" and descriptor[0] == "w" and descriptor[1] is carry[1]
                          and descriptor[2] == 1 and locs.get(carry[2]) is carry[3]):
                        wide = new_wide(carry[1].lin.times(2), carry[2], loc)
                        put(carry[2], ("w", wide, 0))
                        put(loc, ("w", wide, 1))
                        carry = "out"
                    elif carry in (0, 1, "out") and descriptor[0] == "b":
                        new = ("b", descriptor[1].times(2).plus_constant(1 if carry == 1 else 0))
                        put(loc, new)
                        carry = ("shift", loc, new, descriptor[1])
                    else:
                        raise Stop()
                    result = loc
                elif mnemonic in ("adc", "sbc"):
                    a = get("a")
                    m = operand(binary_addr, c)
                    adding = isinstance(carry, tuple) and carry[0] == "add"
                    if mnemonic == "adc" and adding and a is not carry[3]:
                        # The high byte of a 16-bit addition
                        total, included = carry[1], set(carry[2])
                        for d in (a, m):
                            if d[0] == "w" and d[2] == 1 and id(d[1]) in included:
                                included.discard(id(d[1]))
                            elif d[0] == "b":
                                total = total.plus(d[1].times(256))
                            else:
                                raise Stop()
                        if included:
                            raise Stop()
                        complete(total, "a", carry[3])
                        carry = "out"
                    elif mnemonic == "adc":
                        if carry is None or (adding and carry[2]):
                            raise Stop()
                        carry_in = 1 if carry == 1 else 0
                        if a[0] == "b" and m[0] == "b":
                            new = ("b", a[1].plus(m[1]).plus_constant(carry_in))
                            carry = ("add", new[1], frozenset(), new)
                        else:
                            low, other = (a, m) if a[0] == "w" else (m, a)
                            if low[0] != "w" or low[2] != 0 or other[0] != "b":
                                raise Stop()
                            new = ("pl", low[1].lin.plus(other[1]).plus_constant(carry_in))
                            carry = ("add", new[1], frozenset({id(low[1])}), new)
                        put("a", new)
                    else:
                        if carry not in (0, 1):
                            raise Stop()
                        put("a", ("b", byte_form(a).plus(byte_form(m), -1).plus_constant(carry - 1)))
                        carry = "out"
                    result = "a"
                elif mnemonic == "bcc":
                    # bcc L : inc m : L:, carrying into the high byte
                    following = classification.get_classification(after)
                    if not (isinstance(carry, tuple) and carry[0] == "add" and isinstance(following, self.Opcode)
                            and following.mnemonic.lower() == "inc"):
                        raise Stop()
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if target != after + following.length():
                        raise Stop()
                    loc = memory_loc(after, following)
                    descriptor = get(loc)
                    included = set(carry[2])
                    if descriptor[0] == "w" and descriptor[2] == 1 and id(descriptor[1]) in included:
                        included.discard(id(descriptor[1]))
                        total = carry[1]
                    elif descriptor[0] == "b":
                        total = carry[1].plus(descriptor[1].times(256))
                    else:
                        raise Stop()
                    if included:
                        raise Stop()
                    complete(total, loc, carry[3])
                    carry = "out"
                    result = loc
                    after += following.length()
                else:
                    break
                binary_addr = after
                if count == 0 and result is not None:
                    first_writes = frozenset([result])
                if result is not None:
                    descriptor = locs[result]
                    snapshot = dict(descriptor[1].locs) if descriptor[0] == "w" else None
                    candidates.append((after, result, descriptor, snapshot))
            else:
                capped = True       # (It might go on)
        except Stop:
            pass

        def adjacent(high, low):
            return (high[0] == "m" and low[0] == "m" and high[1] == low[1] + 1 and high[2:] == low[2:])

        def number_name(high_text, low_text, high, low):
            """How a comment shows a 16-bit number whose bytes are at the
            places 'high' and 'low' (shown as high_text and low_text): by
            its low byte, if they're next to each other in memory, else as
            'hi:lo'; or in memory, by the name their labels share, e.g.
            'table,Y' for 'table_low,Y' and 'table_high,Y' (see
            _NumberName)."""
            if adjacent(high, low):
                otherwise = low_text
            else:
                otherwise = utils.LazyString("%s:%s", high_text, low_text)
            if low[0] == "m" and high[0] == "m":
                return _NumberName([low_text, high_text], otherwise, "", low[1])
            return otherwise

        def pair_name(high, low):
            if high[0] == "m" and low[0] == "m":
                return number_name(inputs[high], inputs[low], high, low)
            return None

        def key(loc):
            return ("reg", loc) if isinstance(loc, str) else loc

        def place_text(loc):
            return loc.upper() if isinstance(loc, str) else texts[loc]

        for after, result, descriptor, snapshot in reversed(candidates):
            if places is not None:
                if (descriptor[0] == "b" and places != (result,) or
                        descriptor[0] == "w" and places != (snapshot[0], snapshot[1])):
                    continue
            if descriptor[0] == "b":
                output = (place_text(result), (key(result),))
                text = linear.multiply_text(descriptor[1], False, output, inputs, pair_name)
            elif descriptor[0] == "w":
                low, high = snapshot[0], snapshot[1]
                if low is None or high is None or low == high:
                    continue
                name = number_name(place_text(high), place_text(low), key(high), key(low))
                text = linear.multiply_text(descriptor[1].lin, True, (name, (key(low), key(high))), inputs, pair_name)
            else:
                continue
            if text is not None:
                form = descriptor[1] if descriptor[0] == "b" else descriptor[1].lin
                result_places = (result,) if descriptor[0] == "b" else (snapshot[0], snapshot[1])
                signature = (tuple(sorted(form.terms.items(), key=repr)), form.const, result_places)
                reads = linear.places_read(form) | read_constants
                # (A run cut short counts only if its result is well before
                # where it was cut)
                cut = capped and sum(1 for b in visited if b >= after) < _MAX_MULTIPLY_RUN
                return after, text, signature, first_writes, reads, cut
        return None


class _Wide:
    """A 16-bit number (see Arith6502._multiplication()): its value, 'lin'
    (a linear.Lin), and where its bytes are, 'locs' ({0: the low byte's
    place, 1: the high byte's})."""

    def __init__(self, lin, locs):
        self.lin = lin
        self.locs = dict(locs)


# The mnemonics Arith6502._multiplication() follows (BCC only as 'bcc L :
# inc m : L:'), and the most instructions it follows
_MULTIPLY_MNEMONICS = {"lda", "ldx", "ldy", "sta", "stx", "sty", "tax", "tay", "txa", "tya", "inx", "iny", "dex", "dey",
                       "clc", "sec", "asl", "rol", "adc", "sbc", "bcc", "inc"}
_MAX_MULTIPLY_RUN = 16
# ... and for a run cut short at that, to see where it ends
_MAX_LONG_MULTIPLY_RUN = 48

# The registers instructions write, for Arith6502._places_written()
_WRITES_REGISTER = {
    "lda": "a", "ldx": "x", "ldy": "y", "tax": "x", "tay": "y", "txa": "a", "tya": "a", "tsx": "x",
    "inx": "x", "iny": "y", "dex": "x", "dey": "y", "adc": "a", "sbc": "a", "and": "a", "ora": "a",
    "eor": "a", "pla": "a",
}
# The mnemonics that can come before the first ASL or ROL
_BEFORE_SHIFTS = {"lda", "ldx", "ldy", "sta", "stx", "sty", "tax", "tay", "txa", "tya", "clc", "sec", "asl", "rol",
                  "inx", "iny", "dex", "dey", "adc", "sbc"}


# ************************************************************************************************
# What they say

def _increment_text(verb, number, bcd=False):
    """The comment for incrementing or decrementing ('verb') a number in
    memory (a list of _Byte, low byte first), or None if a byte of it is
    there twice. (With 'bcd', in binary-coded decimal, see _names().)"""
    if _repeats(number):
        return None
    names, suffix = _names([number], number, bcd)
    return utils.LazyString("%s %s %s", verb, names[0], suffix)


def _bcd_value(number):
    """The value of a number whose bytes are all immediate (or None, for a
    byte of 0) in binary-coded decimal (e.g. 150 for the bytes $50, $01),
    or None if it isn't immediate, or a digit isn't 0 to 9."""
    value = _immediate_value(number)
    if value is None:
        return None
    digits = "{0:x}".format(value)
    if not digits.isdigit():
        return None
    return int(digits)


def _bcd_text(op, carry, firsts, seconds, results):
    """The comment for an addition ('adc') or subtraction ('sbc') in
    decimal mode, so of numbers in binary-coded decimal (two digits a
    byte), as _add_text() is for binary: e.g. 'Add 1 to score (6 digits,
    BCD)' (as 'Increment score (6 digits, BCD)'), 'Add the byte at points
    to score (6 digits, BCD)', 'Subtract 25 from time (4 digits, BCD)' or
    'Set total to a + b (4 digits, BCD)'; an immediate number is shown in
    decimal (its digits), with the carry coming in added (or for a
    subtraction, taken off). None if there's nothing useful to say, or an
    immediate number's digits aren't 0 to 9. (A number wrapping round, e.g.
    adding 9999 to subtract 1, isn't worked out.)"""
    if _repeats(results) or _repeats(firsts) or _repeats(seconds):
        return None
    add = op == "adc"
    if add:
        orders = [list(zip(*[(b, a) if swap & (1 << n) else (a, b) for n, (a, b) in enumerate(zip(firsts, seconds))]))
                  for swap in range(1 << len(firsts))]
        firsts, seconds = max(orders, key=lambda order: _score(order[0], order[1], results))
        firsts, seconds = list(firsts), list(seconds)
    in_place = _same(firsts, results)
    extra = int(carry) if add else 1 - int(carry)
    if _immediate_value(firsts) is not None:
        return None
    names, suffix = _names([results, firsts, seconds], results, bcd=True)
    result_text, first_text, second_text = names
    if _immediate_value(seconds) is not None:
        value = _bcd_value(seconds)
        if value is None:
            return None
        value += extra
        if value == 0:
            return None
        if in_place and value == 1:
            return _increment_text("Increment" if add else "Decrement", results, bcd=True)
        second_text = str(value)
    elif extra:
        second_text = utils.LazyString("%s %s", second_text, "+ 1" if add or in_place else "- 1")
    if in_place:
        if add:
            return utils.LazyString("Add %s to %s %s", second_text, result_text, suffix)
        return utils.LazyString("Subtract %s from %s %s", second_text, result_text, suffix)
    return utils.LazyString("Set %s to %s %s %s %s", result_text, first_text, "+" if add else "-", second_text, suffix)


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


def _negated_text(op, carry, firsts, seconds, results):
    """The comment for an addition that starts with 'eor #$ff' (see
    _add_text()), so its first number's low byte is ~A, the rest of it and
    the second number being immediate: ~A is 255 - A, so it sets the result
    to a constant minus A, e.g. 'Set volume to -A (16 bits)'. None for
    anything else (e.g. a subtraction)."""
    if op != "adc" or _repeats(results):
        return None
    if any(byte is not None and byte.kind != "imm" for byte in firsts[1:] + seconds):
        return None
    bits = 8 * len(results)
    total = 0xff + int(carry)
    for n, byte in enumerate(firsts[1:], 1):
        total += 0 if byte is None else byte.value << (8 * n)
    for n, byte in enumerate(seconds):
        total += 0 if byte is None else byte.value << (8 * n)
    total &= (1 << bits) - 1
    names, suffix = _names([results], results)
    if total == 0:
        return utils.LazyString("Set %s to -A %s", names[0], suffix)
    hex_text = config.get_assembler().hex2(total) if total <= 0xff else config.get_assembler().hex4(total)
    return utils.LazyString("Set %s to %s - A %s", names[0], str(total) if total < 10 else hex_text, suffix)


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


def _names(numbers, results, bcd=False):
    """How a comment shows each of the numbers (see _name()), and the
    '(16 bits)' at its end, with ', high byte first' if every number of
    two or more bytes of memory has three or more, high byte first (see
    _layout()). (Two bytes high byte first are shown as e.g.
    'l002f:l0030'.) With 'bcd', the numbers are in binary-coded decimal,
    so their sizes are in digits, e.g. '(4 digits, BCD)'."""
    cores = [_core(number) for number in numbers if _immediate_value(number) is None and len(_core(number)) > 1]
    down = bool(cores) and all(_layout(core) == "down" and len(core) > 2 for core in cores)
    if bcd:
        suffix = "({0} digits{1}, BCD)".format(2 * len(results), ", high byte first" if down else "")
    else:
        suffix = "({0} bits{1})".format(8 * len(results), ", high byte first" if down else "")
    return [_name(number, len(results), down, bcd) for number in numbers], suffix


def _name(number, width, down, bcd=False):
    """How a comment shows a number (a list of _Byte, low byte first) in an
    operation on 'width' bytes: its low byte's operand, if its bytes are in
    memory next to each other (e.g. 'ptr'), or with 'down', its high
    byte's, if they're high byte first; otherwise each byte's, high byte
    first (e.g. 'l00a5:l00a2'). But if its bytes' labels are a name with
    e.g. '_low' and '_high' after it, it's that name (see _NumberName). Its
    high bytes of 0 are left out: one byte of memory is e.g. 'the byte at
    count', and a register its name (e.g. 'Y'), and a shorter number has
    e.g. ' (16 bits)' after it (unless it's shown as each of its bytes),
    or with 'bcd', e.g. ' (4 digits)'."""
    core = _core(number)
    if len(core) == 1:
        byte = core[0]
        if byte.kind == "mem" and width > 1:
            return utils.LazyString("the byte at %s", byte.text())
        return byte.text()
    if len(core) == width:
        bits = ""
    elif bcd:
        bits = " ({0} digits)".format(2 * len(core))
    else:
        bits = " ({0} bits)".format(8 * len(core))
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
