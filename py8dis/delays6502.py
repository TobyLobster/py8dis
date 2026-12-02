"""
Delay loops (6502)

Delays6502, which cpu6502.Cpu6502 inherits, comments loops that do nothing
but count (see comment_delay_loops()) with how long they take, as the Z80's
'djnz $' is commented (see loopsz80.py): e.g. 'Wait for 1279 cycles' for
'ldx #0 : loop: dex : bne loop', or for nested loops, e.g. 'Wait for 1281
cycles' for 'ldx #2 : outer: ldy #$7f : inner: dey : bne inner : dex : bne
outer'.

A delay loop's instructions are only:
- NOP;
- DEX, DEY, INX or INY, or DEC or INC of a byte of memory, each followed at
  once by a branch back (BNE, BEQ, BPL or BMI) that tests it, so that each
  counts a loop (rather than changing a register for something else, as
  'dey : dex : bpl loop' takes X+1 from Y);
- LDX or LDY, setting an inner loop's count;
- the branches back, each to an instruction in the loop.
The code only comes into it by running on into its first instruction from
the one before it (nothing else refers to its instructions).

How long it takes is worked out by following it, from what's known coming
into it: X and Y from the CPU state, and each byte of memory it counts (or
loads X or Y from) from the instruction that stores it in the run of code
before the loop, with no JSR in between (e.g. 'sta count'), if what's stored
is known. Where one of those can be one of a few values, each is followed,
and the comment gives the least and the greatest (e.g. 'Wait for 986144 to
6574299 cycles' in chuckie, for 3 to 20 times round its outer loop).
Where the count of the outermost loop isn't known, the comment gives how long
it takes for each time round, e.g. 'Wait for 5*X-1 cycles' for 'dex : bne
loop' (with X 0 for 256), if it counts down to 0 (DEX, DEY or DEC, then
BNE), and the rest is known.

The cycles are those the 6502 takes: e.g. 2 for each DEX and NOP, 5 for DEC
of a zero page byte, and for each branch 2 if it isn't taken, 3 if it is, or
4 if it goes to another page. (Not counting interrupts.)
"""

import classification
import disassembly
import re
import movemanager
import session
import utils
import valuesets
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# What the instructions in a delay loop do: the register each count or load
# instruction changes, and the flag each branch tests with its value when
# the branch is taken
_COUNTS = {"dex": ("x", -1), "dey": ("y", -1), "inx": ("x", 1), "iny": ("y", 1)}
_MEMORY_COUNTS = {"dec": -1, "inc": 1}
_LOADS = {"ldx": "x", "ldy": "y"}
_BRANCHES = {"bne": ("z", False), "beq": ("z", True), "bpl": ("n", False), "bmi": ("n", True)}
# The stores that can set a byte that a loop counts, and what they store
_STORES = {"sta": "a", "stx": "x", "sty": "y"}

# The most instructions to follow for one loop (and each of the values it
# could start with), and the most values to follow it with
MAX_DELAY_STEPS = 1000000
MAX_DELAY_VALUES = 8


class _NotKnown(Exception):
    """A loop's count depends on a value that isn't known."""
    pass


class Delays6502:
    """Comments for 6502 delay loops (see the module's docs)."""

    def comment_delay_loops(self):
        """Comment each delay loop (see the module's docs) with how long it
        takes, e.g. 'Wait for 1279 cycles', on a line of its own before its
        first instruction's label (as a loop that copies memory is: see
        snippets6502._comment_loop()). A loop inside another isn't
        commented on its own."""
        loops = self._delay_loops()
        for start, end in loops:
            if any(other != (start, end) and other[0] <= start and end <= other[1] for other in loops):
                continue
            text = self._delay_text(start, end)
            if text is not None:
                self._comment_delay(start, text)

    # ********************************************************************************************
    # Finding them

    def _delay_loops(self):
        """The delay loops, as [(the binary address of the first
        instruction, of the last)]: for each branch back that could end one,
        the instructions from where it goes to, to it, if they're as a delay
        loop's are (see the module's docs). An inner loop (e.g. 'dey : bne
        inner' in another) is one too, which comment_delay_loops() leaves
        out."""
        loops = []
        classifications = session.current().classifications.classifications
        for range_start, range_end in _loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if isinstance(c, self.Opcode):
                    if c.mnemonic.lower() in _BRANCHES:
                        target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                        if target is not None and target < binary_addr and self._is_delay_loop(target, binary_addr):
                            loops.append((target, binary_addr))
                    binary_addr += c.length()
                else:
                    binary_addr += 1
        return loops

    def _instructions(self, start, end):
        """The instructions from start to end (binary addresses), as
        [(binary address, Opcode)], or None if they aren't all instructions
        one after another."""
        result = []
        binary_addr = start
        while binary_addr <= end:
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                return None
            result.append((binary_addr, c))
            binary_addr += c.length()
        return result if binary_addr == end + 2 and result[-1][0] == end else None

    def _is_delay_loop(self, start, end):
        """Whether the instructions from start to the branch back at end
        are a delay loop (see the module's docs), which the code comes into
        only by running on into its first instruction."""
        instructions = self._instructions(start, end)
        if instructions is None:
            return False
        inside = {binary_addr for binary_addr, _ in instructions}
        for i, (binary_addr, c) in enumerate(instructions):
            mnemonic = c.mnemonic.lower()
            if mnemonic in _BRANCHES:
                target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if target is None or target not in inside or target > binary_addr:
                    return False
                # (It tests what the instruction before it counted)
                if i == 0 or instructions[i - 1][1].mnemonic.lower() not in set(_COUNTS) | set(_MEMORY_COUNTS):
                    return False
            elif mnemonic in _COUNTS or mnemonic in _MEMORY_COUNTS:
                if mnemonic in _MEMORY_COUNTS and c.operand_length == 0:
                    # (DEC A or INC A, on the 65C02)
                    return False
                if i + 1 == len(instructions) or instructions[i + 1][1].mnemonic.lower() not in _BRANCHES:
                    return False
            elif mnemonic in _LOADS:
                # (Immediate, zero page or absolute: not indexed)
                if c.operand_length not in (1, 2) or not self._plain_operand(c):
                    return False
            elif mnemonic != "nop" or c.operand_length != 0:
                return False
        # (Nothing else comes into it, or refers to its instructions)
        labels = session.current().labels.labels
        for binary_addr, _ in instructions:
            if binary_addr in self.explicit_entry_points:
                return False
            label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
            if label is not None and any(reference.binary_addr not in inside for reference in label.references):
                return False
        return self._state_coming_in(start) is not None

    def _plain_operand(self, c):
        """Whether a load's operand is immediate, zero page or absolute (not
        indexed or indirect), from its template, e.g. 'LDX #imm'."""
        template = c.instruction_template.upper()
        return not any(text in template for text in (",X", ",Y", "("))

    def _state_coming_in(self, start):
        """What's known for certain coming into the loop at start from the
        instruction before it (a CpuStateDisposition), or None if the code
        doesn't run on into it from there."""
        before = self._before(start)
        if before is None:
            return None
        c = classification.get_classification(before)
        state = self.cpu_states[before]
        if c.is_block_end() or state is None or state.always_branch:
            return None
        return state.pessimistic

    def _before(self, binary_addr):
        """The binary address of the instruction just before binary_addr, or
        None if what's before it isn't an instruction."""
        for length in (1, 2, 3):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                return before
        return None

    # ********************************************************************************************
    # How long they take

    def _delay_text(self, start, end):
        """The comment for the delay loop from start to end, e.g. 'Wait for
        1279 cycles', or None if how long it takes can't be said."""
        instructions = self._instructions(start, end)
        state = self._state_coming_in(start)
        # What it starts with: X and Y, and each byte of memory it counts or
        # loads from, each as a list of the values it could have, or None
        # if that isn't known
        starting = {}
        for register in ("x", "y"):
            starting[register] = self._register_values(state[register])
        for binary_addr, c in instructions:
            if c.operand_length and c.mnemonic.lower() in set(_MEMORY_COUNTS) | set(_LOADS) and not _immediate(c):
                address = _operand_address(binary_addr, c)
                starting[address] = self._stored_values(start, address)
        # (A value that isn't known is None, which is fine if the loop sets
        # it before it uses it, or doesn't use it)
        lists = [[None] if values is None else values for values in starting.values()]
        if _product(len(values) for values in lists) > MAX_DELAY_VALUES:
            return None
        try:
            cycles = sorted({self._follow_delay(instructions, dict(zip(starting, values))) for values in _combinations(lists)})
        except _NotKnown:
            return self._delay_formula(instructions, starting)
        if len(cycles) == 1:
            return "Wait for {0} cycles".format(cycles[0])
        return "Wait for {0} to {1} cycles".format(cycles[0], cycles[-1])

    def _delay_formula(self, instructions, starting):
        """The comment for a delay loop whose outermost loop's count isn't
        known coming in, e.g. 'Wait for 5*X-1 cycles', if it counts it down
        to 0 (DEX, DEY or DEC of a byte of memory, then BNE), the rest is
        known, and each time round takes as long (worked out by following
        it with counts of 1, 2 and 3); or None."""
        branch_addr, branch = instructions[-1]
        count_addr, count = instructions[-2]
        mnemonic = count.mnemonic.lower()
        if branch.mnemonic.lower() != "bne" or mnemonic not in ("dex", "dey", "dec"):
            return None
        if mnemonic == "dec":
            name = _operand_address(count_addr, count)
        else:
            name = _COUNTS[mnemonic][0]
        if starting.get(name, [None]) is not None:
            return None
        others = {other: [None] if values is None else values for other, values in starting.items() if other != name}
        if any(len(values) != 1 for values in others.values()):
            return None
        known = {other: values[0] for other, values in others.items()}
        try:
            times = [self._follow_delay(instructions, _with(known, name, n)) for n in (1, 2, 3)]
        except _NotKnown:
            return None
        each = times[1] - times[0]
        if each <= 0 or times[2] - times[1] != each:
            return None
        rest = times[0] - each
        formula = "{0}*%s".format(each) + ("" if rest == 0 else "{0}{1}".format("+" if rest > 0 else "-", abs(rest)))
        if isinstance(name, str):
            return "Wait for {0} cycles".format(formula % name.upper())
        label = disassembly.get_label(RuntimeAddr(name), BinaryAddr(count_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        return utils.LazyString("Wait for %s cycles, N being %s (0 for 256)", formula % "N", label)

    def _register_values(self, reg_state):
        """The values a register could have, from what's known of it (a
        RegState), as a list, or None if it could be more than
        MAX_DELAY_VALUES of them."""
        if reg_state.value is not None:
            return [reg_state.value]
        if reg_state.possible != valuesets.FULL and valuesets.count(reg_state.possible) <= MAX_DELAY_VALUES:
            return list(valuesets.values(reg_state.possible))
        return None

    def _stored_values(self, start, address):
        """The values the byte of memory at 'address' (a runtime address)
        could have coming into the loop at start: from the instruction that
        stores it in the run of code before the loop (STA, STX or STY,
        zero page or absolute), with no JSR in between, if what's stored is
        known (see _register_values()); or None."""
        labels = session.current().labels.labels
        binary_addr = start
        while True:
            # (The run of code before: back to a label, or the start of a block)
            if binary_addr != start and movemanager.b2r(BinaryAddr(binary_addr)) in labels:
                return None
            before = self._before(binary_addr)
            if before is None:
                return None
            c = classification.get_classification(before)
            if c.is_block_end():
                return None
            mnemonic = c.mnemonic.lower()
            if mnemonic == "jsr" or mnemonic in ("brk", "rti"):
                return None
            if c.operand_length in (1, 2) and self._plain_operand(c) and not _immediate(c):
                if _operand_address(before, c) == address:
                    if mnemonic in _STORES:
                        state = self.cpu_states[before]
                        return None if state is None else self._register_values(self._state_before_instruction(before)[_STORES[mnemonic]])
                    if mnemonic not in ("lda", "ldx", "ldy", "cmp", "cpx", "cpy", "bit", "adc", "sbc", "and", "ora", "eor"):
                        # (Something else changes it)
                        return None
            binary_addr = before

    def _state_before_instruction(self, binary_addr):
        """What's known for certain just before the instruction at
        binary_addr (see Cpu6502.state_before())."""
        return self.state_before(binary_addr)

    def _follow_delay(self, instructions, values):
        """How many cycles the delay loop takes, following it from its first
        instruction until it runs on past its last (the branch back), with
        X, Y and the bytes of memory it uses starting as 'values' ({'x' or
        'y' or a runtime address: value}). An innermost loop of NOPs and a
        count (e.g. 'loop: dex : bne loop') is worked out in one go, so
        that nested loops don't take too long (see _inner_loop()). Raises
        _NotKnown if something it needs isn't known."""
        memory_binary = session.current().memory.binary
        values = dict(values)
        index = {binary_addr: i for i, (binary_addr, _) in enumerate(instructions)}
        runtime = [movemanager.b2r(BinaryAddr(binary_addr)) for binary_addr, _ in instructions]
        inner = {}
        cycles = 0
        flags = {"z": None, "n": None}
        i = 0
        steps = 0
        while i < len(instructions):
            steps += 1
            if steps > MAX_DELAY_STEPS:
                raise _NotKnown()
            binary_addr, c = instructions[i]
            # (An innermost loop starting here, worked out in one go)
            if i not in inner:
                inner[i] = self._inner_loop(instructions, index, runtime, i)
            if inner[i] is not None:
                register, step, branch, body_cycles, last, taken_cycles = inner[i]
                value = values.get(register)
                if value is None:
                    raise _NotKnown()
                times = 0
                while True:
                    times += 1
                    value = (value + step) & 0xff
                    flag, when_taken = _BRANCHES[branch]
                    if (value == 0 if flag == "z" else value >= 0x80) != when_taken:
                        break
                    if times > 256:
                        raise _NotKnown()
                values[register] = value
                flags = {"z": value == 0, "n": value >= 0x80}
                cycles += times * body_cycles + (times - 1) * taken_cycles + 2
                i = last + 1
                continue
            mnemonic = c.mnemonic.lower()
            if mnemonic in _BRANCHES:
                flag, when_taken = _BRANCHES[mnemonic]
                if flags[flag] is None:
                    raise _NotKnown()
                if flags[flag] == when_taken:
                    target = index[movemanager.r2b(c.target(BinaryAddr(binary_addr)))[0]]
                    cycles += _taken_cycles(runtime[i], runtime[target])
                    i = target
                else:
                    cycles += 2
                    i += 1
                continue
            cycles += _cycles(c)
            if mnemonic in _COUNTS:
                register, step = _COUNTS[mnemonic]
                if values.get(register) is None:
                    raise _NotKnown()
                values[register] = (values[register] + step) & 0xff
                flags = {"z": values[register] == 0, "n": values[register] >= 0x80}
            elif mnemonic in _MEMORY_COUNTS or mnemonic in _LOADS:
                if _immediate(c):
                    value = memory_binary[binary_addr + 1]
                else:
                    address = _operand_address(binary_addr, c)
                    if values.get(address) is None:
                        raise _NotKnown()
                    value = values[address]
                    if mnemonic in _MEMORY_COUNTS:
                        value = (value + _MEMORY_COUNTS[mnemonic]) & 0xff
                        values[address] = value
                if mnemonic in _LOADS:
                    values[_LOADS[mnemonic]] = value
                flags = {"z": value == 0, "n": value >= 0x80}
            i += 1
        return cycles

    def _inner_loop(self, instructions, index, runtime, i):
        """If an innermost loop starts at instructions[i] (its NOPs, if any,
        then DEX, DEY, INX or INY, then a branch back to instructions[i]):
        (the register it counts, its step, the branch's mnemonic, the cycles
        for the instructions before the branch, the index in instructions
        of the branch, the cycles for the branch when it's taken); or None."""
        j = i
        body_cycles = 0
        while j < len(instructions) and instructions[j][1].mnemonic.lower() == "nop":
            body_cycles += _cycles(instructions[j][1])
            j += 1
        if j + 1 >= len(instructions):
            return None
        mnemonic = instructions[j][1].mnemonic.lower()
        binary_addr, branch = instructions[j + 1]
        if mnemonic not in _COUNTS or branch.mnemonic.lower() not in _BRANCHES:
            return None
        if index.get(movemanager.r2b(branch.target(BinaryAddr(binary_addr)))[0]) != i:
            return None
        register, step = _COUNTS[mnemonic]
        body_cycles += _cycles(instructions[j][1])
        return register, step, branch.mnemonic.lower(), body_cycles, j + 1, _taken_cycles(runtime[j + 1], runtime[i])

    def _comment_delay(self, start, text):
        """Comment the delay loop that starts at start, before its label,
        indented as the code before it is (see
        snippets6502._comment_loop())."""
        disassembly.comment_binary(BinaryAddr(start), text, indent=1, align=Align.BEFORE_LABEL, auto_generated=True)


def _taken_cycles(branch_runtime, target_runtime):
    """The cycles a branch (at the runtime address branch_runtime) takes
    when it's taken: 3, or 4 if it goes to another page than the
    instruction after it."""
    after = (branch_runtime + 2) & 0xffff
    return 3 if (after & 0xff00) == (target_runtime & 0xff00) else 4


def _cycles(c):
    """The cycles an instruction (that isn't a branch) takes: the number at
    the start of its cycle count (see Cpu6502.Opcode.cycles_description())."""
    return int(re.match(r"[0-9]+", c.cycles).group(0))


def _immediate(c):
    """Whether an instruction's operand is immediate, e.g. 'LDX #imm'."""
    return "#" in c.prefix


def _operand_address(binary_addr, c):
    """The runtime address that the instruction at binary_addr (zero page
    or absolute) uses."""
    memory_binary = session.current().memory.binary
    address = memory_binary[binary_addr + 1]
    if c.operand_length == 2:
        address |= memory_binary[binary_addr + 2] << 8
    return address


def _product(numbers):
    """The product of the numbers."""
    result = 1
    for n in numbers:
        result *= n
    return result


def _combinations(lists):
    """Each combination of one value from each list, as tuples."""
    if not lists:
        yield ()
        return
    for value in lists[0]:
        for rest in _combinations(lists[1:]):
            yield (value,) + rest


def _with(values, name, value):
    """A copy of the dict 'values', with values[name] = value."""
    result = dict(values)
    result[name] = value
    return result


def _loaded_ranges():
    """The loaded ranges of binary addresses (see memorymanager)."""
    import memorymanager
    return memorymanager.loaded_ranges()
