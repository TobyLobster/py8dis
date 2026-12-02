"""
Loops that print (6502)

Prints6502, which cpu6502.Cpu6502 inherits, comments loops that write
characters with the machine's routines for that (see comment_print_loops()),
with what they write: e.g. 'Print "Hello"', or for a VDU sequence on the BBC
Micro a line for each command, e.g. 'Move the text cursor to 33, 17' and
'Print "ENERGY"'. A machine module says which routines write characters
(e.g. OSWRCH on Acorn's machines, CHROUT on Commodore's, COUT on the Apple
II) and how to describe what they write (see add_print_routine()).

What a loop writes is worked out by following it, from what's known coming
into it (X, Y and A, from the CPU state), with the bytes it loads indexed by
X or Y (e.g. 'lda message,x') read from the binary as loaded. The loop must
end (by a branch or a jump out of it, or by not going round again) within
MAX_PRINT_STEPS instructions, and what each instruction does must be known:
loads, transfers, increments and decrements of X and Y, compares, AND, ORA
and EOR with an immediate value, CLC and SEC, PHA and PLA, stores (which
change nothing it follows), branches and jumps, and calls to the routines
that write characters (with what they keep from what the routine's
subroutine() declares, e.g. that OSWRCH preserves A, X and Y). A loop that
does anything else, or reads something that isn't known where it matters,
isn't commented here (and a machine's snippet may still say e.g. 'print
message').
"""

import classification
import disassembly
import memorymanager
import movemanager
import session
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# The most instructions to follow a loop for, and the most characters
MAX_PRINT_STEPS = 10000
MAX_PRINT_CHARACTERS = 512

# The most lines a comment can have (a loop that prints more has none)
MAX_PRINT_LINES = 24

# The longest loop (in bytes) that's looked at
MAX_PRINT_LOOP = 48


def add_print_routine(runtime_addr, chars, describe):
    """Say that the routine at runtime_addr writes characters (for this
    session): 'chars' is what each call writes ([None] for the character in
    A, or e.g. [10, 13] for the BBC Micro's OSNEWL), and 'describe' is the
    function that says what writing characters does (e.g.
    acorn.describe_vdu()): given the characters and the address of the call
    that writes each (and strict=True), it returns [(the index of the first
    character described, the text)], or None if what the characters do
    can't be said for every one of them. (Called by the machine modules.)"""
    session.current().extras.setdefault("print_routines", {})[runtime_addr] = (chars, describe)


class _Unknown(Exception):
    """Following a loop needs something that isn't known."""
    pass


class Prints6502:
    """Comments for 6502 loops that print (see the module's docs)."""

    def comment_print_loops(self):
        """Comment each loop that prints (see the module's docs), on a line
        (or lines) of its own before its first instruction's label, and
        note its first instruction in print_loops_commented (so that a
        machine's snippet doesn't say 'print message' too). Of loops one
        inside another, the outermost that can be followed is commented."""
        self.print_routines = session.current().extras.get("print_routines", {})
        if not self.print_routines:
            return
        loops = self._print_loops()
        # (The longest first, so that a loop inside one that's commented is
        # left alone)
        covered = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            text = self._print_text(start, end)
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None, word_wrap=True)
                self.print_loops_commented.add(start)
                covered.append((start, end))

    def _print_loops(self):
        """The loops that could print, as [(the binary address of the first
        instruction, of the last)]: for each branch or JMP back, the
        instructions from where it goes to, to it, if they're all
        instructions, at most MAX_PRINT_LOOP bytes, with a call to a routine
        that writes characters, and nothing outside them refers to them (so
        the code comes into the loop only at its first instruction)."""
        loops = []
        classifications = session.current().classifications.classifications
        labels = session.current().labels.labels
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                mnemonic = c.mnemonic.lower()
                if mnemonic in self._BRANCH_FLAGS or (mnemonic == "jmp" and c.operand_length == 2 and "(" not in c.instruction_template):
                    if mnemonic == "jmp":
                        target_runtime = RuntimeAddr(_operand_address(binary_addr, c))
                    else:
                        target_runtime = c.target(BinaryAddr(binary_addr))
                    target, _ = movemanager.r2b(target_runtime)
                    if target is not None and target < binary_addr and binary_addr - target <= MAX_PRINT_LOOP:
                        instructions = self._instructions(target, binary_addr)
                        if instructions is not None and any(i.mnemonic.lower() == "jsr" and _operand_address(b, i) in self.print_routines for b, i in instructions):
                            inside = {b for b, _ in instructions}
                            if not any(b in self.explicit_entry_points for b in inside) and all(
                                    reference.binary_addr in inside
                                    for b in inside
                                    for reference in getattr(labels.get(movemanager.b2r(BinaryAddr(b))), "references", [])):
                                loops.append((target, binary_addr))
                binary_addr += c.length()
        return loops

    def _print_text(self, start, end):
        """The comment for the loop from start to end that prints, or None
        if what it prints can't be said."""
        state = self._state_coming_in(start)
        if state is None:
            return None
        try:
            chars, targets, reads = self._follow_print_loop(start, end, state)
        except _Unknown:
            return None
        if not chars:
            return None
        describe = self.print_routines[targets[0]][1]
        # (The same characters again and again, e.g. 'Print 10 spaces' or
        # 'Print "_", 40 times', said once: the shortest run that repeats,
        # at least three times)
        times = 1
        for period in range(1, len(chars) // 3 + 1):
            if len(chars) % period == 0 and chars == chars[:period] * (len(chars) // period) and targets == targets[:period] * (len(chars) // period):
                times = len(chars) // period
                chars, targets = chars[:period], targets[:period]
                break
        # (Only if every character means something there, e.g. not bytes
        # sent to a disk drive)
        described = describe(chars, targets, strict=True)
        if not described:
            return None
        lines = [text for _, text in described]
        if times > 1:
            if len(lines) == 1:
                if lines[0] in ('Print " "', "Print ' '"):
                    lines = ["Print {0} spaces".format(times)]
                else:
                    lines = ["{0}, {1} times".format(lines[0], times)]
            else:
                lines = ["{0} times:".format(times)] + ["    " + line for line in lines]
        if len(lines) > MAX_PRINT_LINES:
            return None
        # (Bytes read from a table last first, which the data shows backwards,
        # e.g. "YGRENE")
        if len(reads) >= 2 and all(b < a for a, b in zip(reads, reads[1:])):
            lines.append("(read from the table last byte first)")
        return "\n".join(lines)

    def _follow_print_loop(self, start, end, state):
        """Follow the loop from start to end (binary addresses) from what's
        known coming in ('state', a CpuStateDisposition) until it leaves:
        returns (the characters written, the address of the call that wrote
        each, the runtime addresses of the bytes it read indexed by X or Y,
        in order). Raises _Unknown if something it needs isn't known, or it
        doesn't leave within MAX_PRINT_STEPS instructions."""
        memory_binary = session.current().memory.binary
        instructions = self._instructions(start, end)
        index = {binary_addr: i for i, (binary_addr, _) in enumerate(instructions)}
        registers = {r: state[r].value for r in "axy"}
        flags = {f: (None if state[f] not in (True, False, 0, 1) else bool(state[f])) for f in "nzc"}
        flags["v"] = None
        stack = []
        chars, targets, reads = [], [], []
        exits = self.declared_exits()

        def set_nz(value):
            flags["n"] = None if value is None else value >= 0x80
            flags["z"] = None if value is None else value == 0

        def read_indexed(base, register, zero_page):
            """The byte at base + the register (in zero page, wrapping, if
            zero_page), from the binary as loaded."""
            if registers[register] is None:
                raise _Unknown()
            address = base + registers[register]
            address &= 0xff if zero_page else 0xffff
            binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                raise _Unknown()
            reads.append(address)
            return memory_binary[binary_addr]

        i = 0
        steps = 0
        while 0 <= i < len(instructions):
            steps += 1
            if steps > MAX_PRINT_STEPS or len(chars) > MAX_PRINT_CHARACTERS:
                raise _Unknown()
            binary_addr, c = instructions[i]
            mnemonic = c.mnemonic.lower()
            template = c.instruction_template.upper()
            next_i = i + 1
            if mnemonic in ("lda", "ldx", "ldy"):
                if "#" in c.prefix:
                    value = memory_binary[binary_addr + 1]
                elif template.endswith(",X") or template.endswith(",Y"):
                    if "(" in template:
                        raise _Unknown()
                    value = read_indexed(_operand_address(binary_addr, c), template[-1].lower(), c.operand_length == 1)
                else:
                    # (A variable, whose value isn't known)
                    value = None
                registers[mnemonic[2]] = value
                set_nz(value)
            elif mnemonic in ("sta", "stx", "sty"):
                pass
            elif mnemonic in ("tax", "tay", "txa", "tya"):
                value = registers[mnemonic[1]]
                registers[mnemonic[2]] = value
                set_nz(value)
            elif mnemonic in ("inx", "iny", "dex", "dey"):
                register = mnemonic[2]
                value = registers[register]
                value = None if value is None else (value + (1 if mnemonic[0] == "i" else -1)) & 0xff
                registers[register] = value
                set_nz(value)
            elif mnemonic in ("cmp", "cpx", "cpy"):
                if "#" not in c.prefix:
                    raise _Unknown()
                value = registers[{"cmp": "a", "cpx": "x", "cpy": "y"}[mnemonic]]
                n = memory_binary[binary_addr + 1]
                if value is None:
                    flags["n"] = flags["z"] = flags["c"] = None
                else:
                    flags["c"], flags["z"], flags["n"] = value >= n, value == n, bool((value - n) & 0x80)
            elif mnemonic in ("and", "ora", "eor"):
                if "#" not in c.prefix:
                    raise _Unknown()
                a, n = registers["a"], memory_binary[binary_addr + 1]
                value = None if a is None else {"and": a & n, "ora": a | n, "eor": a ^ n}[mnemonic]
                registers["a"] = value
                set_nz(value)
            elif mnemonic in ("clc", "sec"):
                flags["c"] = mnemonic == "sec"
            elif mnemonic == "pha":
                stack.append(registers["a"])
            elif mnemonic == "pla":
                if not stack:
                    raise _Unknown()
                registers["a"] = stack.pop()
                set_nz(registers["a"])
            elif mnemonic in self._BRANCH_FLAGS:
                flag = self._BRANCH_FLAGS[mnemonic]
                if flags[flag] is None:
                    raise _Unknown()
                taken = flags[flag] == (mnemonic in ("bmi", "bvs", "bcs", "beq"))
                if taken:
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    next_i = index.get(target, -1)
            elif mnemonic == "jmp":
                if "(" in template:
                    raise _Unknown()
                target, _ = movemanager.r2b(RuntimeAddr(_operand_address(binary_addr, c)))
                next_i = index.get(target, -1)
            elif mnemonic == "jsr":
                routine = _operand_address(binary_addr, c)
                if routine not in self.print_routines:
                    raise _Unknown()
                for char in self.print_routines[routine][0]:
                    if char is None:
                        if registers["a"] is None:
                            raise _Unknown()
                        char = registers["a"]
                    chars.append(char)
                    targets.append(routine)
                # (What the routine keeps, from its subroutine(): the rest
                # isn't known afterwards)
                preserved = exits.get(RuntimeAddr(routine), (frozenset(),))[0]
                for register in "axy":
                    if register not in preserved:
                        registers[register] = None
                for flag in "nzcv":
                    if flag not in preserved:
                        flags[flag] = None
            elif mnemonic == "rts":
                next_i = -1
            elif mnemonic != "nop":
                raise _Unknown()
            i = next_i
        return chars, targets, reads


def _operand_address(binary_addr, c):
    """The address (or value) that the instruction at binary_addr has as its
    operand: one byte or two."""
    memory_binary = session.current().memory.binary
    address = memory_binary[binary_addr + 1]
    if c.operand_length == 2:
        address |= memory_binary[binary_addr + 2] << 8
    return address
