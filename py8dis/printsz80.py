"""
Loops, and calls to routines, that print (Z80)

PrintsZ80, which cpuz80.CpuZ80 inherits, comments code that prints, as
prints6502.py does for the 6502 (see comment_print_loops()):

- a loop that prints, before it, with what it prints, e.g. 'Print "Hello"'
  before 'ld hl,message : loop: ld a,(hl) : and a : ret z : rst $10 : inc hl
  : jr loop';
- a call to a routine in the binary that prints, with what it prints from
  what's known at the call (e.g. HL), if that depends on the call.

The routines that print are the machine's (see add_print_routine()): the ZX
Spectrum's RST $10, PR-STRING and PO-MSG (see spectrum.py), and the CP/M
BDOS's C_WRITE, C_RAWIO and C_WRITESTR (see cpm.py). What's printed is
found by following the code (see PrintsZ80._print_follow()) from what's
known coming into the loop (or at the call), reading bytes from the binary;
the machine's describer says what printing them does (e.g.
spectrum.describe_characters()), as for the 6502 (see
prints6502.describe_printed()). The messages printed from the binary are
shown as strings, as for the 6502 (see prints6502.note_printed_strings()).
"""

import classification
import disassembly
import memorymanager
import movemanager
import prints6502
import re
import session
from align import Align
from memorymanager import BinaryAddr, RuntimeAddr

# The most bytes a loop can be, instructions followed, characters printed,
# calls deep (into routines in the binary) and instructions searched for a
# call to a routine that prints
MAX_PRINT_LOOP = 48
MAX_PRINT_STEPS = 20000
MAX_PRINT_CHARACTERS = 512
MAX_PRINT_DEPTH = 4
MAX_PRINTING_ROUTINE = 120

# The 8-bit registers followed, and the register pairs
_REGISTERS = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl")
_PAIRS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
_FLAGS = ("z", "cy", "s", "pv")


def add_print_routine(runtime_addr, chars, describe, changes=()):
    """Say that the routine at runtime_addr prints (for this session):
    'chars(registers, read)' is what a call prints, given what's in the
    registers ({'a': value or None, ...}) and a function that reads a byte
    of memory (a runtime address, giving a value or None): a list of
    characters, or None if it can't be said. 'describe' says what printing
    characters does (as for prints6502.add_print_routine()), and 'changes'
    are the registers it changes, as well as A and the flags. (Called by
    the machine modules.)"""
    session.current().extras.setdefault("print_routines_z80", {})[runtime_addr] = (chars, describe, tuple(changes))


def pair(registers, name):
    """A register pair's value in 'registers', or None if it isn't known."""
    high, low = _PAIRS[name]
    h, l = registers.get(high), registers.get(low)
    return None if h is None or l is None else h << 8 | l


class _Unknown(Exception):
    """Following the code needs something that isn't known."""
    pass


class PrintsZ80:
    """Comments for Z80 code that prints (see the module's docs)."""

    def comment_print_loops(self):
        """Comment each loop that prints, on a line (or lines) of its own at
        its first instruction (see disassembly.comment_loop()), and each
        call to a routine in the binary that prints what depends on the
        call. Of loops one inside another, the outermost that can be
        followed is commented."""
        self._print_routines = session.current().extras.get("print_routines_z80", {})
        if not self._print_routines:
            return
        self._print_written = self._print_written_addresses()
        self._printing = {}
        covered = []
        for start, end in sorted(self._print_loops(), key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            text = self._print_loop_text(start, end)
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, True, word_wrap=True)
                covered.append((start, end))
        self._comment_print_calls(covered)

    # ********************************************************************************************
    # Finding the code

    @staticmethod
    def _print_operands(c):
        """An instruction's operands as text, with 'N' for an immediate value
        or address and 'IDX' for an index register's displacement."""
        import cpuz80
        return "".join(x if isinstance(x, str) else ("IDX" if isinstance(x, cpuz80.Index) else "N") for x in c.operands)

    def _print_instructions(self, start, end):
        """The instructions from start to end (binary addresses, end
        included), as [(binary address, Opcode)], or None if they aren't
        all instructions, one after another."""
        result = []
        binary_addr = start
        while binary_addr <= end:
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                return None
            result.append((binary_addr, c))
            binary_addr += c.length()
        return result if binary_addr == end + classification.get_classification(end).length() else None

    def _print_loops(self):
        """The loops that could print, as [(the binary address of the first
        instruction, of the last)]: for each JR, JP or DJNZ back, the
        instructions from where it goes to, to it, at most MAX_PRINT_LOOP
        bytes, with a call to a routine that prints (or one in the binary
        that does, see _print_routine_prints()), that the code before runs
        on into, with nothing outside them coming into them."""
        import cpuz80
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
                if c.kind in (cpuz80.FLOW_JR, cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC):
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if target is not None and target < binary_addr and binary_addr - target <= MAX_PRINT_LOOP:
                        instructions = self._print_instructions(target, binary_addr)
                        if (instructions is not None and self._print_before(target) is not None
                                and any(self._calls_printing(b, i) for b, i in instructions)):
                            inside = {b for b, _ in instructions}
                            if not any(b in self.explicit_entry_points for b in inside) and all(
                                    reference.binary_addr in inside
                                    for b in inside
                                    for reference in getattr(labels.get(movemanager.b2r(BinaryAddr(b))), "references", [])):
                                loops.append((target, binary_addr))
                binary_addr += c.length()
        return loops

    def _print_before(self, binary_addr):
        """The binary address of the instruction just before binary_addr,
        if it runs on into it, else None."""
        for length in (1, 2, 3, 4):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                return None if c.is_block_end() else before
        return None

    def _print_call_target(self, binary_addr, c):
        """The runtime address a CALL or RST calls, or None if it isn't
        one."""
        import cpuz80
        if c.kind not in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
            return None
        return int(c.target(BinaryAddr(binary_addr)))

    def _calls_printing(self, binary_addr, c):
        """Whether the instruction at binary_addr calls a routine that
        prints, or one in the binary that does (see
        _print_routine_prints())."""
        routine = self._print_call_target(binary_addr, c)
        if routine is None:
            return False
        if routine in self._print_routines:
            return True
        target, _ = movemanager.r2b(RuntimeAddr(routine))
        return target is not None and self._print_routine_prints(target)

    def _print_routine_prints(self, start):
        """Whether the routine in the binary at start (a binary address)
        calls a routine that prints: in its first MAX_PRINTING_ROUTINE
        instructions, following jumps but not calls."""
        import cpuz80
        if start in self._printing:
            return self._printing[start]
        self._printing[start] = False
        seen = set()
        to_do = [start]
        while to_do and len(seen) < MAX_PRINTING_ROUTINE:
            binary_addr = to_do.pop()
            if binary_addr in seen:
                continue
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                continue
            seen.add(binary_addr)
            routine = self._print_call_target(binary_addr, c)
            if routine is not None and routine in self._print_routines:
                self._printing[start] = True
                return True
            if c.kind in (cpuz80.FLOW_RET, cpuz80.FLOW_JP_IND):
                continue
            if c.kind in (cpuz80.FLOW_JR, cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC):
                target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if target is not None:
                    to_do.append(target)
                if c.kind in (cpuz80.FLOW_JR, cpuz80.FLOW_JP):
                    continue
            to_do.append(binary_addr + c.length())
        return False

    def _print_written_addresses(self):
        """The runtime addresses the code stores to with a 16-bit address
        ('ld (nn),a' or 'ld (nn),rr'), anywhere: what the binary holds at
        these as loaded isn't taken as known. (Through a register pair isn't
        counted: where that is isn't known.)"""
        import cpuz80
        written = set()
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if c.mnemonic == "ld" and self._print_operands(c).startswith("(N),"):
                    address = memorymanager.get_u16_binary(binary_addr + c.part(cpuz80.Addr).offset)
                    written.update((address, (address + 1) & 0xffff))
                binary_addr += c.length()
        return written

    # ********************************************************************************************
    # Describing what's printed

    def _print_registers(self, state):
        """What's known of the registers and flags in a CPU state, for
        _print_follow()."""
        return {name: state[name] for name in _REGISTERS + _FLAGS}

    def _print_loop_text(self, start, end):
        """The comment for the loop from start to end that prints, or None
        if what it prints can't be said."""
        before = self._print_before(start)
        if before is None:
            return None
        inside = {b for b, _ in self._print_instructions(start, end)}
        try:
            chars, targets, reads, char_reads = self._print_follow(start, self._print_registers(self._state_after(before)), inside)
        except _Unknown:
            return None
        return self._print_describe(chars, targets, reads, char_reads)

    def _print_describe(self, chars, targets, reads, char_reads):
        """The comment for printing the characters (see
        prints6502.describe_printed()), noting the messages printed from the
        binary if there is one (see prints6502.note_printed_strings()). (A
        loop or call is commented if this isn't None.)"""
        text = prints6502.describe_printed(self._print_routines, chars, targets, reads)
        if text is not None:
            prints6502.note_printed_strings(chars, char_reads, reads)
        return text

    def _comment_print_calls(self, covered):
        """Comment each call to a routine in the binary that prints (see
        _print_routine_prints()) with what it prints, followed from what's
        known at the call, if that depends on the call (it isn't what it
        prints however it's called), on a line (or lines) of its own before
        the call. Calls in a loop that's commented aren't, and nor are
        conditional calls."""
        classifications = session.current().classifications.classifications
        fixed = {}
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                routine = self._print_call_target(binary_addr, c)
                if (routine is not None and routine not in self._print_routines and "," not in self._print_operands(c)
                        and not any(s <= binary_addr <= e for s, e in covered)):
                    target, _ = movemanager.r2b(RuntimeAddr(routine))
                    if target is not None and self._print_routine_prints(target):
                        text = self._print_call_text(binary_addr, target, fixed)
                        if text is not None:
                            disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                                       align=Align.AFTER_LABEL, auto_generated=True)
                            # (Which says more than a recognised routine's comment
                            # would, see routinesz80.py)
                            self.print_calls_commented.add(binary_addr)
                binary_addr += c.length()

    def _print_call_text(self, call, routine, fixed):
        """The comment for the call at 'call' to the routine at 'routine'
        (binary addresses) that prints, or None if what it prints can't be
        said, or doesn't depend on the call ('fixed' caches what each
        routine prints from nothing known)."""
        if routine not in fixed:
            try:
                fixed[routine] = self._print_follow(routine, {}, None)[0]
            except _Unknown:
                fixed[routine] = None
        try:
            chars, targets, reads, char_reads = self._print_follow(routine, self._print_registers(self.state_before(call)), None)
        except _Unknown:
            return None
        if fixed[routine] is not None and fixed[routine] == chars:
            return None
        return self._print_describe(chars, targets, reads, char_reads)

    # ********************************************************************************************
    # Following the code

    def _print_follow(self, start, known, region):
        """Follow the code from start (a binary address), from what's known
        of the registers and flags ('known'): until it leaves 'region' (a set
        of binary addresses: a loop's, unless it's None), or returns (a RET
        that isn't from a routine it calls, e.g. 'ret z' at the end of a
        string). Returns (the
        characters printed, the address of the routine that printed each,
        the runtime addresses of the bytes read from the binary, in order,
        and for each character the index in those of the byte it's taken to
        be: the last read before a call that prints it, or of a call's
        several, the last as many, see prints6502.note_printed_strings()).
        Raises _Unknown if something it needs isn't known, it meets an
        instruction it doesn't follow, or it doesn't end within
        MAX_PRINT_STEPS instructions.

        It follows loads, stores, INC and DEC, 8-bit arithmetic and logic
        (with the Z, C and S flags), ADD HL,rr, BIT, SCF, CCF, PUSH, POP, EX
        DE,HL, jumps, DJNZ, calls and returns: a call to a routine that
        prints (see add_print_routine()) adds what it prints, and loses
        what it changes; a call into the binary is followed (up to
        MAX_PRINT_DEPTH deep)."""
        import analysisz80
        import cpuz80
        memory_binary = session.current().memory.binary
        regs = {name: known.get(name) for name in _REGISTERS + _FLAGS}
        regs = {name: (None if value is None else (int(value) if name not in _FLAGS else bool(value))) for name, value in regs.items()}
        memory = {}
        stack = []
        depth = 0
        chars, targets, reads = [], [], []
        # (For each character, the index in reads of the byte it's taken to
        # be, see prints6502.note_printed_strings(); and how many bytes had
        # been read when the last character was printed)
        char_reads = []
        reads_printed = 0

        def read(address):
            """The byte at a runtime address: stored while following, or in
            the binary as loaded if the code doesn't store there, or None."""
            address &= 0xffff
            if address in memory:
                return memory[address]
            if address in self._print_written:
                return None
            binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                return None
            reads.append(address)
            return memory_binary[binary_addr]

        def known_value(value):
            if value is None:
                raise _Unknown()
            return value

        def get_pair(name):
            return known_value(pair(regs, name))

        def set_pair(name, value):
            high, low = _PAIRS[name]
            regs[high] = None if value is None else (value >> 8) & 0xff
            regs[low] = None if value is None else value & 0xff

        def address_of(binary_addr, c, operand):
            """The runtime address a memory operand ('(hl)', '(N)', etc.)
            is."""
            if operand in ("(hl)", "(de)", "(bc)"):
                return get_pair(operand[1:3])
            if operand == "(N)":
                return memorymanager.get_u16_binary(binary_addr + c.part(cpuz80.Addr).offset)
            index = c.part(cpuz80.Index)
            if index is not None:
                d = memory_binary[binary_addr + index.offset]
                return (get_pair(index.register) + (d - 256 if d >= 128 else d)) & 0xffff
            raise _Unknown()

        def source(binary_addr, c, operand):
            """The value of an 8-bit operand: a register, an immediate value
            or a byte in memory."""
            if operand in regs and operand not in _FLAGS:
                return known_value(regs[operand])
            if operand == "N":
                return memory_binary[binary_addr + c.length() - 1]
            if operand.startswith("("):
                return known_value(read(address_of(binary_addr, c, operand)))
            raise _Unknown()

        def set_flags(result, carry=None, keep_carry=False):
            regs["z"] = (result & 0xff) == 0
            regs["s"] = (result & 0x80) != 0
            regs["pv"] = None
            if not keep_carry:
                regs["cy"] = carry

        def condition_met(c):
            cond = analysisz80.condition(c)
            if cond is None or cond == "djnz":
                raise _Unknown()
            flag, value = cond
            return known_value(regs.get(flag)) == value

        binary_addr = start
        for _ in range(MAX_PRINT_STEPS):
            if depth == 0 and region is not None and binary_addr not in region:
                return chars, targets, reads, char_reads
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                raise _Unknown()
            mnemonic, operands = c.mnemonic, self._print_operands(c)
            after = binary_addr + c.length()
            # Calls
            routine = self._print_call_target(binary_addr, c)
            if routine is not None:
                if "," in operands and not condition_met(c):
                    binary_addr = after
                    continue
                if routine in self._print_routines:
                    chars_of, _, changes = self._print_routines[routine]
                    printed = chars_of(dict(regs), read)
                    if not printed or None in printed:
                        raise _Unknown()
                    chars.extend(printed)
                    targets.extend([routine] * len(printed))
                    for j in range(len(printed)):
                        index = len(reads) - len(printed) + j
                        char_reads.append(index if index >= reads_printed else None)
                    reads_printed = len(reads)
                    if len(chars) > MAX_PRINT_CHARACTERS:
                        raise _Unknown()
                    for name in ("a",) + tuple(changes) + _FLAGS:
                        regs[name] = None
                    binary_addr = after
                    continue
                target, _ = movemanager.r2b(RuntimeAddr(routine))
                if target is None or depth >= MAX_PRINT_DEPTH:
                    raise _Unknown()
                stack.append(("return", after))
                depth += 1
                binary_addr = target
                continue
            # Returns
            if mnemonic == "ret":
                if operands and not condition_met(c):
                    binary_addr = after
                    continue
                if depth == 0:
                    # (Returning from the routine, or from a loop's routine
                    # with e.g. 'ret z' at the end of a string)
                    return chars, targets, reads, char_reads
                entry = stack.pop() if stack else None
                if not (isinstance(entry, tuple) and entry[0] == "return"):
                    raise _Unknown()
                depth -= 1
                binary_addr = entry[1]
                continue
            # Jumps
            if c.kind == cpuz80.FLOW_JP_IND:
                raise _Unknown()
            if c.kind in (cpuz80.FLOW_JR, cpuz80.FLOW_JP, cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
                if mnemonic == "djnz":
                    regs["b"] = (known_value(regs["b"]) - 1) & 0xff
                    taken = regs["b"] != 0
                elif c.kind in (cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
                    taken = condition_met(c)
                else:
                    taken = True
                if taken:
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if target is None:
                        raise _Unknown()
                    binary_addr = target
                else:
                    binary_addr = after
                continue
            self._print_step(binary_addr, c, mnemonic, operands, regs, memory, stack, source, address_of, set_flags,
                             get_pair, set_pair, known_value, read)
            binary_addr = after
        raise _Unknown()

    def _print_step(self, binary_addr, c, mnemonic, operands, regs, memory, stack, source, address_of, set_flags,
                    get_pair, set_pair, known_value, read):
        """Follow an instruction that runs on to the next (see
        _print_follow()), or raise _Unknown."""
        import cpuz80
        memory_binary = session.current().memory.binary
        m = re.fullmatch(r"([a-z]+|\([a-z]+\)|\(N\)|\([a-z]+IDX\)|\([a-z]+\+IDX\)),(.+)", operands)
        if mnemonic == "ld" and m is not None:
            dest, src = m.group(1), m.group(2)
            if dest in _PAIRS and src == "N":
                set_pair(dest, memorymanager.get_u16_binary(binary_addr + c.part(cpuz80.Imm16).offset))
            elif dest in _PAIRS and src == "(N)":
                address = address_of(binary_addr, c, "(N)")
                low, high = read(address), read(address + 1)
                set_pair(dest, None if low is None or high is None else low | high << 8)
            elif dest == "(N)" and src in _PAIRS:
                address = address_of(binary_addr, c, "(N)")
                value = pair(regs, src)
                memory[address & 0xffff] = None if value is None else value & 0xff
                memory[(address + 1) & 0xffff] = None if value is None else value >> 8
            elif dest in regs and dest not in _FLAGS:
                regs[dest] = source(binary_addr, c, src) if src not in regs or regs[src] is not None else None
            elif dest.startswith("("):
                memory[address_of(binary_addr, c, dest)] = source(binary_addr, c, src)
            else:
                raise _Unknown()
            return
        if mnemonic in ("inc", "dec"):
            delta = 1 if mnemonic == "inc" else -1
            if operands in _PAIRS:
                set_pair(operands, (get_pair(operands) + delta) & 0xffff)
            elif operands in regs and operands not in _FLAGS:
                regs[operands] = (known_value(regs[operands]) + delta) & 0xff
                set_flags(regs[operands], keep_carry=True)
            elif operands.startswith("("):
                address = address_of(binary_addr, c, operands)
                value = (known_value(read(address)) + delta) & 0xff
                memory[address] = value
                set_flags(value, keep_carry=True)
            else:
                raise _Unknown()
            return
        if mnemonic in ("add", "adc", "sub", "sbc", "and", "or", "xor", "cp"):
            if mnemonic == "add" and operands in ("hl,bc", "hl,de", "hl,hl"):
                total = get_pair("hl") + get_pair(operands[3:])
                set_pair("hl", total & 0xffff)
                regs["cy"] = total > 0xffff
                return
            operand = operands[2:] if operands.startswith("a,") else operands
            value = source(binary_addr, c, operand)
            a = known_value(regs["a"])
            if mnemonic in ("add", "adc"):
                carry_in = int(known_value(regs["cy"])) if mnemonic == "adc" else 0
                result = a + value + carry_in
                regs["a"] = result & 0xff
                set_flags(result, result > 0xff)
            elif mnemonic in ("sub", "sbc", "cp"):
                carry_in = int(known_value(regs["cy"])) if mnemonic == "sbc" else 0
                result = a - value - carry_in
                if mnemonic != "cp":
                    regs["a"] = result & 0xff
                set_flags(result, result < 0)
            else:
                result = a & value if mnemonic == "and" else a | value if mnemonic == "or" else a ^ value
                regs["a"] = result
                set_flags(result, False)
            return
        if mnemonic == "bit":
            m = re.fullmatch(r"([0-7]),(.+)", operands)
            if m is None:
                raise _Unknown()
            value = source(binary_addr, c, m.group(2))
            regs["z"] = not value & (1 << int(m.group(1)))
            return
        if mnemonic == "push" and (operands in _PAIRS or operands == "af"):
            stack.append(("af", regs["a"], tuple(regs[f] for f in ("z", "cy", "s", "pv"))) if operands == "af"
                         else (operands, pair(regs, operands)))
            return
        if mnemonic == "pop" and (operands in _PAIRS or operands == "af"):
            entry = stack.pop() if stack else None
            if entry is None or entry[0] == "return":
                raise _Unknown()
            if operands == "af":
                if entry[0] != "af":
                    raise _Unknown()
                regs["a"] = entry[1]
                regs.update(zip(("z", "cy", "s", "pv"), entry[2]))
            else:
                set_pair(operands, entry[1] if entry[0] != "af" else None)
            return
        if mnemonic == "ex" and operands == "de,hl":
            regs["d"], regs["e"], regs["h"], regs["l"] = regs["h"], regs["l"], regs["d"], regs["e"]
            return
        if mnemonic == "scf":
            regs["cy"] = True
            return
        if mnemonic == "ccf":
            regs["cy"] = None if regs["cy"] is None else not regs["cy"]
            return
        if mnemonic == "nop":
            return
        raise _Unknown()
