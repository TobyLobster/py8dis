"""
Code that prints (6502)

Prints6502, which cpu6502.Cpu6502 inherits, says what code that writes
characters with the machine's routines for that writes (see
comment_print_loops()): e.g. 'Print "Hello"', or for a VDU sequence on the
BBC Micro a line for each command, e.g. 'Position text cursor at (33,17)'
and 'Print "ENERGY"'. A machine module says which routines write characters
(e.g. OSWRCH on Acorn's machines, CHROUT on Commodore's, COUT on the Apple
II) and how to describe what they write (see add_print_routine()).

What's written is worked out by following the code (see _follow()) from a
point where what it needs is known:
- a loop that calls one of those routines (or a routine in the binary that
  does), from what's known coming into it: the comment goes before (or in)
  the loop;
- a call to a routine in the binary that prints, from what's known at the
  call, if what it prints depends on that (e.g. the address of a message in
  X and Y): the comment goes before the call, e.g. 'Print "GET READY"'
  before 'ldx #<string_getready : ldy #>string_getready : jsr printstring'.
What's known includes what the code just before stores in memory (e.g. 'lda
#<msg : sta ptr : lda #>msg : sta ptr+1'), and the bytes of the binary as
loaded, except those the code writes anywhere (e.g. a number in a message
that the code changes), which aren't known.

The text printed is shown as text in the data too (see
note_printed_strings() and mark_printed_strings()): where the characters
of a message were read in order from the binary, its bytes are a string,
a line at a time, with its line endings and the byte that ended it, e.g.
'!text "B Cockburn", $0d' rather than '!text "B Cockburn"' and '!byte
$0d'; or with the last character's bit 7 set, '!text "Don", $80 + 'e''.
Not if it has another control code (e.g. a VDU sequence's), which leaves
it as it is.
"""

import classification
import disassembly
import expression
import memorymanager
import movemanager
import re
import session
from align import Align
from memorymanager import BinaryAddr, RuntimeAddr

# The most instructions to follow, and the most characters
MAX_PRINT_STEPS = 20000
MAX_PRINT_CHARACTERS = 512

# The most lines a comment can have (code that prints more has none)
MAX_PRINT_LINES = 24

# The longest loop (in bytes) that's looked at
MAX_PRINT_LOOP = 48

# How deep calls to routines in the binary are followed
MAX_PRINT_DEPTH = 4

# The most instructions of a routine looked at to see whether it prints
MAX_PRINTING_ROUTINE = 120

# What instructions do to memory: those that write it
_STORES = ("sta", "stx", "sty", "stz")
_READ_MODIFY_WRITE = ("inc", "dec", "asl", "lsr", "rol", "ror", "trb", "tsb")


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


def describe_printed(routines, chars, targets, reads):
    """The comment for printing the characters, from the describer of
    the routine that writes them ('routines': {address: (..., the
    describer, ...)}, see add_print_routine()), or None if it can't say
    what they do (or there are none). (For the Z80's too, see
    printsz80.py.)"""
    if not chars:
        return None
    describe = routines[targets[0]][1]
    if any(routines[t][1] is not describe for t in targets):
        return None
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
    # (A line that prints one character many times, e.g. a row of
    # underscores, said as 'Print "_", 40 times')
    for i, line in enumerate(lines):
        match = re.fullmatch(r'Print (["\'])(.)\2{5,}\1', line)
        if match:
            count = len(line) - len("Print ''")
            if match.group(2) == " ":
                lines[i] = "Print {0} spaces".format(count)
            else:
                lines[i] = "Print {0}{1}{0}, {2} times".format(match.group(1), match.group(2), count)
    if len(lines) > MAX_PRINT_LINES:
        return None
    # (Bytes read from a table last first, which the data shows
    # backwards, e.g. "YGRENE")
    if len(reads) >= 2 and all(b < a for a, b in zip(reads, reads[1:])):
        lines.append("(read from the table last byte first)")
    return "\n".join(lines)


def note_printed_strings(chars, char_reads, reads):
    """Note the messages that code printed from the binary, for
    mark_printed_strings() to show as strings. 'chars' is what was printed;
    'char_reads' says, for each character, which of 'reads' (the runtime
    addresses of the bytes read from the binary, in order) it's taken to be
    (or None): the last byte read before it was printed, or for a routine
    that prints several, the last as many (see the interpreters,
    Prints6502._follow() and printsz80.PrintsZ80._print_follow()). A
    character is only from that byte if it's the same, or it's the byte
    with bit 7 cleared (a message's last character, with bit 7 set); and a
    message is the characters read from addresses one after another, in
    order. The byte read after a message's last, if no character is from
    it, is the byte that ended it (e.g. 0), and is part of it. (Called
    when a loop or call is commented.)"""
    memory_binary = session.current().memory.binary

    def byte_at(runtime_addr):
        binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
        return None if binary_addr is None else memory_binary[binary_addr]

    # Each character's source: (runtime address, whether it had bit 7 set)
    sources = []
    for char, index in zip(chars, char_reads):
        source = None
        if index is not None and char is not None:
            value = byte_at(reads[index])
            if value == char:
                source = (reads[index], False)
            elif value is not None and value & 0x80 and (value & 0x7f) == char:
                source = (reads[index], True)
        sources.append(source)
    # The messages: [first runtime address, last, the index of its last
    # character, whether that had bit 7 set]
    messages = []
    for i, source in enumerate(sources):
        if source is None:
            continue
        address, high = source
        if messages and not messages[-1][3] and messages[-1][1] + 1 == address and messages[-1][2] == i - 1:
            messages[-1][1:] = [address, i, high]
        else:
            messages.append([address, address, i, high])
    starts = {message[0] for message in messages}
    read_addresses = set(reads)
    pending = session.current().extras.setdefault("printed_strings", [])
    for first, last, _, high in messages:
        ended = not high and (last + 1) in read_addresses and (last + 1) not in starts
        pending.append((first, last, ended, high))


def mark_printed_strings():
    """Show the messages that note_printed_strings() noted as strings: each
    line of one (up to the next printable character after its line endings,
    or a label) a string in the session's text encoding, py8dis's own (see
    classification.String). Only if every byte is printable or a line
    ending (CR or LF), apart from the last if its bit 7 is set (then written
    as e.g. $80 + 'e') and the byte that ended it; and there are at least
    two printable characters. Bytes already classified (e.g. by string() in
    the control file) are left as they are, and a part with no printable
    character is left to be bytes. (Called
    by go(), after tracing and before looking for other strings, see
    classification.autostring().)"""
    import textencoding
    memory_binary = session.current().memory.binary
    classifications = session.current().classifications.classifications
    labels = session.current().labels.labels
    encoding = textencoding.current()
    xor = encoding.ascii_xor or 0
    line_ends = {10 ^ xor, 13 ^ xor}
    for first, last, ended, high in session.current().extras.get("printed_strings", []):
        start, _ = movemanager.r2b(RuntimeAddr(first))
        length = last - first + 1
        if start is None or any(movemanager.r2b(RuntimeAddr(first + i))[0] != start + i for i in range(length + 1)):
            continue
        body = [memory_binary[start + i] for i in range(length)]
        if None in body:
            continue
        text = body[:-1] if high else body
        if any(not encoding.is_printable(b) and b not in line_ends for b in text):
            continue
        if sum(1 for b in text if encoding.is_printable(b)) + int(high) < 2:
            continue
        if ended and memory_binary[start + length] is not None:
            length += 1
        # A string for each line (from each label, and around anything
        # already classified), if it has a printable character (or the last
        # character, with bit 7 set)
        # ('has_text': whether the piece has a printable character;
        # 'line_text': whether the line does, before any line endings, so
        # that the line endings end it, e.g. after a string the control file
        # gives; 'line_ended': whether a line ending has followed that)
        pieces = []
        piece_start = None
        has_text = line_text = line_ended = False
        for i in range(length):
            if classifications[start + i] is not None:
                if piece_start is not None:
                    pieces.append((piece_start, i, has_text))
                piece_start = None
                continue
            if piece_start is None:
                piece_start = i
                has_text = line_ended = False
                line_text = i > 0 and encoding.is_printable(body[i - 1])
            elif i > piece_start:
                label = labels.get(movemanager.b2r(BinaryAddr(start + i)))
                new_line = line_ended and i < len(text) and encoding.is_printable(body[i])
                if new_line or (label is not None and not label.is_only_an_expression()):
                    pieces.append((piece_start, i, has_text))
                    piece_start = i
                    has_text = line_text = line_ended = False
            if i < len(text):
                if encoding.is_printable(body[i]):
                    has_text = line_text = True
                elif line_text:
                    line_ended = True
            elif high and i == len(text):
                has_text = True
        if piece_start is not None:
            pieces.append((piece_start, length, has_text))
        for piece_start, piece_end, has_text in pieces:
            if not has_text:
                continue
            if high and piece_end == len(body):
                # (As stringhi() writes it, e.g. $80 + 'e')
                c = body[-1] & 0x7f
                if encoding.name == "ascii" and 32 <= c < 127 and c not in (ord('"'), ord("'")):
                    char = expression.Num(c, "char")
                else:
                    char = expression.Num(c, "hex2")
                classification.add_expression(start + piece_end - 1, expression.Binary(expression.Num(0x80, "hex2"), "+", char))
            string = classification.String(piece_end - piece_start, encoding)
            string.auto_generated = True
            classification.add_classification(start + piece_start, string)


class _Unknown(Exception):
    """Following the code needs something that isn't known."""
    pass


class Prints6502:
    """Comments for 6502 code that prints (see the module's docs)."""

    def comment_print_loops(self):
        """Comment each loop that prints, on a line (or lines) of its own at
        its first instruction (see disassembly.comment_loop()), noting it
        in print_loops_commented (so that a machine's snippet doesn't say
        'print message' too); and each call to a routine that prints what
        depends on the call. Of loops one inside another, the outermost that
        can be followed is commented."""
        self.print_routines = session.current().extras.get("print_routines", {})
        if not self.print_routines:
            return
        self._written = self._written_addresses()
        self._printing = {}
        loops = self._print_loops()
        # (The longest first, so that a loop inside one that's commented is
        # left alone)
        covered = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            text = self._loop_text(start, end)
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None, word_wrap=True)
                self.print_loops_commented.add(start)
                covered.append((start, end))
        self._comment_print_calls(covered)

    # ********************************************************************************************
    # Finding the code

    def _print_loops(self):
        """The loops that could print, as [(the binary address of the first
        instruction, of the last)]: for each branch or JMP back, the
        instructions from where it goes to, to it, if they're all
        instructions, at most MAX_PRINT_LOOP bytes, with a call to a routine
        that writes characters (or one in the binary that does, see
        _prints()), and nothing outside them refers to them (so the code
        comes into the loop only at its first instruction)."""
        return self._loops_calling(lambda binary_addr, c: self._calls_printing(binary_addr, c), MAX_PRINT_LOOP)

    def _loops_calling(self, calls, most, called=False, needs_call=True):
        """The loops with a JSR for which calls(binary address, the
        instruction's classification) is true, as [(the binary address of
        the first instruction, of the last)]: for each branch or JMP back,
        the instructions from where it goes to, to it, if they're all
        instructions, at most 'most' bytes, and nothing outside them refers
        to them (so the code comes into the loop only at its first
        instruction), except, if 'called', at the first instruction (e.g.
        a subroutine that's a loop). Without 'needs_call', any loop (no JSR
        needed). (See _print_loops(), waitloops6502.py and
        combineloops6502.py.)"""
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
                    if target is not None and target < binary_addr and binary_addr - target <= most:
                        instructions = self._instructions(target, binary_addr)
                        if instructions is not None and (not needs_call or any(i.mnemonic.lower() == "jsr" and calls(b, i) for b, i in instructions)):
                            inside = {b for b, _ in instructions}

                            def from_inside(b, reference):
                                # (Or with 'called', anything that comes
                                # to the first instruction)
                                return reference.binary_addr in inside or (called and b == target)
                            if not any(b in self.explicit_entry_points for b in inside if not (called and b == target)) and all(
                                    from_inside(b, reference)
                                    for b in inside
                                    for reference in getattr(labels.get(movemanager.b2r(BinaryAddr(b))), "references", [])):
                                loops.append((target, binary_addr))
                binary_addr += c.length()
        return loops

    def _calls_printing(self, binary_addr, c):
        """Whether the JSR at binary_addr calls a routine that writes
        characters, or one in the binary that does (see _prints())."""
        routine = _operand_address(binary_addr, c)
        if routine in self.print_routines:
            return True
        target, _ = movemanager.r2b(RuntimeAddr(routine))
        return target is not None and self._prints(target)

    def _prints(self, start):
        """Whether the routine in the binary at start (a binary address)
        calls a routine that writes characters: in its first
        MAX_PRINTING_ROUTINE instructions, following branches and jumps
        but not calls."""
        return self._routine_calls(start, self.print_routines, self._printing)

    def _routine_calls(self, start, routines, cache):
        """Whether the routine in the binary at start (a binary address)
        calls one of 'routines' (runtime addresses): in its first
        MAX_PRINTING_ROUTINE instructions, following branches and jumps but
        not calls. 'cache' is a dict to remember the answers in. (See
        _prints(), and waitloops6502.py.)"""
        if start in cache:
            return cache[start]
        cache[start] = False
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
            mnemonic = c.mnemonic.lower()
            if mnemonic == "jsr" and _operand_address(binary_addr, c) in routines:
                cache[start] = True
                return True
            if mnemonic in ("rts", "rti", "brk") or (mnemonic == "jmp" and "(" in c.instruction_template):
                continue
            if mnemonic == "jmp":
                target, _ = movemanager.r2b(RuntimeAddr(_operand_address(binary_addr, c)))
                if target is not None:
                    to_do.append(target)
                continue
            if mnemonic in self._BRANCH_FLAGS:
                target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if target is not None:
                    to_do.append(target)
            to_do.append(binary_addr + c.length())
        return False

    def _written_addresses(self):
        """The runtime addresses that the code writes (with STA, STX, STY
        or STZ, or changes with INC, DEC, a shift or the like), anywhere:
        the address itself if it isn't indexed, or the 256 it could be if
        it is. (Through a pointer isn't counted: where that is isn't known.)
        What the binary holds at these as loaded isn't taken as known."""
        written = set()
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                mnemonic = c.mnemonic.lower()
                if (mnemonic in _STORES or mnemonic in _READ_MODIFY_WRITE) and c.operand_length in (1, 2) and "#" not in c.prefix:
                    template = c.instruction_template.upper()
                    if "(" not in template:
                        address = _operand_address(binary_addr, c)
                        if template.endswith(",X") or template.endswith(",Y"):
                            if c.operand_length == 1:
                                written.update(range(256))
                            else:
                                written.update(range(address, min(address + 256, 0x10000)))
                        else:
                            written.add(address)
                binary_addr += c.length()
        return written

    def _stores_into(self, low, high):
        """Whether the code is known to store into the bytes from runtime
        address low to high: at one of them (not indexed), or at an index
        whose possible values the CPU state knows (see
        Cpu6502._table_uses()), e.g. 'sta table,x' with X 0 to 3; not at an
        index that isn't known, e.g. 'sta before - 1,y', which
        _written_addresses() counts as writing the 256 bytes from it. For a
        table that's read, to say the program changes it."""
        stores = getattr(self, "_store_targets", None)
        if stores is None:
            stores = self._store_targets = set()
            classifications = session.current().classifications.classifications
            for range_start, range_end in memorymanager.loaded_ranges():
                binary_addr = range_start
                while binary_addr < range_end:
                    c = classifications[binary_addr]
                    if not isinstance(c, self.Opcode):
                        binary_addr += 1
                        continue
                    mnemonic = c.mnemonic.lower()
                    template = c.instruction_template.upper()
                    if ((mnemonic in _STORES or mnemonic in _READ_MODIFY_WRITE) and c.operand_length in (1, 2) and "#" not in c.prefix
                            and "(" not in template and not template.endswith((",X", ",Y"))):
                        stores.add(_operand_address(binary_addr, c))
                    binary_addr += c.length()
            uses, _ = self._table_uses()
            for base, table_uses in uses.items():
                for _, _, values, kind in table_uses:
                    if kind != "read":
                        stores.update((base + value) & 0xffff for value in values)
        return any(low <= address <= high for address in stores)

    def _stored_before(self, binary_addr):
        """What the code just before binary_addr stores in memory, as
        {runtime address: value}: the stores (STA, STX, STY or STZ, zero
        page or absolute) in the run of code before it (back to a label, a
        JSR or the start of a block), the last for each address, with
        what's known of the register stored (see Cpu6502.state_before())."""
        memory = {}
        labels = session.current().labels.labels
        while True:
            before = self._before(binary_addr)
            if before is None:
                break
            c = classification.get_classification(before)
            mnemonic = c.mnemonic.lower()
            if c.is_block_end() or mnemonic in ("jsr", "brk", "rti"):
                break
            if mnemonic in _STORES and c.operand_length in (1, 2) and "(" not in c.instruction_template and not c.instruction_template.upper().endswith((",X", ",Y")):
                address = _operand_address(before, c)
                if address not in memory:
                    value = 0 if mnemonic == "stz" else self.state_before(before)[mnemonic[2]].value
                    memory[address] = value
            binary_addr = before
            if movemanager.b2r(BinaryAddr(binary_addr)) in labels:
                break
        return memory

    # ********************************************************************************************
    # Describing what's printed

    def _loop_text(self, start, end):
        """The comment for the loop from start to end that prints, or None
        if what it prints can't be said."""
        state = self._state_coming_in(start)
        if state is None:
            return None
        inside = {b for b, _ in self._instructions(start, end)}
        try:
            chars, targets, reads, char_reads = self._follow(start, self._registers(state), self._stored_before(start), inside)
        except _Unknown:
            return None
        return self._describe(chars, targets, reads, char_reads)

    def _comment_print_calls(self, covered):
        """Comment each call to a routine in the binary that prints (see
        _prints()) with what it prints, followed from what's known at the
        call (see the module's docs), if that depends on the call (it isn't
        what it prints however it's called), on a line (or lines) of its own
        before the call. Calls in a loop that's commented aren't."""
        classifications = session.current().classifications.classifications
        fixed = {}
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if c.mnemonic.lower() == "jsr" and not any(s <= binary_addr <= e for s, e in covered):
                    routine = _operand_address(binary_addr, c)
                    target, _ = movemanager.r2b(RuntimeAddr(routine))
                    if routine not in self.print_routines and target is not None and self._prints(target):
                        text = self._call_text(binary_addr, target, fixed)
                        if text is not None:
                            disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1, align=Align.AFTER_LABEL, auto_generated=True)
                            # (Which says more than a recognised routine's comment
                            # would, see routines6502.py)
                            self.print_calls_commented.add(binary_addr)
                binary_addr += c.length()

    def _call_text(self, call, routine, fixed):
        """The comment for the call at 'call' to the routine at 'routine'
        (binary addresses) that prints, or None if what it prints can't be
        said, or doesn't depend on the call ('fixed' caches, for each
        routine, what it prints from nothing known)."""
        if routine not in fixed:
            try:
                fixed[routine] = self._follow(routine, {}, {}, None)[0]
            except _Unknown:
                fixed[routine] = None
        try:
            chars, targets, reads, char_reads = self._follow(routine, self._registers(self.state_before(call)), self._stored_before(call), None)
        except _Unknown:
            return None
        if fixed[routine] is not None and fixed[routine] == chars:
            return None
        return self._describe(chars, targets, reads, char_reads)

    def _registers(self, state):
        """What's known of the registers and flags in a CpuStateDisposition,
        for _follow(): {'a', 'x', 'y', 'n', 'z', 'c', 'd': value}."""
        known = {r: state[r].value for r in "axy"}
        for f in "nzcd":
            known[f] = None if state[f] not in (True, False, 0, 1) else bool(state[f])
        return known

    def _describe(self, chars, targets, reads, char_reads):
        """The comment for printing the characters (see describe_printed()),
        noting the messages printed from the binary if there is one (see
        note_printed_strings()). (A loop or call is commented if this isn't
        None.)"""
        text = describe_printed(self.print_routines, chars, targets, reads)
        if text is not None:
            note_printed_strings(chars, char_reads, reads)
        return text

    # ********************************************************************************************
    # Following the code

    def _follow(self, start, known, memory, region, calls=None, again=False):
        """Follow the code from start (a binary address), from what's known
        ('known': registers and flags, see _registers(); 'memory': what's
        stored where, see _stored_before()): until it leaves 'region' (a set
        of binary addresses: a loop's), or if region is None until it
        returns (an RTS that isn't from a routine it calls). 'calls', if
        given, is a function that's called for each JSR first, with (the
        runtime address called, the registers, the flags), as dicts it can
        change: if it returns True, the call is taken as done (it can raise
        _Unknown); otherwise it's followed as below (see waitloops6502.py).
        Where it left the region (a binary address) is noted in
        follow_exit; with 'again', it also stops when it comes back to
        start (not in a routine it calls), noting 'again' there, and what's
        known then in follow_state (as known and memory). Returns (the
        characters written, each a number or None if it isn't known, the
        address of the routine that wrote each, the runtime addresses of the
        bytes read from the binary, in order, and for each character the
        index in those of the byte it's taken to be, see
        note_printed_strings()). Raises _Unknown if something
        it needs isn't known, or it doesn't end within MAX_PRINT_STEPS
        instructions."""
        memory_binary = session.current().memory.binary
        registers = {r: known.get(r) for r in "axy"}
        flags = {f: known.get(f) for f in "nzcvd"}
        memory = dict(memory)
        stack = []          # what's pushed (values, or ('return', binary address))
        depth = 0
        chars, targets, reads = [], [], []
        # (For each character, the index in reads of the byte it's taken to
        # be, see note_printed_strings(); and how many bytes had been read
        # when the last character was printed)
        char_reads = []
        reads_printed = 0
        exits = self.declared_exits()

        def set_nz(value):
            flags["n"] = None if value is None else value >= 0x80
            flags["z"] = None if value is None else value == 0

        def read(address):
            """The byte at a runtime address: stored while following, or in
            the binary as loaded if the code never writes it, or None."""
            address &= 0xffff
            # (What reading some addresses gives, e.g. the keyboard, for a
            # loop that waits for input, see waitloops6502.add_input_port())
            hook = getattr(self, "follow_read_hook", None)
            if hook is not None:
                value = hook(address, memory)
                if value is not None:
                    return value
            if address in memory:
                return memory[address]
            if address in self._written:
                return None
            binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                return None
            reads.append(address)
            return memory_binary[binary_addr]

        def address_of(binary_addr, c):
            """The runtime address an instruction (that isn't immediate)
            reads or writes, or raise _Unknown."""
            template = c.instruction_template.upper()
            operand = _operand_address(binary_addr, c)
            if "(" in template:
                # ((zp),y, (zp,x) or (zp))
                pointer = operand
                if template.endswith(",X)"):
                    if registers["x"] is None:
                        raise _Unknown()
                    pointer = (pointer + registers["x"]) & 0xff
                low, high = read(pointer), read((pointer + 1) & 0xff)
                if low is None or high is None:
                    raise _Unknown()
                address = low | high << 8
                if template.endswith("),Y"):
                    if registers["y"] is None:
                        raise _Unknown()
                    address += registers["y"]
                return address & 0xffff
            if template.endswith(",X") or template.endswith(",Y"):
                index = registers[template[-1].lower()]
                if index is None:
                    raise _Unknown()
                return (operand + index) & (0xff if c.operand_length == 1 else 0xffff)
            return operand

        def operand_value(binary_addr, c):
            """The value an instruction reads: its immediate value, or the
            byte at its address (see read())."""
            if "#" in c.prefix:
                return memory_binary[binary_addr + 1]
            if c.operand_length == 0:
                return registers["a"]
            return read(address_of(binary_addr, c))

        pc = start
        steps = 0
        # (A budget of steps shared by many follows, if one's given, e.g.
        # for a loop that waits for input, followed for each character)
        budget = getattr(self, "follow_step_budget", None)
        max_steps = MAX_PRINT_STEPS if budget is None else min(MAX_PRINT_STEPS, budget[0])
        while True:
            steps += 1
            if steps > max_steps or len(chars) > MAX_PRINT_CHARACTERS:
                raise _Unknown()
            if depth == 0 and region is not None and pc not in region:
                self.follow_exit = pc
                break
            if again and depth == 0 and pc == start and steps > 1:
                self.follow_exit = "again"
                self.follow_state = (dict(registers, **flags), memory)
                break
            c = classification.get_classification(pc)
            if not isinstance(c, self.Opcode):
                raise _Unknown()
            mnemonic = c.mnemonic.lower()
            next_pc = pc + c.length()
            if mnemonic in ("lda", "ldx", "ldy"):
                value = operand_value(pc, c)
                registers[mnemonic[2]] = value
                set_nz(value)
            elif mnemonic in _STORES:
                value = 0 if mnemonic == "stz" else registers[mnemonic[2]]
                address = address_of(pc, c)
                memory[address] = value
                # (Noted for some, e.g. the stores to the CRTC from a table,
                # see acornhardware.py)
                hook = getattr(self, "follow_store_hook", None)
                if hook is not None:
                    hook(address, value)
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
            elif mnemonic in ("inc", "dec") and c.operand_length > 0:
                address = address_of(pc, c)
                value = read(address)
                value = None if value is None else (value + (1 if mnemonic == "inc" else -1)) & 0xff
                memory[address] = value
                set_nz(value)
            elif mnemonic in ("cmp", "cpx", "cpy"):
                value = registers[{"cmp": "a", "cpx": "x", "cpy": "y"}[mnemonic]]
                n = operand_value(pc, c)
                if value is None or n is None:
                    flags["n"] = flags["z"] = flags["c"] = None
                else:
                    flags["c"], flags["z"], flags["n"] = value >= n, value == n, bool((value - n) & 0x80)
            elif mnemonic in ("and", "ora", "eor"):
                a, n = registers["a"], operand_value(pc, c)
                value = None if a is None or n is None else {"and": a & n, "ora": a | n, "eor": a ^ n}[mnemonic]
                registers["a"] = value
                set_nz(value)
            elif mnemonic in ("adc", "sbc"):
                # (In binary: not if decimal mode might be on)
                if flags["d"] is not False and flags["d"] is not None:
                    raise _Unknown()
                a, n, carry = registers["a"], operand_value(pc, c), flags["c"]
                if a is None or n is None or carry is None:
                    registers["a"] = flags["c"] = None
                    set_nz(None)
                else:
                    total = a + n + int(carry) if mnemonic == "adc" else a - n - (1 - int(carry))
                    flags["c"] = total > 0xff if mnemonic == "adc" else total >= 0
                    registers["a"] = total & 0xff
                    set_nz(registers["a"])
            elif mnemonic in ("asl", "lsr", "rol", "ror") and c.operand_length == 0:
                a, carry = registers["a"], flags["c"]
                if a is None or (mnemonic in ("rol", "ror") and carry is None):
                    registers["a"] = flags["c"] = None
                    set_nz(None)
                else:
                    if mnemonic in ("asl", "rol"):
                        flags["c"], value = bool(a & 0x80), ((a << 1) & 0xff) | (int(carry) if mnemonic == "rol" else 0)
                    else:
                        flags["c"], value = bool(a & 1), (a >> 1) | ((int(carry) << 7) if mnemonic == "ror" else 0)
                    registers["a"] = value
                    set_nz(value)
            elif mnemonic in ("asl", "lsr", "rol", "ror"):
                # (Of a byte of memory)
                address = address_of(pc, c)
                a, carry = read(address), flags["c"]
                if a is None or (mnemonic in ("rol", "ror") and carry is None):
                    memory[address] = flags["c"] = None
                    set_nz(None)
                else:
                    if mnemonic in ("asl", "rol"):
                        flags["c"], value = bool(a & 0x80), ((a << 1) & 0xff) | (int(carry) if mnemonic == "rol" else 0)
                    else:
                        flags["c"], value = bool(a & 1), (a >> 1) | ((int(carry) << 7) if mnemonic == "ror" else 0)
                    memory[address] = value
                    set_nz(value)
            elif mnemonic == "bit":
                a, n = registers["a"], operand_value(pc, c)
                flags["z"] = None if a is None or n is None else (a & n) == 0
                if "#" not in c.prefix:
                    flags["n"] = None if n is None else n >= 0x80
                    flags["v"] = None if n is None else bool(n & 0x40)
            elif mnemonic in ("sei", "cli"):
                pass
            elif mnemonic == "clv":
                flags["v"] = False
            elif mnemonic in ("clc", "sec"):
                flags["c"] = mnemonic == "sec"
            elif mnemonic in ("cld", "sed"):
                flags["d"] = mnemonic == "sed"
            elif mnemonic in ("pha", "php"):
                stack.append(registers["a"] if mnemonic == "pha" else dict(flags))
            elif mnemonic in ("pla", "plp"):
                if not stack or isinstance(stack[-1], tuple):
                    raise _Unknown()
                value = stack.pop()
                if mnemonic == "pla":
                    if isinstance(value, dict):
                        raise _Unknown()
                    registers["a"] = value
                    set_nz(value)
                else:
                    if not isinstance(value, dict):
                        raise _Unknown()
                    flags.update(value)
            elif mnemonic in self._BRANCH_FLAGS:
                flag = self._BRANCH_FLAGS[mnemonic]
                if flags[flag] is None:
                    raise _Unknown()
                if flags[flag] == (mnemonic in ("bmi", "bvs", "bcs", "beq")):
                    next_pc, _ = movemanager.r2b(c.target(BinaryAddr(pc)))
            elif mnemonic == "jmp":
                if "(" in c.instruction_template:
                    raise _Unknown()
                next_pc, _ = movemanager.r2b(RuntimeAddr(_operand_address(pc, c)))
            elif mnemonic == "jsr":
                routine = _operand_address(pc, c)
                done = calls(routine, registers, flags) if calls is not None else False
                if done:
                    # (A routine taken as done whose effects on memory
                    # aren't known: nothing stored is known afterwards)
                    if done == "opaque":
                        memory.clear()
                elif routine in self.print_routines:
                    for char in self.print_routines[routine][0]:
                        chars.append(registers["a"] if char is None else char)
                        targets.append(routine)
                        char_reads.append(len(reads) - 1 if char is None and len(reads) > reads_printed else None)
                    reads_printed = len(reads)
                    # (What the routine keeps, from its subroutine(): the
                    # rest isn't known afterwards)
                    preserved = exits.get(RuntimeAddr(routine), (frozenset(),))[0]
                    for register in "axy":
                        if register not in preserved:
                            registers[register] = None
                    for flag in "nzcv":
                        if flag not in preserved:
                            flags[flag] = None
                else:
                    # (A routine in the binary: followed, as long as it
                    # isn't too deep)
                    target, _ = movemanager.r2b(RuntimeAddr(routine))
                    if target is None or depth >= MAX_PRINT_DEPTH:
                        raise _Unknown()
                    stack.append(("return", next_pc))
                    depth += 1
                    next_pc = target
            elif mnemonic == "rts":
                if depth == 0:
                    if region is None:
                        break
                    next_pc = None
                else:
                    if not stack or not isinstance(stack[-1], tuple):
                        raise _Unknown()
                    next_pc = stack.pop()[1]
                    depth -= 1
            elif mnemonic != "nop":
                raise _Unknown()
            if next_pc is None:
                if depth == 0 and region is not None:
                    self.follow_exit = None
                    break
                raise _Unknown()
            pc = next_pc
        if budget is not None:
            budget[0] -= steps
        return chars, targets, reads, char_reads


def _operand_address(binary_addr, c):
    """The address (or value) that the instruction at binary_addr has as its
    operand: one byte or two."""
    memory_binary = session.current().memory.binary
    address = memory_binary[binary_addr + 1]
    if c.operand_length == 2:
        address |= memory_binary[binary_addr + 2] << 8
    return address
