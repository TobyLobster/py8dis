"""
Loops that wait for something a number of times (6502)

A machine can say that a routine waits for something, e.g. the BBC Micro's
OSBYTE 19, which waits for the next vertical sync (see add_wait_call()). A
loop that calls it a number of times is then commented with how many, on a
line of its own at its first instruction (see disassembly.comment_loop()):

    ; Wait for 25 vertical syncs (about 0.5 seconds)
    ; $1d71 referenced 1 time by $1d7b
    loop_c1d71
        txa
        pha
        lda #osbyte_vsync
        jsr osbyte
        pla
        tax
        dex
        bne loop_c1d71

The loop is followed with the interpreter that follows loops that print
(see Prints6502._follow()), from what's known coming in (the registers, and
what the code just before stores), counting the calls. It can call routines
in the binary, which are followed too, as long as each call to a routine
that waits is one that does (e.g. OSBYTE with A = 19), and nothing is
printed. If the count isn't known coming in (a register, or a byte of memory
the loop counts down), the loop is followed with counts of 1, 2 and 3, and
if the number of waits is a multiple of the count, the comment says so:
'Wait for A vertical syncs (0 for 256)' (for a byte the code just before
stored A in), 'Wait for X vertical syncs', or 'Wait for N vertical syncs, N
being count (0 for 256)'. Of loops one inside another, the outermost that
can be followed is commented.

A machine can also say that a routine reads input (see add_input_call()):
a character typed (e.g. OSRDCH, which returns it in A), or whether a key is
pressed (e.g. OSBYTE &81 with a negative INKEY number). A loop that calls
one (or a routine in the binary that does) is followed for each character
that could be typed (or with no key pressed, then with each key it tests
pressed on its own), to see which make it leave rather than go round for
ever (it must come back to its start the same as the time before);
the machine's describer (see add_input_describer()) then says what it waits
for, e.g. 'Wait until 'K' or 'P' is typed (either case)' or 'Wait until the
'SPACE' key is pressed'; or if it leaves with no key pressed, the keys
that keep it going round, 'Wait while the 'SHIFT' key is pressed'. A
machine can also say what reading an address gives (see add_input_port()),
e.g. the BBC Micro's keyboard, through the System VIA's port A, so that
loops that read it, or call a routine that does, are followed too. A
routine the loop calls that can't be followed, and doesn't read input, is
taken as doing something that isn't known (to the registers, the flags and
memory) if the loop can't be followed otherwise (e.g. 'jsr OSRDCH : cmp
#'J' : bne out : jsr toggle_sound : jmp loop'). A character call can also
say that nothing was typed (e.g. OSBYTE &81 with a time limit): a loop
that leaves then isn't waiting. Not if what it does depends on anything
else that isn't known, if it reads both kinds of input, or if every
character makes it leave.
"""

import disassembly
import memorymanager
import session
import utils
from memorymanager import BinaryAddr, RuntimeAddr
from binaryaddrtype import BinaryAddrType
from prints6502 import _Unknown, _operand_address
import movemanager
import classification

# The longest loop (in bytes) that's looked at
MAX_WAIT_LOOP = 64

# The most times a loop that waits for input is followed round with the
# same input, to see that it would go round for ever
MAX_INPUT_ROUNDS = 4

# The most instructions followed in all for a loop that waits for input
# (for every character, or key, it's followed with), so that one that calls a
# routine that does a lot, e.g. drawing, doesn't take long
MAX_INPUT_STEPS = 200000

# How many keys a loop that waits while one is pressed must test, if it
# tests more than one: a scan of the whole keyboard
MIN_SCANNED_KEYS = 64

# The most times round a loop that tests the keys in a table is followed
# (see WaitLoops6502.comment_key_tables()), and the fewest keys from a table
MAX_KEY_TABLE_ROUNDS = 128
MIN_TABLE_KEYS = 2
# (And how far its keys can be from the first)
MAX_KEY_TABLE = 512


def add_wait_call(runtime_addr, thing, things, per_second=None, when=None):
    """Say that the routine at runtime_addr waits for something: 'thing' and
    'things' are what it waits for, one and more (e.g. 'vertical sync' and
    'vertical syncs'), and per_second how many there are a second, if that's
    known (e.g. 50). 'when', if given, is a function that takes the
    registers at the call ({'a', 'x', 'y': value or None}) and says whether
    the call waits (e.g. for OSBYTE, whether A is 19)."""
    session.current().extras.setdefault("wait_calls", {})[runtime_addr] = (thing, things, per_second, when)


def add_input_call(runtime_addr, handler):
    """Say that the routine at runtime_addr may read input, for loops that
    wait for it (see the module's docs). handler(registers, flags,
    scenario, tested) is called for each call to it when a loop is
    followed, with the registers and flags at the call (dicts it changes
    to what the call leaves), and the scenario being followed: a dict with
    'character', the character typed, and 'keys', the set of keys pressed.
    It returns the kind of input the call read ('character' or 'key', and
    for a key adds the key's number to 'tested'), or None for a call that
    reads nothing (and that the loop can make, e.g. one that waits for
    vertical sync); or raises prints6502._Unknown if what the call does
    can't be said."""
    session.current().extras.setdefault("input_calls", {})[runtime_addr] = handler


def add_input_port(runtime_addr, handler):
    """Say that reading the byte at runtime_addr reads input, for loops
    that wait for it (see the module's docs). handler(address, memory,
    scenario, tested) is called for each read when a loop is followed, with
    what's been stored where ({runtime address: value or None}), and the
    scenario (see add_input_call()): it returns (the value read, the kind
    of input), adding the keys it tests to 'tested', or raises
    prints6502._Unknown if what's read can't be said (e.g. the BBC Micro's
    System VIA's port A, which gives a key's internal number stored there,
    with bit 7 set if it's pressed)."""
    session.current().extras.setdefault("input_ports", {})[runtime_addr] = handler


def add_key_table_describer(describe):
    """Say how to describe a table of keys that a loop tests (see
    WaitLoops6502.comment_key_tables()): describe(value, key) gives the
    expression for a byte of the table (the value it holds, which tests
    the key, as 'tested' has it, see add_input_call()), e.g.
    'inkey_key_space', defining any constant it uses, or None."""
    session.current().extras["key_table_describer"] = describe


def add_input_describer(kind, describe):
    """Say how to describe a loop that waits for input of a kind
    ('character' or 'key'): describe(values) gives the comment for a loop
    that leaves when one of the values is typed (or pressed), e.g. 'Wait
    until 'K' or 'P' is typed (either case)', or None; for keys,
    describe(keys, held=True) for a loop that goes round while one of them
    is pressed (and leaves with none), e.g. 'Wait while the 'SHIFT' key is
    pressed'."""
    session.current().extras.setdefault("input_describers", {})[kind] = describe


def or_list(items):
    """The items as text, e.g. "'K' or 'P'", or "'Y', 'N' or RETURN"."""
    items = [str(item) for item in items]
    if len(items) < 2:
        return "".join(items)
    return ", ".join(items[:-1]) + " or " + items[-1]


def _seconds(count, per_second):
    """How long count things take at per_second a second, as text, e.g.
    ' (about 0.5 seconds)', or '' if per_second isn't known."""
    if not per_second:
        return ""
    seconds = round(count / per_second, 2)
    text = "{0:g}".format(seconds)
    return " (about {0} second{1})".format(text, "" if seconds == 1 else "s")


class WaitLoops6502:
    """Comments for 6502 loops that wait for something a number of times
    (see the module's docs)."""

    def comment_wait_loops(self):
        """Comment each loop that calls a routine that waits a number of
        times it can work out (see the module's docs)."""
        self._wait_calls = session.current().extras.get("wait_calls", {})
        if not self._wait_calls:
            return
        self.print_routines = session.current().extras.get("print_routines", {})
        self._written = self._written_addresses()
        self._waiting = {}
        loops = self._loops_calling(self._calls_waiting, MAX_WAIT_LOOP, called=True)
        covered = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            if start in self.print_loops_commented:
                continue
            text = self._wait_text(start, end)
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None)
                covered.append((start, end))

    def _calls_waiting(self, binary_addr, c):
        """Whether the JSR at binary_addr calls a routine that waits, or one
        in the binary that calls one (see Prints6502._routine_calls())."""
        routine = _operand_address(binary_addr, c)
        if routine in self._wait_calls:
            return True
        target, _ = movemanager.r2b(RuntimeAddr(routine))
        return target is not None and self._routine_calls(target, self._wait_calls, self._waiting)

    def _count_waits(self, start, region, known, memory):
        """Follow the loop from start (see Prints6502._follow()), and return
        (what it waits for, how many times), or raise _Unknown if that can't
        be said: if it calls a routine that waits in a way it doesn't say,
        waits for more than one kind of thing, or prints."""
        waited = []
        exits = self.declared_exits()

        def calls(routine, registers, flags):
            if routine not in self._wait_calls:
                return False
            thing, things, per_second, when = self._wait_calls[routine]
            if when is not None and not when(registers):
                raise _Unknown()
            waited.append((thing, things, per_second))
            # (What the routine keeps: the rest isn't known afterwards)
            preserved = exits.get(RuntimeAddr(routine), (frozenset(),))[0]
            for register in "axy":
                if register not in preserved:
                    registers[register] = None
            for flag in "nzcv":
                if flag not in preserved:
                    flags[flag] = None
            return True

        chars, _, _, _ = self._follow(start, known, memory, region, calls)
        if chars or not waited or len(set(waited)) != 1:
            raise _Unknown()
        return waited[0], len(waited)

    def _wait_text(self, start, end):
        """The comment for the loop from start to end, or None if how many
        times it waits can't be said. (If code elsewhere comes to the loop,
        e.g. it's a subroutine, nothing is known coming in.)"""
        state = self._state_coming_in(start)
        instructions = self._instructions(start, end)
        region = {b for b, _ in instructions}
        if state is None or self._called(start, region):
            known = {r: None for r in "axynzcd"}
            memory = {}
        else:
            known = self._registers(state)
            memory = self._stored_before(start)
        try:
            (thing, things, per_second), count = self._count_waits(start, region, known, memory)
        except _Unknown:
            return self._wait_formula(start, instructions, region, known, memory)
        if count < 2:
            return None
        return "Wait for {0} {1}{2}".format(count, things, _seconds(count, per_second))

    def _called(self, start, region):
        """Whether code outside the loop (region, a set of binary
        addresses) comes to its first instruction, at start, with a JSR,
        JMP or branch (or it's an entry point)."""
        if start in self.explicit_entry_points:
            return True
        label = session.current().labels.labels.get(movemanager.b2r(BinaryAddr(start)))
        return label is not None and any(reference.binary_addr not in region for reference in label.references)

    def _wait_formula(self, start, instructions, region, known, memory):
        """The comment for a loop that waits a number of times that depends
        on a count that isn't known coming in, e.g. 'Wait for A vertical
        syncs (0 for 256)', or None. The count is a register the loop counts
        with (DEX, DEY, INX or INY) that isn't known, or a byte of memory it
        counts with (DEC or INC, not indexed) that isn't stored just before
        with a known value; the number of waits must be a multiple of it
        (followed with 1, 2 and 3)."""
        candidates = []
        used_at = {}
        for binary_addr, c in instructions:
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("dex", "dey", "inx", "iny"):
                register = mnemonic[2]
                if known.get(register) is None and register not in candidates:
                    candidates.append(register)
            elif mnemonic in ("dec", "inc") and c.operand_length in (1, 2) and "," not in c.instruction_template:
                address = _operand_address(binary_addr, c)
                if memory.get(address) is None and address not in candidates:
                    candidates.append(address)
                    used_at[address] = binary_addr
        for name in candidates:
            counts = []
            try:
                for n in (1, 2, 3, 0):
                    trial_known, trial_memory = dict(known), dict(memory)
                    if isinstance(name, str):
                        trial_known[name] = n
                    else:
                        trial_memory[name] = n
                    waited, count = self._count_waits(start, region, trial_known, trial_memory)
                    counts.append(count)
            except _Unknown:
                if len(counts) < 3:
                    continue
            each = counts[0]
            if each < 1 or counts[1] != 2 * each or counts[2] != 3 * each:
                continue
            thing, things, per_second = waited
            times = "" if each == 1 else "{0}*".format(each)
            wraps = " (0 for 256)" if len(counts) == 4 and counts[3] == 256 * each else ""
            if isinstance(name, str):
                return "Wait for {0}{1} {2}{3}".format(times, name.upper(), things, wraps)
            register = None if self._called(start, region) else self._stored_from(start, name)
            if register is not None:
                return "Wait for {0}{1} {2}{3}".format(times, register.upper(), things, wraps)
            label = disassembly.get_label(RuntimeAddr(name), BinaryAddr(used_at[name]),
                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            return utils.LazyString("Wait for %s %s, N being %s%s", times + "N", things, label, wraps)
        return None

    def _stored_from(self, start, address):
        """The register (a, x or y) that the code just before start stores
        in the byte at address (a runtime address), if it does, in the run
        of code before it (see Prints6502._stored_before()), and its value
        isn't known; or None."""
        labels = session.current().labels.labels
        binary_addr = start
        while True:
            before = self._before(binary_addr)
            if before is None:
                return None
            c = classification.get_classification(before)
            mnemonic = c.mnemonic.lower()
            if c.is_block_end() or mnemonic in ("jsr", "brk", "rti"):
                return None
            if mnemonic in ("sta", "stx", "sty") and c.operand_length in (1, 2) and "(" not in c.instruction_template \
                    and not c.instruction_template.upper().endswith((",X", ",Y")):
                if _operand_address(before, c) == address:
                    register = mnemonic[2]
                    return register if self.state_before(before)[register].value is None else None
            binary_addr = before
            if movemanager.b2r(BinaryAddr(binary_addr)) in labels:
                return None

    # ********************************************************************************************
    # Loops that wait for input

    def comment_input_loops(self):
        """Comment each loop that reads input until it's one of some values
        (see the module's docs)."""
        self._input_calls = session.current().extras.get("input_calls", {})
        self._input_describers = session.current().extras.get("input_describers", {})
        if not self._input_calls:
            return
        self._input_ports = session.current().extras.get("input_ports", {})
        self.print_routines = session.current().extras.get("print_routines", {})
        self._written = self._written_addresses()
        self._reading = {}
        self._port_readers = {}
        self._input_opaque = False
        # (Loops with a JSR to a routine that may read input, or that read
        # an input port)
        loops = [(start, end) for start, end in self._loops_calling(None, MAX_WAIT_LOOP, called=True, needs_call=False)
                 if any((i.mnemonic.lower() == "jsr" and self._calls_reading(b, i)) or self._reads_port(b, i)
                        for b, i in self._instructions(start, end))]
        covered = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            if start in self.print_loops_commented:
                continue
            text = self._input_text(start, end)
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None)
                covered.append((start, end))
        # (Which other comments needn't say again what they wait for, see
        # chains6502.py)
        self.input_loops_commented = covered

    def comment_key_tables(self):
        """Comment each loop that tests keys whose numbers it reads from a
        table (see the module's docs), e.g. 'Test the 10 keys in the table
        at l1d98', and show each byte of the table as the key it is (see
        add_key_table_describer()), e.g. 'inkey_key_z'. The loop is
        followed (from what's known coming in) with no key pressed, round
        until it leaves, or comes back to its start the same, noting for
        each key tested the byte of the binary (one the program never
        writes) read last before it, which must hold its number (so a loop
        that tests a key given as an immediate too isn't commented)."""
        self._input_calls = session.current().extras.get("input_calls", {})
        self._input_ports = session.current().extras.get("input_ports", {})
        # (commands imports this module, through cpu6502)
        from commands import auto_expr
        describe = session.current().extras.get("key_table_describer")
        if describe is None or not (self._input_calls or self._input_ports):
            return
        self.print_routines = session.current().extras.get("print_routines", {})
        self._written = getattr(self, "_written", None) or self._written_addresses()
        self._reading = getattr(self, "_reading", {})
        self._port_readers = getattr(self, "_port_readers", {})
        self._input_opaque = False
        loops = []
        for start, end in self._loops_calling(None, MAX_WAIT_LOOP, called=True, needs_call=False):
            instructions = self._instructions(start, end)
            indexed = any(c.operand_length == 2 and c.instruction_template.upper().endswith((",X", ",Y"))
                          and c.mnemonic.lower() in ("lda", "ldx", "ldy") for _, c in instructions)
            if indexed and any((c.mnemonic.lower() == "jsr" and self._calls_reading(b, c)) or self._reads_port(b, c)
                               for b, c in instructions):
                loops.append((start, end))
        covered = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            keys = self._key_table_tests(start, end)
            if keys is None:
                continue
            # (One table: bytes of the binary not far apart, often a step
            # apart, e.g. every 2nd byte, with a mask after each key)
            addresses = sorted(keys)
            if len(addresses) < MIN_TABLE_KEYS or addresses[-1] - addresses[0] >= MAX_KEY_TABLE:
                continue
            steps = {b - a for a, b in zip(addresses, addresses[1:])}
            # (Not a table any of whose bytes is part of an instruction:
            # the code would say otherwise)
            if any(classification.in_code(movemanager.r2b(RuntimeAddr(address))[0]) for address in addresses):
                continue
            expressions = {address: describe(value, key) for address, (value, key) in keys.items()}
            if any(e is None for e in expressions.values()):
                continue
            for address, expression in expressions.items():
                binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
                classification.separate_byte(binary_addr)
                auto_expr(address, expression)
            label = disassembly.get_label(RuntimeAddr(addresses[0]), BinaryAddr(start), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            every = {2: " (every 2nd byte)", 3: " (every 3rd byte)", 4: " (every 4th byte)"}.get(next(iter(steps))) if len(steps) == 1 else None
            text = utils.LazyString("Test the %d keys in the table at %s%s%s", len(addresses), label, every or "",
                                    " (as loaded: the program changes them)" if self._key_table_changed else "")
            disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None)
            covered.append((start, end))

    def _key_table_tests(self, start, end):
        """For the loop from start to end that may test keys from a table
        (see comment_key_tables()): {runtime address of the byte read: (its
        value, the key it tests)}, or None if it can't be followed."""
        state = self._state_coming_in(start)
        instructions = self._instructions(start, end)
        region = {b for b, _ in instructions}
        if state is None or self._called(start, region):
            return None
        known = self._registers(state)
        memory = self._stored_before(start)
        scenario = {"character": 0, "keys": frozenset()}
        tested = set()
        recent = []
        found = {}
        failed = [False]
        memory_binary = session.current().memory.binary
        # (The bytes the loop reads at addresses it names, not at an index:
        # its variables, which aren't taken as they're loaded)
        named = {_operand_address(b, c) for b, c in instructions
                 if c.operand_length in (1, 2) and "#" not in c.prefix and "(" not in c.instruction_template
                 and not c.instruction_template.upper().endswith((",X", ",Y"))}
        changed = set()

        def note(new_keys):
            # (The byte read last before the test must be the key's)
            for key in new_keys:
                if not recent or not (recent[-1][1] == key or (recent[-1][1] & 0x7f) == (key ^ 0xff)):
                    failed[0] = True
                    continue
                found[recent[-1][0]] = (recent[-1][1], key)
            recent.clear()

        def calls(routine, registers, flags):
            if routine not in self._input_calls:
                return False
            before = set(tested)
            kind = self._input_calls[routine](registers, flags, scenario, tested)
            if kind not in (None, "key"):
                raise _Unknown()
            note(tested - before)
            return True

        def read_hook(address, memory):
            if address in self._input_ports:
                before = set(tested)
                value, kind = self._input_ports[address](address, memory, scenario, tested)
                if kind != "key":
                    raise _Unknown()
                note(tested - before)
                return value
            if address not in memory and address not in named:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
                if binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    recent.append((address, memory_binary[binary_addr]))
                    # (A table the program changes, e.g. keys the player
                    # can choose, is taken as loaded)
                    if address in self._written:
                        changed.add(address)
                        return memory_binary[binary_addr]
            return None

        self.follow_read_hook = read_hook
        previous = None
        try:
            for _ in range(MAX_KEY_TABLE_ROUNDS):
                self.follow_exit = None
                self._follow(start, known, memory, region, calls, again=True)
                if self.follow_exit != "again" or self.follow_state == previous:
                    break
                previous = self.follow_state
                known, memory = self.follow_state
        except _Unknown:
            return None
        finally:
            self.follow_read_hook = None
        if failed[0] or not found:
            return None
        # (The keys must be read by the loop itself, not a routine it calls,
        # which tests them: an indexed load, e.g. 'lda keys,x')
        bases = [_operand_address(b, c) for b, c in instructions
                 if c.operand_length == 2 and c.mnemonic.lower() in ("lda", "ldx", "ldy")
                 and c.instruction_template.upper().endswith((",X", ",Y"))]
        if not all(any(base <= address < base + 256 for base in bases) for address in found):
            return None
        self._key_table_changed = bool(changed & set(found)) and self._stores_into(min(found), max(found))
        return found

    def _calls_reading(self, binary_addr, c):
        """Whether the JSR at binary_addr calls a routine that may read
        input, or one in the binary that calls one, or that reads an input
        port (see add_input_port())."""
        routine = _operand_address(binary_addr, c)
        if routine in self._input_calls:
            return True
        target, _ = movemanager.r2b(RuntimeAddr(routine))
        return target is not None and (self._routine_calls(target, self._input_calls, self._reading)
                                       or self._routine_reads_port(target))

    def _reads_port(self, binary_addr, c):
        """Whether the instruction at binary_addr reads an input port (see
        add_input_port()), at an absolute or zero page address."""
        if not self._input_ports or c.operand_length not in (1, 2) or "#" in c.prefix:
            return False
        template = c.instruction_template.upper()
        if "(" in template or template.endswith((",X", ",Y")):
            return False
        return (c.mnemonic.lower() in ("lda", "ldx", "ldy", "bit", "and", "ora", "eor", "cmp", "cpx", "cpy", "adc", "sbc")
                and _operand_address(binary_addr, c) in self._input_ports)

    def _routine_reads_port(self, target, depth=0):
        """Whether the routine at target (a binary address), or one it calls
        (in the binary, up to 4 deep), reads an input port."""
        if not self._input_ports:
            return False
        if target in self._port_readers:
            return self._port_readers[target]
        self._port_readers[target] = False
        found = False
        seen = set()
        todo = [target]
        while todo and not found and len(seen) < 200:
            binary_addr = todo.pop()
            if binary_addr in seen:
                continue
            seen.add(binary_addr)
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                continue
            mnemonic = c.mnemonic.lower()
            if self._reads_port(binary_addr, c):
                found = True
                break
            if mnemonic == "jsr" and depth < 4:
                called, _ = movemanager.r2b(RuntimeAddr(_operand_address(binary_addr, c)))
                if called is not None and self._routine_reads_port(called, depth + 1):
                    found = True
                    break
            if mnemonic in self._BRANCH_FLAGS or mnemonic == "jmp":
                if mnemonic == "jmp":
                    if "(" in c.instruction_template:
                        continue
                    to, _ = movemanager.r2b(RuntimeAddr(_operand_address(binary_addr, c)))
                else:
                    to, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if to is not None:
                    todo.append(to)
                if mnemonic == "jmp":
                    continue
            if mnemonic in ("rts", "rti", "brk"):
                continue
            todo.append(binary_addr + c.length())
        self._port_readers[target] = found
        return found

    def _follow_input(self, start, region, known, memory, scenario):
        """Follow the loop from start, with the input in 'scenario' (see
        add_input_call()), until it leaves, or comes back to start the same
        as the time before (so it goes round for ever with that input):
        returns (where it went: 'again' for round for ever, otherwise the
        binary address it left by, or None if it returned; the kinds of
        input it read; the keys it tested), or raises _Unknown, e.g. if it
        isn't the same after MAX_INPUT_ROUNDS times round (e.g. it counts,
        to give up waiting)."""
        kinds = set()
        tested = set()

        def calls(routine, registers, flags):
            if routine not in self._input_calls:
                if self._input_opaque:
                    # (A routine that doesn't read input, if following it
                    # fails: what it does isn't known)
                    target, _ = movemanager.r2b(RuntimeAddr(routine))
                    if (target is not None and not self._routine_calls(target, self._input_calls, self._reading)
                            and not self._routine_reads_port(target) and routine not in self.print_routines):
                        for register in "axy":
                            registers[register] = None
                        for flag in "nzcv":
                            flags[flag] = None
                        return "opaque"
                return False
            kind = self._input_calls[routine](registers, flags, scenario, tested)
            if kind is not None:
                kinds.add(kind)
            return True

        def read_hook(address, memory):
            if address not in self._input_ports:
                return None
            value, kind = self._input_ports[address](address, memory, scenario, tested)
            kinds.add(kind)
            return value

        previous = None
        self.follow_read_hook = read_hook if self._input_ports else None
        try:
            for _ in range(MAX_INPUT_ROUNDS):
                self.follow_exit = None
                self._follow(start, known, memory, region, calls, again=True)
                if self.follow_exit != "again":
                    return self.follow_exit, kinds, tested
                if self.follow_state == previous:
                    return "again", kinds, tested
                previous = self.follow_state
                known, memory = self.follow_state
        finally:
            self.follow_read_hook = None
        raise _Unknown()

    def _input_text(self, start, end):
        """The comment for the loop from start to end that waits for input,
        or None (see the module's docs)."""
        state = self._state_coming_in(start)
        instructions = self._instructions(start, end)
        region = {b for b, _ in instructions}
        if state is None or self._called(start, region):
            known = {r: None for r in "axynzcd"}
            memory = {}
        else:
            known = self._registers(state)
            memory = self._stored_before(start)
        # (Followed as it is; if that fails, with the routines it calls that
        # can't be followed, and don't read input, taken as doing something
        # that isn't known)
        for opaque in (False, True):
            self._input_opaque = opaque
            self.follow_step_budget = [MAX_INPUT_STEPS]
            try:
                return self._input_text_followed(start, region, known, memory)
            except _Unknown:
                pass
            finally:
                self._input_opaque = False
                self.input_steps_used = MAX_INPUT_STEPS - self.follow_step_budget[0]
                self.follow_step_budget = None
        return None

    def _input_text_followed(self, start, region, known, memory):
        """The comment for the loop from start (with the binary addresses in
        'region', and what's known coming in), see _input_text(), or None;
        raises _Unknown if it can't be followed."""
        went, kinds, tested = self._follow_input(start, region, known, memory, {"character": 0, "keys": frozenset()})
        if len(kinds) != 1:
            return None
        kind = next(iter(kinds))
        leaving = set()
        held = False
        if kind == "character":
            for value in range(256):
                went, kinds, _ = self._follow_input(start, region, known, memory, {"character": value, "keys": frozenset()})
                if kinds != {"character"}:
                    return None
                if went != "again":
                    leaving.add(value)
            if len(leaving) == 256:
                return None
            # (Nothing typed, for a call that can say so, e.g. one with a
            # time limit: a loop that leaves then isn't waiting)
            try:
                went, kinds, _ = self._follow_input(start, region, known, memory, {"character": None, "keys": frozenset()})
            except _Unknown:
                went = "again"
            if went != "again":
                return None
        else:
            # (With no key pressed it goes round, and leaves with some; or
            # it leaves, and goes round with some, 'while' they're pressed)
            held = went != "again"
            for key in sorted(tested):
                went, kinds, _ = self._follow_input(start, region, known, memory, {"character": 0, "keys": frozenset([key])})
                if kinds != {"key"}:
                    return None
                if (went == "again") == held:
                    leaving.add(key)
        if not leaving or kind not in self._input_describers:
            return None
        # (Going round while a key is pressed is only said for a loop that
        # tests one key, or scans them all: a loop that tests a few, and
        # leaves if none is pressed, does something for each, e.g. a pause
        # key, then goes round to test them again)
        if held and len(tested) > 1 and len(leaving) < MIN_SCANNED_KEYS:
            return None
        if held:
            return self._input_describers[kind](sorted(leaving), held=True)
        return self._input_describers[kind](sorted(leaving))

