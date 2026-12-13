"""
Recognising whole routines by testing them (6502)

Routines6502, which cpu6502.Cpu6502 inherits, runs each small subroutine
(see comment_routines()) many times, with random values in what it reads,
and says what it works out if that's a well-known calculation (see
recognise.py), on a line after its label (after its notes), e.g.

    divide
        ; On Entry:
        ;     temp_counter and temp_slash_divisor are inputs
        ; Divide temp_counter by temp_slash_divisor, giving the quotient in
        ; temp_counter and the remainder in A
        lda #0
        ldy #8
    ...

A random number generator (see random6502.py) is looked for first, and a
subroutine that is one isn't tried otherwise.

A subroutine is tried if it's called with JSR, its code (with the
subroutines it calls) is at most MAX_ROUTINE_INSTRUCTIONS instructions,
it has a shift or rotate and an ADC or SBC (as these calculations do), or
a loop that stores through a pointer (to copy or fill), or (in at most
MAX_COMPARE_INSTRUCTIONS, and storing nothing but on the stack) a compare
or SBC (for the flags it leaves), or (in as many) an SBC (e.g. to negate a
number, or make it positive), or arithmetic or logic (AND, ORA, EOR, ADC,
SBC or a shift) and it prints or (in as many) stores at an index (e.g. a
number in hex), or (in as many) it has a loop that reads through a pointer
(e.g. for a string's length); and it doesn't call anything outside the
binary (e.g. the
OS, but for a routine that prints, e.g. OSWRCH, see
prints6502.add_print_routine(): what each call prints is noted, and the
registers and flags it doesn't keep are random after it, and a JMP to it
prints, then returns), or use BRK, RTI or an indirect JMP. Signed tests
(see recognise.py) are only tried, and runs made with more negative
numbers, for a routine that tests a sign (BMI, BPL, BVC or BVS). A pointer in zero
page that it reads through ('(zp),y' or '(zp)') is given a scratch area of
its own, whose bytes are numbers (e.g. 'the 16 bits at temp0+Y') and
blocks it can copy or fill; and what it leaves includes the carry, zero and
N flags (which are only looked at for a routine that compares, one tried
for its compare or SBC, and that doesn't read memory at an address it's
given in X, Y or a pointer, so that they say something about the numbers
it's given); what it prints, and writes at a buffer at an index it reads
(e.g. 'ldx count : sta buffer,x', with count read from memory), can be a
number in decimal or hex (see recognise.find_digits()); in a run with text
(see recognise.find_reads()), the bytes it reads through a pointer are
the text, from the first; and a routine that
stores at an address it's given (a buffer, if what it writes there isn't
a number in decimal or hex, or through an index or pointer that comes from what
it's given) isn't named from what it works out, which is then only part
of what it does. Each JSR to a routine that's recognised gets its comment too,
with the values the CPU state knows the registers it takes have there (see
_routine_call_name()); and it's named from what it does, if nothing else
names it (see recognise.add_label_name()). It's run by _run_routine(), an interpreter for the 6502's
instructions (and the 65C02's common ones), with decimal mode as an NMOS
6502 does it. What it reads is A, X and Y, and the bytes of memory it
reads before writing them, other than those the binary holds that the
program never writes (tables, which are as loaded) and the stack; what it
leaves is A, X, Y and the bytes it writes. A number is a byte, two bytes
of memory next to each other (or up to four), low byte first, or two
registers (or a register and a byte it writes), e.g. 'A:X' with A the high
byte. Bytes of memory are named as the code names them.
"""

import classification
import disassembly
import memorymanager
import movemanager
import recognise
import session
import utils
from align import Align
from memorymanager import BinaryAddr, RuntimeAddr

# The most instructions a routine (with the subroutines it calls) can
# have, the most instructions a run can take, the most bytes of memory it
# can read (that are tried), and how deep its calls can go
MAX_ROUTINE_INSTRUCTIONS = 80

# The longest loop (in bytes) inside a bigger subroutine that's tried as a
# run of code that multiplies or divides (see
# Routines6502._comment_arithmetic_loops()), and the most instructions
# before it that set it up
MAX_ARITHMETIC_LOOP = 48
MAX_ARITHMETIC_SET_UP = 6
# ... and how many times more what one finds is tested, each with another
# seed
ARITHMETIC_SEEDS = 2
# (A routine that only compares, without shifts and additions, or a loop
# that stores through a pointer, is tried if it's at most this)
MAX_COMPARE_INSTRUCTIONS = 40
MAX_RUN_STEPS = 2000
# (Runs with pointers, see _routine_windows(), which may copy a few blocks)
MAX_POINTER_RUN_STEPS = 6000

# The kinds of the first runs, which find what a routine reads (see
# recognise.runs()): small, and the bytes they read that they're not
# given tiny (0 to 3, and in as many runs again, 0 or 1, so that they're
# often the same, and the routine takes more of its branches: e.g. reads
# the low bytes of numbers it compares only if the high bytes are the
# same; and again, any byte, see _probe()), with no more steps than other
# runs (MAX_RUN_STEPS: a run that takes too long costs it all, and these
# are for every routine tried)
PROBE_KINDS = ("small", "tiny")
PROBE_RUNS = 4
PROBE_BYTES = (4, 2, 256)
MAX_INPUT_BYTES = 10
# (A routine that writes more bytes than this, e.g. to clear the screen, isn't
# a calculation)
MAX_WRITTEN_BYTES = 32
MAX_CALL_DEPTH = 8

# The size of the scratch area for each pointer (see
# Routines6502._routine_windows()), and how far from its start (or from it
# plus Y) the bytes at it can be numbers
WINDOW = 0x1000
MAX_POINTER_OFFSET = 7

_SHIFTS = ("asl", "lsr", "rol", "ror")
_BRANCHES = {"bcc": ("c", False), "bcs": ("c", True), "beq": ("z", True), "bne": ("z", False),
             "bmi": ("n", True), "bpl": ("n", False), "bvc": ("v", False), "bvs": ("v", True)}


# The instructions (but loads) that write each register, for
# Routines6502._routine_loaded()
_WRITES = {
    "a": {"adc", "sbc", "and", "ora", "eor", "asl", "lsr", "rol", "ror", "pla", "txa", "tya", "inc", "dec"},
    "x": {"tax", "tsx", "inx", "dex", "plx"},
    "y": {"tay", "iny", "dey", "ply"},
}


class _Failed(Exception):
    """A run meets something it can't follow."""
    pass


class _TooLong(Exception):
    """A run takes more than MAX_RUN_STEPS instructions."""
    pass


class _LeftOut(Exception):
    """A run that's left out (as one that takes too long is), being unlike
    any a caller would make: it writes at a buffer where its own stack is
    (e.g. at l0101 at an index of 250, in page 1)."""
    pass


def _new_info(windows):
    """What runs note (see Routines6502._run_routine()), with the scratch
    areas for pointers ('windows', {pointer: runtime address})."""
    return {"inputs": set(), "written": set(), "names": {}, "pointer_uses": {}, "windows": windows,
            "at_read": set(), "at_written": set(), "small": 0, "indexed": False, "moving_writes": False,
            "buffers": set(), "buffer_names": {}, "prints": False}


def _probe(entry, run, places, info, compares, signs):
    """The first runs of the routine at entry (see PROBE_KINDS), with 'run'
    (see recognise.runs()), noting what it reads in 'info': False if it
    can't be run (or too many runs take too long). Only a routine that
    'compares' (see _routine_candidate()) has those with the bytes it reads
    0 or 1 (which for others would often be a count of 0 that takes too
    long, unless the first runs take too long), and only one that tests a
    sign ('signs') those with them any byte (so that some are negative, and
    it reads what it reads only for a negative number, e.g. the low byte of
    one it makes positive)."""
    sizes = PROBE_BYTES[:1] + (PROBE_BYTES[1:2] if compares else ()) + (PROBE_BYTES[2:] if signs else ())
    for i, small in enumerate(sizes):
        info["small"] = small
        if recognise.runs(entry ^ (0x5a5a, 0xa5a5, 0x3c3c)[i], run, places, PROBE_RUNS, kinds=PROBE_KINDS) is None and i == 0:
            # (Too many took too long, e.g. copying 3 pages of memory: with
            # the bytes it reads 0 or 1, then)
            info["small"] = PROBE_BYTES[1]
            if recognise.runs(entry ^ 0x7e7e, run, places, PROBE_RUNS, kinds=PROBE_KINDS) is None:
                return False
    return True


def _string_probe(entry, run, places):
    """Whether the routine at entry, which reads through pointers, can be
    run with strings there (see recognise._string_runs()): most of a few
    runs not taking too long."""
    import random
    results = recognise._string_runs(run, places, random.Random(entry ^ 0x5151), (), PROBE_RUNS * 2)
    return results is not None and len(results) >= PROBE_RUNS


def _loaded(runtime_addr):
    """Whether the binary has anything loaded at a runtime address."""
    binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
    return binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr)


class Routines6502:
    """Recognising subroutines by testing them (see the module's docs)."""

    def comment_routines(self):
        """Comment each subroutine that's recognised (see the module's
        docs), and each JSR to one, with what's known there (see
        _routine_call_name()). It's named from what it does, if nothing else
        names it (see recognise.add_label_name())."""
        callees = {callee for callee in self.jsr_callees.values() if callee is not None}
        if not callees:
            return
        self._routine_written = self._written_addresses()
        self._routine_decoded = {}
        self._routine_constants = {}
        self._routine_free = None
        recognised = {}
        # (Kept, for comment_copy_loops(), see combineloops6502.py)
        self.recognised_routines = recognised
        # (Random number generators, see random6502.py)
        randoms = self.comment_random_routines(callees)
        for entry in sorted(callees):
            if entry in randoms or not self._routine_candidate(entry):
                continue
            text = self._recognise_routine(entry)
            if text is not None:
                recognised[entry] = text
                disassembly.comment_binary(BinaryAddr(entry), text, word_wrap=True, indent=1,
                                           align=Align.AFTER_LABEL, auto_generated=True)
                recognise.add_label_name(entry, text)
        self._comment_arithmetic_loops(recognised)
        titled = recognise.titled_subroutines()
        for jsr, callee in sorted(self.jsr_callees.items()):
            # (Not a call commented with what it prints, see prints6502.py,
            # nor one to a routine that does more than what's found: the
            # call would say only part of what it does, or what it does for
            # numbers up to a limit, which a call may not keep to; nor one to
            # a routine the control file gives a title, which says it)
            if (callee in recognised and jsr not in self.print_calls_commented and not recognised[callee].partial
                    and not recognised[callee].limited
                    and int(movemanager.b2r(BinaryAddr(callee))) not in titled):
                text = recognised[callee].renamed(lambda number: self._routine_call_name(jsr, number), lambda key: None)
                disassembly.comment_binary(BinaryAddr(jsr), recognised[callee] if text is None else text, word_wrap=True,
                                           indent=1, align=Align.AFTER_LABEL, auto_generated=True)

    def _comment_arithmetic_loops(self, recognised):
        """Comment each loop inside a bigger subroutine (one not recognised
        as a whole, 'recognised') that shifts and adds or subtracts (e.g.
        multiplying, or dividing, a bit at a time), if it's recognised as
        a run of code from the instructions that set it up (immediate
        loads, and stores of them) to where it runs on out (see
        _recognise_routine(), with 'stop'): e.g. 'Divide l0070 (16 bits)
        by 10, giving the quotient in l0070 and the remainder in A'. Only
        what it all does (not a partial description). The set-up's start is
        tried first at the immediate loads just before the loop."""
        labels = session.current().labels.labels
        for start, end in sorted(set(self._loops_calling(None, MAX_ARITHMETIC_LOOP, needs_call=False))):
            if any(entry in recognised for entry in self._routines_containing(start)):
                continue
            instructions = self._instructions(start, end)
            if instructions is None or any(self.cpu_states[b] is None for b, _ in instructions):
                continue
            mnemonics = {c.mnemonic.lower() for _, c in instructions}
            if not (mnemonics & set(_SHIFTS) and mnemonics & {"adc", "sbc"}) or mnemonics & {"jsr", "brk", "rti", "rts"}:
                continue
            if any(c.mnemonic.lower() in ("sta", "stx", "sty", "stz") and c.instruction_template.upper().endswith((",X", ",Y", ")"))
                   for _, c in instructions):
                continue
            if any(disassembly.is_loop_commented(BinaryAddr(b)) for b, _ in instructions):
                continue
            # (Where it runs on out: after the branch back, or for a JMP
            # back, where a branch out goes; and all ways out go there)
            exits = set()
            for b, c in instructions[:-1]:
                if c.mnemonic.lower() in ("bcc", "bcs", "beq", "bne", "bmi", "bpl", "bvc", "bvs", "bra", "jmp"):
                    target, _ = movemanager.r2b(c.target(BinaryAddr(b)))
                    if target is None:
                        exits.add(None)
                    elif not start <= target <= end:
                        exits.add(target)
            if instructions[-1][1].mnemonic.lower() != "jmp":
                exits.add(end + instructions[-1][1].length())
            if len(exits) != 1 or None in exits:
                continue
            stop = exits.pop()
            # (Where it might start: the loop, and back over its set-up)
            starts = [start]
            at = start
            for _ in range(MAX_ARITHMETIC_SET_UP):
                before = self._before(at)
                if before is None:
                    break
                c = classification.get_classification(before)
                mnemonic = c.mnemonic.lower()
                template = c.instruction_template.upper()
                if not ((mnemonic in ("lda", "ldx", "ldy") and "#" in template) or
                        (mnemonic in ("sta", "stx", "sty", "stz") and c.operand_length in (1, 2) and "," not in template
                         and "(" not in template)):
                    break
                label = labels.get(movemanager.b2r(BinaryAddr(at)))
                if label is not None and any(not (before <= reference.binary_addr <= end) for reference in label.references):
                    break
                at = before
                starts.append(at)
            self._routine_compares = False
            self._routine_signs = bool(mnemonics & {"bmi", "bpl", "bvc", "bvs"})
            # (First from the immediate loads just before it, e.g. 'lda #0 :
            # ldx #8', so that what they set isn't taken as given; then
            # without some of them, then with the stores before them too)
            loads = 0
            while loads + 1 < len(starts) and classification.get_classification(starts[loads + 1]).mnemonic.lower() in ("lda", "ldx", "ldy"):
                loads += 1
            for first in starts[loads::-1] + starts[loads + 1:]:
                text = self._confirmed_arithmetic(first, stop)
                if text is not None:
                    if first == start:
                        disassembly.comment_loop(BinaryAddr(start), text, True, word_wrap=True)
                    else:
                        disassembly.comment_binary(BinaryAddr(first), text, word_wrap=True, indent=1,
                                                   align=Align.AFTER_LABEL, auto_generated=True)
                    break

    def _confirmed_arithmetic(self, first, stop):
        """What the run of code from first to stop works out, as
        _recognise_routine() finds it, if that's only arithmetic (no blocks,
        digits, strings or flags), and all of it, keeping only what's found
        again with each of ARITHMETIC_SEEDS other seeds (a by-product that's
        only right for most numbers can get through one set of runs); or
        None."""
        text = self._recognise_routine(first, stop)
        if (text is None or text.partial or text.limited or text.blocks_found or text.digits_found or text.reads_found
                or text.strings_found or text.flags_found or not text.found):
            return None

        def keys(recognised):
            return {(name, tuple(a.places for a in args), out.places) for name, args, out in recognised.found}

        confirmed = keys(text)
        for k in range(ARITHMETIC_SEEDS):
            again = self._recognise_routine(first, stop, seed=first ^ (0x5eed + k))
            confirmed &= keys(again) if again is not None else set()
            if not confirmed:
                return None
        if confirmed == keys(text):
            return text
        found = [f for f in text.found if (f[0], tuple(a.places for a in f[1]), f[2].places) in confirmed]
        return recognise.Recognised(found, [], text.pointer_names, [], text.sign_flag)

    def _routine_call_name(self, jsr, number):
        """How the comment for the JSR at jsr (a binary address) to a
        recognised subroutine names a number in registers that it takes,
        if the CPU state knows its value there: (the value, its text, e.g.
        '$0a' for A, or the operand of the 'lda #' that loaded it); or None
        if it doesn't."""
        if not all(place in ("A", "X", "Y") for place in number.places):
            return None
        state = self.state_before(jsr)
        value = number.value({place: state[place.lower()].value for place in number.places})
        if value is None:
            return None
        if len(number.places) == 1:
            loaded = self._routine_loaded(jsr, number.places[0].lower(), value)
            if loaded is not None:
                return value, loaded
        return value, recognise.number_text(value)

    def _routine_loaded(self, binary_addr, register, value):
        """The operand of the immediate load (e.g. 'lda #ten') just before
        binary_addr that gave a register ('a', 'x' or 'y') the value it has
        there, as the disassembly shows it, if there is one (back to a
        label, a JSR or the start of a block)."""
        labels = session.current().labels.labels
        at = binary_addr
        for _ in range(8):
            if movemanager.b2r(BinaryAddr(at)) in labels:
                return None
            at = self._before(at)
            if at is None:
                return None
            c = classification.get_classification(at)
            mnemonic = c.mnemonic.lower()
            if c.is_block_end() or mnemonic in ("jsr", "brk", "rti"):
                return None
            if mnemonic == "ld" + register:
                if c.addr_mode == self.mode_immediate and memorymanager.get_u8_binary(at + 1) == value:
                    return classification.get_constant8(at + 1)
                return None
            if mnemonic in _WRITES[register]:
                return None
        return None

    def _routine_candidate(self, entry):
        """Whether the subroutine at entry (a binary address) is worth
        running (see the module's docs), noting whether it's a short one
        that compares and stores nothing (in _routine_compares), and whether
        it tests a sign (in _routine_signs)."""
        seen = set()
        todo = [entry]
        mnemonics = set()
        pointer_store = loop = stores = prints = indexed_store = pointer_read = False
        while todo:
            binary_addr = todo.pop()
            if binary_addr in seen:
                continue
            seen.add(binary_addr)
            if len(seen) > MAX_ROUTINE_INSTRUCTIONS:
                return False
            decoded = self._routine_decode(binary_addr)
            if decoded is None:
                return False
            mnemonic, mode, operand, length, target = decoded
            mnemonics.add(mnemonic)
            if mnemonic in ("sta", "stz") and mode in (self.mode_indirect_indexed, self.mode_indirect_zp):
                pointer_store = True
            elif mode in (self.mode_indirect_indexed, self.mode_indirect_zp):
                pointer_read = True
            if mnemonic in ("sta", "stx", "sty") and mode in (self.mode_abs_indexed_x, self.mode_abs_indexed_y,
                                                             self.mode_zp_indexed_x, self.mode_zp_indexed_y):
                indexed_store = True
            if mnemonic in ("sta", "stx", "sty", "stz", "tsb", "trb") or (
                    mnemonic in _SHIFTS + ("inc", "dec") and mode not in (self.mode_accumulator, self.mode_implied)):
                stores = True
            if mnemonic in ("brk", "rti") or (mnemonic == "jmp" and mode != self.mode_addr):
                return False
            if mnemonic in ("jsr", "jmp") and mode == self.mode_addr and operand in self._routine_printers():
                # (A routine that prints, e.g. OSWRCH: what it prints is
                # what the routine leaves, see _run_routine(); a JMP to it
                # prints, then returns)
                prints = True
                if mnemonic == "jsr":
                    todo.append(binary_addr + length)
                continue
            if mnemonic in ("jmp", "jsr", "bra") or mnemonic in _BRANCHES:
                if target is None or self._routine_decode(target) is None:
                    return False
                if mnemonic != "jsr" and target <= binary_addr:
                    loop = True
                todo.append(target)
                if mnemonic in ("jmp", "bra"):
                    continue
            if mnemonic == "rts":
                continue
            todo.append(binary_addr + length)
        short = len(seen) <= MAX_COMPARE_INSTRUCTIONS
        self._routine_compares = bool(mnemonics & {"cmp", "cpx", "cpy", "sbc"}) and short and not stores
        self._routine_signs = bool(mnemonics & {"bmi", "bpl", "bvc", "bvs"})
        # (A short one that subtracts, e.g. to negate a number, or make it
        # positive)
        # (Or one that prints, or a short one that stores at an index, e.g.
        # in a buffer, working out what: e.g. a number in hex)
        works_out = bool(mnemonics & (set(_SHIFTS) | {"adc", "sbc", "and", "ora", "eor"}))
        return ((bool(mnemonics & set(_SHIFTS)) and bool(mnemonics & {"adc", "sbc"})) or (pointer_store and loop)
                or self._routine_compares or ("sbc" in mnemonics and short)
                or (works_out and (prints or (indexed_store and short)))
                # (Or a short loop that reads through a pointer, e.g. for a
                # string's length)
                or (pointer_read and loop and short))

    def _routine_printers(self):
        """The routines that print (see prints6502.add_print_routine()), as
        {runtime address: (what each call prints, its describer)}."""
        return session.current().extras.get("print_routines", {})

    def _routine_decode(self, binary_addr):
        """The instruction at binary_addr, for running it: (mnemonic,
        addressing mode, operand (a byte or a runtime address), length, the
        binary address a branch, JMP or JSR goes to (or None)), or None if
        it isn't one."""
        if binary_addr in self._routine_decoded:
            return self._routine_decoded[binary_addr]
        decoded = None
        if 0 <= binary_addr < 0x10000:
            c = classification.get_classification(binary_addr)
            if isinstance(c, self.Opcode):
                memory_binary = session.current().memory.binary
                length = c.length()
                operand = None
                if length == 2:
                    operand = memory_binary[binary_addr + 1]
                elif length == 3:
                    operand = memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8)
                mnemonic = c.mnemonic.lower()
                target = None
                if mnemonic in _BRANCHES or mnemonic == "bra":
                    target = movemanager.r2b(c.target(BinaryAddr(binary_addr)))[0]
                elif mnemonic in ("jmp", "jsr") and c.addr_mode == self.mode_addr:
                    target = movemanager.r2b(RuntimeAddr(operand))[0]
                decoded = (mnemonic, c.addr_mode, operand, length, target)
        self._routine_decoded[binary_addr] = decoded
        return decoded

    def _routine_constant(self, runtime_addr):
        """The byte the binary holds at a runtime address, if the program
        never writes it (so it's part of a table, say), else None."""
        if runtime_addr not in self._routine_constants:
            value = None
            if runtime_addr not in self._routine_written:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
                if binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    value = session.current().memory.binary[binary_addr]
            self._routine_constants[runtime_addr] = value
        return self._routine_constants[runtime_addr]

    # ********************************************************************************************
    # Testing a routine

    def _recognise_routine(self, entry, stop=None, seed=None):
        """The comment for the subroutine at entry, if it's recognised (see
        recognise.test()), else None. A few runs first find what it reads;
        if it reads through a pointer in zero page (with '(zp),y' or
        '(zp)') that it's given, the rest of the runs have the pointer at a
        scratch area of its own (see _routine_windows()), and the bytes there
        are numbers too (see _routine_pointer_numbers()), and blocks to copy
        or fill (see recognise.find_blocks())."""
        info = _new_info({})
        run = lambda values, rng: self._run_routine(entry, values, rng, info, stop)
        # (The first runs small, so that e.g. a count of bytes to copy isn't
        # so big that they all take too long)
        probed = _probe(entry, run, ("A", "X", "Y"), info, self._routine_compares, self._routine_signs)
        pointers = sorted(p for p in info["pointer_uses"] if p in info["inputs"] and ((p + 1) & 0xff) in info["inputs"])
        windows = self._routine_windows(pointers, info) if pointers else {}
        if not probed and not windows:
            return None
        if windows:
            first_pointer_uses = info["pointer_uses"]
            info = _new_info(windows)
            # (Where the first runs read through each pointer: the runs with the
            # pointers at their windows may not reach those instructions)
            info["pointer_uses"].update((p, first_pointer_uses[p]) for p in windows)
            # (Or with strings there, for one that reads up to an end, e.g.
            # a CR, which random bytes seldom have, so that most runs take
            # too long)
            if not _probe(entry, run, ("A", "X", "Y"), info, self._routine_compares, self._routine_signs) and not _string_probe(
                    entry, run, ("A", "X", "Y")):
                return None
        info["small"] = 0
        pointer_bytes = {p for p in windows} | {(p + 1) & 0xff for p in windows}
        memory_inputs = sorted(address for address in info["inputs"] if address in info["names"] and address not in pointer_bytes)
        if len(memory_inputs) > MAX_INPUT_BYTES or len(info["written"]) > MAX_WRITTEN_BYTES:
            return None

        def numbers():
            inputs = sorted(address for address in info["inputs"] if address in info["names"] and address not in pointer_bytes)
            written = sorted(address for address in info["written"] if address in info["names"] and address not in pointer_bytes)
            if len(inputs) > MAX_INPUT_BYTES:
                return [], [], None
            input_numbers = self._routine_numbers(["A", "X", "Y"] + inputs, info["names"], False)
            output_numbers = self._routine_numbers(["A", "X", "Y"] + written, info["names"], True)
            blocks = None
            # (Buffers at an index it reads, e.g. 'l0101+l00b2' for 'ldx l00b2 :
            # sta l0101,x', see _run_routine())
            buffers = {}
            for (base, index), (binary_addr, length) in info["buffer_names"].items():
                if (base, index) in info["buffers"] and index in info["names"]:
                    base_name = classification.get_address8(binary_addr + 1) if length == 2 else classification.get_address16(binary_addr + 1)
                    index_addr, index_length = info["names"][index]
                    index_name = (classification.get_address8(index_addr + 1) if index_length == 2
                                  else classification.get_address16(index_addr + 1))
                    buffers[(base, index)] = recognise.BufferName(base_name, index_name)
            if windows or buffers or info["prints"]:
                pointers, counts, bytes_ = {}, [], []
                if windows:
                    names = {p: self._routine_pointer_name(p, info) for p in windows}
                    input_numbers += self._routine_pointer_numbers(info["at_read"], names)
                    output_numbers += self._routine_pointer_numbers(info["at_written"], names)
                    counts = [n for n in input_numbers if len(n.places) <= 2 and not isinstance(n.places[0], tuple)]
                    bytes_ = [n for n in counts if len(n.places) == 1]
                    pointers = {p: recognise.PointerName(names[p]) for p in windows}
                blocks = recognise.Blocks(pointers, counts, bytes_, buffers, info["prints"])
            return input_numbers, output_numbers, blocks

        highs = recognise.high_bytes(memory_inputs)
        # (What the flags say only for a routine that compares, not one that
        # works something out, whose flags are by the way)
        compares = self._routine_compares
        return recognise.test(entry if seed is None else seed, run, ["A", "X", "Y"] + memory_inputs, numbers, highs, bool(windows),
                              lambda: compares and not info["indexed"], signs=self._routine_signs,
                              partial_fn=lambda: info["moving_writes"])

    def _routine_windows(self, pointers, info):
        """Scratch areas for the pointers ({pointer: its runtime address}):
        WINDOW bytes each, where nothing's loaded and the runs so far
        haven't read or written anything; or {} if there aren't enough."""
        if self._routine_free is None:
            self._routine_free = []
            for base in range(0x10000 - WINDOW, 0x0fff, -WINDOW):
                if not any(_loaded(address) for address in range(base, base + WINDOW, 16)):
                    self._routine_free.append(base)
        used = info["inputs"] | info["written"]
        free = [base for base in self._routine_free if not any(base <= address < base + WINDOW for address in used)]
        if len(free) < len(pointers):
            return {}
        return dict(zip(pointers, free))

    def _routine_pointer_name(self, pointer, info):
        """How a comment names a pointer in zero page: as the code names its
        low byte, or the name its two bytes' labels share (e.g. 'temp0' for
        temp0_low and temp0_high, see arith6502._NumberName)."""
        import arith6502
        low = classification.get_address8(info["pointer_uses"][pointer] + 1)
        label = session.current().labels.labels.get(RuntimeAddr((pointer + 1) & 0xff))
        names = [name.text for name_list in label.explicit_names.values() for name in name_list] if label is not None else []
        if not names:
            return low
        return arith6502._NumberName([low, names[0]], low, "", pointer)

    @staticmethod
    def _routine_pointer_numbers(keys, names):
        """The numbers in bytes at pointers ('keys': ('at', pointer, offset)
        from the pointer, or ('atY', pointer, offset) from the pointer plus
        Y as the routine was called), e.g. 'the 16 bits at temp0+Y': up to
        four bytes one after another."""
        numbers = []
        key_set = set(keys)
        for kind, pointer, offset in sorted(key_set, key=str):
            for size in (1, 2, 3, 4):
                run = [(kind, pointer, offset + i) for i in range(size)]
                if not all(key in key_set for key in run):
                    break
                what = "the byte" if size == 1 else "the %d bits" % (8 * size)
                where = "+Y" if kind == "atY" else ""
                if offset:
                    where += "%+d" % offset
                numbers.append(recognise.Number(run, utils.LazyString("%s at %s%s", what, names[pointer], where)))
        return numbers

    def _routine_numbers(self, places, names, mixed):
        """The numbers in the places (see the module's docs): each byte,
        bytes of memory next to each other (two to four), and pairs of
        registers; with 'mixed', a register and a byte of memory too (for
        what's left, e.g. a product's low byte in A and its high byte in
        memory)."""
        registers = [place for place in places if isinstance(place, str)]
        addresses = [place for place in places if not isinstance(place, str)]
        numbers = []

        def name_of(place):
            if isinstance(place, str):
                return place
            binary_addr, length = names[place]
            return classification.get_address8(binary_addr + 1) if length == 2 else classification.get_address16(binary_addr + 1)

        for place in places:
            numbers.append(recognise.Number((place,), name_of(place)))
        address_set = set(addresses)
        for address in addresses:
            for size in (2, 3, 4):
                run = [address + i for i in range(size)]
                if not all(a in address_set for a in run):
                    break
                parts = [name_of(a) for a in run]
                bits = " (%d bits)" % (8 * size)
                numbers.append(recognise.Number(run, self._routine_number_name(parts, bits, address)))
        for low in registers:
            for high in registers:
                if low != high:
                    numbers.append(recognise.Number((low, high), "%s:%s" % (high, low)))
        if mixed:
            for register in registers:
                for address in addresses:
                    numbers.append(recognise.Number((register, address), utils.LazyString("%s:%s", name_of(address), register)))
                    numbers.append(recognise.Number((address, register), utils.LazyString("%s:%s", register, name_of(address))))
        return numbers

    @staticmethod
    def _routine_number_name(parts, bits, address):
        """The name of a number in bytes of memory next to each other (their
        names 'parts', low byte first): the name they share (see
        arith6502._NumberName), or the low byte's, with 'bits' after it."""
        import arith6502
        return arith6502._NumberName(parts, utils.LazyString("%s%s", parts[0], bits), bits, address)

    # ********************************************************************************************
    # Running a routine

    def _run_routine(self, entry, values, rng, info, stop=None):
        """Run the subroutine at entry (a binary address) until it returns,
        with A, X and Y, and bytes of memory, as 'values' gives them (any
        other byte of memory it reads before writing, other than a table's
        or the stack's, being a random byte from 'rng'), and the carry and
        V set or clear at random (and Z and N set from A). Notes in 'info' the bytes it reads before
        writing them ('inputs'), the bytes it writes ('written'), and where
        a byte is named as an instruction's operand ('names': {runtime
        address: (binary address, length)}). Returns what it leaves: {'A',
        'X', 'Y', and each byte of memory it read or wrote (not the stack's):
        its value}, or None if it meets something it can't follow (see
        _Failed). With 'stop' (a binary address), the run ends when it gets
        there (not in a subroutine it calls), as at an RTS: for a run of
        code that isn't a subroutine (see random6502.py)."""
        try:
            return self._run_routine_steps(entry, values, rng, info, stop)
        except (_TooLong, _LeftOut):
            return recognise.TOO_LONG
        except _Failed:
            return None

    def _run_routine_steps(self, entry, values, rng, info, stop=None):
        mem = {}
        inputs, written, names = info["inputs"], info["written"], info["names"]
        windows, pointer_uses = info["windows"], info["pointer_uses"]
        at_read, at_written = info["at_read"], info["at_written"]
        # (The pointers at their scratch areas, and the bytes written there)
        for pointer, base in windows.items():
            values[pointer] = base & 0xff
            values[(pointer + 1) & 0xff] = base >> 8
        # (Y as an index into them is small, as callers' is, so that
        # 'iny' doesn't take it past 255 back to 0)
        if windows:
            values["Y"] &= 0x0f
        window_written = {pointer: set() for pointer in windows}
        y0 = values["Y"]
        # (For a run with text, see recognise.find_reads(): the text, and
        # where it starts through each pointer, from the first byte read)
        text = values.get("text")
        text_starts = {}
        # (Or for a run with strings, see recognise.find_strings(): one for
        # each pointer, in the order they're first read through, and what's
        # after the text)
        texts = values.get("texts")
        text_fill = values.get("text_fill", 0x0d)
        text_order = []

        def window(address):
            for pointer, base in windows.items():
                if base <= address < base + WINDOW:
                    return pointer, address - base
            return None
        regs = {"a": values["A"], "x": values["X"], "y": values["Y"], "s": 0xfd}
        # (The lowest the stack went)
        stack_low = [regs["s"]]
        # (Whether X and Y are still as the routine was given them, give or
        # take inx and the like: memory read at an address they give, or
        # through a pointer it's given, means the flags it leaves say
        # something about memory, not just the numbers it's given)
        given = {"x": True, "y": True}
        # (Whether each register's value comes from what the routine's given
        # (registers or memory it reads that isn't a constant), and each
        # byte of memory's, as far as it's followed: a store at an address
        # one gives, e.g. 'ldx count : sta buffer,x', writes where the
        # numbers here can't say, see test()'s partial_fn)
        derived = {"a": True, "x": True, "y": True}
        derived_mem = {}
        last_read = [False]
        # (The byte of memory, not a constant, that X or Y was loaded from,
        # if they're still that give or take INX and the like: a store at
        # a fixed address plus it is into a buffer at an index the routine
        # reads, e.g. 'ldx count : sta buffer,x', kept as ('buffer', the
        # address, the index's address, the offset from where the index
        # was), with ('buffer written', the address, the index's address)
        # the offsets written; and the characters printed by calls to
        # routines that print, e.g. OSWRCH, as 'printed')
        index_from = {"x": None, "y": None}
        buffers = {}
        buffer_addresses = set()
        printed = []
        printers = self._routine_printers()
        exits = self.declared_exits() if printers else {}
        # (Z and N as a load of A would leave them, as a caller's often has)
        flags = {"c": rng.random() < 0.5, "z": values["A"] == 0, "n": values["A"] >= 0x80, "v": rng.random() < 0.5, "d": False, "i": True}
        mode_imm, mode_acc, mode_implied = self.mode_immediate, self.mode_accumulator, self.mode_implied
        mode_zp, mode_zpx, mode_zpy = self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y
        mode_addr, mode_absx, mode_absy = self.mode_addr, self.mode_abs_indexed_x, self.mode_abs_indexed_y
        mode_indx, mode_indy, mode_indzp = self.mode_indexed_indirect, self.mode_indirect_indexed, self.mode_indirect_zp

        def rd(address):
            if address in mem:
                last_read[0] = derived_mem.get(address, True)
                return mem[address]
            last_read[0] = True
            at = window(address) if windows else None
            if at is not None:
                pointer, offset = at
                keys = (("at", pointer, offset), ("atY", pointer, offset - y0))
                value = values.get(keys[0], values.get(keys[1]))
                if text is not None or texts is not None:
                    # (The text, with CRs (or the like) before and after it)
                    if pointer not in text_starts:
                        text_starts[pointer] = offset
                        text_order.append(pointer)
                    chars = text if texts is None else texts[min(text_order.index(pointer), len(texts) - 1)]
                    k = offset - text_starts[pointer]
                    value = chars[k] if 0 <= k < len(chars) else text_fill
                elif value is None:
                    value = rng.randrange(info["small"]) if info["small"] else recognise.random_byte(rng)
                for key in keys:
                    values[key] = value
                    if abs(key[2]) <= MAX_POINTER_OFFSET:
                        at_read.add(key)
                mem[address] = value
                return value
            if 0x100 <= address <= 0x1ff:
                value = 0
                last_read[0] = False
            else:
                value = self._routine_constant(address)
                last_read[0] = value is None
                derived_mem[address] = value is None
                if value is None:
                    value = values.get(address)
                    if value is None:
                        value = rng.randrange(info["small"]) if info["small"] else recognise.random_byte(rng)
                        values[address] = value
                    inputs.add(address)
            mem[address] = value
            return value

        def wr(address, value):
            mem[address] = value
            at = window(address) if windows else None
            if at is not None:
                pointer, offset = at
                window_written[pointer].add(offset)
                for key in (("at", pointer, offset), ("atY", pointer, offset - y0)):
                    if abs(key[2]) <= MAX_POINTER_OFFSET:
                        at_written.add(key)
            elif not 0x100 <= address <= 0x1ff and address not in buffer_addresses:
                written.add(address)

        def address_of(pc, mode, operand):
            if mode == mode_zp or mode == mode_addr:
                names.setdefault(operand, (pc, 2 if mode == mode_zp else 3))
                return operand
            if mode == mode_zpx or mode == mode_absx or mode == mode_indx:
                if given["x"]:
                    info["indexed"] = True
                if mode == mode_indx:
                    p = (operand + regs["x"]) & 0xff
                    return rd(p) | (rd((p + 1) & 0xff) << 8)
                return (operand + regs["x"]) & (0xff if mode == mode_zpx else 0xffff)
            if mode == mode_zpy or mode == mode_absy:
                if given["y"]:
                    info["indexed"] = True
                return (operand + regs["y"]) & (0xff if mode == mode_zpy else 0xffff)
            if mode == mode_indy or mode == mode_indzp:
                pointer_uses.setdefault(operand, pc)
                address = rd(operand) | (rd((operand + 1) & 0xff) << 8)
                if operand in inputs or operand in windows or (mode == mode_indy and given["y"]):
                    info["indexed"] = True
                return (address + regs["y"]) & 0xffff if mode == mode_indy else address
            raise _Failed()

        def nz(value):
            flags["z"] = value == 0
            flags["n"] = value >= 0x80
            return value

        def push(value):
            wr(0x100 + regs["s"], value)
            regs["s"] = (regs["s"] - 1) & 0xff
            stack_low[0] = min(stack_low[0], regs["s"])

        def pull():
            regs["s"] = (regs["s"] + 1) & 0xff
            return rd(0x100 + regs["s"])

        def add(value):
            a, carry = regs["a"], int(flags["c"])
            if flags["d"]:
                low = (a & 0x0f) + (value & 0x0f) + carry
                if low >= 0x0a:
                    low = ((low + 0x06) & 0x0f) + 0x10
                total = (a & 0xf0) + (value & 0xf0) + low
                flags["v"] = bool(~(a ^ value) & (a ^ total) & 0x80)
                if total >= 0xa0:
                    total += 0x60
                flags["c"] = total >= 0x100
                flags["z"] = ((a + value + carry) & 0xff) == 0
                regs["a"] = total & 0xff
                flags["n"] = regs["a"] >= 0x80
            else:
                total = a + value + carry
                flags["v"] = bool(~(a ^ value) & (a ^ total) & 0x80)
                flags["c"] = total > 0xff
                regs["a"] = nz(total & 0xff)

        def subtract(value):
            a, borrow = regs["a"], 1 - int(flags["c"])
            total = a - value - borrow
            flags["v"] = bool((a ^ value) & (a ^ total) & 0x80)
            if flags["d"]:
                low = (a & 0x0f) - (value & 0x0f) - borrow
                if low < 0:
                    low = ((low - 0x06) & 0x0f) - 0x10
                result = (a & 0xf0) - (value & 0xf0) + low
                if result < 0:
                    result -= 0x60
                flags["c"] = total >= 0
                nz(total & 0xff)
                regs["a"] = result & 0xff
            else:
                flags["c"] = total >= 0
                regs["a"] = nz(total & 0xff)

        def shift(mnemonic, value):
            if mnemonic == "asl":
                flags["c"] = value >= 0x80
                return nz((value << 1) & 0xff)
            if mnemonic == "lsr":
                flags["c"] = bool(value & 1)
                return nz(value >> 1)
            if mnemonic == "rol":
                result = ((value << 1) & 0xff) | int(flags["c"])
                flags["c"] = value >= 0x80
                return nz(result)
            result = (value >> 1) | (int(flags["c"]) << 7)
            flags["c"] = bool(value & 1)
            return nz(result)

        pc = entry
        def store_at(pc, mode, operand, value_derived):
            # (The address of a store, noting one the routine's given)
            address = address_of(pc, mode, operand)
            register = "x" if mode in (mode_zpx, mode_absx) else ("y" if mode in (mode_zpy, mode_absy) else None)
            if register is not None and index_from[register] is not None:
                index = index_from[register]
                offset = (address - operand - values[index]) & 0xff
                if 0x100 + regs["s"] < address <= 0x1ff:
                    raise _LeftOut()
                buffers.setdefault((operand, index), {})[offset] = address
                buffer_addresses.add(address)
                info["buffer_names"].setdefault((operand, index), (pc, 2 if mode in (mode_zpx, mode_zpy) else 3))
                # (Which test() takes as part of what the routine does,
                # unless it's a number in decimal)
                derived_mem[address] = value_derived
                return address
            if not (windows and window(address) is not None):
                if ((mode in (mode_zpx, mode_absx, mode_indx) and derived["x"]) or (mode in (mode_zpy, mode_absy, mode_indy) and derived["y"])
                        or (mode in (mode_indy, mode_indzp) and (derived_mem.get(operand, True) or derived_mem.get((operand + 1) & 0xff, True)))):
                    info["moving_writes"] = True
            derived_mem[address] = value_derived
            return address

        depth = 0
        for _ in range(MAX_POINTER_RUN_STEPS if windows else MAX_RUN_STEPS):
            decoded = self._routine_decode(pc)
            if decoded is None:
                raise _Failed()
            mnemonic, mode, operand, length, target = decoded
            next_pc = pc + length
            if pc == stop and depth == 0:
                mnemonic = "rts"
            elif mnemonic in ("jsr", "jmp") and mode == mode_addr and operand in printers:
                info["prints"] = True
                for char in printers[operand][0]:
                    printed.append(regs["a"] if char is None else char)
                # (What it keeps, as its subroutine() says: the rest is
                # anything afterwards)
                preserved = exits.get(RuntimeAddr(operand), (frozenset(),))[0]
                for register in "axy":
                    if register not in preserved:
                        regs[register] = recognise.random_byte(rng)
                        derived[register] = True
                        if register in index_from:
                            index_from[register] = None
                for flag in "nzcv":
                    if flag not in preserved:
                        flags[flag] = rng.random() < 0.5
                if mnemonic == "jsr":
                    pc = next_pc
                    continue
                # (A JMP to it prints, then returns, as a JSR then an RTS)
                mnemonic = "rts"
            if mnemonic in ("lda", "ldx", "ldy"):
                value = operand if mode == mode_imm else rd(address_of(pc, mode, operand))
                regs[mnemonic[2]] = nz(value)
                given[mnemonic[2]] = False
                derived[mnemonic[2]] = mode != mode_imm and last_read[0]
                if mnemonic != "lda":
                    index_from[mnemonic[2]] = operand if mode in (mode_zp, mode_addr) and last_read[0] and operand in values else None
            elif mnemonic in ("sta", "stx", "sty", "stz"):
                wr(store_at(pc, mode, operand, mnemonic != "stz" and derived[mnemonic[2]]), 0 if mnemonic == "stz" else regs[mnemonic[2]])
            elif mnemonic in _BRANCHES:
                flag, taken = _BRANCHES[mnemonic]
                if flags[flag] == taken:
                    next_pc = target
            elif mnemonic in ("adc", "sbc", "and", "ora", "eor", "cmp", "cpx", "cpy", "bit"):
                value = operand if mode == mode_imm else rd(address_of(pc, mode, operand))
                if mnemonic in ("adc", "sbc", "and", "ora", "eor"):
                    derived["a"] = derived["a"] or (mode != mode_imm and last_read[0])
                if mnemonic == "adc":
                    add(value)
                elif mnemonic == "sbc":
                    subtract(value)
                elif mnemonic == "and":
                    regs["a"] = nz(regs["a"] & value)
                elif mnemonic == "ora":
                    regs["a"] = nz(regs["a"] | value)
                elif mnemonic == "eor":
                    regs["a"] = nz(regs["a"] ^ value)
                elif mnemonic == "bit":
                    flags["z"] = (regs["a"] & value) == 0
                    if mode != mode_imm:
                        flags["n"] = value >= 0x80
                        flags["v"] = bool(value & 0x40)
                else:
                    register = regs["a" if mnemonic == "cmp" else mnemonic[2]]
                    flags["c"] = register >= value
                    nz((register - value) & 0xff)
            elif mnemonic in _SHIFTS:
                if mode == mode_acc or mode == mode_implied:
                    regs["a"] = shift(mnemonic, regs["a"])
                else:
                    address = store_at(pc, mode, operand, True)
                    wr(address, shift(mnemonic, rd(address)))
            elif mnemonic in ("inc", "dec"):
                step = 1 if mnemonic == "inc" else -1
                if mode == mode_acc or mode == mode_implied:
                    regs["a"] = nz((regs["a"] + step) & 0xff)
                else:
                    address = store_at(pc, mode, operand, True)
                    wr(address, nz((rd(address) + step) & 0xff))
            elif mnemonic in ("inx", "iny", "dex", "dey"):
                register = mnemonic[2]
                regs[register] = nz((regs[register] + (1 if mnemonic[0] == "i" else -1)) & 0xff)
            elif mnemonic in ("tax", "tay", "txa", "tya", "tsx"):
                regs[mnemonic[2]] = nz(regs[mnemonic[1]])
                given[mnemonic[2]] = False
                derived[mnemonic[2]] = mnemonic != "tsx" and derived[mnemonic[1]]
                if mnemonic[2] in index_from:
                    index_from[mnemonic[2]] = None
            elif mnemonic == "txs":
                regs["s"] = regs["x"]
            elif mnemonic in ("clc", "sec", "cld", "sed", "cli", "sei", "clv"):
                flags[{"clc": "c", "sec": "c", "cld": "d", "sed": "d", "cli": "i", "sei": "i", "clv": "v"}[mnemonic]] = mnemonic[0] == "s"
            elif mnemonic in ("pha", "phx", "phy"):
                push(regs[mnemonic[2]])
            elif mnemonic in ("pla", "plx", "ply"):
                regs[mnemonic[2]] = nz(pull())
                given[mnemonic[2]] = False
                derived[mnemonic[2]] = True
                if mnemonic[2] in index_from:
                    index_from[mnemonic[2]] = None
            elif mnemonic == "php":
                push((flags["n"] << 7) | (flags["v"] << 6) | 0x30 | (flags["d"] << 3) | (flags["i"] << 2) | (flags["z"] << 1) | int(flags["c"]))
            elif mnemonic == "plp":
                value = pull()
                for bit, flag in ((7, "n"), (6, "v"), (3, "d"), (2, "i"), (1, "z"), (0, "c")):
                    flags[flag] = bool(value & (1 << bit))
            elif mnemonic in ("tsb", "trb"):
                address = store_at(pc, mode, operand, True)
                value = rd(address)
                flags["z"] = (regs["a"] & value) == 0
                wr(address, value | regs["a"] if mnemonic == "tsb" else value & ~regs["a"] & 0xff)
            elif mnemonic == "jsr":
                if target is None or depth >= MAX_CALL_DEPTH:
                    raise _Failed()
                back = int(movemanager.b2r(BinaryAddr(pc + 2)))
                push(back >> 8)
                push(back & 0xff)
                depth += 1
                next_pc = target
            elif mnemonic == "rts":
                if depth == 0:
                    left = {}
                    for address, value in mem.items():
                        at = window(address) if windows else None
                        if at is not None:
                            pointer, offset = at
                            left[("at", pointer, offset)] = value
                            left[("atY", pointer, offset - y0)] = value
                        elif not 0x100 <= address <= 0x1ff and address not in buffer_addresses:
                            left[address] = value
                    for pointer, offsets in window_written.items():
                        left[("written", pointer)] = frozenset(offsets)
                    for pointer, start in text_starts.items():
                        left[("text read", pointer)] = start
                        left[("text order", pointer)] = text_order.index(pointer)
                    for (base, index), offsets in buffers.items():
                        # (Nor where its stack was, after it wrote there)
                        if any(0x100 + stack_low[0] < address <= 0x1ff for address in offsets.values()):
                            raise _LeftOut()
                        for offset, address in offsets.items():
                            left[("buffer", base, index, offset)] = mem[address]
                        left[("buffer written", base, index)] = frozenset(offsets)
                        info["buffers"].add((base, index))
                    if printers:
                        left["printed"] = tuple(printed)
                    left.update({"A": regs["a"], "X": regs["x"], "Y": regs["y"]})
                    left.update({("flag", "c"): int(flags["c"]), ("flag", "z"): int(flags["z"]), ("flag", "n"): int(flags["n"])})
                    return left
                low = pull()
                back = ((pull() << 8) | low) + 1
                next_pc = movemanager.r2b(RuntimeAddr(back & 0xffff))[0]
                if next_pc is None:
                    raise _Failed()
                depth -= 1
            elif mnemonic in ("jmp", "bra"):
                if target is None:
                    raise _Failed()
                next_pc = target
            elif mnemonic != "nop":
                raise _Failed()
            pc = next_pc
        raise _TooLong()
