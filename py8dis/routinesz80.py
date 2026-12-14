"""
Recognising whole routines by testing them (Z80)

RoutinesZ80, which cpuz80.CpuZ80 inherits, runs each small subroutine (see
comment_routines()) many times, with random values in what it reads, and
says what it works out if that's a well-known calculation (see
recognise.py), on a line after its label, e.g. 'Set HL to HL * DE' before
the Spectrum ROM's HL-MULT, or 'Divide HL by C, giving the quotient in HL
and the remainder in A'.

A subroutine is tried if it's called (with CALL, or RST), its code (with
the subroutines it calls) is at most MAX_ROUTINE_INSTRUCTIONS
instructions, it has a shift or rotate (or doubles with 'add hl,hl' or
'add a,a') and an addition or subtraction, or a loop that stores through
a register pair, or (in at most MAX_COMPARE_INSTRUCTIONS, and storing
nothing but on the stack) a CP, SUB or SBC (for the flags it leaves), or
(in as many, without LDIR and the like) a SUB, SBC or NEG (e.g. to negate
a number, or make it positive), or arithmetic or logic (AND, OR, XOR,
DAA, an addition or subtraction, or a shift) and it prints or (in as
many) stores through a register pair (e.g. a number in hex), or (in as
many, without LDIR and the like) it has a loop that reads through a
register pair (e.g. for a string's length); and it
doesn't call anything outside the binary (but for a routine that prints,
see printsz80.add_print_routine(): a CALL, RST or JP to it, or running on
into it, or into where it jumps to if it starts with a JP (as the
Spectrum's RST $10 does), prints, and returns, with A, the flags and the
registers it changes random after it), or use IN, OUT, HALT, DI or EI.
What it prints, and writes through a register pair, can be a number in
decimal or hex (see recognise.find_digits()). Signed tests (see recognise.py)
are only tried, and runs made with more negative numbers, for a routine
that tests a sign (a jump, call or return on M, P, PE or PO, or 'bit
7'). A register pair (or IX or IY) it reads or writes through is given a
scratch area of its own, whose bytes are numbers (e.g. 'the 16 bits at
HL') and blocks it can copy or fill (not with LDIR and the like, whose
loops say so); and what it leaves includes the carry, zero and sign flags
(which are only looked at for a routine that compares, one tried for its
CP, SUB or SBC, and that doesn't read or write through a register pair
it's given, so that they say something about the numbers it's given). Each
CALL or RST to a routine that's recognised gets its comment too, with the
values the CPU state knows the registers it takes have there (see
_routine_call_name()); and it's named from what it does, if nothing else
names it (see recognise.add_label_name()). It's run by _run_routine(), an interpreter for the Z80's instructions (the
documented ones). What it reads is the registers (both sets, and IX and IY), and the
bytes of memory it reads before writing them, other than those the binary
holds that the program never stores to (tables) and the stack; what it
leaves is the registers and the bytes it writes. A number is a register,
a register pair (e.g. 'HL', or "HL'" for the other set's), two register
pairs ('DE:HL', with DE the high word, "HL':HL", or "HL:HL'", as BBC
BASIC keeps its 32-bit integers), or bytes of memory
next to each other (two to four), low byte first. Bytes of memory are
named as the code names them ('ld hl,(total)': 'total', and the byte after
it 'total+1').
"""

import classification
import disassembly
import idiomsz80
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
# (A routine that only compares, without shifts and additions, or a loop
# that stores through a pointer, is tried if it's at most this)
MAX_COMPARE_INSTRUCTIONS = 40
MAX_RUN_STEPS = 2000
MAX_INPUT_BYTES = 10
# (A routine that writes more bytes than this, e.g. to clear the screen, isn't
# a calculation)
MAX_WRITTEN_BYTES = 32
MAX_CALL_DEPTH = 8
# (Runs with pointers, see _routine_windows(), which may copy a few blocks)
MAX_POINTER_RUN_STEPS = 6000

# The size of the scratch area for each pointer (see
# RoutinesZ80._routine_windows()), and how far from its start the bytes at
# it can be numbers
WINDOW = 0x1000

# Where the stack the runs use goes down to (see _run_routine()), from
# $ff10, which no scratch area is in
STACK_LOW = 0xfe00
MAX_POINTER_OFFSET = 7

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

_REGISTERS = ("a", "b", "c", "d", "e", "h", "l")
_PAIRS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
_SHIFTS = ("rla", "rra", "rlca", "rrca", "rl", "rr", "rlc", "rrc", "sla", "sra", "srl", "sll", "sl1")
_ADDITIONS = ("add", "adc", "sub", "sbc")
_CONDITIONS = {"nz": ("z", False), "z": ("z", True), "nc": ("cy", False), "c": ("cy", True),
               "po": ("pv", False), "pe": ("pv", True), "p": ("s", False), "m": ("s", True)}

# The places of the registers (both sets): the keys in what a run reads and
# leaves
_PLACES = ("A", "B", "C", "D", "E", "H", "L", "A'", "B'", "C'", "D'", "E'", "H'", "L'", "IXH", "IXL", "IYH", "IYL")


class _Failed(Exception):
    """A run meets something it can't follow."""
    pass


class _TooLong(Exception):
    """A run takes more than MAX_RUN_STEPS instructions."""
    pass


def _new_info(windows):
    """What runs note (see RoutinesZ80._run_routine()), with the scratch
    areas for pointers ('windows', {register pair: runtime address})."""
    return {"inputs": set(), "written": set(), "names": {}, "pointer_uses": set(), "windows": windows,
            "at_read": set(), "at_written": set(), "small": 0, "prints": False}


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
    """Whether the routine at entry, which reads through register pairs,
    can be run with strings there (see recognise._string_runs()): most of a
    few runs not taking too long."""
    import random
    results = recognise._string_runs(run, places, random.Random(entry ^ 0x5151), (), PROBE_RUNS * 2)
    return results is not None and len(results) >= PROBE_RUNS


def _loaded(runtime_addr):
    """Whether the binary has anything loaded at a runtime address."""
    binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
    return binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr)


# The places of each register pair's bytes, low byte first
_PAIR_PLACES = {"bc": ("C", "B"), "de": ("E", "D"), "hl": ("L", "H"), "ix": ("IXL", "IXH"), "iy": ("IYL", "IYH")}


def _pointer_numbers(keys):
    """The numbers in bytes at pointers ('keys': ('at', register pair,
    offset)), e.g. 'the 16 bits at HL' or 'the byte at IX-3': up to four
    bytes one after another."""
    numbers = []
    key_set = set(keys)
    for kind, pair, offset in sorted(key_set, key=str):
        for size in (1, 2, 3, 4):
            run = [(kind, pair, offset + i) for i in range(size)]
            if not all(key in key_set for key in run):
                break
            what = "the byte" if size == 1 else "the %d bits" % (8 * size)
            where = pair.upper() + ("%+d" % offset if offset else "")
            numbers.append(recognise.Number(run, "%s at %s" % (what, where)))
    return numbers


def _parity(value):
    return bin(value).count("1") % 2 == 0


class RoutinesZ80:
    """Recognising subroutines by testing them (see the module's docs)."""

    def comment_routines(self):
        """Comment each subroutine that's recognised (see the module's
        docs), and each CALL or RST to one, with what's known there (see
        _routine_call_name()). It's named from what it does, if nothing else
        names it (see recognise.add_label_name())."""
        import cpuz80
        classifications = session.current().classifications.classifications
        callees = set()
        calls = []
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if target is not None:
                        callees.add(target)
                        calls.append((binary_addr, target))
                binary_addr += c.length()
        if not callees:
            return
        self._routine_written = self._print_written_addresses()
        self._routine_decoded = {}
        self._routine_printers_cache = None
        self._routine_constants = {}
        self._routine_free = None
        recognised = {}
        for entry in sorted(callees):
            if not self._routine_candidate(entry):
                continue
            text = self._recognise_routine(entry)
            text = recognise.confirmed(text, lambda k, found: self._recognise_routine(entry, seed=entry ^ (0x5eed + k), verify=found))
            if text is not None:
                recognised[entry] = text
                disassembly.comment_binary(BinaryAddr(entry), text, word_wrap=True, indent=1,
                                           align=Align.AFTER_LABEL, auto_generated=True)
                recognise.add_label_name(entry, text)
        titled = recognise.titled_subroutines()
        for call, target in calls:
            # (Not a call commented with what it prints, see printsz80.py,
            # nor one to a routine that does more than what's found: the
            # call would say only part of what it does, or what it does for
            # numbers up to a limit, which a call may not keep to; nor one to
            # a routine the control file gives a title, which says it)
            if (target in recognised and call not in self.print_calls_commented and not recognised[target].partial
                    and not recognised[target].limited
                    and int(movemanager.b2r(BinaryAddr(target))) not in titled):
                text = recognised[target].renamed(lambda number: self._routine_call_name(call, number),
                                                  lambda pair: self._routine_call_pair(call, pair))
                disassembly.comment_binary(BinaryAddr(call), recognised[target] if text is None else text, word_wrap=True,
                                           indent=1, align=Align.AFTER_LABEL, auto_generated=True)

    def _routine_call_name(self, call, number):
        """How the comment for the CALL (or RST) at call (a binary address)
        to a recognised subroutine names a number in registers that it
        takes, if the CPU state knows its value there: (the value, its
        text: for a register pair, the operand of the 'ld rr,nn' that loaded
        it, if there is one, e.g. a label, otherwise a number, e.g. '$0a');
        or None if it doesn't."""
        if not all(place in _PLACES and "'" not in place for place in number.places):
            return None
        state = self.state_before(call)
        value = number.value({place: state[place.lower()] for place in number.places})
        if value is None:
            return None
        pair = next((p for p, places in _PAIR_PLACES.items() if places == number.places), None)
        return value, (recognise.number_text(value) if pair is None else self._value_text(call, pair, value))

    def _routine_call_pair(self, call, pair):
        """How the comment for a call names the value of a register pair
        (e.g. 'hl'), if the CPU state knows it (see _routine_call_name()),
        or None."""
        known = self._routine_call_name(call, recognise.Number(_PAIR_PLACES[pair], pair))
        return None if known is None else known[1]

    def _routine_candidate(self, entry):
        """Whether the subroutine at entry (a binary address) is worth
        running (see the module's docs), noting what it uses (in
        _routine_uses), whether it's a short one that compares and stores
        nothing (in _routine_compares), and whether it tests a sign (in
        _routine_signs)."""
        import cpuz80
        seen = set()
        todo = [entry]
        shifts = additions = compares = subtracts = signs = logic = prints = False
        pointer_store = loop = stores = pointer_read = False
        uses = set()
        printers = self._routine_printers()
        outside = self._routine_outside_printers()
        while todo:
            binary_addr = todo.pop()
            if binary_addr in seen:
                continue
            seen.add(binary_addr)
            if len(seen) > MAX_ROUTINE_INSTRUCTIONS:
                return False
            if binary_addr in printers:
                # (A routine that prints, e.g. RST $10: what it prints is
                # what the routine leaves, see _run_routine(); not one that
                # is one)
                if binary_addr == entry:
                    return False
                prints = True
                continue
            decoded = self._routine_decode(binary_addr)
            if decoded is None:
                return False
            mnemonic, operands, length, kind, parts, target = decoded
            if mnemonic == "exx" or operands == ["af", "af'"]:
                uses.add("other")
            if mnemonic == "ld" and operands and operands[0] in ("(hl)", "(de)", "(bc)", "(Index)"):
                pointer_store = True
            elif operands and operands[-1] in ("(hl)", "(de)", "(bc)", "(Index)"):
                pointer_read = True
            if mnemonic in ("ldi", "ldd", "ldir", "lddr"):
                uses.add("block")
            if (mnemonic in ("ldi", "ldd", "ldir", "lddr") or (operands and operands[-1 if mnemonic in ("set", "res") else 0].startswith("(")
                                                               and operands[0] != "(sp)" and mnemonic not in ("cp", "bit", "jp", "out"))):
                stores = True
            if any(operand in ("ix", "iy", "ixh", "ixl", "iyh", "iyl") for operand in operands) or "Index" in parts:
                uses.add("index")
            if mnemonic in ("in", "out", "halt", "di", "ei", "ini", "inir", "ind", "indr", "outi", "otir", "outd", "otdr", "reti", "retn", "im"):
                return False
            if mnemonic in _SHIFTS or operands in (["hl", "hl"], ["a", "a"], ["ix", "ix"], ["iy", "iy"]) and mnemonic in ("add", "adc"):
                shifts = True
            if mnemonic in _ADDITIONS:
                additions = True
            if mnemonic in ("cp", "sub", "sbc"):
                compares = True
            if mnemonic in ("and", "or", "xor", "daa"):
                logic = True
            if mnemonic in ("sub", "sbc", "neg"):
                subtracts = True
            if (mnemonic in ("jp", "call", "ret") and operands and operands[0] in ("m", "p", "pe", "po")) or (
                    mnemonic == "bit" and operands and operands[0] == "7"):
                signs = True
            if kind == cpuz80.FLOW_JP_IND:
                return False
            if parts.get("runtime_target") in outside and kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC, cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                # (A routine outside the binary that prints, e.g. RST $10;
                # a JP to it prints, then returns)
                prints = True
                if kind != cpuz80.FLOW_JP:
                    todo.append(binary_addr + length)
                continue
            if kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR, cpuz80.FLOW_JR_CC, cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                if target is None or self._routine_decode(target) is None:
                    return False
                if kind not in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST) and target <= binary_addr:
                    loop = True
                todo.append(target)
                if kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
                    continue
            if kind == cpuz80.FLOW_RET and not operands:
                continue
            todo.append(binary_addr + length)
        self._routine_uses = uses
        short = len(seen) <= MAX_COMPARE_INSTRUCTIONS
        self._routine_compares = compares and short and not stores
        self._routine_signs = signs
        # (A short one that subtracts or negates, e.g. to negate a number, or
        # make it positive; or one that prints, or a short one that stores
        # through a register pair, working out what, e.g. a number in hex)
        works_out = shifts or additions or logic
        return ((shifts and additions) or (pointer_store and loop) or self._routine_compares
                or (subtracts and short and "block" not in uses) or (works_out and (prints or (pointer_store and short)))
                # (Or a short loop that reads through a register pair, e.g.
                # for a string's length)
                or (pointer_read and loop and short and "block" not in uses))

    def _routine_outside_printers(self):
        """The routines that print (see printsz80.add_print_routine()) that
        aren't in the binary, as {runtime address: (what a call prints, the
        registers it changes)}: e.g. RST $10 for a program for the
        Spectrum."""
        return {runtime_addr: (chars, changes)
                for runtime_addr, (chars, _, changes) in session.current().extras.get("print_routines_z80", {}).items()
                if self._routine_in_binary(runtime_addr) is None}

    def _routine_in_binary(self, runtime_addr):
        """The binary address of a runtime address, if the binary has code
        or data there, else None."""
        binary_addr = movemanager.r2b(RuntimeAddr(runtime_addr))[0]
        if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
            return None
        return binary_addr

    def _routine_printers(self):
        """The routines that print in the binary (see
        printsz80.add_print_routine()), as {binary address: (what a call
        prints, the registers it changes)}: also where one goes on to, if it
        starts with a JP (e.g. the Spectrum's RST $10, at PRINT-A-2, which
        OUT-CODE runs on into)."""
        if getattr(self, "_routine_printers_cache", None) is not None:
            return self._routine_printers_cache
        import cpuz80
        printers = {}
        for runtime_addr, (chars, _, changes) in session.current().extras.get("print_routines_z80", {}).items():
            binary_addr = self._routine_in_binary(runtime_addr)
            if binary_addr is None:
                continue
            printers[binary_addr] = (chars, changes)
            decoded = self._routine_decode(binary_addr)
            if decoded is not None and decoded[3] == cpuz80.FLOW_JP and len(decoded[1]) == 1 and decoded[5] is not None:
                printers.setdefault(decoded[5], (chars, changes))
        self._routine_printers_cache = printers
        return printers

    def _routine_decode(self, binary_addr):
        """The instruction at binary_addr, for running it: (mnemonic, its
        operands (e.g. ['a', '(Index)'], with an operand part shown as its
        kind's name), length, kind (cpuz80.FLOW_NEXT etc.), its parts' values
        ({kind's name: value}: 'Imm8', 'Imm16' and 'Addr' values,
        'Index' (register, displacement)), the binary address it jumps or
        calls to (or None)), or None if it isn't one. A jump's or call's
        parts also have 'runtime_target', where it goes as a runtime
        address."""
        import cpuz80
        if binary_addr in self._routine_decoded:
            return self._routine_decoded[binary_addr]
        decoded = None
        if 0 <= binary_addr < 0x10000:
            c = classification.get_classification(binary_addr)
            if isinstance(c, self.Opcode):
                memory_binary = session.current().memory.binary
                text = "".join(x if isinstance(x, str) else type(x).__name__ for x in c.operands)
                operands = text.split(",") if text else []
                parts = {}
                for x in c.operands:
                    if isinstance(x, cpuz80.Imm8):
                        parts["Imm8"] = memory_binary[binary_addr + x.offset]
                    elif isinstance(x, (cpuz80.Imm16, cpuz80.Addr)):
                        parts[type(x).__name__] = memorymanager.get_u16_binary(binary_addr + x.offset)
                        parts["offset"] = x.offset
                    elif isinstance(x, cpuz80.Index):
                        d = memory_binary[binary_addr + x.offset]
                        parts["Index"] = (x.register, d - 256 if d >= 128 else d)
                target = None
                if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR, cpuz80.FLOW_JR_CC, cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                    runtime_target = c.target(BinaryAddr(binary_addr))
                    # (Where it goes as a runtime address too, e.g. a
                    # routine that prints outside the binary)
                    parts["runtime_target"] = int(runtime_target)
                    target = movemanager.r2b(runtime_target)[0]
                decoded = (c.mnemonic, operands, c.length(), c.kind, parts, target)
        self._routine_decoded[binary_addr] = decoded
        return decoded

    def _routine_constant(self, runtime_addr):
        """The byte the binary holds at a runtime address, if the program
        never stores to it (so it's part of a table, say), else None."""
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

    def _recognise_routine(self, entry, seed=None, verify=None):
        """The comment for the subroutine at entry, if it's recognised (see
        recognise.test(), with the seed 'seed', or entry), else None (or with
        'verify', what a test found, which of it holds in more runs, see
        recognise.verify()). A few runs first find what it reads;
        if it reads or writes through a register pair (or IX or IY) it's
        given, the rest of the runs have the pair at a scratch area of its
        own (see _routine_windows()), and the bytes there are numbers too
        (e.g. 'the 16 bits at HL'), and blocks to copy or fill (see
        recognise.find_blocks(); not for a routine with LDIR and the like,
        whose loops say that)."""
        info = _new_info({})
        run = lambda values, rng: self._run_routine(entry, values, rng, info)
        probed = _probe(entry, run, _PLACES, info, self._routine_compares, self._routine_signs)
        pointers = sorted(info["pointer_uses"])
        windows = self._routine_windows(pointers, info) if pointers else {}
        if not probed and not windows:
            return None
        if windows:
            info = _new_info(windows)
            # (Or with strings there, for one that reads up to an end, e.g.
            # a 0, which random bytes seldom have, so that most runs take
            # too long)
            if not _probe(entry, run, _PLACES, info, self._routine_compares, self._routine_signs) and not _string_probe(
                    entry, run, _PLACES):
                return None
        info["small"] = 0
        uses = self._routine_uses
        memory_inputs = sorted(address for address in info["inputs"] if address in info["names"])
        if len(memory_inputs) > MAX_INPUT_BYTES or len(info["written"]) > MAX_WRITTEN_BYTES:
            return None

        def numbers():
            inputs = sorted(address for address in info["inputs"] if address in info["names"])
            written = sorted(address for address in info["written"] if address in info["names"])
            if len(inputs) > MAX_INPUT_BYTES:
                return [], [], None
            input_numbers = self._routine_numbers(inputs, info["names"], uses, windows)
            output_numbers = self._routine_numbers(written, info["names"], uses, windows)
            blocks = None
            if windows:
                input_numbers += _pointer_numbers(info["at_read"])
                output_numbers += _pointer_numbers(info["at_written"])
                if "block" not in uses:
                    counts = [n for n in input_numbers if len(n.places) <= 2 and not isinstance(n.places[0], tuple)]
                    bytes_ = [n for n in counts if len(n.places) == 1]
                    blocks = recognise.Blocks({pair: pair.upper() for pair in windows}, counts, bytes_, prints=info["prints"])
            if blocks is None and info["prints"]:
                blocks = recognise.Blocks({}, [], [], prints=True)
            return input_numbers, output_numbers, blocks

        highs = {"B", "D", "H", "B'", "D'", "H'", "IXH", "IYH"} | recognise.high_bytes(memory_inputs)
        # (What the flags say only for a routine that compares, not one that
        # works something out, whose flags are by the way)
        compares = self._routine_compares
        if verify is not None:
            return recognise.verify(seed, run, list(_PLACES) + memory_inputs, numbers, verify, highs, bool(windows),
                                    self._routine_signs)
        return recognise.test(entry if seed is None else seed, run, list(_PLACES) + memory_inputs, numbers, highs, bool(windows), lambda: compares and not info["pointer_uses"], "the sign flag",
                              self._routine_signs)

    def _routine_windows(self, pointers, info):
        """Scratch areas for the pointers ({register pair: its runtime
        address}): WINDOW bytes each, where nothing's loaded and the runs so
        far haven't read or written anything, below the stack (see
        STACK_LOW); or {} if there aren't enough."""
        if self._routine_free is None:
            self._routine_free = []
            for base in range(0x10000 - WINDOW, 0x0fff, -WINDOW):
                if base + WINDOW <= STACK_LOW and not any(_loaded(address) for address in range(base, base + WINDOW, 16)):
                    self._routine_free.append(base)
        used = info["inputs"] | info["written"]
        free = [base for base in self._routine_free if not any(base <= address < base + WINDOW for address in used)]
        if len(free) < len(pointers):
            return {}
        return dict(zip(pointers, free))

    def _routine_numbers(self, addresses, names, uses, windows):
        """The numbers (see the module's docs) in the registers and the bytes
        of memory at 'addresses' (not in register pairs that are pointers,
        'windows')."""
        numbers = [number for number in self._routine_all_numbers(addresses, names, uses)
                   if not any(place in _PAIR_PLACES[pair] for pair in windows for place in number.places)]
        return numbers

    def _routine_all_numbers(self, addresses, names, uses):
        """The numbers (see _routine_numbers())."""
        # (The other set's registers, and IX and IY, only if the routine uses
        # them, see _routine_candidate())
        other = "other" in uses
        numbers = [recognise.Number((place,), place) for place in ("A", "B", "C", "D", "E", "H", "L")]
        for name in ("BC", "DE", "HL"):
            numbers.append(recognise.Number((name[1], name[0]), name))
            if other:
                numbers.append(recognise.Number((name[1] + "'", name[0] + "'"), name + "'"))
        if "index" in uses:
            numbers.append(recognise.Number(("IXL", "IXH"), "IX"))
            numbers.append(recognise.Number(("IYL", "IYH"), "IY"))
        for low, high in (("HL", "DE"), ("DE", "HL"), ("HL", "HL'"), ("DE", "DE'"), ("BC", "BC'"),
                          ("HL'", "HL"), ("DE'", "DE"), ("BC'", "BC")):
            if "'" in low + high and not other:
                continue
            places = (low[1] + low[2:], low[0] + low[2:], high[1] + high[2:], high[0] + high[2:])
            numbers.append(recognise.Number(places, "%s:%s" % (high, low)))
        address_set = set(addresses)
        for address in addresses:
            numbers.append(recognise.Number((address,), names[address]))
            for size in (2, 3, 4):
                run = [address + i for i in range(size)]
                if not all(a in address_set and a in names for a in run):
                    break
                parts = [names[a] for a in run]
                bits = " (%d bits)" % (8 * size)
                numbers.append(recognise.Number(run, self._routine_number_name(parts, bits, address)))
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

    def _run_routine(self, entry, values, rng, info):
        """Run the subroutine at entry (a binary address) until it returns,
        with the registers, and bytes of memory, as 'values' gives them (any
        other byte of memory it reads before writing, other than a table's
        or the stack's, being a random byte from 'rng'), the carry set or
        clear at random and Z and S set from A. Notes in 'info' the bytes it
        reads before writing them ('inputs'), the bytes it writes
        ('written'), and how each byte read or written with a 16-bit
        address in the instruction is named ('names': {runtime address: its
        name}). Returns what it leaves: {each register's place (see
        _PLACES), and each byte of memory it read or wrote (not the
        stack's): its value}, or None if it meets something it can't follow
        (see _Failed)."""
        try:
            return self._run_routine_steps(entry, values, rng, info)
        except _TooLong:
            return recognise.TOO_LONG
        except _Failed:
            return None

    def _run_routine_steps(self, entry, values, rng, info):
        import cpuz80
        mem = {}
        inputs, written, names = info["inputs"], info["written"], info["names"]
        windows, pointer_uses = info["windows"], info["pointer_uses"]
        at_read, at_written = info["at_read"], info["at_written"]
        # (The pointers at their scratch areas, and the bytes written there;
        # and where the pairs start, to see which are pointers)
        for pair, base in windows.items():
            low, high = _PAIR_PLACES[pair]
            values[low], values[high] = base & 0xff, base >> 8
        window_written = {pair: set() for pair in windows}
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
        starts = {pair: (values[high] << 8) | values[low] for pair, (low, high) in _PAIR_PLACES.items()}

        def window(address):
            for pair, base in windows.items():
                if base <= address < base + WINDOW:
                    return pair, address - base
            return None

        def note_pointer(pair, address):
            if 0 <= (address - starts[pair]) & 0xffff < 256 or (pair in ("ix", "iy") and (starts[pair] - address) & 0xffff <= 128):
                pointer_uses.add(pair)
        regs = {"a": values["A"], "b": values["B"], "c": values["C"], "d": values["D"], "e": values["E"],
                "h": values["H"], "l": values["L"], "ixh": values["IXH"], "ixl": values["IXL"],
                "iyh": values["IYH"], "iyl": values["IYL"]}
        other = {"a": values["A'"], "b": values["B'"], "c": values["C'"], "d": values["D'"], "e": values["E'"],
                 "h": values["H'"], "l": values["L'"], "f": 0}
        flags = {"s": regs["a"] >= 0x80, "z": regs["a"] == 0, "h": False, "pv": False, "n": False, "cy": rng.random() < 0.5}
        sp = [0xff00]
        stack_low = STACK_LOW

        def is_stack(address):
            return stack_low <= address < 0xff10

        def rd(address):
            if address in mem:
                return mem[address]
            at = window(address) if windows else None
            if at is not None:
                key = ("at",) + at
                value = values.get(key)
                if text is not None or texts is not None:
                    # (The text, with CRs (or the like) before and after it)
                    if at[0] not in text_starts:
                        text_starts[at[0]] = at[1]
                        text_order.append(at[0])
                    chars = text if texts is None else texts[min(text_order.index(at[0]), len(texts) - 1)]
                    k = at[1] - text_starts[at[0]]
                    value = chars[k] if 0 <= k < len(chars) else text_fill
                    values[key] = value
                elif value is None:
                    value = rng.randrange(info["small"]) if info["small"] else recognise.random_byte(rng)
                    values[key] = value
                if abs(at[1]) <= MAX_POINTER_OFFSET:
                    at_read.add(key)
                mem[address] = value
                return value
            if is_stack(address):
                value = 0
            else:
                value = self._routine_constant(address)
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
                window_written[at[0]].add(at[1])
                if abs(at[1]) <= MAX_POINTER_OFFSET:
                    at_written.add(("at",) + at)
            elif not is_stack(address):
                written.add(address)

        def pair(name):
            high, low = _PAIRS[name] if name in _PAIRS else (None, None)
            if name == "sp":
                return sp[0]
            return (regs[high] << 8) | regs[low]

        def set_pair(name, value):
            value &= 0xffff
            if name == "sp":
                sp[0] = value
                return
            high, low = _PAIRS[name]
            regs[high], regs[low] = value >> 8, value & 0xff

        def name_memory(binary_addr, parts, size):
            if "Addr" in parts:
                address = parts["Addr"]
                name = classification.get_address16(BinaryAddr(binary_addr + parts["offset"]))
                names.setdefault(address, name)
                if size == 2:
                    names.setdefault((address + 1) & 0xffff, utils.LazyString("%s+1", name))

        def address_of(operand, parts):
            if operand in ("(hl)", "(de)", "(bc)"):
                address = pair(operand[1:3])
                note_pointer(operand[1:3], address)
                return address
            if operand == "(Addr)":
                return parts["Addr"]
            if operand == "(Index)":
                register, d = parts["Index"]
                address = (pair(register) + d) & 0xffff
                note_pointer(register, address)
                return address
            raise _Failed()

        def get8(operand, parts, binary_addr):
            if operand in regs:
                return regs[operand]
            if operand == "Imm8":
                return parts["Imm8"]
            if operand.startswith("("):
                name_memory(binary_addr, parts, 1)
                return rd(address_of(operand, parts))
            raise _Failed()

        def set8(operand, parts, binary_addr, value):
            if operand in regs:
                regs[operand] = value & 0xff
                return
            if operand.startswith("("):
                name_memory(binary_addr, parts, 1)
                wr(address_of(operand, parts), value & 0xff)
                return
            raise _Failed()

        def szp(value):
            flags["s"] = value >= 0x80
            flags["z"] = value == 0
            flags["pv"] = _parity(value)

        def add8(value, carry):
            a = regs["a"]
            total = a + value + carry
            flags["h"] = (a & 0x0f) + (value & 0x0f) + carry > 0x0f
            flags["pv"] = bool(~(a ^ value) & (a ^ total) & 0x80)
            flags["n"] = False
            flags["cy"] = total > 0xff
            result = total & 0xff
            flags["s"], flags["z"] = result >= 0x80, result == 0
            return result

        def sub8(value, carry):
            a = regs["a"]
            total = a - value - carry
            flags["h"] = (a & 0x0f) < (value & 0x0f) + carry
            flags["pv"] = bool((a ^ value) & (a ^ total) & 0x80)
            flags["n"] = True
            flags["cy"] = total < 0
            result = total & 0xff
            flags["s"], flags["z"] = result >= 0x80, result == 0
            return result

        def rotate(mnemonic, value):
            carry = int(flags["cy"])
            if mnemonic in ("rlc", "rlca"):
                result, out = ((value << 1) | (value >> 7)) & 0xff, value >> 7
            elif mnemonic in ("rl", "rla"):
                result, out = ((value << 1) | carry) & 0xff, value >> 7
            elif mnemonic in ("rrc", "rrca"):
                result, out = ((value >> 1) | (value << 7)) & 0xff, value & 1
            elif mnemonic in ("rr", "rra"):
                result, out = (value >> 1) | (carry << 7), value & 1
            elif mnemonic == "sla":
                result, out = (value << 1) & 0xff, value >> 7
            elif mnemonic in ("sll", "sl1"):
                result, out = ((value << 1) | 1) & 0xff, value >> 7
            elif mnemonic == "sra":
                result, out = (value >> 1) | (value & 0x80), value & 1
            else:
                result, out = value >> 1, value & 1
            flags["cy"] = bool(out)
            flags["h"] = flags["n"] = False
            if mnemonic not in ("rlca", "rla", "rrca", "rra"):
                szp(result)
            return result

        def push(value):
            sp[0] = (sp[0] - 2) & 0xffff
            wr(sp[0], value & 0xff)
            wr((sp[0] + 1) & 0xffff, (value >> 8) & 0xff)

        def pop():
            value = rd(sp[0]) | (rd((sp[0] + 1) & 0xffff) << 8)
            sp[0] = (sp[0] + 2) & 0xffff
            return value

        def f_byte():
            return ((flags["s"] << 7) | (flags["z"] << 6) | (flags["h"] << 4) | (flags["pv"] << 2) | (flags["n"] << 1) | int(flags["cy"]))

        def set_f(value):
            flags.update(s=bool(value & 0x80), z=bool(value & 0x40), h=bool(value & 0x10), pv=bool(value & 4),
                         n=bool(value & 2), cy=bool(value & 1))

        def condition(name):
            flag, value = _CONDITIONS[name]
            return flags[flag] == value

        pc = entry
        depth = 0
        printers = self._routine_printers()
        outside = self._routine_outside_printers()
        printed = []

        def do_print(printer):
            # (What a routine that prints prints, then the registers it
            # changes, A and the flags anything)
            chars_fn, changes = printer
            chars = chars_fn(dict(regs), rd)
            if chars is None or None in chars:
                raise _Failed()
            printed.extend(chars)
            info["prints"] = True
            for register in ("a",) + tuple(changes):
                regs[register] = recognise.random_byte(rng)
            for flag in flags:
                flags[flag] = rng.random() < 0.5

        ret = ("ret", [], 1, cpuz80.FLOW_RET, {}, None)
        # (A step for each time round LDIR and the like, too)
        steps = MAX_POINTER_RUN_STEPS if windows else MAX_RUN_STEPS
        while steps > 0:
            steps -= 1
            if pc in printers:
                # (A routine in the binary that prints, reached by a CALL,
                # RST or JP, or run on into: it prints, then returns)
                do_print(printers[pc])
                decoded = ret
            else:
                decoded = self._routine_decode(pc)
                if decoded is not None and decoded[4].get("runtime_target") in outside and decoded[3] in (
                        cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC, cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                    # (One outside it, e.g. RST $10: a CALL or RST to it
                    # prints, and a JP prints, then returns)
                    if len(decoded[1]) > 1 and not condition(decoded[1][0]):
                        pc += decoded[2]
                        continue
                    do_print(outside[decoded[4]["runtime_target"]])
                    if decoded[3] in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                        pc += decoded[2]
                        continue
                    decoded = ret
            if decoded is None:
                raise _Failed()
            mnemonic, operands, length, kind, parts, target = decoded
            next_pc = pc + length
            first = operands[0] if operands else None
            second = operands[1] if len(operands) > 1 else None
            if mnemonic == "ld":
                if first in _PAIRS or first == "sp":
                    if second == "Imm16":
                        set_pair(first, parts["Imm16"])
                    elif second == "(Addr)":
                        name_memory(pc, parts, 2)
                        address = parts["Addr"]
                        set_pair(first, rd(address) | (rd((address + 1) & 0xffff) << 8))
                    elif second in _PAIRS:
                        set_pair(first, pair(second))
                    else:
                        raise _Failed()
                elif first == "(Addr)" and (second in _PAIRS or second == "sp"):
                    name_memory(pc, parts, 2)
                    value = pair(second)
                    wr(parts["Addr"], value & 0xff)
                    wr((parts["Addr"] + 1) & 0xffff, value >> 8)
                elif first in ("i", "r") or second in ("i", "r"):
                    raise _Failed()
                else:
                    set8(first, parts, pc, get8(second, parts, pc))
            elif kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR, cpuz80.FLOW_JR_CC):
                if mnemonic == "djnz":
                    regs["b"] = (regs["b"] - 1) & 0xff
                    taken = regs["b"] != 0
                else:
                    taken = len(operands) < 2 or condition(first)
                if taken:
                    if target is None:
                        raise _Failed()
                    next_pc = target
            elif mnemonic in ("add", "adc", "sbc") and first in _PAIRS:
                value = pair(second)
                old = pair(first)
                carry = int(flags["cy"]) if mnemonic != "add" else 0
                if mnemonic == "sbc":
                    total = old - value - carry
                    flags["cy"] = total < 0
                    flags["h"] = (old & 0xfff) < (value & 0xfff) + carry
                    flags["pv"] = bool((old ^ value) & (old ^ total) & 0x8000)
                    flags["n"] = True
                else:
                    total = old + value + carry
                    flags["cy"] = total > 0xffff
                    flags["h"] = (old & 0xfff) + (value & 0xfff) + carry > 0xfff
                    flags["n"] = False
                    if mnemonic == "adc":
                        flags["pv"] = bool(~(old ^ value) & (old ^ total) & 0x8000)
                set_pair(first, total)
                if mnemonic != "add":
                    flags["s"], flags["z"] = (total & 0x8000) != 0, (total & 0xffff) == 0
            elif mnemonic in ("add", "adc", "sub", "sbc", "cp", "and", "or", "xor"):
                operand = second if (second is not None and first == "a") else first
                value = get8(operand, parts, pc)
                if mnemonic in ("add", "adc"):
                    regs["a"] = add8(value, int(flags["cy"]) if mnemonic == "adc" else 0)
                elif mnemonic in ("sub", "sbc"):
                    regs["a"] = sub8(value, int(flags["cy"]) if mnemonic == "sbc" else 0)
                elif mnemonic == "cp":
                    sub8(value, 0)
                else:
                    a = regs["a"] & value if mnemonic == "and" else regs["a"] | value if mnemonic == "or" else regs["a"] ^ value
                    regs["a"] = a
                    szp(a)
                    flags.update(h=mnemonic == "and", n=False, cy=False)
            elif mnemonic in ("inc", "dec"):
                if first in _PAIRS or first == "sp":
                    set_pair(first, pair(first) + (1 if mnemonic == "inc" else -1))
                else:
                    value = get8(first, parts, pc)
                    result = (value + (1 if mnemonic == "inc" else -1)) & 0xff
                    flags["h"] = (value & 0x0f) == (0x0f if mnemonic == "inc" else 0)
                    flags["pv"] = result == (0x80 if mnemonic == "inc" else 0x7f)
                    flags["n"] = mnemonic == "dec"
                    flags["s"], flags["z"] = result >= 0x80, result == 0
                    set8(first, parts, pc, result)
            elif mnemonic in ("rlca", "rla", "rrca", "rra"):
                regs["a"] = rotate(mnemonic, regs["a"])
            elif mnemonic in _SHIFTS:
                set8(first, parts, pc, rotate(mnemonic, get8(first, parts, pc)))
            elif mnemonic in ("bit", "set", "res"):
                bit = int(first)
                value = get8(second, parts, pc)
                if mnemonic == "bit":
                    flags["z"] = not value & (1 << bit)
                    flags["pv"] = flags["z"]
                    flags["s"] = bit == 7 and not flags["z"]
                    flags["h"], flags["n"] = True, False
                else:
                    set8(second, parts, pc, value | (1 << bit) if mnemonic == "set" else value & ~(1 << bit))
            elif kind == cpuz80.FLOW_CALL or kind == cpuz80.FLOW_RST:
                if len(operands) > 1 and not condition(first):
                    pass
                else:
                    if target is None or depth >= MAX_CALL_DEPTH:
                        raise _Failed()
                    push(int(movemanager.b2r(BinaryAddr(next_pc))))
                    depth += 1
                    next_pc = target
            elif mnemonic == "ret":
                if operands and not condition(first):
                    pass
                elif depth == 0:
                    left = {}
                    for address, value in mem.items():
                        at = window(address) if windows else None
                        if at is not None:
                            left[("at",) + at] = value
                        elif not is_stack(address):
                            left[address] = value
                    for pair_name, offsets in window_written.items():
                        left[("written", pair_name)] = frozenset(offsets)
                    for pair_name, start in text_starts.items():
                        left[("text read", pair_name)] = start
                        left[("text order", pair_name)] = text_order.index(pair_name)
                        # (And where the pointer is now, e.g. after 'inc hl')
                        left[("pointer at", pair_name)] = (pair(pair_name) - windows[pair_name]) & 0xffff
                    for place, key in (("A", "a"), ("B", "b"), ("C", "c"), ("D", "d"), ("E", "e"), ("H", "h"), ("L", "l"),
                                       ("IXH", "ixh"), ("IXL", "ixl"), ("IYH", "iyh"), ("IYL", "iyl")):
                        left[place] = regs[key]
                    for register in _REGISTERS:
                        left[register.upper() + "'"] = other[register]
                    if printers or outside:
                        left["printed"] = tuple(printed)
                    left.update({("flag", "c"): int(flags["cy"]), ("flag", "z"): int(flags["z"]), ("flag", "n"): int(flags["s"])})
                    return left
                else:
                    next_pc = movemanager.r2b(RuntimeAddr(pop()))[0]
                    if next_pc is None:
                        raise _Failed()
                    depth -= 1
            elif mnemonic == "push":
                push((regs["a"] << 8) | f_byte() if first == "af" else pair(first))
            elif mnemonic == "pop":
                value = pop()
                if first == "af":
                    regs["a"] = value >> 8
                    set_f(value & 0xff)
                else:
                    set_pair(first, value)
            elif mnemonic == "ex":
                if operands == ["de", "hl"]:
                    regs["d"], regs["e"], regs["h"], regs["l"] = regs["h"], regs["l"], regs["d"], regs["e"]
                elif operands == ["af", "af'"]:
                    a, f = regs["a"], f_byte()
                    regs["a"] = other["a"]
                    set_f(other["f"])
                    other["a"], other["f"] = a, f
                elif first == "(sp)":
                    value = rd(sp[0]) | (rd((sp[0] + 1) & 0xffff) << 8)
                    wr(sp[0], pair(second) & 0xff)
                    wr((sp[0] + 1) & 0xffff, pair(second) >> 8)
                    set_pair(second, value)
                else:
                    raise _Failed()
            elif mnemonic == "exx":
                for register in ("b", "c", "d", "e", "h", "l"):
                    regs[register], other[register] = other[register], regs[register]
            elif mnemonic == "cpl":
                regs["a"] ^= 0xff
                flags["h"] = flags["n"] = True
            elif mnemonic == "neg":
                value = regs["a"]
                regs["a"] = 0
                regs["a"] = sub8(value, 0)
            elif mnemonic == "scf":
                flags.update(cy=True, h=False, n=False)
            elif mnemonic == "ccf":
                flags.update(h=flags["cy"], cy=not flags["cy"], n=False)
            elif mnemonic == "daa":
                regs["a"], flags["cy"], flags["h"] = idiomsz80._daa(regs["a"], flags["cy"], flags["h"], flags["n"])
                szp(regs["a"])
            elif mnemonic in ("ldi", "ldd", "ldir", "lddr"):
                step = 1 if mnemonic in ("ldi", "ldir") else -1
                while True:
                    steps -= 1
                    if steps < 0:
                        raise _TooLong()
                    wr(pair("de"), rd(pair("hl")))
                    set_pair("hl", pair("hl") + step)
                    set_pair("de", pair("de") + step)
                    set_pair("bc", pair("bc") - 1)
                    if mnemonic in ("ldi", "ldd") or pair("bc") == 0:
                        break
                flags.update(h=False, n=False, pv=pair("bc") != 0)
            elif mnemonic in ("cpi", "cpd", "cpir", "cpdr"):
                step = 1 if mnemonic in ("cpi", "cpir") else -1
                carry = flags["cy"]
                while True:
                    steps -= 1
                    if steps < 0:
                        raise _TooLong()
                    value = rd(pair("hl"))
                    sub8(value, 0)
                    set_pair("hl", pair("hl") + step)
                    set_pair("bc", pair("bc") - 1)
                    if mnemonic in ("cpi", "cpd") or pair("bc") == 0 or flags["z"]:
                        break
                flags["cy"] = carry
                flags["pv"] = pair("bc") != 0
            elif mnemonic in ("rld", "rrd"):
                value = rd(pair("hl"))
                a = regs["a"]
                if mnemonic == "rld":
                    wr(pair("hl"), ((value << 4) | (a & 0x0f)) & 0xff)
                    regs["a"] = (a & 0xf0) | (value >> 4)
                else:
                    wr(pair("hl"), ((a << 4) | (value >> 4)) & 0xff)
                    regs["a"] = (a & 0xf0) | (value & 0x0f)
                szp(regs["a"])
                flags["h"] = flags["n"] = False
            elif mnemonic != "nop":
                raise _Failed()
            pc = next_pc
        raise _TooLong()
