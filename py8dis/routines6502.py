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

A subroutine is tried if it's called with JSR, its code (with the
subroutines it calls) is at most MAX_ROUTINE_INSTRUCTIONS instructions,
it has a shift or rotate and an ADC or SBC (as these calculations do), or
a loop that stores through a pointer (to copy or fill), or (in at most
MAX_COMPARE_INSTRUCTIONS, and storing nothing but on the stack) a compare
or SBC (for the flags it leaves), or (in as many) an SBC (e.g. to negate a
number, or make it positive), and it doesn't call anything outside the
binary (e.g. the OS), or use BRK, RTI or an indirect JMP. Signed tests
(see recognise.py) are only tried, and runs made with more negative
numbers, for a routine that tests a sign (BMI, BPL, BVC or BVS). A pointer in zero
page that it reads through ('(zp),y' or '(zp)') is given a scratch area of
its own, whose bytes are numbers (e.g. 'the 16 bits at temp0+Y') and
blocks it can copy or fill; and what it leaves includes the carry, zero and
N flags (which are only looked at for a routine that compares, one tried
for its compare or SBC, and that doesn't read memory at an address it's
given in X, Y or a pointer, so that they say something about the numbers
it's given). It's run by _run_routine(), an interpreter for the 6502's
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
# (A routine that only compares, without shifts and additions, or a loop
# that stores through a pointer, is tried if it's at most this)
MAX_COMPARE_INSTRUCTIONS = 40
MAX_RUN_STEPS = 2000
MAX_POINTER_RUN_STEPS = 6000

# The kinds of the first runs, which find what a routine reads (see
# recognise.runs()): small, and the bytes they read that they're not
# given tiny (0 to 3, and in as many runs again, 0 or 1, so that they're
# often the same, and the routine takes more of its branches: e.g. reads
# the low bytes of numbers it compares only if the high bytes are the
# same; and again, any byte, see _probe()), with as many steps as runs
# with pointers have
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


class _Failed(Exception):
    """A run meets something it can't follow."""
    pass


class _TooLong(Exception):
    """A run takes more than MAX_RUN_STEPS instructions."""
    pass


def _new_info(windows):
    """What runs note (see Routines6502._run_routine()), with the scratch
    areas for pointers ('windows', {pointer: runtime address})."""
    return {"inputs": set(), "written": set(), "names": {}, "pointer_uses": {}, "windows": windows,
            "at_read": set(), "at_written": set(), "small": 0, "indexed": False}


def _probe(entry, run, places, info, compares, signs):
    """The first runs of the routine at entry (see PROBE_KINDS), with 'run'
    (see recognise.runs()), noting what it reads in 'info': False if it
    can't be run (or too many runs take too long). Only a routine that
    'compares' (see _routine_candidate()) has those with the bytes it reads
    0 or 1 (which for others would often be a count of 0 that takes too
    long), and only one that tests a sign ('signs') those with them any
    byte (so that some are negative, and it reads what it reads only for a
    negative number, e.g. the low byte of one it makes positive)."""
    sizes = PROBE_BYTES[:1] + (PROBE_BYTES[1:2] if compares else ()) + (PROBE_BYTES[2:] if signs else ())
    for i, small in enumerate(sizes):
        info["small"] = small
        if recognise.runs(entry ^ (0x5a5a, 0xa5a5, 0x3c3c)[i], run, places, PROBE_RUNS, kinds=PROBE_KINDS) is None and i == 0:
            return False
    return True


def _loaded(runtime_addr):
    """Whether the binary has anything loaded at a runtime address."""
    binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
    return binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr)


class Routines6502:
    """Recognising subroutines by testing them (see the module's docs)."""

    def comment_routines(self):
        """Comment each subroutine that's recognised (see the module's
        docs)."""
        callees = {callee for callee in self.jsr_callees.values() if callee is not None}
        if not callees:
            return
        self._routine_written = self._written_addresses()
        self._routine_decoded = {}
        self._routine_constants = {}
        self._routine_free = None
        for entry in sorted(callees):
            if not self._routine_candidate(entry):
                continue
            text = self._recognise_routine(entry)
            if text is not None:
                disassembly.comment_binary(BinaryAddr(entry), text, word_wrap=True, indent=1,
                                           align=Align.AFTER_LABEL, auto_generated=True)

    def _routine_candidate(self, entry):
        """Whether the subroutine at entry (a binary address) is worth
        running (see the module's docs), noting whether it's a short one
        that compares and stores nothing (in _routine_compares), and whether
        it tests a sign (in _routine_signs)."""
        seen = set()
        todo = [entry]
        mnemonics = set()
        pointer_store = loop = stores = False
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
            if mnemonic in ("sta", "stx", "sty", "stz", "tsb", "trb") or (
                    mnemonic in _SHIFTS + ("inc", "dec") and mode not in (self.mode_accumulator, self.mode_implied)):
                stores = True
            if mnemonic in ("brk", "rti") or (mnemonic == "jmp" and mode != self.mode_addr):
                return False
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
        return ((bool(mnemonics & set(_SHIFTS)) and bool(mnemonics & {"adc", "sbc"})) or (pointer_store and loop)
                or self._routine_compares or ("sbc" in mnemonics and short))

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

    def _recognise_routine(self, entry):
        """The comment for the subroutine at entry, if it's recognised (see
        recognise.test()), else None. A few runs first find what it reads;
        if it reads through a pointer in zero page (with '(zp),y' or
        '(zp)') that it's given, the rest of the runs have the pointer at a
        scratch area of its own (see _routine_windows()), and the bytes there
        are numbers too (see _routine_pointer_numbers()), and blocks to copy
        or fill (see recognise.find_blocks())."""
        info = _new_info({})
        run = lambda values, rng: self._run_routine(entry, values, rng, info)
        # (The first runs small, so that e.g. a count of bytes to copy isn't
        # so big that they all take too long)
        if not _probe(entry, run, ("A", "X", "Y"), info, self._routine_compares, self._routine_signs):
            return None
        pointers = sorted(p for p in info["pointer_uses"] if p in info["inputs"] and ((p + 1) & 0xff) in info["inputs"])
        windows = self._routine_windows(pointers, info) if pointers else {}
        if windows:
            info = _new_info(windows)
            if not _probe(entry, run, ("A", "X", "Y"), info, self._routine_compares, self._routine_signs):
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
            if windows:
                names = {p: self._routine_pointer_name(p, info) for p in windows}
                input_numbers += self._routine_pointer_numbers(info["at_read"], names)
                output_numbers += self._routine_pointer_numbers(info["at_written"], names)
                counts = [n for n in input_numbers if len(n.places) <= 2 and not isinstance(n.places[0], tuple)]
                bytes_ = [n for n in counts if len(n.places) == 1]
                blocks = recognise.Blocks({p: utils.LazyString("the address in %s", names[p]) for p in windows}, counts, bytes_)
            return input_numbers, output_numbers, blocks

        highs = recognise.high_bytes(memory_inputs)
        # (What the flags say only for a routine that compares, not one that
        # works something out, whose flags are by the way)
        compares = self._routine_compares
        return recognise.test(entry, run, ["A", "X", "Y"] + memory_inputs, numbers, highs, bool(windows),
                              lambda: compares and not info["indexed"], signs=self._routine_signs)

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

    def _run_routine(self, entry, values, rng, info):
        """Run the subroutine at entry (a binary address) until it returns,
        with A, X and Y, and bytes of memory, as 'values' gives them (any
        other byte of memory it reads before writing, other than a table's
        or the stack's, being a random byte from 'rng'), and the carry set
        or clear at random (and Z and N set from A). Notes in 'info' the bytes it reads before
        writing them ('inputs'), the bytes it writes ('written'), and where
        a byte is named as an instruction's operand ('names': {runtime
        address: (binary address, length)}). Returns what it leaves: {'A',
        'X', 'Y', and each byte of memory it read or wrote (not the stack's):
        its value}, or None if it meets something it can't follow (see
        _Failed)."""
        try:
            return self._run_routine_steps(entry, values, rng, info)
        except _TooLong:
            return recognise.TOO_LONG
        except _Failed:
            return None

    def _run_routine_steps(self, entry, values, rng, info):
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

        def window(address):
            for pointer, base in windows.items():
                if base <= address < base + WINDOW:
                    return pointer, address - base
            return None
        regs = {"a": values["A"], "x": values["X"], "y": values["Y"], "s": 0xfd}
        # (Whether X and Y are still as the routine was given them, give or
        # take inx and the like: memory read at an address they give, or
        # through a pointer it's given, means the flags it leaves say
        # something about memory, not just the numbers it's given)
        given = {"x": True, "y": True}
        # (Z and N as a load of A would leave them, as a caller's often has)
        flags = {"c": rng.random() < 0.5, "z": values["A"] == 0, "n": values["A"] >= 0x80, "v": False, "d": False, "i": True}
        mode_imm, mode_acc, mode_implied = self.mode_immediate, self.mode_accumulator, self.mode_implied
        mode_zp, mode_zpx, mode_zpy = self.mode_zp, self.mode_zp_indexed_x, self.mode_zp_indexed_y
        mode_addr, mode_absx, mode_absy = self.mode_addr, self.mode_abs_indexed_x, self.mode_abs_indexed_y
        mode_indx, mode_indy, mode_indzp = self.mode_indexed_indirect, self.mode_indirect_indexed, self.mode_indirect_zp

        def rd(address):
            if address in mem:
                return mem[address]
            at = window(address) if windows else None
            if at is not None:
                pointer, offset = at
                keys = (("at", pointer, offset), ("atY", pointer, offset - y0))
                value = values.get(keys[0], values.get(keys[1]))
                if value is None:
                    value = rng.randrange(info["small"]) if info["small"] else recognise.random_byte(rng)
                for key in keys:
                    values[key] = value
                    if abs(key[2]) <= MAX_POINTER_OFFSET:
                        at_read.add(key)
                mem[address] = value
                return value
            if 0x100 <= address <= 0x1ff:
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
                pointer, offset = at
                window_written[pointer].add(offset)
                for key in (("at", pointer, offset), ("atY", pointer, offset - y0)):
                    if abs(key[2]) <= MAX_POINTER_OFFSET:
                        at_written.add(key)
            elif not 0x100 <= address <= 0x1ff:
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
        depth = 0
        for _ in range(MAX_POINTER_RUN_STEPS if windows or info["small"] else MAX_RUN_STEPS):
            decoded = self._routine_decode(pc)
            if decoded is None:
                raise _Failed()
            mnemonic, mode, operand, length, target = decoded
            next_pc = pc + length
            if mnemonic in ("lda", "ldx", "ldy"):
                value = operand if mode == mode_imm else rd(address_of(pc, mode, operand))
                regs[mnemonic[2]] = nz(value)
                given[mnemonic[2]] = False
            elif mnemonic in ("sta", "stx", "sty", "stz"):
                wr(address_of(pc, mode, operand), 0 if mnemonic == "stz" else regs[mnemonic[2]])
            elif mnemonic in _BRANCHES:
                flag, taken = _BRANCHES[mnemonic]
                if flags[flag] == taken:
                    next_pc = target
            elif mnemonic in ("adc", "sbc", "and", "ora", "eor", "cmp", "cpx", "cpy", "bit"):
                value = operand if mode == mode_imm else rd(address_of(pc, mode, operand))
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
                    address = address_of(pc, mode, operand)
                    wr(address, shift(mnemonic, rd(address)))
            elif mnemonic in ("inc", "dec"):
                step = 1 if mnemonic == "inc" else -1
                if mode == mode_acc or mode == mode_implied:
                    regs["a"] = nz((regs["a"] + step) & 0xff)
                else:
                    address = address_of(pc, mode, operand)
                    wr(address, nz((rd(address) + step) & 0xff))
            elif mnemonic in ("inx", "iny", "dex", "dey"):
                register = mnemonic[2]
                regs[register] = nz((regs[register] + (1 if mnemonic[0] == "i" else -1)) & 0xff)
            elif mnemonic in ("tax", "tay", "txa", "tya", "tsx"):
                regs[mnemonic[2]] = nz(regs[mnemonic[1]])
                given[mnemonic[2]] = False
            elif mnemonic == "txs":
                regs["s"] = regs["x"]
            elif mnemonic in ("clc", "sec", "cld", "sed", "cli", "sei", "clv"):
                flags[{"clc": "c", "sec": "c", "cld": "d", "sed": "d", "cli": "i", "sei": "i", "clv": "v"}[mnemonic]] = mnemonic[0] == "s"
            elif mnemonic in ("pha", "phx", "phy"):
                push(regs[mnemonic[2]])
            elif mnemonic in ("pla", "plx", "ply"):
                regs[mnemonic[2]] = nz(pull())
                given[mnemonic[2]] = False
            elif mnemonic == "php":
                push((flags["n"] << 7) | (flags["v"] << 6) | 0x30 | (flags["d"] << 3) | (flags["i"] << 2) | (flags["z"] << 1) | int(flags["c"]))
            elif mnemonic == "plp":
                value = pull()
                for bit, flag in ((7, "n"), (6, "v"), (3, "d"), (2, "i"), (1, "z"), (0, "c")):
                    flags[flag] = bool(value & (1 << bit))
            elif mnemonic in ("tsb", "trb"):
                address = address_of(pc, mode, operand)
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
                        elif not 0x100 <= address <= 0x1ff:
                            left[address] = value
                    for pointer, offsets in window_written.items():
                        left[("written", pointer)] = frozenset(offsets)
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
