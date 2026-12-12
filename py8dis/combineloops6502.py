"""
Loops that combine bytes of memory, or add them up (6502)

Games draw sprites by combining their bytes with the screen's: e.g.

    ; Exclusive-OR 8 bytes from (l0088) onto (l0086)
    ldy #7
    loop
        lda (l0088),y
        eor (l0086),y
        sta (l0086),y
        dey
        bpl loop

and programs check that they haven't been changed by adding up their bytes:

    ; Add 71 bytes from l4211 to A (and the carries)
    ldx #71
    loop
        adc l4210,x
        dex
        bne loop

comment_combine_loops() follows each loop (a branch or JMP back, of at most
MAX_COMBINE_LOOP bytes, that code comes into only at its start) with a small
interpreter that keeps what it can't know as expressions: a byte of memory
by where it is (an address, or the address in a pointer, plus an index
register's value, perhaps itself not known; a pointer's high byte can go up
a page at a time, as in 'Exclusive-OR 8192 bytes at (screen) with &7F' for
'inc screen+1' after each 256), and what's worked out from such bytes (EOR,
ORA, AND, ADC). Index registers and counters that are known
coming in are followed exactly; one that isn't (e.g. 'ldx count' before the
loop, or 'cpy end' in it) is followed with values 5, 6 and 7 (or 0, 1 and
2, for a register counting up to a value), to say how many bytes in terms
of it ('X bytes', 'X+1 bytes', 'N bytes, N being count', '16-X bytes'), and
where from ('table+X', for X counting up from where it is: each number is
said in whichever way is the same for every value, see _Number). Then:

- each store through an index (or a pointer) must be of the byte there
  combined with something: another run of bytes ('Exclusive-OR 8 bytes from
  sprite onto (l0070)'), a value ('Exclusive-OR 28 bytes at (l0070) with &3C',
  'Invert ...' for EOR &FF, 'AND ...', 'OR ...'), bytes masked with a value
  or a byte first ('... from sprite, masked with &0F, onto ...'), or the
  byte ANDed with a mask and ORed with bytes ('Mask 8 bytes at (l0070) with
  mask and OR in 8 bytes from sprite'); a copy or a fill in the same loop is
  described too ('Copy ...', 'Set ...'). Bytes a step apart are 'every 8th
  byte'.
- or, with no such stores, A (or a byte of memory) at the end must be bytes
  of one run added (ADC) or EORed in turn, one each time round: 'Add 71 bytes
  from l4211 to A' (with ' (and the carries)' if there's no CLC each time
  round), 'Set A to the sum of 71 bytes from l4211' (A 0 coming in), 'Set A
  to the exclusive-OR of ...', 'Add ... to sum' for a byte in memory.

Stores by more than one instruction to the same place (two columns of a
sprite, or a loop unrolled) are described as one run if they make one, else
a line for each.

Loops that only copy or fill are described too ('Copy 8 bytes of memory
from table to workspace', 'Clear 16 bytes of memory at (l0070)', 'Set 40
bytes of memory at (dst) to fill_byte'; stores by several instructions at
addresses that make one run as one, 'Copy 2048 bytes of memory from code to
dest' for a page each; fills of one value by several instructions as the
runs of bytes they fill, 'Clear 1036 bytes of memory at clock' for a page
each from &0E00 to &1100 and one from &110C; two runs exchanged, 'Swap 2
bytes of memory at ARGB with ARGA'). (These are the only comments for
loops that copy or fill: the copy and fill snippets of snippets6502.py,
which commented some shapes of them, only trace code now.) They're
commented once the snippets and the other analyses have had their say:
they're left for comment_copy_loops(), which comments each that no other
loop comment covers (see disassembly.is_loop_commented()), so e.g. 'Copy X
pages of memory ...' from idioms6502.py, or 'Print ...', stays as it was;
nor one in a subroutine recognised as a
whole (routines6502.py, e.g. 'Copy the string at the address in src, and
the CR at its end, to the address in dst'); nor one that starts where a
bigger loop does (the inner loop of a copy of pages, which a comment at
their start would seem to describe). A loop that goes on until a byte it reads
is a value ('cmp #13 : bne loop', or 'beq done' after loading it) is
followed with that the 5th, 6th or 7th time round: 'Copy bytes of memory
from (src) to (dst), up to and including the first 13', or 'up to but not
including' if it isn't stored, with ' (at most 256 bytes)' if the loop
stops anyway (followed up to _UNTIL_LIMIT times with the value never
there).

Places are named as the copy snippets named them: a pointer whose value is
known coming in by where it points ('Clear 256 bytes of memory at
buffer'), with the loads that set it written as its label's bytes ('lda
#<buffer'); an absolute operand whose first byte is further on (the index
starting above 0, e.g. 'ldy #12' then 'iny', or 'dex : bne' going down to
1) as that byte's label, the operand written as it less the difference
('sta dest-12,y', 'lda source-1,x'), or if the
operand's address has a name of its own (and the first byte hasn't), as
that name plus the difference ('spriteclr + 1'), or if the control file
gives the operand an expression, as that plus the difference ('(table3+3) +
2'). An index added to an absolute address (even one in zero page, 'sta
&0002,y') goes on past &FF; one added to a zero page operand ('sta zp,x')
wraps round within zero page.

Bytes reached from an index not known coming in are taken to be below it
or above it, whichever makes a run starting nearer it: 'Set 10 bytes of
memory at table-10+X' for 'dex : sta table,x', ten times.

A comment goes before the immediate loads just before the loop that set
registers it reads coming in ('ldy #12' before 'lda (src),y'), as they're
part of what it describes (see CombineLoops6502._comment_place()).

The labels in a comment are made only once it's used (_Label), since a
label changes the output even if nothing refers to it (it splits a run of
data), and most of the comments worked out aren't used.

Sprites are drawn with more than that, which is followed too:

- a pointer whose low byte the loop changes (e.g. 'lda ptr : clc : adc #8 :
  sta ptr', or going down the screen a row at a time, which on most
  machines depends on where in a character cell the pointer starts): the
  loop is followed with each of _POINTER_TRIALS as the low byte, and
  described if it does the same from where the pointer starts each time
  ('OR 10 bytes from sprite onto (screen) (every 8th byte)'); or, on a
  machine whose screen is laid out in character cells (see
  add_screen_layout(), e.g. acorn.py's, 640 or 320 bytes a character row),
  if it does when the bytes are taken as rows and columns of the screen:
  'Exclusive-OR 24 bytes from sprite onto (screen), a row at a time down the
  screen (640 bytes a character row)', or for a block '..., 2 bytes across
  by 16 rows down the screen (...)'.
- an operand the code writes (an absolute address, indexed, e.g. 'lda
  &FFFF,Y' with the sprite's address stored into it before the loop):
  '(l2095)', the address in those two bytes, as for a pointer.
- a byte shifted before it's combined (ASL, LSR, ROL or ROR of A, e.g. the
  left pixels of a MODE 2 byte moved to the right): '... from (src),
  shifted right 4 bits, onto (dst)'.
- a source read the other way to the bytes written (e.g. a sprite drawn
  upside down): '... from sprite (last byte first) onto ...'.
- a byte of 0 skipped ('lda (src),y : beq skip : eor (dst),y : sta
  (dst),y'), which EORing or ORing would leave as it is: followed as if it
  isn't 0.

Not if the loop does anything the interpreter doesn't follow (a JSR, (zp,X),
a branch on something it doesn't know but the count), changes a pointer it
uses otherwise or its own code (but for an operand written before the
loop), or uses a byte twice.
"""

import collections
import itertools
import classification
import maker
import config
import disassembly
import movemanager
import session
import utils
from align import Align
from prints6502 import _operand_address
from chains6502 import _Constant8
from snippets6502 import _has_name
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# The longest loop (in bytes) that's looked at
MAX_COMBINE_LOOP = 64

# The most instructions followed in a loop (enough for a loop that copies
# 32K a byte at a time)
MAX_COMBINE_STEPS = 150000

# How many instructions before a loop that only copies or fills are looked
# at for the start of a subroutine recognised as a whole (which says what it
# does, see CombineLoops6502.comment_copy_loops())
MAX_ROUTINE_RUN_IN = 40

# The most loads just before a loop that its comment goes before, as
# setting up registers it reads (see CombineLoops6502._comment_place())
MAX_SET_UP_LOADS = 3

# What each instruction reads and writes of A, X and Y (but for an index,
# and the accumulator forms of shifts and INC/DEC: see _registers_read())
_READS = {
    "a": {"sta", "adc", "sbc", "and", "ora", "eor", "cmp", "tax", "tay", "pha", "bit"},
    "x": {"stx", "cpx", "inx", "dex", "txa", "txs", "phx"},
    "y": {"sty", "cpy", "iny", "dey", "tya", "phy"},
}
_WRITES = {
    "a": {"lda", "pla", "txa", "tya", "adc", "sbc", "and", "ora", "eor"},
    "x": {"ldx", "tax", "tsx", "inx", "dex", "plx"},
    "y": {"ldy", "tay", "iny", "dey", "ply"},
}

# The most instructions followed in a loop with a value for something not
# known coming in (which are small, e.g. 5, 6 and 7, so a loop that takes
# more is counting something else, e.g. pages up to an address)
MAX_TRIAL_STEPS = 40000

# How many instructions a loop that changes a pointer's low byte may take
# for each of the values of _POINTER_TRIALS to be tried; a longer one is
# only followed with the first and last (see
# CombineLoops6502._pointer_trials())
MAX_POINTER_TRIAL_STEPS = 5000

# The values a count that isn't known coming in is followed with
_TRIALS = (5, 6, 7)

# The values a register that counts up to a value and isn't known coming in
# is followed with, if _TRIALS don't do (they may be past the value)
_LOW_TRIALS = (0, 1, 2)

# How many times round a loop that goes on until a byte it reads is a value
# is followed to see whether it stops anyway (see
# CombineLoops6502._combine_followed())
_UNTIL_LIMIT = 300

# The values the low byte of a pointer a loop changes is followed with (see
# CombineLoops6502._pointer_trials()): each of 0 to 7 in the low 3 bits (as
# a screen's rows in a character cell go). (Not near 255: code often counts
# on not crossing a page, e.g. 'inc ptr' with no 'inc ptr+1', which is
# described as if it did)
_POINTER_TRIALS = (0x00, 0x09, 0x12, 0x1b, 0x24, 0x2d, 0x36, 0x3f)


def add_screen_layout(strides):
    """Say that the machine's screen is laid out in character cells, 8 bytes
    a cell, a byte for each row of pixels in it, from top to bottom, with
    the cells of a character row one after another, and the character rows
    'strides' bytes apart (e.g. 640 and 320, for the BBC Micro's modes), so
    that a loop that goes down the screen can be described as rows and
    columns of it (see CombineLoops6502._pointer_trials())."""
    session.current().extras["screen_strides"] = tuple(strides)

_VERBS = {"eor": "Exclusive-OR", "ora": "OR", "and": "AND"}


class _Fail(Exception):
    """The loop does something that can't be followed or described."""


class _Stuck(Exception):
    """A branch depends on a value that isn't known: 'name' is what it
    started as (a register's name, or a byte's address), if it's that plus a
    constant, else None."""

    def __init__(self, name):
        self.name = name


class _Lin:
    """A value not known coming in ('name': 'A', 'X' or 'Y', or a byte's
    runtime address), plus a constant."""

    def __init__(self, name, delta=0):
        self.name = name
        self.delta = delta & 0xff

    def __eq__(self, other):
        return isinstance(other, _Lin) and (self.name, self.delta) == (other.name, other.delta)

    def __hash__(self):
        return hash((self.name, self.delta))

    def plus(self, n):
        return _Lin(self.name, self.delta + n)


def _plus(value, n):
    """value (a byte, or a _Lin) plus n."""
    if isinstance(value, int):
        return (value + n) & 0xff
    if isinstance(value, _Lin):
        return value.plus(n)
    raise _Fail()


def _mode(c):
    """The addressing mode of an Opcode: 'imm', 'indy', 'indx', 'zpind', 'x',
    'y', 'imp' (no operand, or A) or 'plain'."""
    template = c.instruction_template.upper()
    if c.operand_length == 0:
        return "imp"
    if "#" in template:
        return "imm"
    if "),Y" in template:
        return "indy"
    if ",X)" in template:
        return "indx"
    if "(" in template:
        return "zpind"
    if template.endswith(",X"):
        return "x"
    if template.endswith(",Y"):
        return "y"
    return "plain"


def _regular(deltas):
    """Whether offsets are a run: each once, a step apart."""
    ordered = sorted(set(deltas))
    return len(ordered) == len(deltas) and len({b - a for a, b in zip(ordered, ordered[1:])}) <= 1

def _is_offset_name(runtime_addr):
    """Whether the address's name (if it's given one) is an offset from
    another's, e.g. 'screen_memory+248' (an optional label with a base
    address, see disassembly.add_optional_label()), and it has no name of
    its own."""
    if _has_name(runtime_addr):
        return False
    optional = session.current().disassembly.optional_labels.get(runtime_addr)
    return optional is not None and optional.base_address is not None

def _registers_read(instructions):
    """The registers ('a', 'x', 'y') that the instructions (a loop's, as
    [(binary address, Opcode)]) read before they write them, taken in
    order."""
    read = set()
    written = set()
    for _, c in instructions:
        mnemonic = c.mnemonic.lower()
        mode = _mode(c)
        reads = {r for r in "axy" if mnemonic in _READS[r]}
        writes = {r for r in "axy" if mnemonic in _WRITES[r]}
        if mode in ("x", "indx"):
            reads.add("x")
        if mode in ("y", "indy"):
            reads.add("y")
        if mode == "imp" and mnemonic in ("asl", "lsr", "rol", "ror", "inc", "dec"):
            reads.add("a")
            writes.add("a")
        read |= reads - written
        written |= writes
    return read


class _Follower:
    """Follows a loop once (see the module's docs)."""

    def __init__(self, cpu, start, region, known, memory):
        self.cpu = cpu
        self.start = start
        self.region = region
        self.regs = {r: known.get(r) for r in "axy"}
        for r in "axy":
            if self.regs[r] is None:
                self.regs[r] = _Lin(r.upper())
        self.flags = {"z": None, "n": None, "c": known.get("c"), "d": known.get("d")}
        self.flag_source = None
        # (For a loop that goes on until a byte it reads is a value, e.g.
        # 'cmp #13 : bne loop': the value, and the time round it's taken to
        # be that value; and how many times it's been tested)
        self.until = None
        self.until_count = 0
        self.operands = {}
        self.steps = 0
        self.max_steps = MAX_COMBINE_STEPS
        # (A byte not known coming in is shown by its address)
        self.memory = {address: value for address, value in memory.items() if value is not None}
        self.initial = dict(self.memory)
        self.written = set()
        self.stack = []
        self.stores = []
        # (The last value stored at each place, as (base, offset))
        self.stored = {}
        self.iterations = 0
        self.carries = False
        self.flag_value = None
        # (A run of code being followed that the code skips if a byte is 0,
        # see skip_if_zero(): (where it ends, the byte, the registers it
        # loads))
        self.skipping = None

    def read_plain(self, address):
        if address in self.memory:
            return self.memory[address]
        return _Lin(address)

    def set_nz(self, value):
        self.flag_value = value
        if isinstance(value, int):
            self.flags["z"] = value == 0
            self.flags["n"] = bool(value & 0x80)
            self.flag_source = None
        else:
            self.flags["z"] = self.flags["n"] = None
            if isinstance(value, _Lin):
                self.flag_source = value.name
            elif _is_mem(value):
                # (A byte the loop reads: whether it's 0)
                self.flag_source = ("until", 0, None)
            else:
                self.flag_source = None

    def place(self, binary_addr, c, mode):
        """Where an indexed (or plain) operand is, as (base, offset): base
        ('abs', address) or ('ptr', zero page address). Notes, for each
        base, the first operand (binary address, length) it's from, which
        a comment names it as (see CombineLoops6502._place_text())."""
        base, offset = self._place(binary_addr, c, mode)
        if base not in self.operands:
            self.operands[base] = (binary_addr + 1, c.operand_length)
        return base, offset

    def _place(self, binary_addr, c, mode):
        memory_binary = session.current().memory.binary
        operand = memory_binary[binary_addr + 1]
        if c.operand_length == 2:
            operand |= memory_binary[binary_addr + 2] << 8
        if mode == "plain":
            return ("abs", operand), 0
        if mode in ("x", "y") and binary_addr in self.cpu._modified_operands:
            # (An address the code changes: the address at the operand, as a
            # pointer, '(l1235)+X')
            return ("ptr16", int(movemanager.b2r(BinaryAddr(binary_addr))) + 1), self.index(mode)
        if mode == "x":
            return ("abs", operand), self.index("x")
        if mode == "y":
            return ("abs", operand), self.index("y")
        if mode in ("indy", "zpind"):
            index = self.index("y") if mode == "indy" else 0
            # (The pointer's low byte must stay the same, unless it's known,
            # given for a trial (see CombineLoops6502._pointer_trials()),
            # when where it points is followed exactly; its high byte can go
            # up a page at a time, e.g. 'inc ptr+1' after each 256 bytes, or
            # by a constant, e.g. 'adc #2' after the low byte's carry)
            moved = 0
            if operand in self.written:
                low, low0 = self.read_plain(operand), self.initial.get(operand)
                if not (isinstance(low, int) and isinstance(low0, int)):
                    raise _Fail()
                moved = low - low0
            page = 0
            if (operand + 1) & 0xff in self.written:
                high, start = self.read_plain((operand + 1) & 0xff), self.initial.get((operand + 1) & 0xff)
                if isinstance(high, _Lin) and high.name == (operand + 1) & 0xff:
                    page = high.delta
                elif isinstance(high, int) and isinstance(start, int):
                    page = (high - start) & 0xff
                else:
                    raise _Fail()
            if page or moved:
                if not isinstance(index, int):
                    raise _Fail()
                index += 256 * page + moved
            return ("ptr", operand), index
        raise _Fail()

    def index(self, register):
        value = self.regs[register]
        if isinstance(value, (int, _Lin)):
            return value
        raise _Fail()

    def load(self, binary_addr, c, mode):
        """The value an instruction's operand gives."""
        if mode == "imm":
            return session.current().memory.binary[binary_addr + 1]
        base, offset = self.place(binary_addr, c, mode)
        if mode == "plain":
            return self.read_plain(base[1])
        if (base, offset) in self.stored:
            return self.stored[(base, offset)]
        return ("mem", base, offset)

    def skip_if_zero(self, pc, target):
        """For a BEQ at pc, to target, on a byte the code reads that isn't
        known (e.g. 'lda (sprite),y : beq skip : eor (screen),y : sta
        (screen),y : skip'): whether the code it skips, with that byte in A,
        only EORs or ORs it onto bytes of memory (and loads X or Y), which
        does nothing for a byte of 0, so that it can be followed as if the
        byte isn't 0 (see the stores' check in follow()). Notes it in
        skipping."""
        value = self.flag_value
        if not isinstance(value, tuple) or value != self.regs["a"] or not (pc < target and target in self.region):
            return False
        loads = set()
        at = pc + 2
        while at < target:
            c = classification.get_classification(at)
            if not isinstance(c, self.cpu.Opcode):
                return False
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("ldx", "ldy"):
                loads.add(mnemonic[2])
            elif mnemonic not in ("eor", "ora", "sta") or _mode(c) == "imm":
                return False
            at += c.length()
        if at != target:
            return False
        self.skipping = (target, value, loads)
        return True

    def follow(self):
        pc = self.start
        steps = 0
        memory_binary = session.current().memory.binary
        while True:
            if self.skipping is not None and pc == self.skipping[0]:
                # (Where the code it may skip ends: what it leaves in A, and
                # the registers it loads, depend on the byte)
                for register in {"a"} | self.skipping[2]:
                    self.regs[register] = ("joined",)
                self.flags["z"] = self.flags["n"] = None
                self.flag_source = self.flag_value = None
                self.skipping = None
            if pc not in self.region:
                return
            if pc == self.start:
                self.iterations += 1
            steps += 1
            self.steps = steps
            if steps > self.max_steps:
                raise _Fail()
            c = classification.get_classification(pc)
            mnemonic = c.mnemonic.lower()
            mode = _mode(c)
            next_pc = pc + c.length()
            if mnemonic in ("lda", "ldx", "ldy"):
                value = self.load(pc, c, mode)
                self.regs[mnemonic[2]] = value
                self.set_nz(value)
            elif mnemonic in ("sta", "stx", "sty", "stz"):
                value = 0 if mnemonic == "stz" else self.regs[mnemonic[2]]
                base, offset = self.place(pc, c, mode)
                if mode == "plain":
                    self.memory[base[1]] = value
                    self.written.add(base[1])
                else:
                    if self.skipping is not None:
                        # (In code skipped for a byte of 0: EORing or ORing
                        # it onto the byte stored to, as for 0 changes
                        # nothing)
                        byte, here = self.skipping[1], ("mem", base, offset)
                        if not (byte != here and isinstance(value, tuple) and value[0] == "op" and value[1] in ("eor", "ora")
                                and (value[2:] == (byte, here) or value[2:] == (here, byte))):
                            raise _Fail()
                    self.stores.append((pc, base, offset, value))
                    self.stored[(base, offset)] = value
            elif mnemonic in ("tax", "tay", "txa", "tya"):
                value = self.regs[mnemonic[1]]
                self.regs[mnemonic[2]] = value
                self.set_nz(value)
            elif mnemonic in ("inx", "iny", "dex", "dey"):
                value = _plus(self.regs[mnemonic[2]], 1 if mnemonic[0] == "i" else -1)
                self.regs[mnemonic[2]] = value
                self.set_nz(value)
            elif mnemonic in ("inc", "dec") and mode == "plain":
                base, _ = self.place(pc, c, mode)
                value = _plus(self.read_plain(base[1]), 1 if mnemonic == "inc" else -1)
                self.memory[base[1]] = value
                self.written.add(base[1])
                self.set_nz(value)
            elif mnemonic in ("eor", "ora", "and"):
                operand = self.load(pc, c, mode)
                a = self.regs["a"]
                if isinstance(a, int) and isinstance(operand, int):
                    value = {"eor": a ^ operand, "ora": a | operand, "and": a & operand}[mnemonic]
                else:
                    value = ("op", mnemonic, a, ("imm", operand) if isinstance(operand, int) else operand)
                self.regs["a"] = value
                self.set_nz(value)
            elif mnemonic in ("adc", "sbc"):
                operand = self.load(pc, c, mode)
                a, carry = self.regs["a"], self.flags["c"]
                if self.flags["d"]:
                    raise _Fail()
                if isinstance(a, int) and isinstance(operand, int) and carry is not None:
                    total = a + operand + carry if mnemonic == "adc" else a - operand - (1 - carry)
                    self.regs["a"] = total & 0xff
                    self.flags["c"] = (total > 0xff) if mnemonic == "adc" else (total >= 0)
                    self.set_nz(total & 0xff)
                elif isinstance(a, _Lin) and isinstance(operand, int) and carry is not None:
                    # (An index stepped by a constant, e.g. 'tya : clc : adc #8 : tay')
                    step = operand + carry if mnemonic == "adc" else -operand - (1 - carry)
                    self.regs["a"] = a.plus(step)
                    self.flags["c"] = None
                    self.set_nz(self.regs["a"])
                elif mnemonic == "adc" and isinstance(a, int) and isinstance(operand, _Lin) and carry is not None:
                    # (Or the other way round, e.g. a pointer's high byte
                    # 'lda #2 : adc ptr+1')
                    self.regs["a"] = operand.plus(a + carry)
                    self.flags["c"] = None
                    self.set_nz(self.regs["a"])
                elif mnemonic == "adc":
                    if carry is not False and carry != 0:
                        self.carries = True
                    self.regs["a"] = ("op", "adc", a, ("imm", operand) if isinstance(operand, int) else operand)
                    self.flags["c"] = None
                    self.set_nz(self.regs["a"])
                else:
                    raise _Fail()
            elif mnemonic in ("cmp", "cpx", "cpy"):
                register = "a" if mnemonic == "cmp" else mnemonic[2]
                operand = self.load(pc, c, mode)
                value = self.regs[register]
                if isinstance(value, int) and isinstance(operand, int):
                    self.flags["z"] = value == operand
                    self.flags["c"] = value >= operand
                    self.flags["n"] = bool((value - operand) & 0x80)
                    self.flag_source = None
                else:
                    self.flags["z"] = self.flags["c"] = self.flags["n"] = None
                    # (A count to a byte not known coming in, e.g. 'cpy
                    # end', is followed with values for that byte)
                    if isinstance(value, _Lin) and isinstance(operand, int):
                        self.flag_source = value.name
                    elif isinstance(value, int) and isinstance(operand, _Lin) and not isinstance(operand.name, str):
                        self.flag_source = operand.name
                    elif register == "a" and _is_mem(value) and isinstance(operand, int):
                        # (Whether a byte the loop reads is a value, e.g. 13,
                        # and the binary address of the operand that says
                        # it, if it's immediate, to show it as written)
                        self.flag_source = ("until", operand, pc + 1 if mode == "imm" else None)
                    else:
                        self.flag_source = None
            elif mnemonic in ("asl", "lsr", "rol", "ror") and mode == "imp":
                a, carry = self.regs["a"], self.flags["c"]
                if mnemonic in ("rol", "ror") and carry is not False:
                    if isinstance(a, int) and carry is not None:
                        pass
                    else:
                        raise _Fail()
                if isinstance(a, int):
                    if mnemonic in ("asl", "rol"):
                        self.flags["c"], value = bool(a & 0x80), ((a << 1) & 0xff) | int(bool(carry) and mnemonic == "rol")
                    else:
                        self.flags["c"], value = bool(a & 1), (a >> 1) | (0x80 if carry and mnemonic == "ror" else 0)
                else:
                    # (A byte shifted, e.g. a sprite's for a position within a
                    # byte, with nothing shifted in)
                    value = ("op", "asl" if mnemonic in ("asl", "rol") else "lsr", a)
                    self.flags["c"] = None
                self.regs["a"] = value
                self.set_nz(value)
            elif mnemonic in ("clc", "sec"):
                self.flags["c"] = mnemonic == "sec"
            elif mnemonic in ("cld", "sed"):
                self.flags["d"] = mnemonic == "sed"
            elif mnemonic in ("nop", "cli", "sei", "clv"):
                pass
            elif mnemonic == "pha":
                self.stack.append(self.regs["a"])
            elif mnemonic == "pla":
                if not self.stack:
                    raise _Fail()
                self.regs["a"] = self.stack.pop()
                self.set_nz(self.regs["a"])
            elif mnemonic in ("bne", "beq", "bpl", "bmi", "bcc", "bcs"):
                flag = {"bne": "z", "beq": "z", "bpl": "n", "bmi": "n", "bcc": "c", "bcs": "c"}[mnemonic]
                value = self.flags[flag]
                if value is None and mnemonic == "beq" and self.skipping is None:
                    target, _ = movemanager.r2b(c.target(BinaryAddr(pc)))
                    if target is not None and self.skip_if_zero(pc, target):
                        value = False
                if (value is None and flag == "z" and self.until is not None and isinstance(self.flag_source, tuple)
                        and self.flag_source[:2] == ("until", self.until[0])):
                    # (The byte read is taken to be the value the
                    # until[1]th time it's tested)
                    self.until_count += 1
                    value = self.until_count >= self.until[1]
                if value is None:
                    raise _Stuck(self.flag_source)
                taken = bool(value) == (mnemonic in ("beq", "bmi", "bcs"))
                if taken:
                    target, _ = movemanager.r2b(c.target(BinaryAddr(pc)))
                    if target is None:
                        raise _Fail()
                    next_pc = target
            elif mnemonic == "jmp" and mode == "plain":
                target, _ = movemanager.r2b(c.target(BinaryAddr(pc)))
                if target is None:
                    raise _Fail()
                next_pc = target
            else:
                raise _Fail()
            pc = next_pc


class CombineLoops6502:
    """Comments for 6502 loops that combine bytes of memory, or add them up
    (see the module's docs)."""

    def comment_combine_loops(self):
        """Comment each loop that combines bytes of memory, or adds them up
        (see the module's docs)."""
        loops = self._loops_calling(None, MAX_COMBINE_LOOP, called=True, needs_call=False)
        covered = []
        # (Loops that only copy or fill, which other code may comment, e.g.
        # a page copy's 'Copy X pages of memory ...': left for
        # comment_copy_loops(), once it has)
        self.copy_loops = []
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            instructions = self._instructions(start, end)
            if not self._might_combine(instructions):
                continue
            self._copy_only = False
            try:
                text = self._combine_text(start, end, instructions)
            except _Fail:
                text = None
            if text is not None:
                runs_on = self._state_coming_in(start) is not None
                if self._copy_only:
                    # (Not a loop that starts where a bigger one not
                    # described does, e.g. the inner loop of a copy of
                    # pages, which a comment at their start would seem to
                    # describe)
                    if not any(s == start and e > end for s, e in loops):
                        self.copy_loops.append((start, end, text, runs_on))
                else:
                    _make_labels(text)
                    where, runs_on = self._comment_place(start, instructions, runs_on)
                    disassembly.comment_loop(where, text, runs_on)
                covered.append((start, end))

    def comment_copy_loops(self):
        """Comment each loop comment_combine_loops() found that only copies
        or fills ('Copy 8 bytes of memory from (src) to (dst)', 'Clear 16
        bytes of memory at table'), unless other code has commented a loop
        from its start to its end, or at the loads just before it, which a
        snippet's comment starts with (e.g. 'ldx #7'). Called once the
        snippets are done (see Cpu6502.post_trace_with_regex())."""
        done = []
        routines = {entry for entry, recognised in getattr(self, "recognised_routines", {}).items() if not recognised.partial}
        for start, end, text, runs_on in getattr(self, "copy_loops", ()):
            if any(s <= start and end <= e for s, e in done):
                continue
            done.append((start, end))
            first = start
            for _ in range(3):
                before = self._instruction_before(first)
                if before is None or before[1].mnemonic.lower() not in ("lda", "ldx", "ldy"):
                    break
                first = before[0]
            if any(disassembly.is_loop_commented(BinaryAddr(binary_addr)) for binary_addr in range(first, end + 1)):
                continue
            # (Nor a loop in a subroutine recognised as a whole, e.g. 'Copy Y
            # bytes from the address in src to the address in dst', see
            # routines6502.py: one that the code runs on into it from)
            binary_addr = start
            for _ in range(MAX_ROUTINE_RUN_IN):
                if binary_addr in routines:
                    break
                before = self._instruction_before(binary_addr)
                if before is None:
                    break
                binary_addr = before[0]
            if binary_addr in routines:
                continue
            _make_labels(text)
            where, runs_on = self._comment_place(start, self._instructions(start, end), runs_on)
            disassembly.comment_loop(where, text, runs_on)

    def _comment_place(self, start, instructions, runs_on, also_read=()):
        """Where the comment for the loop from start (its instructions
        'instructions') goes, as (binary address, whether it goes before the
        label there, as the code before runs on into it: see
        disassembly.comment_loop()): before the immediate loads just before
        it (at most MAX_SET_UP_LOADS) that set registers it reads coming
        in, e.g. 'ldy #12' before 'lda (src),y : sta dest-12,y : iny : cpy
        #16 : bne', as the comment describes what they set up ('Copy 4
        bytes of memory from (src)+12 to dest'); if nothing else comes in
        between them (nor into the loop, but from itself), and they have no
        comment of their own; and those that set 'also_read' (e.g. 'a' for
        A that a subroutine the loop calls reads). Otherwise at start. (Not
        loads of values not
        known, e.g. 'ldx count', as the comment names what they load by the
        register: 'Copy N bytes from table+X ...')"""
        if not runs_on:
            return BinaryAddr(start), runs_on
        labels = session.current().labels.labels
        annotations = session.current().disassembly.annotations
        inside = {b for b, _ in instructions}

        def entered(binary_addr, allowed):
            # (Whether code other than at the addresses 'allowed' comes to
            # binary_addr)
            if binary_addr in self.explicit_entry_points:
                return True
            label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
            return any(reference.binary_addr not in allowed for reference in getattr(label, "references", []))

        needed = _registers_read(instructions) | set(also_read)
        first = start
        for _ in range(MAX_SET_UP_LOADS):
            if entered(first, inside if first == start else ()):
                break
            before = self._instruction_before(first)
            if before is None:
                break
            binary_addr, c = before
            mnemonic = c.mnemonic.lower()
            if mnemonic not in ("lda", "ldx", "ldy") or _mode(c) != "imm" or mnemonic[2] not in needed:
                break
            if any(getattr(a, "align", Align.INLINE) != Align.INLINE
                   for a in annotations.get(movemanager.make_binloc(BinaryAddr(binary_addr)), ())):
                break
            needed.discard(mnemonic[2])
            first = binary_addr
        if first == start:
            return BinaryAddr(start), runs_on
        # (After the label there, if other code comes to it, as the comment
        # describes what the code does from there)
        return BinaryAddr(first), self._instruction_before(first) is not None and not entered(first, ())

    def _instruction_before(self, binary_addr):
        """The instruction just before binary_addr that runs on into it, as
        (binary address, opcode), or None."""
        for length in (1, 2, 3):
            before = binary_addr - length
            c = classification.get_classification(before) if before >= 0 else None
            if isinstance(c, self.Opcode) and c.length() == length:
                state = self.cpu_states[before]
                if c.is_block_end() or (state is not None and state.always_branch):
                    return None
                return before, c
        return None

    def _might_combine(self, instructions):
        """Whether a loop has an EOR, ORA, AND or ADC, or an STA at an index
        or through a pointer (which may copy or fill), and no JSR; and
        nothing that has an operand the code changes, but for an absolute
        address at an index (e.g. 'lda sprite,x' with 'sprite' changed
        before the loop, outside it), which is taken as a pointer, the
        address at the operand (see _Follower.place()). Notes those in
        _modified_operands."""
        found = False
        self._modified_operands = set()
        memory_binary = session.current().memory.binary
        stored = {_operand_address(b, c) for b, c in instructions
                  if c.mnemonic.lower() in ("sta", "stx", "sty", "stz", "inc", "dec") and _mode(c) == "plain"}
        for binary_addr, c in instructions:
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("jsr", "rts", "rti", "brk"):
                return False
            if c.operand_length and self.is_operand_modified(binary_addr, c.operand_length):
                operand = int(movemanager.b2r(BinaryAddr(binary_addr))) + 1
                if (c.operand_length != 2 or _mode(c) not in ("x", "y")
                        or mnemonic not in ("lda", "sta", "eor", "ora", "and", "adc")
                        or operand in stored or operand + 1 in stored):
                    return False
                self._modified_operands.add(binary_addr)
            if mnemonic in ("eor", "ora", "and", "adc") or (mnemonic in ("sta", "stx", "sty", "stz") and _mode(c) != "plain"):
                found = True
        return found

    def _run(self, start, region, known, memory, trial=None, max_steps=MAX_COMBINE_STEPS):
        """Follow the loop (with the value not known coming in 'trial', if
        given, as (name, value)), and return the _Follower."""
        known = dict(known)
        memory = dict(memory)
        until = None
        if trial is not None:
            name, value = trial
            if isinstance(name, str):
                known[name.lower()] = value
            elif isinstance(name, tuple):
                until = (name[1], value)
            else:
                memory[name] = value
        follower = _Follower(self, start, region, known, memory)
        follower.until = until
        follower.max_steps = max_steps
        follower.follow()
        # (A pointer used must stay the same, but for its high byte going
        # up a page at a time, or its low byte if it's known, which place()
        # takes into account)
        for _, base, _, _ in follower.stores:
            if base[0] == "ptr" and base[1] in follower.written and not isinstance(follower.initial.get(base[1]), int):
                raise _Fail()
        return follower

    def _combine_text(self, start, end, instructions):
        """The comment for the loop from start to end, or None: followed as
        it is (see _combine_followed()), or if that fails and it changes the
        low byte of a pointer it uses, with values for that (see
        _pointer_trials())."""
        state = self._state_coming_in(start)
        region = {b for b, _ in instructions}
        if state is None or self._called(start, region):
            known = {r: None for r in "axynzcd"}
            memory = {}
            self._state = None
        else:
            known = self._registers(state)
            memory = self._stored_before(start)
            self._state = state
        self._layout = None
        try:
            text = self._combine_followed(start, region, known, memory)
        except _Fail:
            text = None
        if text is not None:
            return text
        pointers = self._stepped_pointers(instructions)
        if not pointers:
            return None
        return self._pointer_trials(start, region, known, memory, pointers)

    def _stepped_pointers(self, instructions):
        """The pointers (zero page addresses) the loop reads or writes
        through ('(zp),y' or '(zp)') whose low byte it changes."""
        memory_binary = session.current().memory.binary
        pointers = {memory_binary[b + 1] for b, c in instructions if _mode(c) in ("indy", "zpind")}
        changed = set()
        for b, c in instructions:
            if (c.mnemonic.lower() in ("sta", "stx", "sty", "stz", "inc", "dec", "asl", "lsr", "rol", "ror")
                    and _mode(c) == "plain" and c.operand_length == 1 and memory_binary[b + 1] in pointers):
                changed.add(memory_binary[b + 1])
        return sorted(changed)

    def _pointer_trials(self, start, region, known, memory, pointers):
        """The comment for a loop that changes the low byte of pointers it
        uses (e.g. 'lda ptr : clc : adc #8 : sta ptr', or going down the
        screen a row at a time), followed with each of _POINTER_TRIALS as
        their low bytes (the high bytes not known): if what it does to the
        bytes it reads and writes, from where the pointers start, is the
        same for each, that; or, for a machine with a screen laid out in
        character cells (see add_screen_layout()), if it is when the bytes
        are taken as rows and columns of the screen, that, e.g.
        'Exclusive-OR 32 bytes from sprite onto (l0070), 2 bytes across by
        16 rows down the screen (640 bytes a character row)', or for one
        column 'Exclusive-OR X bytes from (l0072)+l007a onto (l0070), a row
        at a time down the screen (640 bytes a character row)'. (A count not
        known coming in is followed with values for it too.) Else None."""
        followers = []
        lows = list(_POINTER_TRIALS)
        while lows:
            low = lows.pop(0)
            if followers and followers[0][2].steps > MAX_POINTER_TRIAL_STEPS:
                # (A long loop, e.g. a copy of many bytes through a pointer
                # stepped a byte at a time, isn't a sprite: one more trial,
                # the last, will do, rather than 8 of them)
                lows = []
                low = _POINTER_TRIALS[-1]
            trial_memory = dict(memory)
            trial_memory.update({pointer: low for pointer in pointers})
            try:
                followers.append((low, None, self._run(start, region, known, trial_memory)))
            except _Fail:
                return None
            except _Stuck as stuck:
                # (And a count not known coming in, followed with values for
                # it too, see _combine_followed())
                if stuck.name is None or stuck.name in pointers:
                    return None
                for n in _TRIALS:
                    try:
                        followers.append((low, (stuck.name, n), self._run(start, region, known, trial_memory, (stuck.name, n), MAX_TRIAL_STEPS)))
                    except (_Stuck, _Fail):
                        return None
        # (Which of the pointers go about the screen isn't known, so each
        # set of them is tried; and a pointer the code moves a whole
        # character row at a time, e.g. 'ldy #0 ... cpy #8' then adding
        # 640, expects to start at the top of a character cell, so that's
        # tried too, 'aligned')
        layouts = [(None, (), False)]
        for stride in session.current().extras.get("screen_strides", ()):
            layouts += [(stride, subset, aligned) for n in range(1, len(pointers) + 1) for subset in itertools.combinations(pointers, n)
                        for aligned in (False, True)]
        for stride, screen_pointers, aligned in layouts:
            texts = []
            try:
                for low, trial, follower in followers:
                    self._layout = None if stride is None else (stride, {pointer: 0 if aligned else low & 7 for pointer in screen_pointers})
                    texts.append(self._combine_describe(follower, trial, start))
            except _Fail:
                continue
            finally:
                self._layout = None
            if texts[0][0] is not None and _agree([key for _, key in texts]):
                return texts[0][0]
        return None

    def _combine_followed(self, start, region, known, memory):
        """The comment for the loop from start (with the binary addresses in
        'region', and what's known coming in), followed as it is, or with
        values for a count not known coming in (see _TRIALS); or None."""
        try:
            follower = self._run(start, region, known, memory)
            return self._combine_describe(follower, None, start)[0]
        except _Stuck as stuck:
            if stuck.name is None:
                return None
            name = stuck.name
        # The count isn't known coming in: follow it with values for it (or
        # for a register counting up to a value, values below it); or, for a
        # loop that goes on until a byte it reads is a value, with that the
        # 5th, 6th or 7th time
        for trials in ((_TRIALS,) if isinstance(name, tuple) else (_TRIALS, _LOW_TRIALS)):
            text = self._trial_text(start, region, known, memory, name, trials)
            if text is not None:
                break
        else:
            return None
        if isinstance(name, tuple):
            # (And whether it stops anyway after so many: followed with the
            # value never there, up to _UNTIL_LIMIT times)
            try:
                follower = self._run(start, region, known, memory, (name, _UNTIL_LIMIT), MAX_TRIAL_STEPS)
            except (_Stuck, _Fail):
                return None
            if follower.until_count < _UNTIL_LIMIT:
                stores = collections.Counter(pc for pc, _, _, _ in follower.stores)
                text = utils.LazyString("%s (at most %s)", text, utils.count_with_units(max(stores.values(), default=0), "byte", "bytes"))
        return text

    def _trial_text(self, start, region, known, memory, name, trials):
        """The comment for the loop from start, followed with each of
        'trials' as the value of 'name' (not known coming in), if what each
        says is the same (see _agree()); or None."""
        texts = []
        for n in trials:
            try:
                follower = self._run(start, region, known, memory, (name, n), MAX_TRIAL_STEPS)
                texts.append(self._combine_describe(follower, (name, n), start))
            except (_Stuck, _Fail):
                return None
        # (Compared by what each says, since the labels aren't named yet)
        if texts[0][0] is None or not _agree([key for _, key in texts]):
            return None
        return texts[0][0]

    def _name(self, name, binary_addr):
        """How a comment shows a value not known coming in: a register's
        name, or a byte's label."""
        if isinstance(name, str):
            return name
        return _Label(name, binary_addr, getattr(self, "_operands", {}).get(("abs", name)))

    def _run_of(self, places, binary_addr, trial_name):
        """How a comment shows the bytes at places ([(base, offset)], one for
        each time round), e.g. 'sprite', '(l0070)+Y', 'table+3', with
        ' (every 8th byte)' if they're a step apart; and how many there are.
        Raises _Fail if they can't be said (different bases or index
        registers, irregular steps, a byte twice)."""
        bases = {base for base, _ in places}
        if len(bases) != 1:
            raise _Fail()
        base = next(iter(bases))
        offsets = [offset for _, offset in places]
        names = {offset.name for offset in offsets if isinstance(offset, _Lin)}
        if len(names) > 1 or (names and not all(isinstance(offset, _Lin) for offset in offsets)):
            raise _Fail()
        index_name = next(iter(names)) if names else None
        if index_name is not None and index_name == trial_name:
            raise _Fail()
        deltas = [offset.delta if isinstance(offset, _Lin) else offset for offset in offsets]
        if index_name is not None:
            # (From a value not known coming in, which an index wraps round
            # at a byte: taken as differences either way if that makes a
            # run starting nearer it, e.g. the 10 bytes below table+X for
            # 'dex : sta table,x', 'table-10+X', not 'table+246+X', which
            # they'd be only if X were below 10; but 'table+X' for 256
            # bytes from it)
            signed = [delta - 256 if delta >= 0x80 else delta for delta in deltas]
            if _regular(signed) and (not _regular(deltas) or abs(min(signed)) < min(deltas)):
                deltas = signed
        if self._layout is not None and base[0] == "ptr" and base[1] in self._layout[1]:
            return self._screen_run(base, deltas, index_name, binary_addr)
        ordered = sorted(set(deltas))
        if len(ordered) != len(deltas):
            raise _Fail()
        steps = {b - a for a, b in zip(ordered, ordered[1:])}
        if len(steps) > 1:
            raise _Fail()
        step = steps.pop() if steps else 1
        lowest = ordered[0]
        self._keys.append((base, index_name, step))
        text = self._place_text(base, lowest, index_name, binary_addr)
        if self._trial is not None and index_name is None:
            # (Or, followed with a value for something not known coming in,
            # from a place that moves with it, e.g. 'table+X' for X counting
            # up from where it is)
            name, n = self._trial
            number = _Number({"abs": lowest, "rel": lowest - n}, "abs")
            self._keys.append(number)
            text = _Choice(number, {"abs": text, "rel": self._place_text(base, lowest - n, name if isinstance(name, str) else "N", binary_addr, relative=True)})
        else:
            self._keys.append(lowest)
        if step != 1:
            text = utils.LazyString("%s (every %s byte)", text, _ordinal(step))
        return text, len(deltas)

    def _wrap(self, base):
        """For an address (base ('abs', address)), what an index added to it
        wraps round within, less 1: &FF for a zero page operand ('lda
        zp,x'), else &FFFF (an absolute one, even of an address in zero
        page, 'lda &00FF,x', goes on into page 1)."""
        operand = self._operands.get(base)
        if operand is not None:
            return 0xff if operand[1] == 1 else 0xffff
        return 0xff if base[1] < 0x100 else 0xffff

    def _place_text(self, base, offset, index_name, binary_addr, relative=False):
        """How a comment shows the byte at base+offset (+ the index, if
        given), e.g. 'table+X', '(l0070)+Y+8'. ('relative': the offset is
        from a value tried for something not known coming in, see
        _run_of(), so the operand isn't written in terms of it.)"""
        kind, address = base
        index = "" if index_name is None else utils.LazyString("+%s", self._name_text(index_name))
        if kind == "flat":
            # (An address, see _flattened(): named as an operand at it is)
            runtime = offset & 0xffff
            label = _Label(runtime, binary_addr, self._operands.get(("abs", runtime)))
            return utils.LazyString("%s%s", label, index)
        # (Named as the instruction's operand names it, where that's the
        # address: e.g. as a bank's label, see commodore.py)
        operand = self._operands.get(base) if kind != "ptr16" else None
        if kind == "ptr":
            value = None if self._state is None else self._state.pointer(address)
            if value is not None and operand is not None:
                # (A pointer whose value is known coming in: the address,
                # e.g. 'buffer', with the loads that set it written as its
                # label's bytes, e.g. 'lda #<buffer')
                label = _Label((value + offset) & 0xffff, binary_addr, usage=operand[0], pointer_loads=(self._current, address, value))
                return utils.LazyString("%s%s", label, index)
        if kind in ("ptr", "ptr16"):
            pointer = _Label(address, binary_addr, operand)
            return utils.LazyString("(%s)%s%s", pointer, index, "{0:+d}".format(offset) if offset else "")
        runtime = (address + offset) & self._wrap(base)
        if offset == 0 or operand is None:
            label = _Label(runtime, binary_addr, operand if offset == 0 else None, None if operand is None else operand[0])
        elif operand[1] == 2 and not relative and offset > 0:
            # (The operand written as the first byte's label less the
            # offset, e.g. 'lda source-1,x' for the bytes from source after
            # 'dex : bne', or 'sta dest-12,y' for Y from 12, as the copy
            # snippets did; or if the operand's address has a name of its
            # own, 'table+1')
            label = _Label(runtime, binary_addr, usage=operand[0], first_of=(operand[0], offset))
        else:
            label = _Label(runtime, binary_addr, usage=operand[0])
        return utils.LazyString("%s%s", label, index)

    def _screen_run(self, base, deltas, index_name, binary_addr):
        """How a comment shows bytes through a pointer that goes about the
        screen (see _pointer_trials()): taken as rows and columns of the
        screen from where the pointer starts, which must be a block W bytes
        across (from where it starts) by H rows down (or up) from it, each
        byte once, e.g. '(l0070), 2 bytes across by 16 rows down the screen
        (640 bytes a character row)'; and how many there are."""
        stride, lows = self._layout
        if index_name is not None:
            raise _Fail()
        k = lows[base[1]]
        coords = []
        for delta in deltas:
            row, rest = divmod(delta + k, stride)
            column, line = divmod(rest, 8)
            coords.append((row * 8 + line - k, column))
        if len(set(coords)) != len(coords):
            raise _Fail()
        rows = sorted({row for row, _ in coords})
        columns = sorted({column for _, column in coords})
        if (len(coords) != len(rows) * len(columns) or rows != list(range(rows[0], rows[-1] + 1))
                or columns != list(range(columns[0], columns[-1] + 1)) or columns[0] != 0 or 0 not in (rows[0], rows[-1])):
            raise _Fail()
        direction = "down" if rows[0] == 0 else "up"
        pointer = _Label(base[1], binary_addr)
        if len(columns) == 1:
            # (How many is said with the number of bytes)
            self._keys.append((base, "screen", stride, direction))
            return utils.LazyString("(%s), a row at a time %s the screen (%d bytes a character row)", pointer, direction, stride), len(coords)
        self._keys.append((base, "screen", stride, direction, len(rows), len(columns)))
        return utils.LazyString("(%s), %d bytes across by %s %s the screen (%d bytes a character row)", pointer,
                                len(columns), utils.count_with_units(len(rows), "row", "rows"), direction, stride), len(coords)

    def _name_text(self, name):
        """A value not known coming in, as an index in a comment."""
        if isinstance(name, str):
            return name
        # (A label, whose name isn't chosen until the output is made)
        return self._name(name, self._current)

    def _combine_describe(self, follower, trial, start):
        """The comment for what a loop did (see the module's docs), or
        None. With 'trial' (the name of the value not known coming in that
        it was followed with a value for, and the value), the number of
        bytes is said in terms of it, e.g. 'X+1 bytes'. Returns (the
        comment, what it says as a tuple, to compare comments before the
        labels are named)."""
        self._current = start
        self._keys = []
        self._trial = trial
        self._operands = follower.operands
        trial_name = trial[0] if trial else None

        def count_text(count):
            if trial is None:
                return utils.count_with_units(count, "byte", "bytes")
            if isinstance(trial[0], tuple):
                # (Up to a byte that's a value: whether that byte is
                # included, the same each time)
                if count not in (trial[1], trial[1] - 1):
                    raise _Fail()
                self._until_included = count == trial[1]
                self._keys.append(("until", self._until_included))
                return "bytes"
            # (The value plus the same each time, e.g. 'X+1 bytes' for a count
            # down, or the same less the value, e.g. '128-X bytes' for X
            # counting up to 128; never the same each time, which would mean
            # the value isn't the count)
            name, n = trial
            name = name if isinstance(name, str) else "N"
            extra = count - n
            plus = "+{0}".format(extra) if extra > 0 else ("{0}".format(extra) if extra else "")
            number = _Number({"plus": extra, "minus": count + n}, "plus")
            self._keys.append(number)
            return _Choice(number, {"plus": "{0}{1} bytes".format(name, plus), "minus": "{0}-{1} bytes".format(count + n, name)})

        def until_ending():
            # (', up to and including the first 13', for a loop that goes on
            # until a byte it reads is a value)
            if trial is None or not isinstance(trial[0], tuple):
                return None
            if self._until_included is None:
                raise _Fail()
            _, value, operand = trial[0]
            return utils.LazyString(", up to %s the first %s", "and including" if self._until_included else "but not including",
                                    value if operand is None else _Constant8(operand))

        ending = None
        self._until_included = None
        if trial is not None and isinstance(trial[0], int):
            ending = utils.LazyString(", N being %s", self._name(trial[0], start))

        if follower.stores:
            by_store = {}
            for pc, base, offset, value in follower.stores:
                by_store.setdefault(pc, []).append((base, offset, value))
            if len(by_store) > 1 and len({base for _, base, _, _ in follower.stores}) == 1:
                # (Stores by more than one instruction to the same place, e.g.
                # two columns of a sprite, or a loop unrolled: as one run of
                # bytes if they make one)
                keys = len(self._keys)
                try:
                    line, is_combine = self._store_line([store[1:] for store in follower.stores], min(by_store), trial_name, count_text)
                    for end in (until_ending(), ending):
                        if end is not None:
                            line = utils.LazyString("%s%s", line, end)
                    return line, self._marked_keys(not is_combine)
                except _Fail:
                    pass
                del self._keys[keys:]
            if len(by_store) == 2:
                # (Two runs of bytes exchanged, e.g. 'lda a,x : pha : lda
                # b,x : sta a,x : pla : sta b,x')
                swapped = self._swap_line(by_store, trial_name, count_text)
                if swapped is not None:
                    for end in (until_ending(), ending):
                        if end is not None:
                            swapped = utils.LazyString("%s%s", swapped, end)
                    return swapped, self._marked_keys(True)
            if len(by_store) > 1:
                # (Stores by more than one instruction to different
                # addresses, e.g. a page each, as one run if they make one:
                # 'Copy 2048 bytes of memory from code to dest' for eight
                # 'lda code+256*n,x : sta dest+256*n,x')
                flat = _flattened(follower.stores)
                if flat is not None:
                    keys = len(self._keys)
                    try:
                        line, is_combine = self._store_line(flat, min(by_store), trial_name, count_text)
                        for end in (until_ending(), ending):
                            if end is not None:
                                line = utils.LazyString("%s%s", line, end)
                        return line, self._marked_keys(not is_combine)
                    except _Fail:
                        pass
                    del self._keys[keys:]
                # (Or, for stores that all fill with one value, the bytes
                # they fill, in as few runs as they make, e.g. 'Clear 1036
                # bytes of memory at clock' for a page each from &0E00 to
                # &1100 and another from &110C)
                if trial is None:
                    filled = self._fill_runs(follower.stores, min(by_store), len(by_store))
                    if filled is not None:
                        return filled, self._marked_keys(True)
            lines = []
            combined = False
            for pc in sorted(by_store):
                line, is_combine = self._store_line(by_store[pc], pc, trial_name, count_text)
                lines.append(line)
                combined = combined or is_combine
            for end in (until_ending(), ending):
                if end is not None:
                    lines[-1] = utils.LazyString("%s%s", lines[-1], end)
            return utils.LazyString("\n".join(["%s"] * len(lines)), *lines), self._marked_keys(not combined)
        if trial is not None and isinstance(trial[0], tuple):
            raise _Fail()
        self._copy_only = False
        return self._sum_text(follower, trial_name, count_text, "" if ending is None else ending), tuple(self._keys)

    def _fill_runs(self, stores, pc, instructions):
        """For stores [(pc, base, offset, value)] by 'instructions'
        instructions, all at addresses and all of one value: a line for each
        run of the addresses they fill, in the order the code first fills
        them ('Clear 1036 bytes of memory at clock'), if that's fewer lines
        than one for each instruction; else None."""
        values = {value for _, _, _, value in stores}
        if len(values) != 1:
            return None
        value = values.pop()
        if not (isinstance(value, int) or (isinstance(value, _Lin) and value.delta == 0)):
            return None
        first = {}
        for i, (_, base, offset, _) in enumerate(stores):
            if base[0] != "abs" or not isinstance(offset, int):
                return None
            first.setdefault((base[1] + offset) & self._wrap(base), i)
        runs = []
        for address in sorted(first):
            if runs and address == runs[-1][0] + runs[-1][1]:
                runs[-1][1] += 1
            else:
                runs.append([address, 1])
        if len(runs) >= instructions:
            return None
        # (In the order the code first fills them)
        runs.sort(key=lambda run: min(first[address] for address in range(run[0], run[0] + run[1])))
        self._keys.append(("fill runs", value, tuple(tuple(run) for run in runs)))
        lines = []
        for start, length in runs:
            place = _Label(start, pc, self._operands.get(("abs", start)))
            count = utils.count_with_units(length, "byte", "bytes")
            if value == 0:
                lines.append(utils.LazyString("Clear %s of memory at %s", count, place))
            elif isinstance(value, _Lin):
                lines.append(utils.LazyString("Set %s of memory at %s to %s", count, place, self._name_text(value.name)))
            else:
                lines.append(utils.LazyString("Set %s of memory at %s to %d", count, place, value))
        return utils.LazyString("\n".join(["%s"] * len(lines)), *lines)

    def _swap_line(self, by_store, trial_name, count_text):
        """For the stores of two instructions (by_store: pc to [(base,
        offset, value)]), if each stores the bytes the other was at, the
        line 'Swap N bytes of memory at one with other'; else None."""
        (pc1, one), (pc2, two) = sorted(by_store.items())
        if len(one) != len(two):
            return None
        for (base1, offset1, value1), (base2, offset2, value2) in zip(one, two):
            if value1 != ("mem", base2, offset2) or value2 != ("mem", base1, offset1):
                return None
        keys = len(self._keys)
        try:
            one_text, count = self._run_of([(base, offset) for base, offset, _ in one], pc1, trial_name)
            two_text, _ = self._run_of([(base, offset) for base, offset, _ in two], pc2, trial_name)
            self._keys.append(("swap",))
            return utils.LazyString("Swap %s of memory at %s with %s", count_text(count), one_text, two_text)
        except _Fail:
            del self._keys[keys:]
            return None

    def _marked_keys(self, copy_only):
        """The keys for a description (see _combine_describe()), marked if
        it only copies or fills (noted in _copy_only, for
        comment_combine_loops())."""
        self._copy_only = copy_only
        return tuple(self._keys) + (("copy only",) if copy_only else ())

    def _store_line(self, stores, pc, trial_name, count_text):
        """The line for the stores an instruction made, one each time round,
        and whether it combines (rather than copies or fills)."""
        hex2 = config.get_assembler().hex2
        dest_text, count = self._run_of([(base, offset) for base, offset, _ in stores], pc, trial_name)
        forms = set()
        sources = []
        masks = []
        for base, offset, value in stores:
            dest = ("mem", base, offset)
            form, source, mask = _combine_form(value, dest)
            forms.add(form)
            sources.append(source)
            masks.append(mask)
        if len(forms) != 1:
            raise _Fail()
        form = forms.pop()
        count_shown = count_text(count)
        if form == "copy":
            source_places = [s[1:] for s in sources]
            source_text, _ = self._run_of(source_places, pc, trial_name)
            source_text = self._order_text(source_text, source_places, stores)
            dest_places = [(base, offset) for base, offset, _ in stores]
            if _direction(source_places) < 0 and _direction(dest_places) < 0 and _overlap(source_places, dest_places):
                # (Bytes moved up within a run, which must go last byte
                # first, as they do. Not compared between trial values: how
                # far they overlap can depend on the value)
                return utils.LazyString("Copy %s of memory from %s to %s, last byte first", count_shown, source_text, dest_text), False
            return utils.LazyString("Copy %s of memory from %s to %s", count_shown, source_text, dest_text), False
        if form[0] == "two":
            # (Two runs of bytes into a third place)
            texts = []
            for which in (0, 1):
                run, shift = self._source_run([source[which] for source in sources])
                source_text, _ = self._run_of([s[1:] for s in run], pc, trial_name)
                texts.append(utils.LazyString("%s%s", self._order_text(source_text, [s[1:] for s in run], stores), _shift_text(shift)))
            return utils.LazyString("%s %s from %s with %s into %s", _VERBS[form[1]], count_shown, texts[0], texts[1], dest_text), True
        if form != "fill" and form[0] != "imm":
            # (The source bytes, perhaps shifted, e.g. 'lda (src),y : lsr a :
            # eor (dst),y')
            sources, shift = self._source_run(sources)
        if form == "fill":
            if len(set(sources)) != 1:
                raise _Fail()
            value = sources[0]
            self._keys.append(("fill", value))
            if value == 0:
                return utils.LazyString("Clear %s of memory at %s", count_shown, dest_text), False
            if isinstance(value, _Lin):
                return utils.LazyString("Set %s of memory at %s to %s", count_shown, dest_text, self._name_text(value.name)), False
            return utils.LazyString("Set %s of memory at %s to %d", count_shown, dest_text, value), False
        op = form[1]
        if form[0] == "imm":
            if len(set(sources)) != 1:
                raise _Fail()
            value = sources[0]
            if op == "eor" and value == 0xff:
                return utils.LazyString("Invert %s at %s", count_shown, dest_text), True
            return utils.LazyString("%s %s at %s with %s", _VERBS[op], count_shown, dest_text, hex2(value)), True
        source_text, _ = self._run_of([s[1:] for s in sources], pc, trial_name)
        source_text = self._order_text(source_text, [s[1:] for s in sources], stores)
        shift_text = _shift_text(shift)
        if form[0] == "mem":
            return utils.LazyString("%s %s from %s%s onto %s", _VERBS[op], count_shown, source_text, shift_text + ("," if shift else ""), dest_text), True
        mask_text = self._mask_text(masks, pc, trial_name, hex2)
        if form[0] == "masked":
            return utils.LazyString("%s %s from %s%s, masked with %s, onto %s", _VERBS[op], count_shown, source_text, shift_text, mask_text, dest_text), True
        # form[0] == "plot": (dest AND mask) OR source
        return utils.LazyString("Mask %s at %s with %s and OR in %s%s", count_shown, dest_text, mask_text, source_text, shift_text), True

    def _source_run(self, sources):
        """For source bytes, each perhaps shifted (see _shifted()), the bytes
        and how far they're all shifted (_Fail if not the same)."""
        places = [_source_place(source) for source in sources]
        shifts = {shift for _, shift in places}
        if len(shifts) != 1:
            raise _Fail()
        shift = shifts.pop()
        self._keys.append(("shift", shift))
        return [("mem",) + place for place, _ in places], shift

    @staticmethod
    def _order_text(source_text, sources, stores):
        """The source's text, with ' (last byte first)' if it's read in the
        other order to the bytes written (e.g. 'lda sprite,x : ... : dex',
        going down the screen)."""
        if _direction(sources) * _direction([(base, offset) for base, offset, _ in stores]) < 0:
            return utils.LazyString("%s (last byte first)", source_text)
        return source_text

    def _mask_text(self, masks, pc, trial_name, hex2):
        """How a comment shows the masks used each time round: a value, a
        byte (the same each time), or a run of bytes."""
        if all(isinstance(mask, int) for mask in masks):
            if len(set(masks)) != 1:
                raise _Fail()
            return hex2(masks[0])
        if not all(isinstance(mask, tuple) and mask[0] == "mem" for mask in masks):
            raise _Fail()
        places = [mask[1:] for mask in masks]
        if len(set(places)) == 1:
            base, offset = places[0]
            if isinstance(offset, int):
                address = (base[1] + offset) & 0xffff
                if base[0] == "abs":
                    return _Label(address, pc)
            raise _Fail()
        text, _ = self._run_of(places, pc, trial_name)
        return text

    def _sum_text(self, follower, trial_name, count_text, ending):
        """The comment for a loop that adds up (or EORs) bytes into A or a
        byte of memory, or None."""
        candidates = [("A", follower.regs["a"])] + [(address, value) for address, value in follower.memory.items()]
        for name, value in candidates:
            folded = _fold(value)
            if folded is None:
                continue
            op, terms, initial = folded
            if len(terms) != follower.iterations or len(terms) < 2:
                continue
            source_text, count = self._run_of([t[1:] for t in terms], self._current, trial_name)
            if isinstance(name, int):
                if not (initial == _Lin(name) or initial == 0):
                    continue
                target = self._name(name, self._current)
            else:
                if not (initial == _Lin("A") or initial == 0):
                    continue
                target = "A"
            carries = " (and the carries)" if op == "adc" and follower.carries else ""
            count_shown = count_text(count)
            if initial == 0:
                what = "sum" if op == "adc" else "exclusive-OR"
                return utils.LazyString("Set %s to the %s of %s from %s%s%s", target, what, count_shown, source_text, carries, ending)
            if op == "adc":
                return utils.LazyString("Add %s from %s to %s%s%s", count_shown, source_text, target, carries, ending)
            return utils.LazyString("Exclusive-OR %s from %s into %s%s", count_shown, source_text, target, ending)
        return None


class _Number:
    """A number in a comment for a loop followed with values for something
    not known coming in (see CombineLoops6502._combine_followed()), as each
    of the ways it can be said ('values': mode to number, None where that
    way can't say it), one of which is chosen (_agree()) once it's known
    which is the same for every value: e.g. for the lowest byte a run
    reaches, 'abs' (the same place each time) or 'rel' (that place less
    the value, e.g. 'table+X' when X counts up from where it is); for a
    count, 'plus' (the count less the value: 'X+1 bytes') or 'minus' (the
    count plus the value: '128-X bytes')."""

    def __init__(self, values, mode):
        self.values = values
        self.mode = mode

    def __eq__(self, other):
        return isinstance(other, _Number) and self.values[self.mode] == other.values[other.mode]

    def __hash__(self):
        return hash(self.values[self.mode])


class _Label(utils.LazyString):
    """The label for a runtime address, used at a binary address, in a
    comment: not made (disassembly.get_label()) until the comment is used
    (see _make_labels()), since a label can change the output even if
    nothing uses it (e.g. splitting a run of data), and most of the comments
    worked out for loops (with values for what isn't known coming in, or
    not chosen) aren't used."""

    def __init__(self, runtime_addr, binary_addr, operand=None, usage=None, first_of=None, pointer_loads=None):
        # ('operand': an instruction's operand (binary address, length) that
        # is the address, which is then named as the instruction names it;
        # else 'usage', the binary address of an operand that's near it, to
        # name it as used there, or failing that binary_addr. 'first_of':
        # (an instruction's two byte operand, n) whose address is this one
        # less n, which is written as this label less n (as the copy
        # snippets did), or if its address has a name of its own, this is
        # that name plus n. 'pointer_loads': (a loop's binary address, a
        # pointer in zero page, its value there) for a label for where it
        # points, whose loads before the loop are written as the label's
        # bytes, see Cpu6502.name_pointer_loads())
        super().__init__("%s")
        self.runtime_addr = runtime_addr
        self.binary_addr = binary_addr
        self.operand = operand
        self.usage = usage
        self.first_of = first_of
        self.pointer_loads = pointer_loads
        self.ref = None

    def make(self):
        if self.ref is not None:
            return
        if self.first_of is not None:
            operand_addr, n = self.first_of
            address = (self.runtime_addr - n) & 0xffff
            if _has_name(self.runtime_addr) and _has_name(address):
                # (Both named: the first byte by its own name, the operand
                # as it is)
                self.ref = disassembly.get_label(RuntimeAddr(self.runtime_addr), BinaryAddr(operand_addr),
                                                 binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                return
            if _has_name(address):
                self.ref = maker.make_add(classification.get_address16(operand_addr), n)
                return
            first = disassembly.get_label(RuntimeAddr(self.runtime_addr), BinaryAddr(operand_addr),
                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            if _is_offset_name(self.runtime_addr):
                # (The first byte named as an offset from another, e.g.
                # 'screen_memory+248' (see disassembly.add_optional_label()):
                # by that, with the operand as it is, e.g.
                # 'screen_memory+227', not '(screen_memory+248) - 21')
                self.ref = first
                return
            first = disassembly.get_label(RuntimeAddr(self.runtime_addr), BinaryAddr(operand_addr),
                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            proposed = maker.make_subtract(first, n)
            if address + n > 0xffff:
                proposed = maker.make_and(maker.make_hex(0xffff), proposed)
            # (If the operand already has an expression: the first byte by
            # its own name, if it has one; else as that expression plus n,
            # e.g. '(table3+3) + 2' for the control file's 'table3+3'; but
            # just its label if the expression is one of these, from another
            # loop's comment, as 'l0551 - 1 + 2' would say it in a
            # roundabout way)
            ours = session.current().extras.setdefault("combine_first_of", set())
            new = classification.add_expression(operand_addr, proposed, force=False)
            if new is None or new == proposed:
                ours.add(operand_addr)
                self.ref = first
            elif _has_name(self.runtime_addr) or operand_addr in ours:
                self.ref = first
            else:
                self.ref = maker.make_add(new, n)
            return
        if self.pointer_loads is not None:
            session.current().cpu.name_pointer_loads(*self.pointer_loads)
        ours = session.current().extras.get("combine_first_of", ())
        if self.operand is not None and self.operand[0] not in ours:
            operand_addr, length = self.operand
            if length == 2:
                self.ref = classification.get_address16(operand_addr)
            else:
                self.ref = classification.get_address8(operand_addr)
        else:
            # (Or if the operand is one written as another byte less an
            # offset, e.g. 'lda l4428 - 40,y' for a loop's bytes from there,
            # which names its address for a store at the same address,
            # 'sta l4400,x', by its own label)
            if self.operand is not None and self.usage is None:
                self.usage = self.operand[0]
            self.ref = disassembly.get_label(RuntimeAddr(self.runtime_addr), BinaryAddr(self.usage if self.usage is not None else self.binary_addr),
                                             binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)

    @property
    def _args(self):
        return (self.ref,)

    @_args.setter
    def _args(self, value):
        pass


def _make_labels(value):
    """Make the labels (see _Label) in a comment that's used."""
    if isinstance(value, _Label):
        value.make()
    elif isinstance(value, utils.LazyString):
        for arg in value._args:
            _make_labels(arg)


class _Choice(utils.LazyString):
    """Text that's one of several ('texts', mode to text), as the _Number
    'number' is said. (Only the chosen text's labels are seen, see
    output.label_refs())."""

    def __init__(self, number, texts):
        super().__init__("%s")
        self.number = number
        self.texts = texts

    @property
    def _args(self):
        return (self.texts[self.number.mode],)

    @_args.setter
    def _args(self, value):
        pass


def _agree(keys):
    """Whether what the descriptions of a loop followed with values for
    something not known coming in say ('keys', each a tuple) is the same:
    each _Number in the first said one of its ways that's the same for
    every one (which is chosen), and the rest equal."""
    first = keys[0]
    if any(len(key) != len(first) for key in keys):
        return False
    for i, item in enumerate(first):
        if isinstance(item, _Number):
            others = [key[i] for key in keys]
            if not all(isinstance(other, _Number) for other in others):
                return False
            for mode, value in item.values.items():
                if value is not None and all(other.values.get(mode) == value for other in others):
                    item.mode = mode
                    break
            else:
                return False
        elif any(key[i] != item for key in keys):
            return False
    return True


def _direction(places):
    """For places [(base, offset)] in the order they're reached, 1 if they
    go up, -1 if down, else 0."""
    offsets = [offset for _, offset in places]
    if len(offsets) < 2:
        return 0
    if all(isinstance(offset, int) for offset in offsets):
        return (offsets[-1] > offsets[0]) - (offsets[-1] < offsets[0])
    if all(isinstance(offset, _Lin) for offset in offsets) and len({offset.name for offset in offsets}) == 1:
        # (From a value not known coming in: each step either way, e.g.
        # down for X-1 to X-10, see _run_of(); up for steps of 40)
        steps = {((b.delta - a.delta + 0x80) & 0xff) - 0x80 for a, b in zip(offsets, offsets[1:])}
        if all(step > 0 for step in steps):
            return 1
        if all(step < 0 for step in steps):
            return -1
    return 0


def _overlap(one, other):
    """Whether two lists of places [(base, offset)] have a byte in common,
    as far as can be told: at addresses, or by the same pointer, with the
    same value not known coming in (if any) as the index."""
    def where(base, offset):
        name, delta = (offset.name, offset.delta) if isinstance(offset, _Lin) else (None, offset)
        if base[0] in ("abs", "flat"):
            return ("abs", name, (base[1] + delta) & 0xffff)
        return (base, name, delta)
    return bool({where(*place) for place in one} & {where(*place) for place in other})


def _flattened(stores):
    """Stores [(pc, base, offset, value)] at addresses (and of bytes from
    addresses, or values), as [(base, offset, value)] with each address as
    an offset from 0 (base ('flat', 0)), so that stores by several
    instructions can be one run; or None if any isn't at an address."""
    def flat(base, offset):
        if base[0] != "abs" or not isinstance(offset, int):
            return None
        return ("flat", 0), (base[1] + offset) & 0xffff
    result = []
    for _, base, offset, value in stores:
        place = flat(base, offset)
        if place is None:
            return None
        if _is_mem(value):
            source = flat(value[1], value[2])
            if source is None:
                return None
            value = ("mem",) + source
        elif not isinstance(value, (int, _Lin)):
            return None
        result.append(place + (value,))
    # (Each byte copied from the one in the same place in the run of
    # sources, as the comment says: in order, or the other way)
    pairs = sorted((offset, value[2]) for _, offset, value in result if _is_mem(value))
    if pairs:
        if len(pairs) != len(result):
            return None
        sources = [source for _, source in pairs]
        if not (all(a < b for a, b in zip(sources, sources[1:])) or all(a > b for a, b in zip(sources, sources[1:]))):
            return None
    return result


def _shift_text(shift):
    """', shifted left 2 bits' (or right, for a negative shift), or '' for
    0."""
    if not shift:
        return ""
    return ", shifted {0} {1} bit{2}".format("left" if shift > 0 else "right", abs(shift), "" if abs(shift) == 1 else "s")


def _ordinal(n):
    """e.g. '2nd', '3rd', '8th'."""
    if 10 <= n % 100 <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return "{0}{1}".format(n, suffix)


def _is_mem(value):
    return isinstance(value, tuple) and value[0] == "mem"


def _shifted(value):
    """If value is a byte of memory shifted (ASL or LSR, all one way), the
    byte, as ('shifted', the byte, how many bits left, negative for right),
    or the byte itself if it isn't shifted; else None."""
    shift = 0
    while isinstance(value, tuple) and value[0] == "op" and value[1] in ("asl", "lsr"):
        step = 1 if value[1] == "asl" else -1
        if shift * step < 0:
            return None
        shift += step
        value = value[2]
    if not _is_mem(value):
        return None
    return value if shift == 0 else ("shifted", value, shift)


def _source_place(source):
    """A source byte's (base, offset), and how many bits it's shifted left
    (negative for right)."""
    if source[0] == "shifted":
        return source[1][1:], source[2]
    return source[1:], 0


def _combine_form(value, dest):
    """What a value stored at dest is, as (form, source, mask): ('copy', the
    byte copied, None), ('fill', the value, None), (('mem', op), source
    byte, None) for dest op source, (('imm', op), value, None) for dest op
    value, (('masked', op), source byte, mask) for dest op (source AND mask),
    (('plot', 'ora'), source byte, mask) for (dest AND mask) OR source, or
    (('two', op), (one byte, another), None) for one op another (neither
    dest). Raises _Fail for anything else."""
    if isinstance(value, int) or (isinstance(value, _Lin) and value.delta == 0):
        # (A value, or a register or byte of memory not known coming in)
        return "fill", value, None
    if _is_mem(value):
        if value == dest:
            raise _Fail()
        return "copy", value, None
    if not (isinstance(value, tuple) and value[0] == "op" and value[1] in ("eor", "ora", "and")):
        raise _Fail()
    op, a, b = value[1], value[2], value[3]
    for mine, other in ((a, b), (b, a)):
        if mine == dest:
            shifted = _shifted(other)
            if shifted is not None and other != dest:
                return ("mem", op), shifted, None
            if isinstance(other, tuple) and other[0] == "imm":
                return ("imm", op), other[1], None
            if isinstance(other, tuple) and other[0] == "op" and other[1] == "and":
                source, mask = _source_and_mask(other, dest)
                return ("masked", op), source, mask
            raise _Fail()
    if a != b and _shifted(a) is not None and _shifted(b) is not None and dest not in (a, b):
        # (Two runs of bytes combined into a third place, e.g. 'lda one,x :
        # eor two,x : sta three,x')
        return ("two", op), (_shifted(a), _shifted(b)), None
    if op == "ora":
        for masked, source in ((a, b), (b, a)):
            if isinstance(masked, tuple) and masked[0] == "op" and masked[1] == "and" and _shifted(source) is not None and source != dest:
                x, y = masked[2], masked[3]
                for mine, mask in ((x, y), (y, x)):
                    if mine == dest:
                        return ("plot", "ora"), _shifted(source), _mask_value(mask, dest)
    raise _Fail()


def _mask_value(mask, dest):
    """A mask: a value, or a byte of memory (not dest)."""
    if isinstance(mask, tuple) and mask[0] == "imm":
        return mask[1]
    if _is_mem(mask) and mask != dest:
        return mask
    raise _Fail()


def _source_and_mask(value, dest):
    """For source AND mask (value), (the source byte, the mask)."""
    a, b = value[2], value[3]
    for source, mask in ((a, b), (b, a)):
        if _shifted(source) is not None and source != dest:
            try:
                return _shifted(source), _mask_value(mask, dest)
            except _Fail:
                continue
    raise _Fail()


def _fold(value):
    """If value is bytes of memory added (ADC) or EORed in turn to a
    starting value, (op, [the bytes, first first], the starting value: 0
    or a _Lin), else None."""
    terms = []
    op = None
    while isinstance(value, tuple) and value[0] == "op":
        if value[1] not in ("adc", "eor") or (op is not None and value[1] != op):
            return None
        op = value[1]
        a, b = value[2], value[3]
        if _is_mem(b):
            terms.append(b)
            value = a
        elif _is_mem(a):
            terms.append(a)
            value = b
        else:
            return None
    if op is None or not (value == 0 or isinstance(value, _Lin)):
        return None
    terms.reverse()
    return op, terms, value
