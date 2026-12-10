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
loop) is followed with values 5, 6 and 7, to say how many bytes in terms of
it ('X bytes', 'X+1 bytes', 'N bytes, N being count'). Then:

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

Not if the loop does anything the interpreter doesn't follow (a JSR, (zp,X),
a branch on something it doesn't know but the count), changes a pointer it
uses (but for its high byte going up a page at a time) or its own code, or
uses a byte twice.
"""

import classification
import config
import disassembly
import movemanager
import session
import utils
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# The longest loop (in bytes) that's looked at
MAX_COMBINE_LOOP = 64

# The most instructions followed in a loop
MAX_COMBINE_STEPS = 50000

# The values a count that isn't known coming in is followed with
_TRIALS = (5, 6, 7)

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

    def read_plain(self, address):
        if address in self.memory:
            return self.memory[address]
        return _Lin(address)

    def set_nz(self, value):
        if isinstance(value, int):
            self.flags["z"] = value == 0
            self.flags["n"] = bool(value & 0x80)
            self.flag_source = None
        else:
            self.flags["z"] = self.flags["n"] = None
            self.flag_source = value.name if isinstance(value, _Lin) else None

    def place(self, binary_addr, c, mode):
        """Where an indexed (or plain) operand is, as (base, offset): base
        ('abs', address) or ('ptr', zero page address)."""
        memory_binary = session.current().memory.binary
        operand = memory_binary[binary_addr + 1]
        if c.operand_length == 2:
            operand |= memory_binary[binary_addr + 2] << 8
        if mode == "plain":
            return ("abs", operand), 0
        if mode == "x":
            return ("abs", operand), self.index("x")
        if mode == "y":
            return ("abs", operand), self.index("y")
        if mode in ("indy", "zpind"):
            index = self.index("y") if mode == "indy" else 0
            # (The pointer's low byte must stay the same; its high byte can
            # go up a page at a time, e.g. 'inc ptr+1' after each 256 bytes)
            if operand in self.written:
                raise _Fail()
            page = 0
            if (operand + 1) & 0xff in self.written:
                high, start = self.read_plain((operand + 1) & 0xff), self.initial.get((operand + 1) & 0xff)
                if isinstance(high, _Lin) and high.name == (operand + 1) & 0xff:
                    page = high.delta
                elif isinstance(high, int) and isinstance(start, int):
                    page = (high - start) & 0xff
                else:
                    raise _Fail()
            if page:
                if not isinstance(index, int):
                    raise _Fail()
                index += 256 * page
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

    def follow(self):
        pc = self.start
        steps = 0
        memory_binary = session.current().memory.binary
        while True:
            if pc not in self.region:
                return
            if pc == self.start:
                self.iterations += 1
            steps += 1
            if steps > MAX_COMBINE_STEPS:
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
                    self.flag_source = value.name if isinstance(value, _Lin) and isinstance(operand, int) else None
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
        for start, end in sorted(loops, key=lambda loop: loop[0] - loop[1]):
            if any(s <= start and end <= e for s, e in covered):
                continue
            instructions = self._instructions(start, end)
            if not self._might_combine(instructions):
                continue
            try:
                text = self._combine_text(start, end, instructions)
            except _Fail:
                text = None
            if text is not None:
                disassembly.comment_loop(BinaryAddr(start), text, self._state_coming_in(start) is not None)
                covered.append((start, end))

    def _might_combine(self, instructions):
        """Whether a loop has an EOR, ORA, AND or ADC, nothing that changes
        its own operands, and no JSR."""
        found = False
        for binary_addr, c in instructions:
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("jsr", "rts", "rti", "brk"):
                return False
            if c.operand_length and self.is_operand_modified(binary_addr, c.operand_length):
                return False
            if mnemonic in ("eor", "ora", "and", "adc"):
                found = True
        return found

    def _run(self, start, region, known, memory, trial=None):
        """Follow the loop (with the value not known coming in 'trial', if
        given, as (name, value)), and return the _Follower."""
        known = dict(known)
        memory = dict(memory)
        if trial is not None:
            name, value = trial
            if isinstance(name, str):
                known[name.lower()] = value
            else:
                memory[name] = value
        follower = _Follower(self, start, region, known, memory)
        follower.follow()
        # (A pointer used must stay the same, but for its high byte going
        # up a page at a time, which place() takes into account)
        for _, base, _, _ in follower.stores:
            if base[0] == "ptr" and base[1] in follower.written:
                raise _Fail()
        return follower

    def _combine_text(self, start, end, instructions):
        """The comment for the loop from start to end, or None."""
        state = self._state_coming_in(start)
        region = {b for b, _ in instructions}
        if state is None or self._called(start, region):
            known = {r: None for r in "axynzcd"}
            memory = {}
        else:
            known = self._registers(state)
            memory = self._stored_before(start)
        try:
            follower = self._run(start, region, known, memory)
            return self._combine_describe(follower, None, start)[0]
        except _Stuck as stuck:
            if stuck.name is None:
                return None
            name = stuck.name
        # The count isn't known coming in: follow it with values for it
        followers = []
        for n in _TRIALS:
            try:
                followers.append(self._run(start, region, known, memory, (name, n)))
            except (_Stuck, _Fail):
                return None
        texts = []
        for follower, n in zip(followers, _TRIALS):
            try:
                texts.append(self._combine_describe(follower, (name, n), start))
            except _Fail:
                return None
        # (The same text for each value, so the number of bytes is the value
        # plus the same each time: compared by what each says, since the
        # labels aren't named yet)
        if texts[0][0] is None or any(key != texts[0][1] for _, key in texts):
            return None
        return texts[0][0]

    def _name(self, name, binary_addr):
        """How a comment shows a value not known coming in: a register's
        name, or a byte's label."""
        if isinstance(name, str):
            return name
        return disassembly.get_label(RuntimeAddr(name), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)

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
        ordered = sorted(set(deltas))
        if len(ordered) != len(deltas):
            raise _Fail()
        steps = {b - a for a, b in zip(ordered, ordered[1:])}
        if len(steps) > 1:
            raise _Fail()
        step = steps.pop() if steps else 1
        lowest = ordered[0]
        self._keys.append((base, index_name, lowest, step))
        kind, address = base
        if kind == "ptr":
            pointer = disassembly.get_label(RuntimeAddr(address), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            text = utils.LazyString("(%s)%s%s", pointer, "" if index_name is None else utils.LazyString("+%s", self._name_text(index_name)),
                                    "+{0}".format(lowest) if lowest else "")
        else:
            runtime = (address + lowest) & (0xff if address < 0x100 else 0xffff)
            label = disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            text = label if index_name is None else utils.LazyString("%s+%s", label, self._name_text(index_name))
        if step != 1:
            text = utils.LazyString("%s (every %s byte)", text, _ordinal(step))
        return text, len(deltas)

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
        trial_name = trial[0] if trial else None

        def count_text(count):
            if trial is None:
                return utils.count_with_units(count, "byte", "bytes")
            name, n = trial
            extra = count - n
            plus = "+{0}".format(extra) if extra > 0 else ("{0}".format(extra) if extra else "")
            text = "{0}{1} bytes".format(name if isinstance(name, str) else "N", plus)
            self._keys.append(text)
            return text

        ending = None
        if trial is not None and not isinstance(trial[0], str):
            ending = utils.LazyString(", N being %s", self._name(trial[0], start))

        if follower.stores:
            by_store = {}
            for pc, base, offset, value in follower.stores:
                by_store.setdefault(pc, []).append((base, offset, value))
            lines = []
            combined = False
            for pc in sorted(by_store):
                line, is_combine = self._store_line(by_store[pc], pc, trial_name, count_text)
                lines.append(line)
                combined = combined or is_combine
            if not combined:
                return None, None
            if ending is not None:
                lines[-1] = utils.LazyString("%s%s", lines[-1], ending)
            return utils.LazyString("\n".join(["%s"] * len(lines)), *lines), tuple(self._keys)
        return self._sum_text(follower, trial_name, count_text, "" if ending is None else ending), tuple(self._keys)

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
            source_text, _ = self._run_of([s[1:] for s in sources], pc, trial_name)
            return utils.LazyString("Copy %s from %s to %s", count_shown, source_text, dest_text), False
        if form == "fill":
            if len(set(sources)) != 1:
                raise _Fail()
            return utils.LazyString("Set %s at %s to %s", count_shown, dest_text, hex2(sources[0])), False
        op = form[1]
        if form[0] == "imm":
            if len(set(sources)) != 1:
                raise _Fail()
            value = sources[0]
            if op == "eor" and value == 0xff:
                return utils.LazyString("Invert %s at %s", count_shown, dest_text), True
            return utils.LazyString("%s %s at %s with %s", _VERBS[op], count_shown, dest_text, hex2(value)), True
        source_text, _ = self._run_of([s[1:] for s in sources], pc, trial_name)
        if form[0] == "mem":
            return utils.LazyString("%s %s from %s onto %s", _VERBS[op], count_shown, source_text, dest_text), True
        mask_text = self._mask_text(masks, pc, trial_name, hex2)
        if form[0] == "masked":
            return utils.LazyString("%s %s from %s, masked with %s, onto %s", _VERBS[op], count_shown, source_text, mask_text, dest_text), True
        # form[0] == "plot": (dest AND mask) OR source
        return utils.LazyString("Mask %s at %s with %s and OR in %s", count_shown, dest_text, mask_text, source_text), True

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
                    return disassembly.get_label(RuntimeAddr(address), BinaryAddr(pc), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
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


def _ordinal(n):
    """e.g. '2nd', '3rd', '8th'."""
    if 10 <= n % 100 <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return "{0}{1}".format(n, suffix)


def _is_mem(value):
    return isinstance(value, tuple) and value[0] == "mem"


def _combine_form(value, dest):
    """What a value stored at dest is, as (form, source, mask): ('copy', the
    byte copied, None), ('fill', the value, None), (('mem', op), source
    byte, None) for dest op source, (('imm', op), value, None) for dest op
    value, (('masked', op), source byte, mask) for dest op (source AND mask),
    or (('plot', 'ora'), source byte, mask) for (dest AND mask) OR source.
    Raises _Fail for anything else."""
    if isinstance(value, int):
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
            if _is_mem(other) and other != dest:
                return ("mem", op), other, None
            if isinstance(other, tuple) and other[0] == "imm":
                return ("imm", op), other[1], None
            if isinstance(other, tuple) and other[0] == "op" and other[1] == "and":
                source, mask = _source_and_mask(other, dest)
                return ("masked", op), source, mask
            raise _Fail()
    if op == "ora":
        for masked, source in ((a, b), (b, a)):
            if isinstance(masked, tuple) and masked[0] == "op" and masked[1] == "and" and _is_mem(source) and source != dest:
                x, y = masked[2], masked[3]
                for mine, mask in ((x, y), (y, x)):
                    if mine == dest:
                        return ("plot", "ora"), source, _mask_value(mask, dest)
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
        if _is_mem(source) and source != dest:
            try:
                return source, _mask_value(mask, dest)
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
