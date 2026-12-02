"""
Comments for Z80 loops that copy, set, search or wait

Z80Loops, which cpuz80.CpuZ80 inherits, comments (see comment_memory_loops()):

- the block instructions LDIR, LDDR, CPIR and CPDR, from what's known about
  HL, DE, BC and A before them, e.g. 'Copy 21 bytes of memory from init_chan
  to l5cb6', or, for 'ld hl,buffer : ld de,buffer+1 : ld bc,15 : ld (hl),0 :
  ldir', 'Clear 16 bytes of memory from buffer onwards';
- DJNZ loops whose body does nothing but store a value (or a byte it read)
  through HL, DE or IX (or IY), stepping each by one, e.g. 'Set 11 bytes of
  memory from DE onwards to 32', or swap bytes, or compare A with (HL) and
  leave the loop if it's equal (or not), or wait with HALT ('Wait for 50
  interrupts'), or do nothing at all ('djnz $': 'Wait for 125 cycles');
- polling loops, which read a byte (from memory or a port) and go round
  again until something about it changes, e.g. 'Wait until bit 0 of port
  $fb is set' before 'loop: in a,($fb) : rra : jr nc,loop' (see
  comment_polling_loops(), and waits.py).

The comments say what the 6502's loop comments say (see snippets6502.py), as
far as what's known allows. A run of bytes is given by its first byte (the
lowest, for a loop that goes down, when the count is known), as a label: an
address that isn't known is given as the register that holds it (e.g. 'from
DE onwards', or 'from DE downwards' going down), and a count that isn't known
as the register (e.g. 'BC bytes'), or for B one of a range of values, as
the range (e.g. '1 to 8 bytes'). The 'ld hl,nn' (or DE) that loads an
address that's known, in the code that runs on into the loop, is written with
the label (e.g. 'ld hl,source+7').
"""

import classification
import config
import cpuz80state
import disassembly
import movemanager
import session
import utils
import valuesets
import waits
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr
from memorymanager import loaded_ranges as memorymanager_loaded_ranges

# The register pairs that can point to memory in a loop, and their halves
_POINTERS = {"hl": ("h", "l"), "de": ("d", "e"), "bc": ("b", "c"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
_REG8 = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl")
# The registers a DJNZ loop's body mustn't load: the count, and the pointers'
# halves
_FIXED = ("b", "h", "l", "d", "e", "ixh", "ixl", "iyh", "iyl")


class Z80Loops:
    """Comments for Z80 loops (see the module's docs)."""

    def comment_memory_loops(self):
        """Comment the block instructions and DJNZ loops that copy, set,
        search or wait (see the module's docs)."""
        import cpuz80
        runs = list(self.straight_runs())
        where = {binary_addr: (run, i) for run in runs for i, binary_addr in enumerate(run)}
        for run in runs:
            for i, binary_addr in enumerate(run):
                c = classification.get_classification(binary_addr)
                if c.mnemonic in ("ldir", "lddr", "cpir", "cpdr"):
                    self._comment_block_instruction(run, i, c)
                elif c.kind == cpuz80.FLOW_JR_CC and c.mnemonic == "djnz":
                    self._comment_djnz_loop(binary_addr, c, where)

    # ********************************************************************************************
    # Polling loops

    def comment_polling_loops(self):
        """Comment each polling loop: one to three instructions that read a
        byte (from a port with IN, or from memory: '(nn)', or through HL,
        DE or BC if what it holds is known), and perhaps change what they
        read in A (AND, OR, XOR or CP with a value or a register that's
        known, BIT, RRA, RLA, RRCA or RLCA), then a JR or JP back to the
        first on a condition, with nothing else coming into the middle of
        it. The comment says what it waits for (see waits.describe_wait()),
        worked out for each value the byte could have from what's known
        coming in: e.g. 'Wait until bit 0 of port $fb is set' before 'loop:
        in a,($fb) : rra : jr nc,loop'. 'cp (hl) : jr z,loop' with A loaded
        from (hl) just before the loop is 'Wait until ... changes'."""
        import cpuz80
        import analysisz80
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager_loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if isinstance(c, self.Opcode):
                    if c.kind in (cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC) and c.mnemonic != "djnz":
                        target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                        if target is not None and target < binary_addr and binary_addr - target <= 9:
                            text = self._polling_text(target, binary_addr, analysisz80.condition(c))
                            if text is not None:
                                self._comment_loop(target, text)
                    binary_addr += c.length()
                else:
                    binary_addr += 1

    def _instruction_text(self, c):
        """An instruction's operands as text, with 'N' for an immediate
        value or address and 'IDX' for an index register's displacement
        (as _comment_djnz_loop() has them)."""
        import cpuz80
        return "".join(x if isinstance(x, str) else ("IDX" if isinstance(x, cpuz80.Index) else "N") for x in c.operands)

    def _immediate_operands(self, binary_addr, c):
        """The bytes after an instruction's opcode (its immediate value or
        address, if it has one)."""
        memory_binary = session.current().memory.binary
        return [memory_binary[binary_addr + j] for j in range(len(c.key), c.length())]

    def _polling_text(self, start, end, condition):
        """The comment for the polling loop from start to the conditional
        jump back at end (whose condition is 'condition', see
        analysisz80.condition()), or None if it isn't one (see
        comment_polling_loops())."""
        if condition is None or condition == "djnz":
            return None
        body = []
        binary_addr = start
        labels = session.current().labels.labels
        while binary_addr < end:
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode):
                return None
            if binary_addr != start and movemanager.b2r(BinaryAddr(binary_addr)) in labels:
                return None
            body.append((binary_addr, c))
            binary_addr += c.length()
        if binary_addr != end or not 1 <= len(body) <= 3:
            return None
        state = self.state_before(start)
        # What the loop reads: ('port', its address as text) or ('memory',
        # its runtime address, the instruction's binary address)
        source = None
        steps = []
        for binary_addr, c in body:
            text = self._instruction_text(c)
            immediate = self._immediate_operands(binary_addr, c)
            mnemonic = c.mnemonic
            reads = None
            if mnemonic == "in" and text == "a,(N)":
                reads = ("port", config.get_assembler().hex(immediate[0]))
                steps.append(("load", "a"))
            elif mnemonic == "in" and text.endswith(",(c)") and text[:-4] in ("a", "b", "c", "d", "e", "h", "l"):
                b, c_ = state["b"], state["c"]
                if c_ is None:
                    return None
                reads = ("port", config.get_assembler().hex(c_ if b is None else b << 8 | c_))
                steps.append(("in", text[:-4]))
            elif mnemonic == "ld" and text == "a,(N)" and len(immediate) == 2:
                reads = ("memory", immediate[0] | immediate[1] << 8, binary_addr)
                steps.append(("load", "a"))
            elif mnemonic == "ld" and text in ("a,(hl)", "b,(hl)", "c,(hl)", "d,(hl)", "e,(hl)", "a,(de)", "a,(bc)"):
                address = self._pair(state, text[3:5])
                if address is None:
                    return None
                reads = ("memory", address, None)
                steps.append(("load", text[0]))
            elif mnemonic in ("and", "or", "xor", "cp") and text in ("(hl)",):
                address = self._pair(state, "hl")
                if address is None:
                    return None
                reads = ("memory", address, None)
                steps.append(("alu", mnemonic, None))
            elif mnemonic in ("and", "or", "xor", "cp") and text == "N":
                steps.append(("alu", mnemonic, immediate[0]))
            elif mnemonic in ("and", "or", "xor", "cp") and text in ("a", "b", "c", "d", "e", "h", "l"):
                steps.append(("alu", mnemonic, text))
            elif mnemonic == "bit" and len(text) >= 3 and text[0] in "01234567" and text[1] == ",":
                where = text[2:]
                if where == "(hl)":
                    address = self._pair(state, "hl")
                    if address is None:
                        return None
                    reads = ("memory", address, None)
                    steps.append(("bit", int(text[0]), None))
                elif where in ("a", "b", "c", "d", "e", "h", "l"):
                    steps.append(("bit", int(text[0]), where))
                else:
                    return None
            elif mnemonic in ("rra", "rla", "rrca", "rlca") and not text:
                steps.append(("rotate", mnemonic))
            else:
                return None
            if reads is not None:
                if source is not None and reads[:2] != source[:2]:
                    return None
                source = reads
        if source is None:
            return None
        if source[0] == "port":
            name = "port " + source[1]
        else:
            address = source[1]
            if RuntimeAddr(address) in labels or source[2] is not None:
                name = disassembly.get_label(RuntimeAddr(address), BinaryAddr(source[2] if source[2] is not None else start), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            else:
                name = "the byte at " + config.get_assembler().hex(address)
        # What it starts with: the registers it reads (if it doesn't write
        # them), and the carry
        written = set()
        for step in steps:
            if step[0] in ("load", "in"):
                written.add(step[1])
            elif step[0] in ("alu", "rotate") and (step[0] == "rotate" or step[1] != "cp"):
                written.add("a")
        starting = {r: (None if r in written else state[r]) for r in ("a", "b", "c", "d", "e", "h", "l")}
        carry = state["cy"]
        starting["cy"] = None if carry is None else bool(carry)
        loops = [self._poll_once(steps, condition, starting, v) for v in range(256)]
        if None not in loops:
            compares = any(step[0] == "alu" and step[1] == "cp" for step in steps)
            return waits.describe_wait(loops, name, config.get_assembler().hex, compares)
        # (A compare with A, which isn't known, loaded from the same byte
        # just before the loop: 'ld a,(hl) : loop: cp (hl) : jr z,loop')
        if len(steps) == 1 and steps[0] == ("alu", "cp", None) and condition == ("z", True):
            before = None
            for length in (1, 2, 3):
                b = start - length
                c = classification.get_classification(b) if b >= 0 else None
                if isinstance(c, self.Opcode) and c.length() == length:
                    before = (b, c)
                    break
            if before is not None and before[1].mnemonic == "ld" and self._instruction_text(before[1]) == "a,(hl)" and not before[1].is_block_end():
                return utils.LazyString("Wait until %s changes", name) if not isinstance(name, str) else "Wait until " + name + " changes"
        return None

    @staticmethod
    def _poll_once(steps, condition, starting, value):
        """Whether a polling loop goes round again (True or False) when the
        byte it reads is 'value', from what it starts with ('starting':
        each register's value, and 'cy', or None if that isn't known); or
        None if that depends on something that isn't known."""
        registers = dict(starting)
        carry = starting["cy"]
        flags = {"s": None, "z": None, "pv": None, "cy": carry}

        def logic(result):
            flags["s"], flags["z"], flags["pv"] = result >= 0x80, result == 0, bin(result).count("1") % 2 == 0

        for step in steps:
            kind = step[0]
            if kind == "load":
                registers[step[1]] = value
            elif kind == "in":
                registers[step[1]] = value
                logic(value)
            elif kind == "alu":
                operand = value if step[2] is None else (step[2] if isinstance(step[2], int) else registers[step[2]])
                a = registers["a"]
                if a is None or operand is None:
                    flags.update({"s": None, "z": None, "pv": None, "cy": None})
                    if step[1] != "cp":
                        registers["a"] = None
                    continue
                if step[1] == "cp":
                    difference = (a - operand) & 0xff
                    flags["s"], flags["z"], flags["cy"], flags["pv"] = difference >= 0x80, a == operand, a < operand, None
                    continue
                result = {"and": a & operand, "or": a | operand, "xor": a ^ operand}[step[1]]
                registers["a"] = result
                logic(result)
                flags["cy"] = False
            elif kind == "bit":
                operand = value if step[2] is None else registers[step[2]]
                flags["z"] = None if operand is None else not (operand >> step[1] & 1)
            else:
                # (RRA, RLA, RRCA, RLCA: only the carry and A change)
                a = registers["a"]
                if a is None:
                    flags["cy"] = None
                    continue
                mnemonic = step[1]
                out = bool(a & 1) if mnemonic in ("rra", "rrca") else bool(a & 0x80)
                if mnemonic in ("rrca", "rlca"):
                    registers["a"] = ((a >> 1) | (a & 1) << 7) if mnemonic == "rrca" else ((a << 1) & 0xff | a >> 7)
                elif flags["cy"] is None:
                    registers["a"] = None
                else:
                    registers["a"] = ((a >> 1) | int(flags["cy"]) << 7) if mnemonic == "rra" else ((a << 1) & 0xff | int(flags["cy"]))
                flags["cy"] = out
        flag, when_met = condition
        if flags.get(flag) is None:
            return None
        return flags[flag] == when_met

    # ********************************************************************************************
    # Helpers

    @staticmethod
    def _pair(state, pair):
        """A register pair's value in the state, or None."""
        hi, lo = _POINTERS[pair]
        h, l = state[hi], state[lo]
        return None if h is None or l is None else h << 8 | l

    def _state_after(self, binary_addr):
        """What's known after the instruction at binary_addr (from what's
        known before it, see analysisz80.Z80Analysis.state_before()), as if
        it ran on to the next instruction."""
        c = classification.get_classification(binary_addr)
        state = self.state_before(binary_addr).copy()
        memory_binary = session.current().memory.binary
        if len(c.key) == 3:
            operands = [memory_binary[binary_addr + 2]]
        else:
            operands = [memory_binary[binary_addr + j] for j in range(len(c.key), c.length())]
        runtime_addr = movemanager.b2r(BinaryAddr(binary_addr))
        cpuz80state.update_state(state, c.key, operands, (runtime_addr + c.length()) & 0xffff)
        return state

    @staticmethod
    def _label(address, binary_addr):
        """The label of a runtime address, for a comment or an operand."""
        return disassembly.get_label(RuntimeAddr(address & 0xffff), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)

    def _bytes(self, value, pair, offset, step, count, binary_addr, names):
        """Where a run of bytes is, for a comment: (its first byte, and
        whether that's its lowest, so that the bytes are 'from' it rather
        than 'ending at' it). 'value' is the register pair's value (or None
        if it isn't known), 'offset' the first byte's offset from it, 'step'
        +1 or -1, and 'count' the number of bytes (or None). For a known
        address, what the operand that loaded the pair should be written as
        is added to 'names' ({pair: (label, its difference from the pair's
        value)})."""
        if value is None:
            text = pair.upper() + ("" if offset == 0 else "{0:+d}".format(offset))
            return text, step > 0
        first = value + offset
        if step < 0:
            if count is None:
                label = self._label(first, binary_addr)
                names[pair] = (label, -offset)
                return label, False
            first -= count - 1
        label = self._label(first, binary_addr)
        names[pair] = (label, value - first)
        return label, True

    def _name_operands(self, path, names):
        """Write the operand of each 'ld rr,nn' in 'path' (a list of binary
        addresses of code that runs on into a loop) that loads a register
        pair in 'names' ({pair: (label, difference)}) as the label (plus the
        difference, e.g. 'source+7'), if the pair still holds the value
        loaded (see tablesz80.Z80Tables._follow_run())."""
        if not path or not names:
            return
        s = self._follow_run(path)
        for pair, (label, difference) in names.items():
            symbol = s.get16(pair)
            if symbol is None or symbol[0] != "C" or symbol[2] is None:
                continue
            operand_binary_addr, value = symbol[2]
            if value != symbol[1]:
                continue
            expression = label if difference == 0 else utils.LazyString("%s%+d", label, difference)
            classification.add_expression(BinaryAddr(operand_binary_addr), expression, force=False, auto_generated=False)

    def _comment_loop(self, binary_addr, text):
        """Comment a loop (or a block instruction) that starts at
        binary_addr (see disassembly.comment_loop()): before its label if
        the code before it runs on into it, otherwise after it."""
        runs_on = False
        for length in (1, 2, 3, 4):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                runs_on = not c.is_block_end()
                break
        disassembly.comment_loop(BinaryAddr(binary_addr), text, runs_on)

    @staticmethod
    def _number(v):
        """A value searched for, for a comment: in hex if it's more than 9."""
        return config.get_assembler().hex(v) if v > 9 else str(v)

    @staticmethod
    def _count(count, register, units=("byte of memory", "bytes of memory")):
        """A count, e.g. '8 bytes of memory', or 'BC bytes of memory' if it
        isn't known (the register that holds it)."""
        return utils.count_with_units(count if count is not None else register, *units)

    @staticmethod
    def _range(where, onwards=True):
        """'from X' (with ' onwards' if 'onwards'), or 'ending at X', from
        'where' (see _bytes())."""
        text, from_first = where
        if from_first:
            return utils.LazyString("from %s%s", text, " onwards" if onwards else "")
        return utils.LazyString("ending at %s", text)

    @staticmethod
    def _copy_text(n_text, source, dest, step):
        """The comment for a copy: e.g. 'Copy 8 bytes of memory from source to
        dest', with ', last byte first' if it goes down."""
        last_first = ", last byte first" if step < 0 else ""
        if source[1] and dest[1]:
            return utils.LazyString("Copy %s from %s to %s%s", n_text, source[0], dest[0], last_first)
        return utils.LazyString("Copy %s %s to those %s%s", n_text, Z80Loops._range(source, False), Z80Loops._range(dest, False), last_first)

    # ********************************************************************************************
    # Block instructions

    def _comment_block_instruction(self, run, i, c):
        """Comment the LDIR, LDDR, CPIR or CPDR at run[i] (see the module's
        docs), if what's known about HL, DE or BC (at least one of them) says
        something the instruction itself doesn't."""
        binary_addr = run[i]
        state = self.state_before(binary_addr)
        hl, de, bc = self._pair(state, "hl"), self._pair(state, "de"), self._pair(state, "bc")
        # (A count that's one of a few values, e.g. '16 or 32 bytes')
        bc_values = None
        if bc is None and state is not None:
            possible = state.get_pair_possible("bc")
            if possible is not None and 2 <= len(possible) <= 4 and 0 not in possible:
                bc_values = sorted(possible)
        if hl is None and de is None and bc is None and bc_values is None:
            return

        def or_text(values):
            return ", ".join(str(v) for v in values[:-1]) + " or " + str(values[-1])

        bc_text = "BC" if bc_values is None else or_text(bc_values)
        bc_plus_text = "BC+1" if bc_values is None else or_text([v + 1 for v in bc_values])
        step = -1 if c.mnemonic in ("lddr", "cpdr") else 1
        count = None if bc is None else (bc or 0x10000)
        names = {}
        if c.mnemonic in ("cpir", "cpdr"):
            a = state["a"]
            where = self._bytes(hl, "hl", 0, step, count, binary_addr, names)
            what = "A" if a is None else self._number(a)
            text = utils.LazyString("Search %s %s for %s%s", self._count(count, bc_text, ("byte", "bytes")), self._range(where, False), what,
                                    ", last byte first" if step < 0 else "")
        elif hl is not None and de is not None and de == (hl + step) & 0xffff:
            # Each byte is copied to the next (or the one before): the byte
            # at HL is copied to all of them
            value = self._stored_at_hl(run, i, hl)
            n = None if count is None else count + 1
            where = self._bytes(hl, "hl", 0, step, n, binary_addr, names)
            names["de"] = (names["hl"][0], names["hl"][1] + step)
            n_text = self._count(n, bc_plus_text)
            if value == 0:
                text = utils.LazyString("Clear %s %s", n_text, self._range(where))
            elif value is not None:
                text = utils.LazyString("Set %s %s to %d", n_text, self._range(where), value)
            else:
                text = utils.LazyString("Fill %s %s with the byte at %s", n_text, self._range(where), self._label(hl, binary_addr))
        else:
            source = self._bytes(hl, "hl", 0, step, count, binary_addr, names)
            dest = self._bytes(de, "de", 0, step, count, binary_addr, names)
            text = self._copy_text(self._count(count, bc_text), source, dest, step)
        self._comment_loop(binary_addr, text)
        self._name_operands(run[:i], names)

    def _stored_at_hl(self, run, i, hl):
        """The value the code before the instruction run[i] stores at (HL),
        where HL is hl, with 'ld (hl),n' or 'ld (hl),r' (r known), if it's
        the last store through HL before it, otherwise None."""
        memory_binary = session.current().memory.binary
        for j in range(i - 1, -1, -1):
            c = classification.get_classification(run[j])
            if c.mnemonic != "ld" or not c.operands or not isinstance(c.operands[0], str) or not c.operands[0].startswith("(hl),"):
                continue
            state = self.state_before(run[j])
            if self._pair(state, "hl") != hl:
                return None
            source = c.operands[0][5:]
            if source == "":
                # ('ld (hl),n')
                return memory_binary[run[j] + 1]
            return state[source] if source in _REG8 else None
        return None

    # ********************************************************************************************
    # DJNZ loops

    def _comment_djnz_loop(self, binary_addr, c, where):
        """Comment the DJNZ loop that ends at binary_addr (see the module's
        docs), if its body (from the DJNZ's target to it) does one of the
        things described there, and nothing else, and the only way into it
        is from the code before it (the DJNZ is the only reference to its
        start, and no other code jumps into it)."""
        import cpuz80
        import analysisz80
        memory_binary = session.current().memory.binary
        start_runtime = c.target(BinaryAddr(binary_addr))
        start, _ = movemanager.r2b(start_runtime)
        if start is None or start > binary_addr or start not in where:
            return
        label = session.current().labels.labels.get(start_runtime)
        if label is None or len(label.references) != 1:
            return
        run, first = where[start]
        if where[binary_addr][0] is not run:
            return
        body = run[first:where[binary_addr][1]]
        # What's known coming into the loop, from the instruction before it
        before = None
        for length in (1, 2, 3, 4):
            b = start - length
            if b >= 0 and b in where and classification.get_classification(b).length() == length:
                before = b
                break
        if before is None or classification.get_classification(before).is_block_end():
            return
        entry = self._state_after(before)
        prior_run, prior_i = where[before]
        path = prior_run[:prior_i + 1]
        count = None if entry["b"] is None else (entry["b"] or 0x100)
        # (If B isn't known, but is one of a range of values not including
        # 0, the count is given as that range, e.g. '1 to 8 bytes')
        b_text = "B"
        b_range = None
        possible = entry.possible.get("b")
        if count is None and possible is not None and not possible & 1:
            values = valuesets.values(possible)
            if possible == valuesets.from_range(values[0], values[-1]):
                b_range = (values[0], values[-1])
                b_text = "{0} to {1}".format(*b_range)
        if not body:
            # ('djnz $': a delay, 13 cycles each time round but the last,
            # which takes 8)
            if count is not None:
                cycles = str(13 * count - 5)
            elif b_range is not None:
                cycles = "{0} to {1}".format(13 * b_range[0] - 5, 13 * b_range[1] - 5)
            else:
                cycles = "13*B-5"
            self._comment_loop(start, utils.LazyString("Wait for %s cycles", cycles))
            return

        # Follow the body once, with what each register holds as a symbol:
        # ('p', pair, offset) for a pointer, the pair's value coming in plus
        # the offset; ('r', register) for an 8 bit register's value coming
        # in; ('m', pair, offset) for the byte read through a pointer; ('c',
        # n) for a value
        regs = {r: ("r", r) for r in _REG8}
        pointers = {p: ("p", p, 0) for p in _POINTERS}
        stores = []      # (pair, offset, value)
        searches = []    # (pair, offset, what's compared, exit if equal)
        halts = 0
        exit_expected = False
        for b in body:
            ci = classification.get_classification(b)
            mnemonic = ci.mnemonic
            text = "".join(x if isinstance(x, str) else ("IDX" if isinstance(x, cpuz80.Index) else "N") for x in ci.operands)
            if exit_expected:
                # (The way out of a search, on the zero flag after the CP)
                exit_expected = False
                cond = analysisz80.condition(ci)
                if cond is None or cond == "djnz" or cond[0] != "z":
                    return
                searches.append(searches.pop() + (cond[1],))
                continue
            if mnemonic == "halt":
                halts += 1
            elif mnemonic in ("inc", "dec") and text in _POINTERS and text != "bc":
                _, pair, offset = pointers[text]
                pointers[text] = ("p", pair, offset + (1 if mnemonic == "inc" else -1))
            elif mnemonic == "ex" and text == "de,hl":
                pointers["de"], pointers["hl"] = pointers["hl"], pointers["de"]
            elif mnemonic == "ld" and "," in text:
                dest, source = text.split(",", 1)
                address = self._loop_address(dest, pointers, ci, b)
                if address is not None:
                    # (A store)
                    if source == "N":
                        stores.append(address + (("c", memory_binary[b + ci.length() - 1]),))
                    elif source in regs:
                        stores.append(address + (regs[source],))
                    else:
                        return
                    continue
                if dest not in regs or dest in _FIXED:
                    return
                address = self._loop_address(source, pointers, ci, b)
                if address is not None:
                    regs[dest] = ("m",) + address
                elif source == "N":
                    regs[dest] = ("c", memory_binary[b + ci.length() - 1])
                elif source in regs:
                    regs[dest] = regs[source]
                else:
                    return
            elif mnemonic == "cp" and text.startswith("("):
                address = self._loop_address(text, pointers, ci, b)
                if address is None:
                    return
                searches.append(address + (regs["a"],))
                exit_expected = True
            else:
                return
        if exit_expected:
            return

        # Each pointer must end up where it started, plus or minus one (or
        # not move), and the body must do one kind of thing
        steps = {}
        for p, (_, pair, offset) in pointers.items():
            if pair != p or offset not in (-1, 0, 1):
                return
            steps[p] = offset
        changed = {r for r in _REG8 if regs[r] != ("r", r)}
        names = {}

        def bytes_at(pair, offset):
            return self._bytes(self._pair(entry, pair), pair, offset, steps[pair], count, binary_addr, names)

        if halts:
            if stores or searches or any(steps.values()):
                return
            text = utils.LazyString("Wait for %s", self._count(count, b_text, ("interrupt", "interrupts")))
        elif searches:
            if stores or len(searches) != 1:
                return
            pair, offset, what, equal = searches[0]
            if steps[pair] == 0 or what[0] not in ("r", "c") or (what[0] == "r" and what[1] in changed):
                return
            value = what[1] if what[0] == "c" else entry[what[1]]
            target = what[1].upper() if value is None else self._number(value)
            if not equal:
                target = "a byte other than " + target
            text = utils.LazyString("Search %s %s for %s%s", self._count(count, b_text, ("byte", "bytes")), self._range(bytes_at(pair, offset), False),
                                    target, ", last byte first" if steps[pair] < 0 else "")
        elif stores:
            text = self._stores_text(stores, steps, changed, entry, count, bytes_at, b_text)
            if text is None:
                return
        else:
            return
        self._comment_loop(start, text)
        self._name_operands(path, names)

    def _stores_text(self, stores, steps, changed, entry, count, bytes_at, b_text="B"):
        """The comment for a DJNZ loop's stores (see _comment_djnz_loop()):
        a copy, a swap, or setting (or clearing) one or more runs of bytes;
        or None if they're none of those."""
        copies, sets = [], []
        for pair, offset, value in stores:
            if steps[pair] == 0:
                return None
            if value[0] == "m":
                if steps[value[1]] != steps[pair]:
                    return None
                copies.append((value[1], value[2], pair, offset))
            elif value[0] == "c" or value[1] not in changed:
                sets.append((pair, offset, value[1] if value[0] == "c" else entry[value[1]], value))
            else:
                return None
        if copies and sets:
            return None
        if len(copies) == 2 and copies[0][:2] == copies[1][2:] and copies[0][2:] == copies[1][:2]:
            # (Each byte copied to the other place, and the other way)
            from_pair, from_offset, pair, offset = copies[0]
            first, second = bytes_at(from_pair, from_offset), bytes_at(pair, offset)
            n = self._count(count, b_text)
            if first[1] and second[1]:
                return utils.LazyString("Swap %s at %s with those at %s", n, first[0], second[0])
            return utils.LazyString("Swap %s %s with those %s", n, self._range(first, False), self._range(second, False))
        if len(copies) == 1:
            from_pair, from_offset, pair, offset = copies[0]
            return self._copy_text(self._count(count, b_text), bytes_at(from_pair, from_offset), bytes_at(pair, offset), steps[pair])
        if copies:
            return None
        clear = all(v == 0 for _, _, v, _ in sets)
        parts = []
        for k, (pair, offset, v, value) in enumerate(sets):
            n = self._count(count, b_text, ("byte of memory", "bytes of memory") if k == 0 else ("byte", "bytes"))
            where = bytes_at(pair, offset)
            place = self._range(where) if where[1] else utils.LazyString("from %s downwards", where[0])
            to = "" if clear else " to {0}".format(v) if v is not None else " to " + value[1].upper()
            parts.append(utils.LazyString("%s %s%s", n, place, to))
        return utils.LazyString("%s %s", "Clear" if clear else "Set", utils.LazyString(", and ".join(["%s"] * len(parts)), *parts))

    @staticmethod
    def _loop_address(operand, pointers, c, binary_addr):
        """For a memory operand in a loop's body ('(hl)', '(de)' or '(IDX)'),
        (the register pair it's through, as it was coming into the loop, and
        the offset from its value then), or None. (Not '(bc)': B is the
        count.)"""
        import cpuz80
        if operand in ("(hl)", "(de)"):
            _, pair, offset = pointers[operand[1:-1]]
            return pair, offset
        if operand == "(IDX)":
            part = c.part(cpuz80.Index)
            d = session.current().memory.binary[binary_addr + part.offset]
            _, pair, offset = pointers[part.register]
            return pair, offset + (d - 256 if d >= 128 else d)
        return None
