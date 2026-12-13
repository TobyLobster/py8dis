"""
Chains of compares (6502)

Code often chooses where to go by comparing a register with one value after
another, e.g.

    ; If A is 2 go to c1acc, if &0d go to c1a75, if &1a go to c1a9d, if &32
    ; go to c1aaa, if &52 go to c1af3, otherwise go to c1a66
        cmp #2
        beq c1acc
        cmp #&0d
        beq c1a75
        ...

or tests whether it's one of a few values:

    ; If A is 1, 3 or 5 go to c1d88, otherwise go to c1d9b
        cmp #1
        beq c1d88
        cmp #3
        beq c1d88
        cmp #5
        bne c1d9b
    c1d88

or, where the cases are too far for a BEQ, or their code is inline (a
'ladder'):

    ; If A is &30 go to c38f7, if &32 go to c396d, if &34 go to c39a7,
    ; otherwise go to c38f3
        cmp #&30
        beq c38f7
        cmp #&32
        bne c38ec
        jmp c396d
    c38ec
        cmp #&34
        ...

    ; If X is 1 go to c2028, if 2 go to c2031, otherwise go to c2036
        cpx #1
        bne c202d
    c2028
        lda #&15
        jmp c2041
    c202d
        cpx #2
        ...

Chains6502, which cpu6502.Cpu6502 inherits, comments each run of at least
MIN_CHAIN compares of one register with an immediate value (CMP, CPX or CPY),
each followed at once by a BEQ (the last can be a BNE), with no label inside
it (so that the code comes into it only at its start), on a line before its
first instruction (see comment_compare_chains()). A compare can also be
followed by a BNE past the code for its value, to the next compare (or what's
done otherwise), with nothing else coming there: a JMP ('bne next : jmp
there : next'), which goes where it goes, or the case's own code (at most
MAX_CASE bytes, ending with a JMP, RTS, RTI or BRA), which a label is made
for (see _case()). Values going to the same
place are said together, in order, and places in the order they're first
tested (but not where it goes otherwise, which is said last). Where the code
goes after a BNE (or after the last BEQ, for 'otherwise'): if that's a JMP,
where it jumps to; if it has a label, the label; otherwise 'go on' (or for
'otherwise', nothing is said). The values are as the code writes them (e.g.
a constant's name); or, if the register holds a character just read with a
routine that reads them (see waitloops6502.add_input_call(), e.g. OSRDCH),
perhaps upper-cased with an AND or ORA, or moved to X or Y, as characters,
as the machine says to show them (see add_character_text(), e.g. "'Y'",
'RETURN'). Not a chain in a loop that waits for input that's commented with
what it waits for (see waitloops6502.py), which says it.
"""

import classification
import disassembly
import memorymanager
import movemanager
import session
import utils
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# The fewest compares a chain has to have to be commented
MIN_CHAIN = 3

# The longest the code of a case of a chain inline (a 'ladder') can be, in
# bytes
MAX_CASE = 256

# How far back (in instructions) the code that reads a character into the
# register compared is looked for
MAX_CHARACTER_LOOK_BACK = 8

_COMPARES = {"cmp": "a", "cpx": "x", "cpy": "y"}


def add_character_text(describe):
    """Say how a comment shows a character the code has read (e.g. from the
    keyboard), for chains of compares (see the module's docs):
    describe(value) gives the text, e.g. "'Y'" or 'RETURN'."""
    session.current().extras["character_text"] = describe


def _character_text(value):
    """How a character is shown if the machine doesn't say: e.g. "'Y'", or
    the number."""
    if 33 <= value <= 126:
        return "'{0}'".format(chr(value))
    return str(value)


class _Constant8:
    """An immediate operand as the disassembly writes it (e.g. '&0d', or a
    constant's name), worked out when the output is made, when expressions
    given later are known."""

    def __init__(self, binary_addr):
        self.binary_addr = binary_addr

    def __str__(self):
        return str(classification.get_constant8(BinaryAddr(self.binary_addr)))


class Chains6502:
    """Chains of compares (see the module's docs)."""

    def comment_compare_chains(self):
        """Comment each chain of compares (see the module's docs)."""
        classifications = session.current().classifications.classifications
        labels = session.current().labels.labels
        memory_binary = session.current().memory.binary
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                chain = self._chain_at(binary_addr, labels)
                if chain is None:
                    binary_addr += c.length()
                    continue
                # (Not one in a loop that waits for input that's commented
                # with what it waits for, which says it)
                # (Past the chain's last compare; or for one with cases inline,
                # past its first, to look in them for chains too)
                past = chain[0][2] + 2 if any(link[4] in ("jmp", "case") for link in chain) else chain[-1][1] + 2
                if any(start <= binary_addr <= end for start, end in getattr(self, "input_loops_commented", ())):
                    binary_addr = past
                    continue
                text = self._chain_text(chain, memory_binary)
                if text is not None:
                    disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                               align=Align.AFTER_LABEL, auto_generated=True)
                binary_addr = past

    def _compare_at(self, binary_addr):
        """If the instruction at binary_addr is a compare with an immediate
        value followed by a BEQ or BNE: (the register, the compare's binary
        address, the branch's, the branch's mnemonic); else None."""
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
            return None
        mnemonic = c.mnemonic.lower()
        if mnemonic not in _COMPARES or c.addr_mode != self.mode_immediate:
            return None
        branch = binary_addr + c.length()
        b = classification.get_classification(branch)
        if not isinstance(b, self.Opcode) or b.mnemonic.lower() not in ("beq", "bne"):
            return None
        return _COMPARES[mnemonic], binary_addr, branch, b.mnemonic.lower()

    def _chain_at(self, binary_addr, labels):
        """The chain of compares that starts at binary_addr, as [(register,
        compare, branch, mnemonic, kind, where it goes for the value or None,
        where the next compare is)], if it has at least MIN_CHAIN; else None.
        (Not one that starts part way through another: the instruction
        before mustn't be a branch that's part of one, nor the end of a
        case of one, see _case().) The kinds of link are 'beq' (a BEQ to
        where it goes), 'jmp' and 'case' (see _case()), and 'bne' (the last,
        a BNE to where it goes otherwise, which isn't a case)."""
        first = self._compare_at(binary_addr)
        if first is None:
            return None
        before = self._before(binary_addr)
        if before is not None and movemanager.b2r(BinaryAddr(binary_addr)) not in labels:
            b = classification.get_classification(before)
            if b.mnemonic.lower() == "beq":
                previous = self._before(before)
                if previous is not None and self._compare_at(previous) is not None and self._compare_at(previous)[0] == first[0]:
                    return None
        runtime = movemanager.b2r(BinaryAddr(binary_addr))
        label = labels.get(runtime)
        if label is not None:
            # (Not the second compare of a chain whose first is a case)
            for reference in label.references:
                link = self._compare_at(self._before(reference.binary_addr) or 0)
                if link is not None and link[2] == reference.binary_addr and link[0] == first[0] and self._case(link, labels) is not None:
                    return None
        chain = []
        link = first
        while True:
            register, compare, branch, mnemonic = link
            if mnemonic == "beq":
                target = classification.get_classification(branch).target(BinaryAddr(branch))
                chain.append((register, compare, branch, mnemonic, "beq", ("runtime", int(target)), branch + 2))
                at = branch + 2
                if movemanager.b2r(BinaryAddr(at)) in labels:
                    break
            else:
                case = self._case(link, labels)
                if case is None:
                    chain.append((register, compare, branch, mnemonic, "bne", None, None))
                    break
                kind, place, at = case
                chain.append((register, compare, branch, mnemonic, kind, place, at))
            following = self._compare_at(at)
            if following is None or following[0] != first[0] or movemanager.b2r(BinaryAddr(following[2])) in labels:
                break
            link = following
        if movemanager.b2r(BinaryAddr(first[2])) in labels:
            return None
        if len(chain) < MIN_CHAIN:
            return None
        return chain

    def _case(self, link, labels):
        """If the compare and BNE of 'link' (see _compare_at()) are a case
        of a chain with the code for the value right after the BNE, and the
        BNE goes past it to the next compare (or what's done otherwise):
        ('jmp', where the JMP after the BNE goes, the binary address after
        it) for 'cmp #n : bne next : jmp there : next', or ('case', the
        binary address after the BNE, the BNE's target) for the code of a
        case inline (a 'ladder'), which must end with a JMP, RTS or RTI
        within MAX_CASE bytes, with no code but the BNE coming to its end;
        else None."""
        _, compare, branch, mnemonic = link
        if mnemonic != "bne":
            return None
        target = classification.get_classification(branch).target(BinaryAddr(branch))
        end, _ = movemanager.r2b(target)
        if end is None or not branch + 2 < end <= branch + 2 + MAX_CASE:
            return None
        label = labels.get(target)
        if label is None or any(reference.binary_addr != branch for reference in label.references):
            return None
        last = self._before(end)
        if last is None or last < branch + 2 or self.cpu_states[last] is None:
            return None
        c = classification.get_classification(last)
        mnemonic = c.mnemonic.lower()
        if mnemonic not in ("jmp", "rts", "rti", "bra"):
            return None
        if last == branch + 2 and mnemonic == "jmp" and c.addr_mode == self.mode_addr:
            return "jmp", ("runtime", memorymanager.get_u16_binary(last + 1), last), end
        return "case", ("case", branch + 2), end

    def _chain_place(self, binary_addr, branch):
        """Where code that goes on to binary_addr goes, for a comment: the
        label of where a JMP there jumps to (if the JMP has no label of its
        own), or binary_addr's label, as a LazyString, or None ('go on')."""
        labels = session.current().labels.labels
        c = classification.get_classification(binary_addr)
        runtime = movemanager.b2r(BinaryAddr(binary_addr))
        if (isinstance(c, self.Opcode) and c.mnemonic.lower() == "jmp" and c.addr_mode == self.mode_addr
                and runtime not in labels):
            target = memorymanager.get_u16_binary(binary_addr + 1)
            return disassembly.get_label(RuntimeAddr(target), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        if runtime in labels:
            return disassembly.get_label(runtime, BinaryAddr(branch), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        return None

    def _chain_text(self, chain, memory_binary):
        """The comment for a chain of compares (see the module's docs)."""
        register = chain[0][0]
        character = self._chain_character(chain[0][1], register)
        describe = session.current().extras.get("character_text", _character_text)
        chosen = self._chosen_value_text(chain, memory_binary, character, describe)
        if chosen is not None:
            return chosen
        # The values going to each place, in the order they're first tested
        places = []
        seen = set()
        last = chain[-1]

        def add(place_key, place, value_text):
            for entry in places:
                if entry[0] == place_key:
                    entry[2].append(value_text)
                    return
            places.append((place_key, place, [value_text]))

        for _, compare, branch, mnemonic, kind, where, at in chain:
            value = memory_binary[compare + 1]
            if value in seen:
                continue
            seen.add(value)
            value_text = (value, describe(value) if character else _Constant8(compare + 1))
            if kind == "beq":
                runtime = where[1]
                place = disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(branch), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                add(("to", runtime), place, value_text)
            elif kind == "jmp":
                runtime = where[1]
                place = disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(where[2]), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                add(("to", runtime), place, value_text)
            elif kind == "case":
                runtime = int(movemanager.b2r(BinaryAddr(where[1])))
                place = disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(branch), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                add(("to", runtime), place, value_text)
            else:
                after = branch + 2
                place = self._chain_place(after, branch)
                add(("on",) if place is None else ("to", self._place_key(after)), place, value_text)
        if last[4] == "bne":
            runtime = classification.get_classification(last[2]).target(BinaryAddr(last[2]))
            otherwise = disassembly.get_label(runtime, BinaryAddr(last[2]), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            key = ("to", int(runtime))
        else:
            # (Going on isn't said; after a case, where the BNE goes)
            after = last[6]
            otherwise = self._chain_place(after, last[2])
            key = ("to", self._place_key(after))
        # (The values that go where it goes otherwise needn't be said, nor
        # going on where nothing's said otherwise)
        if otherwise is not None:
            places = [entry for entry in places if entry[0] != key]
        else:
            places = [entry for entry in places if entry[0] != ("on",)]
        if not places:
            return None
        parts = []
        args = []
        for k, (_, place, values) in enumerate(places):
            # (In order of value: characters in quotes first, then those
            # with names, as loops that wait for them have them)
            values = [text for _, text in sorted(values, key=lambda value: (character and not str(value[1]).startswith("'"), value[0]))]
            fmt = ", ".join(["%s"] * (len(values) - 1)) + (" or " if len(values) > 1 else "") + "%s"
            if place is None:
                parts.append(("If {0} is ".format(register.upper()) if k == 0 else "if ") + fmt + " go on")
                args.extend(values)
            else:
                parts.append(("If {0} is ".format(register.upper()) if k == 0 else "if ") + fmt + " go to %s")
                args.extend(values + [place])
        text = ", ".join(parts)
        if otherwise is not None:
            text += ", otherwise go to %s"
            args.append(otherwise)
        return utils.LazyString(text, *args)

    def _chosen_value_text(self, chain, memory_binary, character, describe):
        """For a chain whose every place to go, for each value and
        otherwise, is code that only sets a register (or a byte of memory,
        through one) to a value and goes on to one place, all the same
        ('lda #&15 : jmp done', or for the last, 'lda #&3f' then done), the
        comment that says so: 'Set A to &15 if X is 1, &2a if 2, &3f
        otherwise, then go to done' (or 'then return' for an RTS); else
        None."""
        register = chain[0][0]
        last = chain[-1]
        places = []
        seen = set()
        for _, compare, branch, mnemonic, kind, where, at in chain:
            value = memory_binary[compare + 1]
            if value in seen:
                continue
            seen.add(value)
            if kind in ("beq", "jmp"):
                place, _ = movemanager.r2b(RuntimeAddr(where[1]))
            elif kind == "case":
                place = where[1]
            else:
                place = branch + 2
            if place is None:
                return None
            places.append(((value, describe(value) if character else _Constant8(compare + 1)), place))
        if last[4] == "bne":
            otherwise, _ = movemanager.r2b(classification.get_classification(last[2]).target(BinaryAddr(last[2])))
        else:
            otherwise = last[6]
        if otherwise is None:
            return None
        # (Each place's ways of reading it, one of which all must share)
        readings = [self._value_case(place) for _, place in places] + [self._value_case(otherwise)]
        if any(not reading for reading in readings):
            return None

        def key(case):
            return case[0], None if case[3] is None else case[3][0], case[4]

        shared = [key(case) for case in readings[0] if all(any(key(other) == key(case) for other in others) for others in readings[1:])]
        if not shared:
            return None
        cases = [next(case for case in reading if key(case) == shared[0]) for reading in readings]
        if len({case[1] for case in cases}) < 2:
            return None
        set_register, _, _, store, exit, usage = cases[0]
        if store is None:
            name = set_register.upper()
        else:
            store_binary, length = store[1]
            name = classification.get_address8(BinaryAddr(store_binary + 1)) if length == 1 else classification.get_address16(BinaryAddr(store_binary + 1))
        # (The values in the order they're first set, each with the values
        # of the register tested that set it)
        groups = []
        for (value_text, _), case in zip(places, cases):
            for group in groups:
                if group[0] == case[1]:
                    group[2].append(value_text)
                    break
            else:
                groups.append((case[1], case[2], [value_text]))
        # (Values that set what it's set to otherwise needn't be said)
        groups = [group for group in groups if group[0] != cases[-1][1]]
        if not groups:
            return None
        parts = []
        args = []
        for k, (_, load, values) in enumerate(groups):
            values = [text for _, text in sorted(values, key=lambda value: (character and not str(value[1]).startswith("'"), value[0]))]
            fmt = ", ".join(["%s"] * (len(values) - 1)) + (" or " if len(values) > 1 else "") + "%s"
            parts.append("%s if " + ("{0} is ".format(register.upper()) if k == 0 else "") + fmt)
            args.extend([_Constant8(load + 1)] + values)
        parts.append("%s otherwise")
        args.append(_Constant8(cases[-1][2] + 1))
        text = "Set %s to " + ", ".join(parts)
        args.insert(0, name)
        if exit[0] == "rts":
            text += ", then return"
        else:
            text += ", then go to %s"
            args.append(disassembly.get_label(RuntimeAddr(exit[1]), BinaryAddr(usage), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE))
        return utils.LazyString(text, *args)

    def _value_case(self, binary_addr):
        """If the code at binary_addr only sets a register to a value (an
        immediate load), perhaps stores it (zero page or absolute), and then
        goes on (a JMP, an RTS, or anything else, which it runs on to): the
        ways of reading it, each as (the register, the value, the load's
        binary address, (the address stored at, (the store's binary
        address, its operand's length)) or None, where it goes on: ('to',
        runtime address) or ('rts',), a binary address for a label there to
        be made for); else None. (A store it runs on from may be part of
        where it goes on to, so that's a second reading.)"""
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
            return None
        mnemonic = c.mnemonic.lower()
        if mnemonic not in ("lda", "ldx", "ldy") or c.addr_mode != self.mode_immediate or self.is_operand_modified(binary_addr, 1):
            return None
        register = mnemonic[2]
        value = session.current().memory.binary[binary_addr + 1]
        at = binary_addr + 2
        store = None
        label = session.current().labels.labels.get(movemanager.b2r(BinaryAddr(at)))
        if label is not None and label.references:
            # (Other code comes to what's next, e.g. 'lda #&3f' then 'done:
            # sta result': that's where it goes on to)
            return [(register, value, binary_addr, None, ("to", int(movemanager.b2r(BinaryAddr(at)))), at)]
        c = classification.get_classification(at)
        if (isinstance(c, self.Opcode) and c.mnemonic.lower() == "st" + register
                and c.addr_mode in (self.mode_zp, self.mode_addr) and not self.is_operand_modified(at, c.operand_length)):
            store = (at, c.operand_length)
            at += c.length()
            c = classification.get_classification(at)
        if not isinstance(c, self.Opcode):
            return None
        if store is not None:
            # (What's stored, as its address, and the store, for its name)
            store_binary, length = store
            address = memorymanager.get_u16_binary(store_binary + 1) if length == 2 else session.current().memory.binary[store_binary + 1]
            store = (address, store)
        if c.mnemonic.lower() == "jmp" and c.addr_mode == self.mode_addr and not self.is_operand_modified(at, 2):
            return [(register, value, binary_addr, store, ("to", memorymanager.get_u16_binary(at + 1)), at)]
        if c.mnemonic.lower() == "rts":
            return [(register, value, binary_addr, store, ("rts",), at)]
        readings = [(register, value, binary_addr, store, ("to", int(movemanager.b2r(BinaryAddr(at)))), at)]
        if store is not None:
            # (Running on, the store may be part of where it goes on to,
            # e.g. 'lda #&3f' then 'done: sta result')
            readings.append((register, value, binary_addr, None, ("to", int(movemanager.b2r(BinaryAddr(store[1][0])))), store[1][0]))
        return readings

    def _place_key(self, binary_addr):
        """Which place code that goes on to binary_addr goes to, to say
        together the values that go to the same place (see _chain_place())."""
        c = classification.get_classification(binary_addr)
        labels = session.current().labels.labels
        runtime = movemanager.b2r(BinaryAddr(binary_addr))
        if (isinstance(c, self.Opcode) and c.mnemonic.lower() == "jmp" and c.addr_mode == self.mode_addr
                and runtime not in labels):
            return memorymanager.get_u16_binary(binary_addr + 1)
        return int(runtime)

    def _chain_character(self, binary_addr, register):
        """Whether the register (e.g. 'a') holds a character at binary_addr
        (the chain's first compare): one a routine that reads input (see
        waitloops6502.add_input_call()) just left there (back in the run of
        code up to MAX_CHARACTER_LOOK_BACK instructions, through an AND or
        ORA with a value, e.g. to make it upper case, or a transfer between
        A and X or Y)."""
        input_calls = session.current().extras.get("input_calls", {})
        if not input_calls:
            return False
        labels = session.current().labels.labels
        at = binary_addr
        for _ in range(MAX_CHARACTER_LOOK_BACK):
            if movemanager.b2r(BinaryAddr(at)) in labels and at != binary_addr:
                return False
            at = self._before(at)
            if at is None:
                return False
            c = classification.get_classification(at)
            mnemonic = c.mnemonic.lower()
            if mnemonic == "jsr":
                routine = memorymanager.get_u16_binary(at + 1)
                if routine not in input_calls:
                    return False
                return self._reads_character_into(at, input_calls[routine], register)
            if mnemonic in ("and", "ora") and c.addr_mode == self.mode_immediate and register == "a":
                continue
            if mnemonic in ("tax", "tay") and register == mnemonic[2]:
                register = "a"
                continue
            if mnemonic in ("txa", "tya") and register == "a":
                register = mnemonic[1]
                continue
            if c.is_block_end() or mnemonic in ("brk", "rti") or mnemonic in self._BRANCH_FLAGS:
                return False
            # (Anything else that changes the register)
            if self._writes_register(c, register):
                return False
        return False

    def _reads_character_into(self, jsr, handler, register):
        """Whether the call at jsr (to a routine that reads input, whose
        handler is given) leaves a character typed in the register, as the
        handler says, with the registers the CPU state knows there."""
        from prints6502 import _Unknown
        state = self.state_before(jsr)
        for character in (0x41, 0x5a):
            registers = {r: state[r].value for r in "axy"}
            flags = {f: None for f in "nzcvd"}
            try:
                kind = handler(registers, flags, {"character": character, "keys": frozenset()}, set())
            except _Unknown:
                return False
            if kind != "character" or registers.get(register) != character:
                return False
        return True

    @staticmethod
    def _writes_register(c, register):
        """Whether an instruction may change a register (for
        _chain_character(), which has dealt with the ones it allows)."""
        mnemonic = c.mnemonic.lower()
        writes = {
            "a": {"lda", "adc", "sbc", "and", "ora", "eor", "asl", "lsr", "rol", "ror", "pla", "txa", "tya"},
            "x": {"ldx", "inx", "dex", "tax", "tsx", "plx"},
            "y": {"ldy", "iny", "dey", "tay", "ply"},
        }[register]
        if mnemonic in ("asl", "lsr", "rol", "ror") and c.operand_length > 0:
            return False
        return mnemonic in writes
