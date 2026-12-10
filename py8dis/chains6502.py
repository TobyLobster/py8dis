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

Chains6502, which cpu6502.Cpu6502 inherits, comments each run of at least
MIN_CHAIN compares of one register with an immediate value (CMP, CPX or CPY),
each followed at once by a BEQ (the last can be a BNE), with no label inside
it (so that the code comes into it only at its start), on a line before its
first instruction (see comment_compare_chains()). Values going to the same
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
                if any(start <= binary_addr <= end for start, end in getattr(self, "input_loops_commented", ())):
                    binary_addr = chain[-1][1] + 2
                    continue
                text = self._chain_text(chain, memory_binary)
                if text is not None:
                    disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                               align=Align.AFTER_LABEL, auto_generated=True)
                # (Past the chain)
                binary_addr = chain[-1][1] + 2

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
        compare, branch, mnemonic)], if it has at least MIN_CHAIN; else
        None. (Not one that starts part way through another: the
        instruction before mustn't be a branch that's part of one.)"""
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
        chain = [first]
        while chain[-1][3] == "beq":
            at = chain[-1][2] + 2
            if movemanager.b2r(BinaryAddr(at)) in labels:
                break
            following = self._compare_at(at)
            if following is None or following[0] != first[0] or movemanager.b2r(BinaryAddr(following[2])) in labels:
                break
            chain.append(following)
        if movemanager.b2r(BinaryAddr(first[2])) in labels:
            return None
        if len(chain) < MIN_CHAIN:
            return None
        return chain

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
        # The values going to each place, in the order they're first tested
        places = []
        seen = set()
        last = chain[-1]
        after = last[2] + 2

        def add(place_key, place, value_text):
            for entry in places:
                if entry[0] == place_key:
                    entry[2].append(value_text)
                    return
            places.append((place_key, place, [value_text]))

        for _, compare, branch, mnemonic in chain:
            value = memory_binary[compare + 1]
            if value in seen:
                continue
            seen.add(value)
            value_text = (value, describe(value) if character else _Constant8(compare + 1))
            if mnemonic == "beq":
                runtime = classification.get_classification(branch).target(BinaryAddr(branch))
                place = disassembly.get_label(runtime, BinaryAddr(branch), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
                add(("to", int(runtime)), place, value_text)
            else:
                place = self._chain_place(after, branch)
                add(("on",) if place is None else ("to", self._place_key(after)), place, value_text)
        if last[3] == "bne":
            runtime = classification.get_classification(last[2]).target(BinaryAddr(last[2]))
            otherwise = disassembly.get_label(runtime, BinaryAddr(last[2]), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        else:
            # (Going on isn't said)
            otherwise = self._chain_place(after, last[2])
        # (The values that go where it goes otherwise needn't be said, nor
        # going on where nothing's said otherwise)
        if otherwise is not None:
            key = ("to", int(classification.get_classification(last[2]).target(BinaryAddr(last[2])))) if last[3] == "bne" else ("to", self._place_key(after))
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
