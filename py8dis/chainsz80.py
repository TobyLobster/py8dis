"""
Chains of compares (Z80)

As on the 6502 (see chains6502.py), code often chooses where to go by
comparing A with one value after another:

    ; If A is 2 go to l1acc, if $0d go to l1a75, if $1a return, otherwise go
    ; to l1a66
        cp 2
        jr z,l1acc
        cp $0d
        jp z,l1a75
        cp $1a
        ret z
        jp l1a66

ChainsZ80, which cpuz80.CpuZ80 inherits, comments each run of at least
MIN_CHAIN compares of A with an immediate value ('cp n'), each followed at
once by a JR Z or JP Z (or RET Z, 'return'), with no label inside it (so
that the code comes into it only at its start), on a line before its first
instruction (see comment_compare_chains()). The last can be followed by a
JR NZ or JP NZ (or RET NZ, 'otherwise return'). A compare can also be
followed by a JR NZ or JP NZ past the code for its value, to the next
compare (or what's done otherwise), with nothing else coming there: a JP or
JR ('jr nz,next : jp there : next'), which goes where it goes, or the case's
own code (at most MAX_CASE bytes, ending with a JP, JR, RET or JP (HL)),
which a label is made for (see _case()). Values going to the same place are
said together, in order, and places in the order they're first tested (but
not where it goes otherwise, which is said last). Where the code goes after
a JR NZ or JP NZ (or after the last JR Z, for 'otherwise'): if that's a JP
or JR, where it jumps to; if it's a RET, 'return'; if it has a label, the
label; otherwise 'go on' (or for 'otherwise', nothing is said). The values
are as the code writes them (e.g. a constant's name).

A chain whose every place to go (each value's and otherwise) only sets a
register to a value (perhaps storing A, 'ld (nn),a') and goes on to one
place, all the same (a JP, JR or RET, or running on into it), says so:
'Set A to $15 if A is 1, $2a if 2 or 3, $3f otherwise, then return' (see
_chosen_value_text()).
"""

import analysisz80
import classification
import cpuz80state
import disassembly
import memorymanager
import movemanager
import session
import utils
from align import Align
from binaryaddrtype import BinaryAddrType
from chains6502 import MIN_CHAIN, MAX_CASE, _Constant8
from memorymanager import BinaryAddr, RuntimeAddr

# The 8-bit registers 'ld r,n' loads, by the opcode's bits 5-3 (6 is
# '(hl)', which isn't a register)
_LOAD_REGISTERS = ("b", "c", "d", "e", "h", "l", None, "a")


class ChainsZ80:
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
                # (Past the chain's last compare; or for one with cases inline,
                # past its first, to look in them for chains too)
                past = chain[0][2] if any(link[4] in ("jmp", "case") for link in chain) else chain[-1][2]
                text = self._chain_text(chain, memory_binary)
                if text is not None:
                    disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                               align=Align.AFTER_LABEL, auto_generated=True)
                binary_addr = past

    def _chain_instruction(self, binary_addr):
        """The instruction (its Opcode) at binary_addr, if there's one that
        the code reaches, else None."""
        if binary_addr is None or not 0 <= binary_addr < len(self.cpu_states):
            return None
        c = classification.get_classification(binary_addr)
        if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
            return None
        return c

    def _chain_instruction_before(self, binary_addr):
        """The binary address of the instruction just before binary_addr
        (whether or not it runs on into it), or None."""
        for length in (1, 2, 3, 4):
            before = binary_addr - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                return before
        return None

    def _compare_at(self, binary_addr):
        """If the instruction at binary_addr is 'cp n' followed by a jump or
        return on the zero flag: ('a', the compare's binary address, the
        branch's, its kind, the binary address after it); else None. The
        kinds are 'beq' and 'bne' (JR or JP, Z or NZ) and 'req' and 'rne'
        (RET Z, RET NZ)."""
        c = self._chain_instruction(binary_addr)
        if c is None or len(c.key) != 1 or c.key[0] != 0xfe:
            return None
        branch = binary_addr + c.length()
        b = self._chain_instruction(branch)
        if b is None:
            return None
        cond = analysisz80.condition(b)
        if cond not in (("z", True), ("z", False)):
            return None
        import cpuz80
        if b.kind in (cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
            kind = "beq" if cond[1] else "bne"
        elif b.mnemonic == "ret":
            kind = "req" if cond[1] else "rne"
        else:
            return None
        return "a", binary_addr, branch, kind, branch + b.length()

    def _chain_at(self, binary_addr, labels):
        """The chain of compares that starts at binary_addr, as [(register,
        compare, branch, kind of branch, kind of link, where it goes for the
        value or None, where the next compare is)], if it has at least
        MIN_CHAIN; else None. (Not one that starts part way through another:
        the instruction before mustn't be a JR Z, JP Z or RET Z that's part
        of one, nor the end of a case of one, see _case().) The kinds of
        link are 'beq' (a JR Z or JP Z to where it goes), 'req' (RET Z),
        'jmp' and 'case' (see _case()), and 'bne' and 'rne' (the last, a JR
        NZ or JP NZ to where it goes otherwise, which isn't a case, or a RET
        NZ)."""
        first = self._compare_at(binary_addr)
        if first is None:
            return None
        before = self._chain_instruction_before(binary_addr)
        if before is not None and movemanager.b2r(BinaryAddr(binary_addr)) not in labels:
            if analysisz80.condition(classification.get_classification(before)) == ("z", True):
                previous = self._chain_instruction_before(before)
                link = None if previous is None else self._compare_at(previous)
                if link is not None and link[2] == before:
                    return None
        label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
        if label is not None:
            # (Not the second compare of a chain whose first is a case)
            for reference in label.references:
                previous = self._chain_instruction_before(reference.binary_addr)
                link = None if previous is None else self._compare_at(previous)
                if link is not None and link[2] == reference.binary_addr and self._case(link, labels) is not None:
                    return None
        chain = []
        link = first
        while True:
            register, compare, branch, kind, after = link
            if kind in ("beq", "req"):
                if kind == "beq":
                    target = classification.get_classification(branch).target(BinaryAddr(branch))
                    where = ("runtime", int(target))
                else:
                    where = ("return",)
                chain.append((register, compare, branch, kind, kind, where, after))
                at = after
                if movemanager.b2r(BinaryAddr(at)) in labels:
                    break
            elif kind == "rne":
                chain.append((register, compare, branch, kind, "rne", None, None))
                break
            else:
                case = self._case(link, labels)
                if case is None:
                    chain.append((register, compare, branch, kind, "bne", None, None))
                    break
                case_kind, place, at = case
                chain.append((register, compare, branch, kind, case_kind, place, at))
            following = self._compare_at(at)
            if following is None or movemanager.b2r(BinaryAddr(following[2])) in labels:
                break
            link = following
        if movemanager.b2r(BinaryAddr(first[2])) in labels:
            return None
        if len(chain) < MIN_CHAIN:
            return None
        return chain

    def _case(self, link, labels):
        """If the compare and JR NZ or JP NZ of 'link' (see _compare_at())
        are a case of a chain with the code for the value right after the
        branch, and the branch goes past it to the next compare (or what's
        done otherwise): ('jmp', ('runtime', where the JP or JR after the
        branch goes, its binary address), the binary address after it) for
        'cp n : jr nz,next : jp there : next', or ('case', ('case', the
        binary address after the branch), the branch's target) for the code
        of a case inline (a 'ladder'), which must end with a JP, JR, RET or
        JP (HL) within MAX_CASE bytes, with no code but the branch coming to
        its end; else None."""
        import cpuz80
        _, compare, branch, kind, after = link
        if kind != "bne":
            return None
        target = classification.get_classification(branch).target(BinaryAddr(branch))
        end, _ = movemanager.r2b(target)
        if end is None or not after < end <= after + MAX_CASE:
            return None
        label = labels.get(target)
        if label is None or any(reference.binary_addr != branch for reference in label.references):
            return None
        last = self._chain_instruction_before(end)
        if last is None or last < after:
            return None
        c = self._chain_instruction(last)
        if c is None or c.kind not in (cpuz80.FLOW_JP, cpuz80.FLOW_JR, cpuz80.FLOW_RET, cpuz80.FLOW_JP_IND):
            return None
        if last == after and c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
            return "jmp", ("runtime", int(c.target(BinaryAddr(last))), last), end
        return "case", ("case", after), end

    def _jump_at(self, binary_addr):
        """If the instruction at binary_addr is a JP nn or JR (unconditional)
        with no label: where it goes (a runtime address); else None."""
        import cpuz80
        c = self._chain_instruction(binary_addr)
        if c is None or c.kind not in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
            return None
        if movemanager.b2r(BinaryAddr(binary_addr)) in session.current().labels.labels:
            return None
        return int(c.target(BinaryAddr(binary_addr)))

    def _returns_at(self, binary_addr):
        """Whether the instruction at binary_addr is RET (unconditional),
        with no label."""
        import cpuz80
        c = self._chain_instruction(binary_addr)
        return (c is not None and c.kind == cpuz80.FLOW_RET and c.mnemonic == "ret"
                and movemanager.b2r(BinaryAddr(binary_addr)) not in session.current().labels.labels)

    def _chain_place(self, binary_addr, branch):
        """Where code that goes on to binary_addr goes, for a comment, as
        (a key, to say together the values that go to the same place, the
        place): ('return',) for a RET; the label of where a JP or JR there
        goes (if it has no label of its own); binary_addr's label; or None
        ('go on')."""
        labels = session.current().labels.labels
        if self._returns_at(binary_addr):
            return ("return",), None
        target = self._jump_at(binary_addr)
        if target is not None:
            return ("to", target), disassembly.get_label(RuntimeAddr(target), BinaryAddr(binary_addr),
                                                         binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        runtime = movemanager.b2r(BinaryAddr(binary_addr))
        if runtime in labels:
            return ("to", int(runtime)), disassembly.get_label(runtime, BinaryAddr(branch),
                                                               binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        return None

    def _link_place(self, link):
        """Where a link of a chain goes for its value, as _chain_place() has
        it (None: 'go on')."""
        _, compare, branch, branch_kind, kind, where, at = link
        if kind == "req":
            return ("return",), None
        if kind in ("beq", "jmp"):
            runtime = where[1]
            usage = branch if kind == "beq" else where[2]
            return ("to", runtime), disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(usage),
                                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        if kind == "case":
            runtime = int(movemanager.b2r(BinaryAddr(where[1])))
            return ("to", runtime), disassembly.get_label(RuntimeAddr(runtime), BinaryAddr(branch),
                                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        # (The last, 'bne' or 'rne': its value goes on after the branch)
        return self._chain_place(classification.get_classification(branch).length() + branch, branch)

    def _otherwise_place(self, chain):
        """Where the chain goes otherwise, as _chain_place() has it."""
        last = chain[-1]
        if last[4] == "rne":
            return ("return",), None
        if last[4] == "bne":
            runtime = classification.get_classification(last[2]).target(BinaryAddr(last[2]))
            return ("to", int(runtime)), disassembly.get_label(runtime, BinaryAddr(last[2]),
                                                               binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        # (Going on isn't said; after a case, where its branch goes)
        return self._chain_place(last[6], last[2])

    def _chain_text(self, chain, memory_binary):
        """The comment for a chain of compares (see the module's docs)."""
        register = chain[0][0]
        chosen = self._chosen_value_text(chain, memory_binary)
        if chosen is not None:
            return chosen
        # The values going to each place, in the order they're first tested
        places = []
        seen = set()

        def add(place_key, place, value_text):
            for entry in places:
                if entry[0] == place_key:
                    entry[2].append(value_text)
                    return
            places.append((place_key, place, [value_text]))

        for link in chain:
            compare = link[1]
            value = memory_binary[compare + 1]
            if value in seen:
                continue
            seen.add(value)
            value_text = (value, _Constant8(compare + 1))
            where = self._link_place(link)
            if where is None:
                add(("on",), None, value_text)
            else:
                add(where[0], where[1], value_text)
        otherwise = self._otherwise_place(chain)
        # (The values that go where it goes otherwise needn't be said, nor
        # going on where nothing's said otherwise)
        if otherwise is not None:
            places = [entry for entry in places if entry[0] != otherwise[0]]
        else:
            places = [entry for entry in places if entry[0] != ("on",)]
        if not places:
            return None
        parts = []
        args = []
        for k, (key, place, values) in enumerate(places):
            values = [text for _, text in sorted(values, key=lambda value: value[0])]
            fmt = ", ".join(["%s"] * (len(values) - 1)) + (" or " if len(values) > 1 else "") + "%s"
            start = "If {0} is ".format(register.upper()) if k == 0 else "if "
            if key == ("on",):
                parts.append(start + fmt + " go on")
                args.extend(values)
            elif key == ("return",):
                parts.append(start + fmt + " return")
                args.extend(values)
            else:
                parts.append(start + fmt + " go to %s")
                args.extend(values + [place])
        text = ", ".join(parts)
        if otherwise is not None:
            if otherwise[0] == ("return",):
                text += ", otherwise return"
            else:
                text += ", otherwise go to %s"
                args.append(otherwise[1])
        return utils.LazyString(text, *args)

    def _chosen_value_text(self, chain, memory_binary):
        """For a chain whose every place to go, for each value and
        otherwise, is code that only sets a register to a value (perhaps
        storing A, 'ld (nn),a') and goes on to one place, all the same ('ld
        a,$15 : jp done', or for the last, 'ld a,$3f' then done), the
        comment that says so: 'Set A to $15 if A is 1, $2a if 2, $3f
        otherwise, then go to done' (or 'then return' for a RET); else
        None."""
        register = chain[0][0]
        last = chain[-1]
        places = []
        seen = set()
        for _, compare, branch, branch_kind, kind, where, at in chain:
            value = memory_binary[compare + 1]
            if value in seen:
                continue
            seen.add(value)
            if kind in ("beq", "jmp"):
                place, _ = movemanager.r2b(RuntimeAddr(where[1]))
            elif kind == "case":
                place = where[1]
            elif kind in ("bne",):
                place = branch + classification.get_classification(branch).length()
            else:
                return None
            if place is None:
                return None
            places.append(((value, _Constant8(compare + 1)), place))
        if last[4] == "bne":
            otherwise, _ = movemanager.r2b(classification.get_classification(last[2]).target(BinaryAddr(last[2])))
        elif last[4] == "rne":
            return None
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
        name = set_register.upper() if store is None else classification.get_address16(BinaryAddr(store[1] + 1))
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
            values = [text for _, text in sorted(values, key=lambda value: value[0])]
            fmt = ", ".join(["%s"] * (len(values) - 1)) + (" or " if len(values) > 1 else "") + "%s"
            parts.append("%s if " + ("{0} is ".format(register.upper()) if k == 0 else "") + fmt)
            args.extend([_Constant8(load + 1)] + values)
        parts.append("%s otherwise")
        args.append(_Constant8(cases[-1][2] + 1))
        text = "Set %s to " + ", ".join(parts)
        args.insert(0, name)
        if exit[0] == "ret":
            text += ", then return"
        else:
            text += ", then go to %s"
            args.append(disassembly.get_label(RuntimeAddr(exit[1]), BinaryAddr(usage), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE))
        return utils.LazyString(text, *args)

    def _value_case(self, binary_addr):
        """If the code at binary_addr only sets a register to a value ('ld
        r,n'), perhaps stores it (A, 'ld (nn),a'), and then goes on (a JP or
        JR, a RET, or anything else, which it runs on to): the ways of
        reading it, each as (the register, the value, the load's binary
        address, (the address stored at, the store's binary address) or
        None, where it goes on: ('to', runtime address) or ('ret',), a
        binary address for a label there to be made for); else None. (A
        store it runs on from may be part of where it goes on to, so that's
        a second reading.)"""
        import cpuz80
        c = self._chain_instruction(binary_addr)
        if c is None or len(c.key) != 1 or c.key[0] & 0xc7 != 0x06 or _LOAD_REGISTERS[c.key[0] >> 3] is None:
            return None
        register = _LOAD_REGISTERS[c.key[0] >> 3]
        value = session.current().memory.binary[binary_addr + 1]
        at = binary_addr + 2
        store = None
        label = session.current().labels.labels.get(movemanager.b2r(BinaryAddr(at)))
        if label is not None and label.references:
            # (Other code comes to what's next, e.g. 'ld a,$3f' then 'done:
            # ld (result),a': that's where it goes on to)
            return [(register, value, binary_addr, None, ("to", int(movemanager.b2r(BinaryAddr(at)))), at)]
        c = self._chain_instruction(at)
        if c is not None and register == "a" and len(c.key) == 1 and c.key[0] == 0x32:
            store = (memorymanager.get_u16_binary(at + 1), at)
            at += c.length()
            c = self._chain_instruction(at)
        if c is None:
            return None
        if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
            return [(register, value, binary_addr, store, ("to", int(c.target(BinaryAddr(at)))), at)]
        if c.kind == cpuz80.FLOW_RET and c.mnemonic == "ret":
            return [(register, value, binary_addr, store, ("ret",), at)]
        readings = [(register, value, binary_addr, store, ("to", int(movemanager.b2r(BinaryAddr(at)))), at)]
        if store is not None:
            # (Running on, the store may be part of where it goes on to,
            # e.g. 'ld a,$3f' then 'done: ld (result),a')
            readings.append((register, value, binary_addr, None, ("to", int(movemanager.b2r(BinaryAddr(store[1])))), store[1]))
        return readings
