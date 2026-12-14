"""
Loops that call subroutines a number of times (Z80)

As on the 6502 (see countloops6502.py), a loop that only calls a subroutine
says little on its own:

    ; Call copy_line 8 times
        ld b,8
    copy_3:
        push bc
        call copy_line
        pop bc
        djnz copy_3

CountLoopsZ80, which cpuz80.CpuZ80 inherits, comments each DJNZ loop (at
most MAX_COUNT_LOOP bytes, that the code comes into only at its first
instruction, or from the code before running on into it) whose body calls
one or more subroutines (CALL or RST) and does nothing else but load
registers other than B with a value or from another register, and push and
pop register pairs (see comment_count_loops()). B must still be what it was
when it gets to the DJNZ: the loop saves BC on the stack round each call
that may change it ('push bc : call x : pop bc'), or the subroutine leaves
B alone (see analysisz80.Z80Analysis._call_effects()). How many times it
goes round is worked out from what's known of B coming in ('Call x 8
times', '3 or 5 times'), or said by it ('B times (0 for 256)', without '(0
for 256)' if B isn't 0). A that's the same for each call of a loop with one
call is said too, if the subroutine reads it, or if that isn't known, if
the loop loads it ('Call outchr B times (0 for 256), with A = $20'); and
for a routine that prints the character in A (see
printsz80.add_print_routine()), what it prints: 'Print B spaces (0 for
256)', 'Print "*", 8 times'. Loops that something else has commented (e.g.
a print loop, see printsz80.py) aren't.
"""

import analysisz80
import classification
import disassembly
import memorymanager
import movemanager
import prints6502
import session
import utils
import valuesets
from countloops6502 import _times_text, _then
from memorymanager import BinaryAddr, RuntimeAddr

# The longest loop (in bytes) that's looked at
MAX_COUNT_LOOP = 48

# The most values B coming in can have for the counts to be said
MAX_COUNTER_VALUES = 8

# The pairs PUSH and POP take, by the opcode's bits 5-4 (with an index
# register's prefix, HL is IX or IY)
_STACK_PAIRS = ("bc", "de", "hl", "af")

# The 8-bit registers of 'ld r,n' and 'ld r,r2', by their field in the
# opcode (6 is '(hl)', which reads or writes memory)
_R = ("b", "c", "d", "e", "h", "l", None, "a")


class CountLoopsZ80:
    """Comments for loops that call subroutines a number of times (see the
    module's docs)."""

    def comment_count_loops(self):
        """Comment each DJNZ loop that calls subroutines (see the module's
        docs)."""
        classifications = session.current().classifications.classifications
        self._count_print_routines = session.current().extras.get("print_routines_z80", {})
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if len(c.key) == 1 and c.key[0] == 0x10 and self.cpu_states[binary_addr] is not None:
                    start, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if start is not None and start < binary_addr and binary_addr - start <= MAX_COUNT_LOOP:
                        text = self._call_loop_text(start, binary_addr)
                        if text is not None and not disassembly.is_loop_commented(BinaryAddr(start)):
                            self._comment_loop(start, text)
                binary_addr += c.length()

    def _count_body(self, start, end):
        """The instructions from start up to the DJNZ at end, as [(binary
        address, Opcode)], if the code comes into them only at start (from
        the DJNZ, or the code before running on into it); else None."""
        labels = session.current().labels.labels
        body = []
        binary_addr = start
        while binary_addr < end:
            c = classification.get_classification(binary_addr)
            if not isinstance(c, self.Opcode) or self.cpu_states[binary_addr] is None:
                return None
            label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
            if label is not None and any(reference.binary_addr != end for reference in label.references):
                return None
            if binary_addr != start and label is not None and label.references:
                return None
            if binary_addr in self.explicit_entry_points:
                return None
            body.append((binary_addr, c))
            binary_addr += c.length()
        return body if binary_addr == end else None

    def _count_coming_in(self, start):
        """What's known (a CpuState) coming into the loop at start from the
        code before, which must run on into it; or None."""
        for length in (1, 2, 3, 4):
            before = start - length
            if before < 0:
                break
            c = classification.get_classification(before)
            if isinstance(c, self.Opcode) and c.length() == length:
                state = self.cpu_states[before]
                if c.is_block_end() or state is None or state.block_end:
                    return None
                return state
        return None

    def _call_loop_text(self, start, end):
        """The comment for the DJNZ loop from start to end, if it only calls
        subroutines (see the module's docs), else None."""
        import cpuz80
        body = self._count_body(start, end)
        if not body:
            return None
        state = self._count_coming_in(start)
        if state is None:
            return None
        a_in = state["a"]
        followed = self._follow_count_body(body, a_in)
        if followed is not None and a_in is not None and followed[1] != a_in:
            followed = self._follow_count_body(body, None)
        if followed is None:
            return None
        calls, _ = followed
        if not calls:
            return None
        # (How many times, from B coming in)
        b = state.get_possible("b")
        values = valuesets.values(b) if valuesets.count(b) <= MAX_COUNTER_VALUES else None
        times = None
        if values is not None:
            counts = sorted({value or 256 for value in values})
            if len(counts) == 1:
                times = _times_text(counts[0])
            elif counts == list(range(counts[0], counts[-1] + 1)):
                times = "{0} to {1} times".format(counts[0], counts[-1])
            elif len(counts) <= 4:
                times = ", ".join(str(count) for count in counts[:-1]) + " or {0} times".format(counts[-1])
        if times is None:
            times = "B times" if not b & 1 else "B times (0 for 256)"
        targets = [target for _, target, _, _ in calls]
        # (A routine that prints the character in A, the same each time:
        # 'Print B spaces (0 for 256)')
        if len(calls) == 1 and calls[0][2] is not None and targets[0] in self._count_print_routines:
            described = self._count_printed(targets[0], calls[0][2][0])
            if described is not None:
                if described in ('Print " "', "Print ' '"):
                    return "Print " + times.replace("times", "spaces").replace("once", "1 space").replace("twice", "2 spaces")
                return utils.LazyString("%s, %s", described, times)
        names = [self._count_call_name(binary_addr) for binary_addr, _, _, _ in calls]
        if len(set(targets)) == 1:
            if len(calls) > 1:
                text = utils.LazyString("Call %s %s, %s", names[0], _times_text(len(calls)), times)
            else:
                text = utils.LazyString("Call %s %s", names[0], times)
        else:
            text = utils.LazyString("Call %s, %s", _then(names), times)
        if len(calls) == 1 and calls[0][2] is not None and (calls[0][3] or (calls[0][3] is None and calls[0][2][1] is not None)):
            # (If the subroutine reads A; or if that isn't known, if the loop
            # loads it for the call)
            value, load = calls[0][2]
            text = utils.LazyString("%s, with A = %s", text, self._number(value) if load is None else classification.get_constant8(BinaryAddr(load + 1)))
        return text

    def _count_call_name(self, binary_addr):
        """How a comment names the routine the CALL or RST at binary_addr
        calls: as the CALL writes it (e.g. 'copy_line'), or 'RST $28'."""
        import cpuz80
        c = classification.get_classification(binary_addr)
        if c.kind == cpuz80.FLOW_RST:
            return "RST " + self._number(session.current().memory.binary[binary_addr] & 0x38)
        return classification.get_address16(BinaryAddr(binary_addr + c.part(cpuz80.Target).offset))

    def _count_printed(self, target, a):
        """What a call of the routine that prints at 'target' (see
        printsz80.add_print_routine()) prints, with A = a and nothing else
        known, as a comment says it (e.g. 'Print " "'), or None."""
        chars_fn = self._count_print_routines[target][0]
        registers = dict.fromkeys(("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl"))
        registers["a"] = a
        try:
            chars = chars_fn(registers, lambda address: None)
        except Exception:
            return None
        if not chars or len(chars) != 1 or chars[0] is None:
            return None
        text = prints6502.describe_printed(self._count_print_routines, chars, [target], [])
        return None if text is None or "\n" in str(text) else text

    def _follow_count_body(self, body, a_in):
        """Follow the loop's body (see the module's docs) with A coming in as
        a_in (a value, or None): the calls, as [(binary address, the routine
        it calls (a runtime address), A there as (value, the binary address
        of the 'ld a,n' that loaded it, or None) or None, whether the routine
        reads A (True, False or None if that isn't known))], and A at the
        end (a value or None); or None if the body does anything else, or B
        isn't still what it was at the end."""
        import cpuz80
        a = None if a_in is None else (a_in, None)
        stack = []
        calls = []
        for binary_addr, c in body:
            key = tuple(c.key)
            op = key[-1]
            index = len(key) == 2 and key[0] in (0xdd, 0xfd)
            if len(key) != 1 and not index:
                return None
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST) and not index:
                if analysisz80.condition(c) is not None:
                    return None
                effects = self._call_effects(binary_addr, 0, frozenset())
                if not any(pair == "bc" for pair, _ in stack):
                    # (B must survive the call)
                    if effects is None or "b" in effects[1]:
                        return None
                reads = None if effects is None or effects[0] is None else "a" in effects[0]
                calls.append((binary_addr, int(c.target(BinaryAddr(binary_addr))), a, reads))
                if effects is None or "a" in effects[1]:
                    a = None
            elif c.kind != cpuz80.FLOW_NEXT:
                return None
            elif op & 0xcf in (0xc1, 0xc5):
                # (PUSH, POP)
                pair = _STACK_PAIRS[(op >> 4) & 3]
                if index and pair != "hl":
                    return None
                pair = ("ix" if key[0] == 0xdd else "iy") if index else pair
                if op & 4:
                    stack.append((pair, a if pair == "af" else None))
                else:
                    if not stack or stack[-1][0] != pair:
                        return None
                    _, saved = stack.pop()
                    if pair == "af":
                        a = saved
            elif not index and op & 0xc7 == 0x06 and _R[op >> 3] not in (None, "b"):
                # (ld r,n)
                if _R[op >> 3] == "a":
                    a = (session.current().memory.binary[binary_addr + 1], binary_addr)
            elif not index and 0x40 <= op < 0x80 and op != 0x76 and _R[(op >> 3) & 7] not in (None, "b") and _R[op & 7] is not None:
                # (ld r,r2)
                if _R[(op >> 3) & 7] == "a":
                    a = None
            elif op == 0x00 and not index:
                pass
            else:
                return None
        if stack:
            return None
        return calls, None if a is None else a[0]
