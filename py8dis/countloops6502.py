"""
Small counted loops, pushes of memory, and loops forever (6502)

Four common shapes of code that say little on their own:

    ; Call draw_row 8 times, with X from 8 down to 1
        ldx #8
    loop
        jsr draw_row
        dex
        bne loop

    ; Shift l0070 (16 bits) left Y places (0 for 256)
    loop
        asl l0070
        rol l0071
        dey
        bne loop

    ; Push l0070 to l0074 onto the stack
        lda l0070
        pha
        lda l0071
        pha
        ...

    ; Loop forever
    c309c
        jmp c309c

CountLoops6502, which cpu6502.Cpu6502 inherits, comments them once
the code analyses have commented what they can, before the snippets'
comments (comment_count_loops(), called by Cpu6502.post_trace_with_regex(),
which a machine's snippet for loops that print leaves alone, see
Prints6502.print_loops_commented):

- A loop (see Prints6502._loops_calling(): the code comes into it only at
  its first instruction) that calls one or more subroutines and does nothing
  else but load registers and save them on the stack (and get them back),
  then counts: DEX, DEY, INX, INY, or DEC or INC of a byte of memory (zero
  page or absolute), perhaps more than once ('dex : dex', by 2: 'X/2 times
  (X even, 0 for 256)'), perhaps then CPX or CPY with an immediate value
  (or for memory, a load of it, 'dec count : lda count', perhaps with CMP,
  CPX or CPY), then a branch back to its start (see _count()). Or the step
  can be the loop's first instruction and the test its last ('dec count :
  jsr sub : lda count : bne loop'). The compare can be with a byte of
  memory, a limit, which the subroutines must leave alone too ('inc count :
  lda count : cmp limit : bne loop', 'limit-count times (0 for 256)', or
  'limit times (once if it's 0)' with BCC from 0). A loop the code enters
  at its count by a JMP just before it ('jmp next : loop jsr sub : next dex
  : bne loop') goes round one time less ('Call sub 7 times' for X = 8,
  'X-1 times (0 for 256)'), and its comment goes before the JMP (see
  _loops_entered_at_count()). The counter must still be what it was when it
  gets to the count: a register the subroutines leave alone (see
  Cpu6502.subroutine_summaries(), and for those outside the binary, what
  their subroutine() declares they preserve), or that the loop saves on the
  stack round them ('txa : pha : jsr sub : pla : tax'); or a byte of memory
  they don't write. How many times it goes round is worked out from what's
  known of the counter coming in ('Call sub 8 times', '3 to 5 times'), or
  for a counter that isn't known, said by it, if it's one of a few forms
  ('X times (0 for 256)', 'X+1 times', '10-X times', 'N times, N being
  count (0 for 256)'). If a subroutine reads the register that counts (or
  the byte, in zero page), the values it's called with are said too ('with
  X from 8 down to 1', 'with X counting down to 0', 'with count from 1 up to
  4'), and so is A if it's the same each time, from a table, or stepped by
  a value each time round ('lda #&9f : loop jsr sound : clc : adc #&20 :
  dex : bne loop', 'with A = &9f, &bf and &df').
- The same, but the body adds a value to A ('clc : adc m', or 'sec : sbc
  m'): 'Add lo to A Y times (0 for 256)'. And a loop that divides A by
  subtracting, counting how many times it can ('loop: cmp #10 : bcc out :
  iny : sbc #10 : bcs loop', 'Divide A by 10, adding the quotient to Y and
  leaving the remainder in A'; or 'loop: sec : sbc d : bcc out : inc q :
  jmp loop', '..., adding the quotient to q (A is left as the remainder
  less d)').
- The same, but the body shifts a number: an ASL or LSR, then ROLs or RORs
  the same way (each on A or a byte of memory, zero page or absolute, not
  indexed), so the carry runs from each byte to the next: 'Shift A right 4
  places', 'Shift l0070 (16 bits) left X places (0 for 256)'. The number is
  named as arith6502 names them (e.g. 'ptr' for 'ptr' and 'ptr+1', or
  'l0071:A').
- Runs of at least MIN_PUSHES bytes of memory pushed ('lda m : pha', zero
  page or absolute, not indexed) or pulled ('pla : sta m'), with no label
  inside: 'Push l0070 to l0074 onto the stack', 'Pull l0070 to l0074 from
  the stack' (each named in the order they were pushed, as the snippets
  name registers: 'pull A,X,Y from the stack'), or a list if they aren't
  one after another; a number's bytes by its name, e.g. 'Pull print_addr
  from the stack' for print_addr_high and print_addr_low (see
  _PushedNames).
- JMP to itself: 'Loop forever'.

The loops' comments go where comment_loop() puts them, before the loads just
before them that set up registers they read (see
CombineLoops6502._comment_place()); the others' on a line before the first
instruction. A loop that something else has commented (e.g. a print loop's
'Print 10 spaces', see prints6502.py) isn't.
"""

import arith6502
import classification
import prints6502
import config
import disassembly
import labelmanager
import re
import memorymanager
import movemanager
import session
import utils
from align import Align
from binaryaddrtype import BinaryAddrType
from combineloops6502 import _mode
from memorymanager import BinaryAddr, RuntimeAddr

# The longest loop (in bytes) that's looked at
MAX_COUNT_LOOP = 48

# The fewest bytes of memory pushed or pulled one after another that are
# commented
MIN_PUSHES = 2

# The most values a counter coming in can have for the counts to be said
MAX_COUNTER_VALUES = 8

# The most times a counter is stepped each time round ('dex : dex' steps it
# by 2)
MAX_STEP = 4

# The most values of A, stepped each time round a loop that calls a
# subroutine, that are listed ('with A = &9f, &bf and &df'); for more, the
# first and the step
MAX_STEPPED_VALUES = 4

# The instructions a loop that calls subroutines may have besides them and
# its count: loads, transfers, pushes and pulls, and flag changes
_CALL_LOOP_OTHERS = {"lda", "ldx", "ldy", "tax", "tay", "txa", "tya", "pha", "pla", "php", "plp",
                     "phx", "plx", "phy", "ply", "clc", "sec", "cld", "sed", "cli", "sei", "clv", "nop"}

# The branches a count can end with, and when each is taken, given the
# result (a byte) and the carry
_TAKEN = {
    "bne": lambda result, carry: result != 0,
    "beq": lambda result, carry: result == 0,
    "bpl": lambda result, carry: result < 0x80,
    "bmi": lambda result, carry: result >= 0x80,
    "bcc": lambda result, carry: not carry,
    "bcs": lambda result, carry: carry,
}

# The shifts that start a number's shift, and those that carry it on, for
# each way
_SHIFTS = {"asl": ("left", "rol"), "lsr": ("right", "ror")}


class CountLoops6502:
    """Comments for small counted loops, pushes of memory and loops forever
    (see the module's docs)."""

    def comment_count_loops(self):
        """Comment loops that call subroutines or shift a number a number of
        times, runs of pushes and pulls of memory, and JMPs to themselves
        (see the module's docs)."""
        loops = sorted(set(self._loops_calling(None, MAX_COUNT_LOOP, needs_call=False)))

        def commented(start, end):
            # (Whether something has commented the loop, or at the loads
            # just before it, which its comment may start with)
            first = start
            for _ in range(3):
                before = self._instruction_before(first)
                if before is None or before[1].mnemonic.lower() not in ("lda", "ldx", "ldy"):
                    break
                first = before[0]
            return any(disassembly.is_loop_commented(BinaryAddr(b)) for b in range(first, end + 1))

        entered_by = self._loops_entered_at_count()
        for start, end in loops + sorted(entered_by):
            instructions = self._instructions(start, end)
            if instructions is None or any(self.cpu_states[b] is None for b, _ in instructions):
                continue
            # (Nor one inside a loop that's commented, e.g. 'Wait for 30
            # vertical syncs' for one that waits 10 three times)
            if commented(start, end) or any(s <= start and end <= e and commented(s, e) for s, e in loops):
                continue
            self._set_up_reads = set()
            self._entered_by = entered_by.get((start, end))
            text = self._count_loop_text(start, instructions)
            if text is None and self._entered_by is None:
                text = self._division_loop_text(start, instructions)
            if text is not None:
                # (So that a machine's snippet doesn't say it prints too,
                # e.g. acornhelpers.py's 'print message')
                self.print_loops_commented.add(start)
                if self._entered_by is None:
                    runs_on = self._state_coming_in(start) is not None
                    where, runs_on = self._comment_place(start, instructions, runs_on, self._set_up_reads)
                else:
                    # (Before the JMP that enters it, and the loads before
                    # that set it up)
                    jmp = self._entered_by
                    runs_on = self._state_coming_in(jmp) is not None
                    where, runs_on = self._comment_place(jmp, [(jmp, classification.get_classification(jmp))] + instructions,
                                                         runs_on, self._set_up_reads)
                disassembly.comment_loop(where, text, runs_on)
        self._entered_by = None
        self._comment_pushes()
        self._comment_forever()

    # ********************************************************************************************
    # Loops that count

    # (The JMP that enters the loop being looked at at its count, or None,
    # see _loops_entered_at_count())
    _entered_by = None

    def _loops_entered_at_count(self):
        """The loops entered at their count by a JMP just before them, as {(the
        binary address of the first instruction, of the last): the JMP's}:
        'jmp next : loop jsr sub : next dex : bne loop' calls sub X-1 times.
        For each branch back (at most MAX_COUNT_LOOP bytes), the code before
        must be a JMP (not indirect) to the first instruction of the count
        (see _count(), not one with the step first), and nothing else may
        come into the loop but the branch back to its start."""
        found = {}
        classifications = session.current().classifications.classifications
        labels = session.current().labels.labels
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if c.mnemonic.lower() in _TAKEN and self.cpu_states[binary_addr] is not None:
                    target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                    if target is not None and target < binary_addr and binary_addr - target <= MAX_COUNT_LOOP:
                        jmp = self._entering_jmp(target, binary_addr, labels)
                        if jmp is not None:
                            found[(target, binary_addr)] = jmp
                binary_addr += c.length()
        return found

    def _entering_jmp(self, start, end, labels):
        """For the loop from start to end (binary addresses), the binary
        address of the JMP just before it that enters it at its count, if
        that's how it's entered (see _loops_entered_at_count()), else
        None."""
        jmp = self._before(start)
        if jmp is None:
            return None
        c = classification.get_classification(jmp)
        if c.mnemonic.lower() != "jmp" or c.operand_length != 2 or "(" in c.instruction_template or self.cpu_states[jmp] is None:
            return None
        if self.is_operand_modified(jmp, 2):
            return None
        entry, _ = movemanager.r2b(RuntimeAddr(_operand_of(jmp, c)))
        if entry is None or not start < entry <= end:
            return None
        instructions = self._instructions(start, end)
        if instructions is None:
            return None
        tail = self._count(instructions)
        if tail is None or tail.pre or instructions[-tail.n][0] != entry:
            return None
        inside = {b for b, _ in instructions}
        for b in inside:
            if b in self.explicit_entry_points:
                return None
            label = labels.get(movemanager.b2r(BinaryAddr(b)))
            for reference in getattr(label, "references", []):
                if reference.binary_addr in inside:
                    continue
                if b == entry and reference.binary_addr == jmp:
                    continue
                return None
        return jmp

    def _count_loop_text(self, start, instructions):
        """The comment for a loop that calls subroutines, or shifts a
        number, and counts (see the module's docs), or None."""
        tail = self._count(instructions)
        if tail is None:
            return None
        counter, n = tail
        body = instructions[1:-n] if tail.pre else instructions[:-n]
        if not body:
            return None
        if any(c.mnemonic.lower() == "jsr" for _, c in body):
            return self._call_loop_text(start, instructions, body, counter, n)
        # (The other loops only with a count of the first forms there were)
        if not tail.plain() or self._entered_by is not None:
            return None
        if [c.mnemonic.lower() for _, c in body] in (["clc", "adc"], ["sec", "sbc"]):
            return self._add_loop_text(start, instructions, body, counter, n)
        return self._shift_loop_text(start, instructions, body, counter, n)

    def _count(self, instructions):
        """If the loop ends by counting (see the module's docs), a _Tail
        saying how ('counter, n = tail' gives what counts, 'x', 'y' or a
        _Byte of memory, and the number of instructions at the end that
        count, with the branch back), else None."""
        if len(instructions) < 2:
            return None
        branch = instructions[-1][1].mnemonic.lower()
        if branch not in _TAKEN:
            return None
        k = len(instructions) - 1
        memory_binary = session.current().memory.binary

        def at(i):
            return instructions[i][1].mnemonic.lower() if 0 <= i < len(instructions) else None

        # (A compare with a value, or with a byte of memory, a limit)
        compare = limit = compare_with = None
        b, c = instructions[k - 1]
        if at(k - 1) in ("cmp", "cpx", "cpy") and k >= 2:
            if _mode(c) == "imm":
                compare = memory_binary[b + 1]
            elif _mode(c) == "plain" and c.operand_length in (1, 2):
                limit = self._byte(b, c)
                if limit is None:
                    return None
            else:
                return None
            compare_with = {"cmp": "a", "cpx": "x", "cpy": "y"}[at(k - 1)]
            k -= 1
        # (A register stepped, perhaps more than once: 'dex : dex')
        steps = 0
        while at(k - 1) in ("dex", "inx", "dey", "iny") and (steps == 0 or at(k - 1) == at(k)):
            steps += 1
            k -= 1
        if steps:
            mnemonic = at(k)
            counter = mnemonic[2]
            if compare_with is not None and compare_with != counter:
                return None
            if steps > MAX_STEP:
                return None
            step = steps if mnemonic.startswith("in") else -steps
            return _Tail(counter, len(instructions) - k, step, compare, limit, branch, False)
        # (A byte of memory stepped, perhaps then loaded: 'dec count : bne',
        # 'inc count : lda count : cmp #n', 'dec count : ldx count : bne')
        load = None
        if at(k - 1) in ("lda", "ldx", "ldy") and _mode(instructions[k - 1][1]) == "plain" and instructions[k - 1][1].operand_length in (1, 2):
            load = instructions[k - 1]
            if compare_with is not None and compare_with != at(k - 1)[2]:
                return None
            k -= 1
        elif compare_with is not None:
            return None
        while at(k - 1) in ("dec", "inc") and _mode(instructions[k - 1][1]) == "plain" and instructions[k - 1][1].operand_length in (1, 2) and (
                steps == 0 or (at(k - 1) == at(k) and _operand_of(*instructions[k - 1]) == _operand_of(*instructions[k]))):
            steps += 1
            k -= 1
        if steps:
            if load is not None and _operand_of(*load) != _operand_of(*instructions[k]):
                return None
            if steps > MAX_STEP:
                return None
            byte = self._byte(*instructions[k])
            if byte is None:
                return None
            step = steps if at(k).startswith("in") else -steps
            return _Tail(byte, len(instructions) - k, step, compare, limit, branch, False)
        # (Or the count first, and the test at the end: 'dec count : jsr sub
        # : lda count : bne loop')
        if load is not None and at(0) in ("dec", "inc") and _mode(instructions[0][1]) == "plain" and instructions[0][1].operand_length in (1, 2) and (
                _operand_of(*instructions[0]) == _operand_of(*load)):
            byte = self._byte(*instructions[0])
            if byte is None:
                return None
            step = 1 if at(0) == "inc" else -1
            return _Tail(byte, len(instructions) - k, step, compare, limit, branch, True)
        return None

    def _counts(self, instructions, n):
        """How many times the loop goes round for each value of its counter
        coming in (0 to 255), as a list (None for a value it never stops
        for), from how it counts (see _count()); or None for one compared
        with a byte of memory, a limit. For a loop entered at its count
        (see _loops_entered_at_count()), how many times the code before the
        count runs: one less. (Remembered, by where they are.)"""
        tail = self._count(instructions)
        if tail is None or tail.limit is not None:
            return None
        cache = self.__dict__.setdefault("_count_cache", {})
        key = (instructions[0][0], instructions[-1][0], self._entered_by is not None)
        if key not in cache:
            counts = _work_out_counts(tail.step, tail.compare, tail.branch)
            if self._entered_by is not None:
                counts = [None if count is None else count - 1 for count in counts]
            cache[key] = counts
        return cache[key]

    def _count_coming_in(self, start):
        """What's known for certain coming into the loop at start (see
        _state_coming_in()), or for one entered at its count, into the JMP
        that enters it."""
        if self._entered_by is not None:
            return self._state_coming_in(self._entered_by)
        return self._state_coming_in(start)

    def _counter_values(self, start, counter):
        """The values the counter could have coming into the loop at start
        (or for one entered at its count, at the JMP that enters it), as a
        list, or None if that isn't known (or there are more than
        MAX_COUNTER_VALUES)."""
        if counter in ("x", "y"):
            state = self._count_coming_in(start)
            if state is None:
                return None
            reg_state = state[counter]
            if reg_state.value is not None:
                return [reg_state.value]
            values = self._register_values(reg_state)
            return values if values is not None and len(values) <= MAX_COUNTER_VALUES else None
        values = self._stored_values(start if self._entered_by is None else self._entered_by, counter.value)
        return values if values is not None and len(values) <= MAX_COUNTER_VALUES else None

    def _times(self, start, instructions, counter, n, per_pass=1, unit="times"):
        """How many times the loop goes round, as a comment says it (e.g.
        '8 times', 'X times (0 for 256)', 'N+1 times, N being count'), or
        None. With 'per_pass', each time counts that many (e.g. two calls
        of a subroutine each time round). 'unit' is what's counted: 'times'
        or 'places'."""
        counts = self._counts(instructions, n)
        if counts is None:
            return self._limit_times(start, instructions, counter, per_pass, unit)
        values = self._counter_values(start, counter)
        if values is not None:
            known = sorted({counts[value] for value in values})
            if None in known or 0 in known:
                return None
            known = [count * per_pass for count in known]
            if len(known) == 1:
                return _times_text(known[0], unit)
            # (Of a register, as many as it holds, or one more: 'X places (1
            # to 7)')
            if counter in ("x", "y") and per_pass == 1:
                for more, plus in ((0, ""), (1, "+1")):
                    if all(counts[value] == value + more for value in values):
                        return "{0}{1} {2} ({3} to {4})".format(counter.upper(), plus, unit, known[0], known[-1])
            if len(known) == 2:
                return "{0} or {1} {2}".format(known[0], known[1], unit)
            return "{0} to {1} {2}".format(known[0], known[-1], unit)
        if per_pass != 1:
            return None
        name = counter.upper() if counter in ("x", "y") else "N"
        being = "" if counter in ("x", "y") else utils.LazyString(", N being %s", counter.text())
        # ('(0 for 256)' only if it could be 0, e.g. not after 'ldx count :
        # beq skip')
        zero = True
        if counter in ("x", "y"):
            state = self._count_coming_in(start)
            zero = state is None or bool(state[counter].possible & 1)
        if counts[0] == 256 and all(counts[v] == v for v in range(1, 256)):
            return utils.LazyString("%s %s%s%s", name, unit, being, " (0 for 256)" if zero else "")
        # (Entered at the count: 'X-1 times (0 for 256)'; or one by 2 each
        # time: 'X/2 times')
        if counts[0] == 255 and all(counts[v] == v - 1 for v in range(1, 256)):
            return utils.LazyString("%s-1 %s%s%s", name, unit, being, " (0 for 256)" if zero else "")
        if counts[0] == 0 and all(counts[v] == v for v in range(1, 0x80)):
            return utils.LazyString("%s %s%s", name, unit, being)
        for divide in range(2, MAX_STEP + 1):
            if counts[0] == 256 // divide and all(counts[v] == v // divide for v in range(divide, 256, divide)):
                which = "even" if divide == 2 else "a multiple of {0}".format(divide)
                return utils.LazyString("%s/%s %s%s (%s %s%s)", name, divide, unit, being, name, which, ", 0 for 256" if zero else "")
        if all(counts[v] == v + 1 for v in range(0x80)):
            return utils.LazyString("%s+1 %s%s", name, unit, being)
        if counts[0] == 256 and all(counts[v] == 256 - v for v in range(1, 256)):
            return utils.LazyString("256-%s %s%s", name, unit, being)
        tail = self._count(instructions)
        if tail.compare is not None and abs(tail.step) == 1 and self._entered_by is None:
            compare = tail.compare
            if compare > 1 and all(counts[v] == compare - v for v in range(compare)):
                return utils.LazyString("%s-%s %s%s", compare, name, unit, being)
            if compare < 0xff and all(counts[v] == v - compare for v in range(compare + 1, 256)):
                return utils.LazyString("%s-%s %s%s", name, compare, unit, being)
        return None

    def _limit_times(self, start, instructions, counter, per_pass, unit):
        """How many times a loop goes round whose counter is compared with a
        byte of memory, a limit ('inc count : lda count : cmp limit : bne
        loop'), as a comment says it (see _limit_count()): e.g. '12 times',
        'limit-count times (0 for 256)'; or None."""
        if per_pass != 1:
            return None
        found = self._limit_count(start, instructions, counter)
        if found is None:
            return None
        count, note = found
        if isinstance(count, int):
            return _times_text(count, unit)
        return utils.LazyString("%s %s%s", count, unit, note)

    def _limit_count(self, start, instructions, counter):
        """How many times a loop goes round whose counter is compared with a
        limit (see _limit_times()), as (a number if both are known coming
        in, or how a comment says it, e.g. 'limit-count', and a note after
        it): 'limit-count' and ' (0 for 256)' (counting up to it, with BNE),
        'limit-count' and ' (if count < limit)' (with BCC), 'count-limit'
        and ' (0 for 256)' (counting down, with BNE), or a number for either
        if it's known coming in ('limit' and ' (once if it's 0)' with BCC
        from 0); or None."""
        tail = self._count(instructions)
        if self._entered_by is not None or abs(tail.step) != 1:
            return None
        limit = tail.limit
        up = tail.step == 1
        if (up, tail.branch) not in ((True, "bne"), (True, "bcc"), (False, "bne")):
            return None
        values = self._counter_values(start, counter)
        limits = self._stored_values(start, limit.value) if limit.kind == "mem" else None
        v = values[0] if values is not None and len(values) == 1 else None
        l = limits[0] if limits is not None and len(limits) == 1 else None
        if v is not None and l is not None:
            if tail.branch == "bne":
                return ((l - v) if up else (v - l)) & 0xff or 256, ""
            if v < l:
                return l - v, ""
            return None
        # (As many as the difference, each named, or a number if it's known
        # coming in: 'limit times (0 for 256)' from 0)
        name = counter.upper() if counter in ("x", "y") else counter.text()
        name = name if v is None else _number(v)
        limit_name = limit.text() if l is None else _number(l)
        if tail.branch == "bcc":
            if v == 0:
                return limit_name, " (once if it's 0)"
            return utils.LazyString("%s-%s", limit_name, name), utils.LazyString(" (if %s < %s)", name, limit_name)
        if up:
            if v == 0:
                return limit_name, " (0 for 256)"
            return utils.LazyString("%s-%s", limit_name, name), " (0 for 256)"
        if l == 0:
            return name, " (0 for 256)"
        return utils.LazyString("%s-%s", name, limit_name), " (0 for 256)"

    def _values_text(self, start, instructions, counter, n, register, name=None):
        """What the counter holds each time round, as a comment says it for
        'register', which holds it (or for a byte of memory, None, and its
        'name'): 'X from 8 down to 1', or if it isn't known coming in, 'X
        counting down to 1'; or None."""
        counts = self._counts(instructions, n)
        if counts is None:
            return None
        tail = self._count(instructions)
        step = tail.step
        # (The values the routine is called with: one step on from those
        # coming in, if the step comes first, 'dec count : jsr sub', or the
        # loop is entered at the count)
        ahead = step if tail.pre or self._entered_by is not None else 0
        by = "" if abs(step) == 1 else " in steps of {0}".format(abs(step))
        if name is not None:
            values = self._counter_values(start, counter)
            if values is None or len(values) != 1 or not counts[values[0]]:
                return None
            first = (values[0] + ahead) & 0xff
            last = (first + step * (counts[values[0]] - 1)) & 0xff
            return utils.LazyString("%s from %s %s to %s%s", name, _number(first), "up" if step > 0 else "down", _number(last), by)
        way = "up" if step > 0 else "down"
        values = self._counter_values(start, counter)
        if values is not None and len(values) == 1 and counts[values[0]]:
            first = (values[0] + ahead) & 0xff
            last = (first + step * (counts[values[0]] - 1)) & 0xff
            if counts[values[0]] == 1:
                return "{0} = {1}".format(register.upper(), _number(first))
            return "{0} from {1} {2} to {3}{4}".format(register.upper(), _number(first), way, _number(last), by)
        if abs(step) != 1:
            return None
        # (Where it ends is the same for every value it could start with
        # that it goes round more than once for, when it doesn't wrap)
        lasts = set()
        for first in range(256):
            count = counts[first]
            if count is None:
                return None
            last = ((first + ahead) & 0xff) + step * (count - 1)
            if count > 1 and last == last & 0xff:
                lasts.add(last)
        if len(lasts) != 1:
            return None
        return "{0} counting {1} to {2}".format(register.upper(), way, _number(lasts.pop()))

    # ********************************************************************************************
    # Loops that call subroutines

    def _call_loop_text(self, start, instructions, body, counter, n):
        """The comment for a loop that calls subroutines, if it does nothing
        else, and the counter is still as it was when it gets to the count
        (see the module's docs), else None."""
        if any(c.mnemonic.lower() not in _CALL_LOOP_OTHERS and c.mnemonic.lower() != "jsr" and
               not (c.mnemonic.lower() in ("adc", "sbc") and _mode(c) == "imm") for _, c in body):
            return None
        # (A known coming in, if the body leaves it as it was, e.g. 'lda #0
        # : ldy #9 : loop jsr oswrch : dey : bne loop')
        state = self._count_coming_in(start)
        a = None
        if state is not None and state["a"].value is not None:
            a = ("imm", state["a"].value, None)
        followed = self._follow_body(body, counter, a)
        if followed is not None and a is not None and followed[4] != a:
            followed = self._follow_body(body, counter, None)
        if followed is None:
            return None
        kept, reads, arguments, a_read, _ = followed
        if not kept:
            return None
        # (A byte of memory the counter's compared with must be left alone
        # too)
        limit = self._count(instructions).limit
        if limit is not None:
            if limit.kind != "mem" or limit.index is not None:
                return None
            for b, c in body:
                if c.mnemonic.lower() == "jsr":
                    effects = self._call_effects(b, 0, frozenset())
                    if effects is None or not self._keeps_memory(b, limit, effects[4]):
                        return None
        # (A from before the loop, that a subroutine reads, is set up for
        # it: the comment can go before 'lda #' too, see _comment_place())
        if a is not None and followed[4] == a and any(r and argument == a for r, argument in zip(a_read, arguments)):
            self._set_up_reads = {"a"}
        memory_binary = session.current().memory.binary
        jsrs = [b for b, c in body if c.mnemonic.lower() == "jsr"]
        calls = [classification.get_address16(BinaryAddr(b + 1)) for b in jsrs]
        targets = [memory_binary[b + 1] | (memory_binary[b + 2] << 8) for b in jsrs]
        start_values = self._counter_values(start, counter)
        start_value = start_values[0] if start_values is not None and len(start_values) == 1 else None
        table = None
        if len(jsrs) == 1 and arguments[0] is not None and arguments[0][0] == "table" and start_value is not None:
            table = self._table_text(instructions, n, start_value, arguments[0])

        # (A routine that prints the character in A, with A the same each
        # time ('Print Y+1 spaces'), or from a table ('Print the 12
        # characters at l10f3')
        printing = self.print_routines.get(targets[0]) if len(jsrs) == 1 else None
        if printing is not None and printing[0] == [None] and arguments[0] is not None:
            if arguments[0][0] == "imm":
                described = prints6502.describe_printed(self.print_routines, [arguments[0][1]], [targets[0]], [])
                if described is not None and "\n" not in described:
                    if described in ('Print " "', "Print ' '"):
                        spaces = self._times(start, instructions, counter, n, unit="spaces")
                        if spaces is not None:
                            return utils.LazyString("Print %s", spaces)
                    else:
                        times = self._times(start, instructions, counter, n)
                        if times is not None:
                            return utils.LazyString("%s, %s", described, times)
            elif table is not None and not table[3]:
                # (Not a table in the binary: prints6502.py says what a loop
                # prints from one, if it can, e.g. not bytes sent to a disk
                # drive)
                count, at, last_first, _ = table
                return utils.LazyString("Print the %s characters at %s%s", count, at, ", last first" if last_first else "")
            elif (arguments[0][0] == "table" and start_value is not None and self._count(instructions).limit is not None
                  and self._count(instructions).step == 1 and not self._count(instructions).pre):
                # (Up to a limit: 'Print the l006e characters at l0600
                # (once if it's 0)')
                printed = self._limit_table_text(start_value, arguments[0], self._limit_count(start, instructions, counter))
                if printed is not None:
                    return printed

        if len(set(targets)) == 1:
            times = self._times(start, instructions, counter, n, per_pass=len(targets))
            if times is None and len(targets) > 1:
                times = self._times(start, instructions, counter, n)
                if times is None:
                    return None
                text = utils.LazyString("Call %s %s, %s", calls[0], _times_text(len(targets)), times)
            elif times is None:
                return None
            else:
                text = utils.LazyString("Call %s %s", calls[0], times)
        else:
            times = self._times(start, instructions, counter, n)
            if times is None:
                return None
            text = utils.LazyString("Call %s, %s", _then(calls), times)
        withs = []
        for register in sorted(reads, key="axy".index):
            values = self._values_text(start, instructions, counter, n, register)
            if values is not None:
                withs.append(values)
        if counter not in ("x", "y") and counter.value < 0x100 and counter.index is None:
            # (A counter in zero page that a subroutine reads: 'with
            # count from 1 up to 16')
            if any(self._reads_byte(b, counter.value) for b in jsrs):
                values = self._values_text(start, instructions, counter, n, None, counter.text())
                if values is not None:
                    withs.append(values)
        if table is not None:
            count, at, last_first, _ = table
            withs.append(utils.LazyString("A from the %s bytes at %s%s", count, at, " (last first)" if last_first else ""))
        elif (len(jsrs) == 1 and arguments[0] is not None and arguments[0][0] == "imm"
              and (a_read[0] or (a_read[0] is None and arguments[0][2] is not None))):
            # (If the subroutine reads A; or if that isn't known, if the
            # loop loads it for the call, e.g. 'lda #'*' : jsr osbput')
            _, value, load = arguments[0]
            withs.append(utils.LazyString("A = %s", _number(value) if load is None else classification.get_constant8(BinaryAddr(load + 1))))
        elif len(jsrs) == 1 and a is not None and a_read[0] is not False:
            # (A known coming in, that the loop adds a value to each time
            # round, e.g. 'lda #&9f : loop jsr sound : clc : adc #&20 :
            # dex : bne loop')
            stepped = self._stepped_a(start, instructions, body, counter, n, a[1])
            if stepped is not None:
                withs.append(stepped)
        if withs:
            text = utils.LazyString("%s, with %s", text, _and(withs))
        return text

    def _stepped_a(self, start, instructions, body, counter, n, first):
        """For a loop with one call, with A 'first' coming in, if the loop
        adds a value to A each time round ('clc : adc #&20' or 'sec : sbc
        #1', with the call leaving A alone), and calls with it: what A holds
        at each call, as a comment says it ('A = &9f, &bf and &df', or 'A
        from &9f up by &20'), else None."""
        followed = self._follow_body(body, counter, ("start", 0))
        if followed is None or not followed[0]:
            return None
        arguments, end = followed[2], followed[4]
        if end is None or end[0] != "start" or end[1] == 0 or arguments[0] is None or arguments[0][0] != "start":
            return None
        step, offset = end[1], arguments[0][1]
        values = self._counter_values(start, counter)
        count = None
        counts = self._counts(instructions, n)
        if values is not None and len(values) == 1 and counts is not None:
            count = counts[values[0]]
        at = (first + offset) & 0xff
        if count is not None and count <= MAX_STEPPED_VALUES:
            listed = [_number((at + step * k) & 0xff) for k in range(count)]
            return "A = {0}".format(_and(listed))
        way = "up by {0}".format(_number(step)) if step < 0x80 else "down by {0}".format(_number(0x100 - step))
        return "A from {0} {1}".format(_number(at), way)

    def _limit_table_text(self, start_value, argument, found):
        """For a loop that prints the bytes of a table, indexed by its
        counter (a register, from start_value, up to a limit, see
        _limit_count(), 'found'), not in the binary: 'Print the l006e
        characters at l0600 (once if it's 0)'; or None."""
        if found is None:
            return None
        count, note = found
        _, base, binary_addr, pointer = argument
        if pointer:
            at = utils.LazyString("(%s)%s", classification.get_address8(BinaryAddr(binary_addr + 1)), "+{0}".format(start_value) if start_value else "")
        else:
            first, _ = movemanager.r2b(RuntimeAddr((base + start_value) & 0xffff))
            if first is not None and memorymanager.is_data_loaded_at_binary_addr(first):
                return None
            at = disassembly.get_label(RuntimeAddr((base + start_value) & 0xffff), BinaryAddr(binary_addr),
                                       binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        if count == 1:
            return utils.LazyString("Print the character at %s", at)
        return utils.LazyString("Print the %s characters at %s%s", count, at, note)

    def _table_text(self, instructions, n, start_value, argument):
        """For a loop that loads A from a table indexed by its counter (a
        register, starting at start_value) each time round, (the number of
        bytes, the first (lowest) as a comment names it, whether they're
        read last first, whether they're all in the binary); or None if they
        aren't one after another."""
        _, base, binary_addr, pointer = argument
        tail = self._count(instructions)
        if not tail.plain() or self._entered_by is not None:
            return None
        counts = self._counts(instructions, n)
        count = counts[start_value]
        if count is None or count < 2:
            return None
        step = tail.step
        indexes = [(start_value + step * i) & 0xff for i in range(count)]
        if any(b - a != step for a, b in zip(indexes, indexes[1:])):
            return None
        lowest = min(indexes)
        loaded = False
        if pointer:
            at = utils.LazyString("(%s)%s", classification.get_address8(BinaryAddr(binary_addr + 1)), "+{0}".format(lowest) if lowest else "")
        else:
            at = disassembly.get_label(RuntimeAddr((base + lowest) & 0xffff), BinaryAddr(binary_addr),
                                       binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            loaded = True
            for index in indexes:
                table_binary, _ = movemanager.r2b(RuntimeAddr((base + index) & 0xffff))
                if table_binary is None or not memorymanager.is_data_loaded_at_binary_addr(table_binary):
                    loaded = False
                    break
        return count, at, step == -1, loaded

    def _follow_body(self, body, counter, a):
        """Follows the body of a loop that calls subroutines (stepping over
        the JSRs, see _call_effects()), for whether the counter ('x', 'y'
        or a _Byte of memory) still holds what it did at its start by its
        end, the registers a subroutine is called with holding the counter
        that it reads (e.g. X, or A after 'txa'), and what A holds at each
        JSR, and whether the subroutine reads it, as (kept, reads, [what A
        holds], [whether it reads A: True, False or None if that isn't
        known], what A holds at the end), where what A holds (from 'a' at
        the start) is ('imm', value, the binary address of the 'lda #' or
        None), or ('table', the table's address, the binary address of the
        load, whether it's through a pointer (its address the pointer's)),
        for a load indexed by the register that counts (holding it), or
        ('start', n) for what A held at the start plus n (with 'a' that,
        after ADC or SBC of a value with the carry known), or None for
        anything else; or None if what a subroutine does isn't known."""
        register = counter if counter in ("x", "y") else None
        holding = {register} if register is not None else set()
        memory_kept = True
        stack = []
        reads = set()
        arguments = []
        a_read = []
        carry = None
        memory_binary = session.current().memory.binary
        for b, c in body:
            mnemonic = c.mnemonic.lower()
            if mnemonic == "jsr":
                arguments.append(a)
                carry = None
                effects = self._call_effects(b, 0, frozenset())
                if effects is None:
                    return None
                read, written, touches_stack, _, zp_written = effects
                if read is not None:
                    reads |= {r for r in holding if r in read}
                # (Whether it reads A: True, False, or None if that isn't
                # known; a routine that prints the character in A does)
                target = memory_binary[b + 1] | (memory_binary[b + 2] << 8)
                if self.print_routines.get(target, ((),))[0] == [None]:
                    a_read.append(True)
                else:
                    a_read.append(None if read is None else "a" in read)
                holding -= set(written)
                if "a" in written:
                    a = None
                if touches_stack:
                    stack = [(False, None)] * len(stack)
                if register is None and not self._keeps_memory(b, counter, zp_written):
                    memory_kept = False
            elif mnemonic in ("tax", "tay", "txa", "tya"):
                source, dest = mnemonic[1], mnemonic[2]
                if source in holding:
                    holding.add(dest)
                else:
                    holding.discard(dest)
                if dest == "a":
                    a = None
            elif mnemonic in ("pha", "phx", "phy"):
                pushed = "a" if mnemonic == "pha" else mnemonic[2]
                stack.append((pushed in holding, a if pushed == "a" else None))
            elif mnemonic == "php":
                stack.append((False, None))
            elif mnemonic in ("pla", "plx", "ply"):
                if not stack:
                    return None
                dest = "a" if mnemonic == "pla" else mnemonic[2]
                held, value = stack.pop()
                if held:
                    holding.add(dest)
                else:
                    holding.discard(dest)
                if dest == "a":
                    a = value
            elif mnemonic == "plp":
                if not stack:
                    return None
                stack.pop()
                carry = None
            elif mnemonic in ("clc", "sec"):
                carry = int(mnemonic == "sec")
            elif mnemonic in ("adc", "sbc"):
                # (An immediate value, with the carry known: A as it was at
                # the start, plus or less a value)
                if a is not None and a[0] == "start" and carry is not None:
                    value = memory_binary[b + 1]
                    if mnemonic == "adc":
                        a = ("start", (a[1] + value + carry) & 0xff)
                    else:
                        a = ("start", (a[1] - value - (1 - carry)) & 0xff)
                else:
                    a = None
                carry = None
            elif mnemonic in ("lda", "ldx", "ldy"):
                holding.discard(mnemonic[2])
                if mnemonic == "lda":
                    mode = _mode(c)
                    a = None
                    if mode == "imm":
                        a = ("imm", memory_binary[b + 1], b)
                    elif mode in ("x", "y") and mode in holding and not self.is_operand_modified(b, c.operand_length):
                        base = memory_binary[b + 1] | ((memory_binary[b + 2] << 8) if c.operand_length == 2 else 0)
                        a = ("table", base, b, False)
                    elif mode == "indy" and "y" in holding and not self.is_operand_modified(b, 1):
                        a = ("table", memory_binary[b + 1], b, True)
        if stack:
            return None
        if register is not None:
            return register in holding, reads, arguments, a_read, a
        return memory_kept, set(), arguments, a_read, a

    def _keeps_memory(self, jsr, counter, zp_written):
        """Whether the subroutine the JSR at binary address 'jsr' calls
        leaves the byte of memory (a _Byte) alone: one in zero page if it
        isn't in what it may write there (see _call_effects()); an absolute
        one if no instruction in it (or the subroutines it calls, in the
        binary) may write it (see _may_write()), or if it's outside the
        binary and its subroutine() declares what it preserves."""
        address = counter.value
        if address < 0x100:
            return zp_written is not None and address not in zp_written
        callee = self.jsr_callees.get(jsr)
        if callee is None or callee not in self.subroutine_exits:
            target = classification.get_classification(jsr).target(jsr)
            return self.declared_exits().get(target) is not None
        return not self._may_write(callee, address, set())

    def _may_write(self, entry, address, visiting):
        """Whether the subroutine at binary address 'entry' (one whose
        summary is known), or one it calls or jumps into, may write the
        byte at 'address' (a runtime address, not in zero page): a store or
        read-modify-write instruction to it, or indexed from up to 255 bytes
        below it, or through a pointer, or a call to a subroutine whose code
        isn't known that doesn't declare what it preserves."""
        if entry in visiting:
            return False
        visiting.add(entry)
        summary, _ = self.subroutine_exits[entry]
        for b in summary.body:
            c = classification.get_classification(b)
            mnemonic = c.mnemonic.lower()
            if mnemonic in ("sta", "stx", "sty", "stz", "inc", "dec", "asl", "lsr", "rol", "ror", "trb", "tsb") and c.operand_length in (1, 2):
                mode = _mode(c)
                operand = session.current().memory.binary[b + 1] | ((session.current().memory.binary[b + 2] << 8) if c.operand_length == 2 else 0)
                if mode == "plain" and operand == address:
                    return True
                if mode in ("x", "y") and operand <= address <= operand + 0xff:
                    return True
                if mode in ("indx", "indy", "zpind"):
                    return True
        for jsr, callee in summary.calls:
            if callee is None or callee not in self.subroutine_exits:
                target = classification.get_classification(jsr).target(jsr)
                if self.declared_exits().get(target) is None:
                    return True
            elif self._may_write(callee, address, visiting):
                return True
        for tail in summary.tail_calls:
            if tail in self.subroutine_exits and self._may_write(tail, address, visiting):
                return True
        return False

    # ********************************************************************************************
    # Loops that shift a number

    def _reads_byte(self, jsr, address):
        """Whether the subroutine the JSR at jsr calls reads the byte of zero
        page at 'address' (False if that isn't known)."""
        effects = self._call_effects(jsr, 0, frozenset(), zero_page=True)
        return effects is not None and effects[0] is not None and address in effects[0]

    def _add_loop_text(self, start, instructions, body, counter, n):
        """The comment for a loop that adds a value to A (or subtracts it) a
        number of times: 'clc : adc m' or 'sec : sbc m', then the count
        (see the module's docs), e.g. 'Add l0070 to A Y times (0 for
        256)', or with A known coming in and the count a number or the
        register that counts, what A ends up as: 'Set A to l0082 * 5', 'Set
        A to &fc + 6 * X' (and 'Set A to X as binary-coded decimal' for
        adding 1 to 0 in decimal mode); or None. What's added mustn't be the
        counter, or at an index it changes."""
        b, c = body[1]
        mode = _mode(c)
        if mode == "imm":
            byte = arith6502._Byte("imm", session.current().memory.binary[b + 1], b)
        elif mode in ("plain", "x", "y") and c.operand_length in (1, 2):
            byte = self._byte(b, c)
            if byte is None or byte.index == counter:
                return None
            if counter not in ("x", "y") and byte.kind == "mem" and byte.value == counter.value:
                return None
        else:
            return None
        times = self._times(start, instructions, counter, n)
        if times is None:
            return None
        # (In decimal mode if the D flag's known to be set: e.g. 'sed : lda
        # #0 : loop clc : adc #1 : dex : bne loop' makes X in decimal. One
        # that isn't known is taken to be clear, as arith6502.py takes it.)
        mode = ", in decimal mode" if self.state_before(start)["d"] in (True, 1) else ""
        adds = c.mnemonic.lower() == "adc"
        # (With A known coming in, and the count a number or the register
        # that counts: 'Set A to l0082 * 5', 'Set A to &fc + 6 * X')
        state = self._state_coming_in(start)
        first = None if state is None else state["a"].value
        if first is not None:
            counts = self._counts(instructions, n)
            values = self._counter_values(start, counter)
            count = None
            if values is not None and len(values) == 1 and counts[values[0]] is not None:
                count = str(counts[values[0]])
            elif counter in ("x", "y") and all(counts[v] == v for v in range(1, 256)):
                count = counter.upper()
            if count is not None:
                start_text = "" if first == 0 and adds else "{0} {1} ".format(_number(first), "+" if adds else "-")
                if byte.kind == "imm" and byte.value == 1:
                    # ('Set A to X', or in decimal mode, 'Set A to X as
                    # binary-coded decimal')
                    if mode and not start_text:
                        return utils.LazyString("Set A to %s as binary-coded decimal", count)
                    return utils.LazyString("Set A to %s%s%s", start_text, count, mode)
                return utils.LazyString("Set A to %s%s * %s%s", start_text, byte.text(), count, mode)
        if adds:
            return utils.LazyString("Add %s to A %s%s", byte.text(), times, mode)
        return utils.LazyString("Subtract %s from A %s%s", byte.text(), times, mode)

    def _division_loop_text(self, start, instructions):
        """The comment for a loop that divides A by subtracting, counting
        how many times it can, or None: 'loop: cmp d : bcc out : (count) :
        sbc d : bcs loop' (or JMP), 'Divide A by d, adding the quotient to
        Y and leaving the remainder in A'; or 'loop: sec : sbc d : bcc out
        : (count) : jmp loop' (or BCS), '..., adding the quotient to q (A
        is left as the remainder less d)'. The count is INX, INY, INC of a
        byte of memory, or 'ldx q : inx : stx q' (or Y); d is a value or a
        byte of memory the loop leaves alone."""
        memory_binary = session.current().memory.binary
        mnemonics = [c.mnemonic.lower() for _, c in instructions]
        if mnemonics[-1] not in ("jmp", "bcs") or len(instructions) < 5:
            return None
        if mnemonics[0] == "cmp":
            first, exact = 0, True
            if mnemonics[-2] != "sbc":
                return None
            count = instructions[2:-2]
            subtract = instructions[-2]
        elif mnemonics[:2] == ["sec", "sbc"]:
            first, exact = 1, False
            count = instructions[3:-1]
            subtract = instructions[1]
        else:
            return None
        divisor_at, divisor = instructions[first]
        if mnemonics[first + 1] != "bcc":
            return None
        out, _ = movemanager.r2b(instructions[first + 1][1].target(BinaryAddr(instructions[first + 1][0])))
        if out is None or start <= out <= instructions[-1][0]:
            return None
        # (What it subtracts is what it compares with, a value or a byte of
        # memory, not indexed)
        def operand(b, c):
            mode = _mode(c)
            if mode == "imm":
                return ("imm", memory_binary[b + 1])
            if mode == "plain" and c.operand_length in (1, 2):
                return ("mem", _operand_of(b, c))
            return None
        divided_by = operand(divisor_at, divisor)
        if divided_by is None or (exact and operand(*subtract) != divided_by):
            return None
        # The count: of a register, or a byte of memory
        counts = [c.mnemonic.lower() for _, c in count]
        if counts in (["inx"], ["iny"]):
            quotient = counts[0][2].upper()
        elif counts == ["inc"] and _mode(count[0][1]) == "plain":
            byte = self._byte(*count[0])
            if byte is None:
                return None
            quotient = byte.text()
        elif (len(counts) == 3 and counts[0] in ("ldx", "ldy") and counts[1] == "in" + counts[0][2] and
              counts[2] == "st" + counts[0][2] and _mode(count[0][1]) == "plain" and _mode(count[2][1]) == "plain"
              and _operand_of(*count[0]) == _operand_of(*count[2])):
            byte = self._byte(*count[0])
            if byte is None:
                return None
            quotient = byte.text()
        else:
            return None
        if divided_by[0] == "mem":
            if any(c.mnemonic.lower() in ("inc", "stx", "sty") and _operand_of(b, c) == divided_by[1] for b, c in count):
                return None
            by = self._byte(divisor_at, divisor).text()
        else:
            by = classification.get_constant8(BinaryAddr(divisor_at + 1))
        if exact:
            return utils.LazyString("Divide A by %s, adding the quotient to %s and leaving the remainder in A", by, quotient)
        return utils.LazyString("Divide A by %s, adding the quotient to %s (A is left as the remainder less %s)", by, quotient, by)

    def _shift_loop_text(self, start, instructions, body, counter, n):
        """The comment for a loop that shifts a number a number of times
        (see the module's docs), or None."""
        first = body[0][1].mnemonic.lower()
        if first not in _SHIFTS:
            return None
        way, carry_on = _SHIFTS[first]
        number = []
        for i, (b, c) in enumerate(body):
            mnemonic = c.mnemonic.lower()
            if mnemonic != (first if i == 0 else carry_on):
                return None
            if c.operand_length == 0:
                byte = arith6502._Byte("reg", "a", None)
            elif _mode(c) == "plain":
                byte = self._byte(b, c)
                if byte is None:
                    return None
            else:
                return None
            if any(byte.kind == other.kind and byte.value == other.value for other in number):
                return None
            if counter not in ("x", "y") and byte.kind == "mem" and byte.value == counter.value:
                return None
            number.append(byte)
        if way == "right":
            # (Low byte first: the first shifted is the high byte)
            number.reverse()
        places = self._times(start, instructions, counter, n, unit="places")
        if places is None:
            return None
        if len(number) == 1:
            return utils.LazyString("Shift %s %s %s", number[0].text(), way, places)
        names, suffix = arith6502._names([number], number)
        return utils.LazyString("Shift %s %s %s %s", names[0], suffix, way, places)

    # ********************************************************************************************
    # Pushes and pulls of memory, and loops forever

    def _comment_pushes(self):
        """Comment runs of bytes of memory pushed or pulled (see the
        module's docs)."""
        for binary_addr, run, verb in self._push_runs():
            text = utils.LazyString("%s %s %s the stack", verb, _PushedNames(run), "onto" if verb == "Push" else "from")
            disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                       align=Align.AFTER_LABEL, auto_generated=True)

    def _push_runs(self):
        """The runs of bytes of memory pushed ('lda m : pha') or pulled
        ('pla : sta m'), with no label inside them, of at least MIN_PUSHES,
        as [(the binary address of the first instruction, the bytes
        (_Byte), in the order they're pushed, 'Push' or 'Pull')]."""
        classifications = session.current().classifications.classifications
        result = []
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if self.cpu_states[binary_addr] is not None:
                    for verb in ("Push", "Pull"):
                        run, after = self._push_run(binary_addr, verb, range_end)
                        if len(run) >= MIN_PUSHES:
                            result.append((binary_addr, run if verb == "Push" else list(reversed(run)), verb))
                            binary_addr = after
                            break
                    else:
                        binary_addr += c.length()
                    continue
                binary_addr += c.length()
        return result

    def _push_run(self, start, verb, end):
        """The bytes of memory pushed (verb 'Push') or pulled ('Pull') one
        after another from start, up to end (the end of the loaded range),
        as ([_Byte], the binary address after them)."""
        run = []
        binary_addr = start
        while True:
            if binary_addr != start and self._entered(binary_addr):
                break
            pair = []
            b = binary_addr
            for _ in range(2):
                if b >= end:
                    break
                c = classification.get_classification(b)
                if not isinstance(c, self.Opcode) or self.cpu_states[b] is None:
                    break
                pair.append((b, c))
                b += c.length()
            if len(pair) != 2 or self._entered(pair[1][0]):
                break
            (b1, c1), (b2, c2) = pair
            if verb == "Push":
                memory, other = (b1, c1), c2
                if c1.mnemonic.lower() != "lda" or other.mnemonic.lower() != "pha":
                    break
            else:
                memory, other = (b2, c2), c1
                if c2.mnemonic.lower() != "sta" or other.mnemonic.lower() != "pla":
                    break
            if memory[1].operand_length not in (1, 2) or _mode(memory[1]) != "plain":
                break
            byte = self._byte(*memory)
            if byte is None or byte.kind != "mem":
                break
            run.append(byte)
            binary_addr = b
        return run, binary_addr

    def _entered(self, binary_addr):
        """Whether other code comes to binary_addr (a label with references
        to it, or an entry point)."""
        if binary_addr in self.explicit_entry_points:
            return True
        label = session.current().labels.labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
        return bool(getattr(label, "references", None))

    def _comment_forever(self):
        """Comment each JMP to itself: 'Loop forever'."""
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if (self.cpu_states[binary_addr] is not None and c.mnemonic.lower() == "jmp" and _mode(c) == "plain"
                        and c.operand_length == 2 and not self.is_operand_modified(binary_addr, 2)):
                    memory_binary = session.current().memory.binary
                    target = memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8)
                    if target == movemanager.b2r(BinaryAddr(binary_addr)):
                        disassembly.comment_binary(BinaryAddr(binary_addr), "Loop forever", indent=1,
                                                   align=Align.AFTER_LABEL, auto_generated=True)
                binary_addr += c.length()


class _PushedNames(utils.LazyString):
    """The bytes of memory pushed or pulled (see
    CountLoops6502._comment_pushes()), as a comment names them, worked out
    when it's output (once labels are named): those one after another that
    are a number's bytes by their names (e.g. 'print_addr_high' and
    'print_addr_low', in either order) as the number ('print_addr', see
    arith6502._common_name()); three or more one after another in memory,
    either way, as 'save0 to save2'; and the rest by their names, e.g.
    'save0 to save2, lo and other'."""

    def __init__(self, run):
        self.texts = [byte.text() for byte in run]
        # (The texts are the arguments, so that output.label_refs() finds
        # the labels in them)
        super().__init__("%s" * len(self.texts), *self.texts)
        self.run = run

    def __str__(self):
        if self.resolved is None:
            texts = [str(text) for text in self.texts]
            run = self.run
            parts = []
            i = 0
            while i < len(run):
                joined = None
                for k in range(min(4, len(run) - i), 1, -1):
                    joined = self._number(texts, i, k)
                    if joined is not None:
                        break
                if joined is not None:
                    parts.append(joined)
                    i += k
                    continue
                j = i + 1
                step = None
                while j < len(run) and run[j].kind == "mem" and run[j - 1].kind == "mem":
                    difference = run[j].value - run[j - 1].value
                    if difference not in (1, -1) or (step is not None and difference != step):
                        break
                    step = difference
                    j += 1
                if j - i >= 3:
                    parts.append("{0} to {1}".format(texts[i], texts[j - 1]))
                    i = j
                else:
                    parts.append(texts[i])
                    i += 1
            self.resolved = str(_and(parts))
        return self.resolved

    def _number(self, texts, i, k):
        """The name of the number whose bytes are the k from the i-th (low
        byte first, or high byte first), if their names say so (see
        arith6502._common_name()), but not if it's a label somewhere else
        than its low byte, or the bytes are only the low bytes of a longer
        number (the highest named e.g. 'mid1'); otherwise None."""
        for order in (range(i, i + k), range(i + k - 1, i - 1, -1)):
            order = list(order)
            name = arith6502._common_name([texts[n] for n in order])
            if name is None:
                continue
            if re.search(arith6502._MIDDLE_NAME, texts[order[-1]], re.IGNORECASE):
                # (Not the low bytes of a longer number, e.g. 'stack_low'
                # and 'stack_mid1')
                continue
            label = re.match(arith6502._NAME, name).group(0)
            at = labelmanager.addr(label)
            if at is not None and at != self.run[order[0]].value:
                continue
            return name
        return None


class _Tail:
    """How a loop counts (see CountLoops6502._count()): what counts ('x',
    'y', or a _Byte of memory), the number of instructions at the end that
    count (with the branch back), how much the count steps it by each time
    round (e.g. -1, or 2 for 'inx : inx'), the value it's compared with
    (or None), the byte of memory it's compared with (a _Byte, a limit, or
    None), the branch back (its mnemonic), and whether the step is the
    loop's first instruction, the test at its end ('dec count : jsr sub :
    lda count : bne loop'). 'counter, n = tail' gives the first two."""

    def __init__(self, counter, n, step, compare, limit, branch, pre):
        self.counter = counter
        self.n = n
        self.step = step
        self.compare = compare
        self.limit = limit
        self.branch = branch
        self.pre = pre

    def __iter__(self):
        return iter((self.counter, self.n))

    def plain(self):
        """Whether the count is one of the first forms there were: a step of
        1 at the end, compared with a value if at all, as the loops that
        add or shift take."""
        return abs(self.step) == 1 and self.limit is None and not self.pre


def _work_out_counts(step, compare, branch):
    """How many times a loop goes round for each value of its counter
    coming in (0 to 255), as a list (None for a value it never stops for),
    for a count that steps it by 'step' each time round, then compares it
    with 'compare' (a value, or None for the flags of the result) and
    branches back with 'branch' (a mnemonic)."""
    taken_fn = _TAKEN[branch]
    result = []
    for value in range(256):
        count = 0
        while True:
            count += 1
            value = (value + step) & 0xff
            if compare is None:
                taken = taken_fn(value, None)
            else:
                taken = taken_fn((value - compare) & 0xff, value >= compare)
            if not taken:
                result.append(count)
                break
            if count > 256:
                result.append(None)
                break
    return result


def _operand_of(binary_addr, c):
    """An instruction's operand (an address), from the binary."""
    memory_binary = session.current().memory.binary
    if c.operand_length == 1:
        return memory_binary[binary_addr + 1]
    return memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8)


def _times_text(count, unit="times"):
    """How a comment says a number of times: 'once', 'twice', '8 times';
    or of other units: '1 place', '8 places', '1 space'."""
    if unit == "times":
        return {1: "once", 2: "twice"}.get(count, "{0} times".format(count))
    return "1 {0}".format(unit[:-1]) if count == 1 else "{0} {1}".format(count, unit)


def _number(value):
    """A value as a comment shows it: decimal up to 9, otherwise hex."""
    return str(value) if value < 10 else config.get_assembler().hex2(value)


def _and(names):
    """'a, b and c' for a list of names (lazy strings)."""
    if len(names) == 1:
        return names[0]
    return utils.LazyString(", ".join(["%s"] * (len(names) - 1)) + " and %s", *names)


def _then(names):
    """'a then b then c' for a list of names (lazy strings)."""
    return utils.LazyString(" then ".join(["%s"] * len(names)), *names)
