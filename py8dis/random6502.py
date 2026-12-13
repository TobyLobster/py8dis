"""
Recognising random number generators (6502)

Games make random numbers with a shift register: a few bytes of memory
shifted along a bit at a time, with the bit shifted in worked out by
exclusive-ORing some of the others (a linear feedback shift register),
e.g.

    next_random
        ; Step the random number generator in l0050 to l0052 (a 24-bit
        ; shift register), and set A to l0050
        ldx #8
    loop
        lda l0050
        and #&48
        adc #&38
        asl a
        asl a
        rol l0052
        rol l0051
        rol l0050
        dex
        bne loop
        lda l0050
        rts

(the AND and ADC make bit 6 of the sum bit 3 EOR bit 6 of l0050), or with
the bits shifted out exclusive-ORed back in at some places ('Galois'), or
as BBC BASIC's RND does (33 bits in five bytes, shifted 32 times, which
games often copy).

Random6502, which cpu6502.Cpu6502 inherits, finds these by running each
subroutine that might be one (see _random_candidate()) with
Routines6502's interpreter: what it does to the bytes of memory it reads
and writes (its state) must be linear over GF(2), that is, made only of
exclusive-ORs of their bits (and maybe a constant), whatever else it's
given, f(a EOR b) = f(a) EOR f(b) EOR f(0); with at least one bit that's
the exclusive-OR of two or more (the feedback), so that it isn't a plain
shift, rotate or copy, and at least two of the bytes rotated (ROL, ROR,
ASL or LSR) as one register. Bytes it only reads that change what it does
(e.g. the places it exclusive-ORs back in) are named as its taps. The
comment says which bytes, how wide, and what it leaves in A, if that's one
of them; and the routine is named next_random (if nothing else names it).
See comment_random_routines(), which Routines6502.comment_routines() calls
for each subroutine before trying to recognise it otherwise.

A call of one that leaves a byte of its state in A, then 'and #n' (n one
less than a power of two), is 'Set A to a random number from 0 to 7', and
tests after it that go back to the call narrow that: 'Set A to a random
number from 0 to 23' for 'loop: jsr next_random : and #&1f : cmp #&18 :
bcs loop' (see _comment_random_ranges()).
"""

import random

import classification
import disassembly
import memorymanager
import movemanager
import recognise
import routines6502
import session
import utils
from align import Align
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, RuntimeAddr

# The most bytes of state, and the fewest
MAX_RANDOM_BYTES = 8
MIN_RANDOM_BYTES = 2

# The longest loop (in bytes) a run of code that's a random number
# generator can be in (see Random6502._random_snippets()), and the most
# instructions before it (or before the rotates, if not in a loop) that can
# be part of it
MAX_RANDOM_LOOP = 64
MAX_SET_UP = 4
MAX_RUN = 12

# The most tests after 'and #n' that narrow a random number (see
# Random6502._comment_random_ranges())
MAX_RANDOM_TESTS = 4

# How many times each test is made
_PROBE_RUNS = 4
_LINEAR_TRIALS = 12


def _basic_rnd(state, steps):
    """The five bytes (low byte first) left by 'steps' steps of BBC BASIC's
    random number generator (RND makes 32) from the five given: a shift
    register, the bit shifted in being bit 19 EOR bit 32."""
    r = 0
    for i, byte in enumerate(state):
        r |= byte << (8 * i)
    for _ in range(steps):
        r = ((r << 1) | (((r >> 19) ^ (r >> 32)) & 1)) & ((1 << 40) - 1)
    return tuple((r >> (8 * i)) & 0xff for i in range(5))


class Random6502:
    """Recognising random number generators (see the module's docs)."""

    def _random_candidate(self, entry):
        """Whether the subroutine at entry (a binary address) might be a
        random number generator: at most routines6502's
        MAX_ROUTINE_INSTRUCTIONS (with what it calls), nothing outside the
        binary, no BRK, RTI or indirect JMP, at least MIN_RANDOM_BYTES bytes
        of memory (not indexed) that it shifts or rotates, and an EOR, or an
        AND and an ADC. Returns the bytes it rotates, or None. Notes the
        subroutines it calls in _random_calls."""
        self._random_calls = set()
        self._random_seen = seen = set()
        todo = [entry]
        mnemonics = set()
        rotated = set()
        while todo:
            binary_addr = todo.pop()
            if binary_addr in seen:
                continue
            seen.add(binary_addr)
            if len(seen) > routines6502.MAX_ROUTINE_INSTRUCTIONS:
                return None
            decoded = self._routine_decode(binary_addr)
            if decoded is None:
                return None
            mnemonic, mode, operand, length, target = decoded
            mnemonics.add(mnemonic)
            if mnemonic in ("brk", "rti") or (mnemonic == "jmp" and mode != self.mode_addr):
                return None
            if mnemonic in ("asl", "lsr", "rol", "ror") and mode in (self.mode_zp, self.mode_addr):
                rotated.add(operand)
            if mnemonic in ("jmp", "jsr", "bra") or mnemonic in routines6502._BRANCHES:
                if target is None or self._routine_decode(target) is None:
                    return None
                if mnemonic == "jsr":
                    self._random_calls.add(target)
                todo.append(target)
                if mnemonic in ("jmp", "bra"):
                    continue
            if mnemonic == "rts":
                continue
            todo.append(binary_addr + length)
        if len(rotated) < MIN_RANDOM_BYTES:
            return None
        if "eor" not in mnemonics and not {"and", "adc"} <= mnemonics:
            return None
        return rotated

    def comment_random_routines(self, callees):
        """Comment each subroutine (of 'callees', binary addresses) that's a
        random number generator (see the module's docs), on a line after its
        label (after its notes), and name it next_random (if nothing else
        names it; a routine that calls another, e.g. to keep X, after the
        one it calls). Returns the ones commented."""
        found = {}
        calls = {}
        done = set()
        returns_a = set()
        for entry in sorted(callees):
            rotated = self._random_candidate(entry)
            if rotated is None:
                continue
            seen = self._random_seen
            self._random_left_in_a = None
            text = self._random_text(entry, None, rotated)
            if text is not None:
                found[entry] = text
                calls[entry] = self._random_calls
                done |= seen
                if self._random_left_in_a is not None:
                    returns_a.add(entry)
        for entry, text in found.items():
            disassembly.comment_binary(BinaryAddr(entry), text, word_wrap=True, indent=1,
                                       align=Align.AFTER_LABEL, auto_generated=True)
        for entry in sorted(found, key=lambda e: (bool(calls[e] & set(found)), e)):
            recognise.add_routine_name(entry, "next_random")
        self._random_snippets(done)
        self._comment_random_ranges(returns_a)
        return set(found)

    def _comment_random_ranges(self, returns_a):
        """Comment each call to a random number generator that leaves a
        byte of its state in A ('returns_a', their binary addresses) that's
        followed by 'and #n' (n one less than a power of two): 'Set A to a
        random number from 0 to 7'. Tests after it that go back to the call
        for values it doesn't want ('beq', 'cmp #n : bcs', 'cmp #n : bcc' or
        'cmp #n : beq', to the JSR) narrow it, if what's left is a run of
        numbers: 'Set A to a random number from 0 to 23' for 'loop: jsr
        next_random : and #&1f : cmp #&18 : bcs loop'."""
        if not returns_a:
            return
        classifications = session.current().classifications.classifications
        memory_binary = session.current().memory.binary
        labels = session.current().labels.labels
        targets = {movemanager.b2r(BinaryAddr(entry)) for entry in returns_a}
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    continue
                if (c.mnemonic.lower() == "jsr" and self.cpu_states[binary_addr] is not None
                        and (memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8)) in targets):
                    text = self._random_range_text(binary_addr, c, labels)
                    if text is not None:
                        disassembly.comment_binary(BinaryAddr(binary_addr), text, word_wrap=True, indent=1,
                                                   align=Align.AFTER_LABEL, auto_generated=True)
                binary_addr += c.length()

    def _random_range_text(self, jsr, c, labels):
        """The comment for the call to a random number generator at 'jsr'
        and what follows it (see _comment_random_ranges()), or None."""
        memory_binary = session.current().memory.binary
        jsr_runtime = movemanager.b2r(BinaryAddr(jsr))
        instructions = []
        binary_addr = jsr + c.length()
        for _ in range(1 + 2 * MAX_RANDOM_TESTS):
            following = classification.get_classification(binary_addr)
            if not isinstance(following, self.Opcode) or self.cpu_states[binary_addr] is None:
                break
            # (Nothing else comes in part way)
            label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
            if label is not None and label.references:
                break
            instructions.append((binary_addr, following.mnemonic.lower(), following))
            binary_addr += following.length()
        if not instructions or instructions[0][1] != "and" or "#" not in instructions[0][2].instruction_template:
            return None
        mask = memory_binary[instructions[0][0] + 1]
        if mask & (mask + 1) or mask == 0:
            return None
        wanted = set(range(mask + 1))
        i = 1
        compared = None
        while i < len(instructions):
            binary_addr, mnemonic, instruction = instructions[i]
            if mnemonic == "cmp" and "#" in instruction.instruction_template:
                compared = memory_binary[binary_addr + 1]
                i += 1
                continue
            if mnemonic not in ("beq", "bne", "bcc", "bcs"):
                break
            target = instruction.target(BinaryAddr(binary_addr))
            if target != jsr_runtime:
                break
            if mnemonic == "beq":
                value = 0 if compared is None else compared
                wanted = {v for v in wanted if v != value}
            elif compared is None:
                break
            elif mnemonic == "bcs":
                wanted = {v for v in wanted if v < compared}
            elif mnemonic == "bcc":
                wanted = {v for v in wanted if v >= compared}
            else:
                break
            i += 1
        if not wanted or max(wanted) - min(wanted) + 1 != len(wanted):
            return None
        low, high = min(wanted), max(wanted)
        if low == high:
            return None
        # (In decimal: it's how many there are that matters)
        return "Set A to a random number from {0} to {1}".format(low, high)

    def _random_snippets(self, done):
        """Comment each run of code (not a subroutine of its own, nor in one
        already commented, 'done') that steps a random number generator:
        a chain of rotates of bytes of memory (see _random_chains()), with
        the loop it's in, if it's in one (and up to MAX_SET_UP
        instructions before, e.g. 'ldy #&20'), or else the instructions
        before it in the same run of code (up to MAX_RUN); the shortest
        that works, from the chain's loop or the chain back."""
        loops = self._loops_calling(None, MAX_RANDOM_LOOP, called=True, needs_call=False)
        commented = set()
        for chain_start, chain_last, rotated in self._random_chains(done):
            inside = [(start, last) for start, last in loops if start <= chain_start and chain_last <= last]
            if inside:
                body_start, last = max(inside, key=lambda loop: loop[1] - loop[0])
                starts = [body_start] + self._random_before(body_start, MAX_SET_UP)
            else:
                last = chain_last
                starts = [chain_start] + self._random_before(chain_start, MAX_RUN)
            end = last + classification.get_classification(last).length()
            if any(start in commented for start in starts):
                continue
            for start in starts:
                text = self._random_text(start, end, rotated)
                if text is not None:
                    disassembly.comment_binary(BinaryAddr(start), text, word_wrap=True, indent=1,
                                               align=Align.AFTER_LABEL, auto_generated=True)
                    commented.add(start)
                    break

    def _random_chains(self, done):
        """Each chain of two or more shifts or rotates (ASL, LSR, ROL or ROR)
        one after another, of bytes of memory (zero page or absolute, not
        indexed), each a different byte, that isn't in 'done': [(the first's
        binary address, the last's, the bytes)]."""
        chains = []
        classifications = session.current().classifications.classifications
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = range_start
            chain = []
            while binary_addr < range_end:
                c = classifications[binary_addr]
                if not isinstance(c, self.Opcode):
                    binary_addr += 1
                    chain = []
                    continue
                decoded = self._routine_decode(binary_addr)
                ok = (decoded is not None and decoded[0] in ("asl", "lsr", "rol", "ror") and decoded[1] in (self.mode_zp, self.mode_addr)
                      and binary_addr not in done and self.cpu_states[binary_addr] is not None)
                if ok and chain and (decoded[2] in {b for _, b in chain}
                                     or movemanager.b2r(BinaryAddr(binary_addr)) in session.current().labels.labels):
                    if len(chain) >= MIN_RANDOM_BYTES:
                        chains.append((chain[0][0], chain[-1][0], {b for _, b in chain}))
                    chain = []
                if ok:
                    chain.append((binary_addr, decoded[2]))
                else:
                    if len(chain) >= MIN_RANDOM_BYTES:
                        chains.append((chain[0][0], chain[-1][0], {b for _, b in chain}))
                    chain = []
                binary_addr += c.length()
            if len(chain) >= MIN_RANDOM_BYTES:
                chains.append((chain[0][0], chain[-1][0], {b for _, b in chain}))
        return chains

    def _random_before(self, binary_addr, most):
        """The instructions (binary addresses) before binary_addr in the
        same run of code, latest first, up to 'most': back to one with a
        label (included), a JSR, branch or the end of a block."""
        labels = session.current().labels.labels
        before = []
        at = binary_addr
        while len(before) < most:
            at = self._before(at)
            if at is None:
                break
            c = classification.get_classification(at)
            mnemonic = c.mnemonic.lower()
            if c.is_block_end() or mnemonic in ("jsr", "brk", "rti") or mnemonic in routines6502._BRANCHES:
                break
            before.append(at)
            if movemanager.b2r(BinaryAddr(at)) in labels:
                break
        return before

    def _random_text(self, entry, stop, rotated):
        """The comment for the subroutine at entry (or the code from entry
        to 'stop', binary addresses) if it's a random number generator (see
        the module's docs), whose rotates are of the bytes 'rotated', else
        None."""
        rng = random.Random(entry ^ 0x5eed)
        info = routines6502._new_info({})
        info["small"] = 0

        def run(values):
            values = dict(values)
            for register in ("A", "X", "Y"):
                values[register] = rng.randrange(256)
            result = self._run_routine(entry, values, rng, info, stop)
            if not isinstance(result, dict):
                return None
            return result

        # What it reads and writes
        for _ in range(_PROBE_RUNS):
            if run({}) is None:
                return None
        state = sorted(address for address in info["inputs"] & info["written"] if isinstance(address, int))
        if not MIN_RANDOM_BYTES <= len(state) <= MAX_RANDOM_BYTES or not rotated <= set(state):
            return None
        # (And it writes nothing else: a routine that does more is left to
        # _random_snippets(), which comments the part that steps it)
        if any(isinstance(address, int) and address not in state for address in info["written"]):
            return None
        others = sorted(address for address in info["inputs"] if isinstance(address, int) and address not in state)

        def step(values, given):
            values = dict(zip(state, values))
            values.update(given)
            result = run(values)
            if result is None:
                return None
            # (A byte a run doesn't reach is left as it was)
            return tuple(result.get(address, values[address]) for address in state), result

        # Linear (over GF(2)) in its state, whatever else it's given
        zero = tuple(0 for _ in state)
        results = []
        for _ in range(_LINEAR_TRIALS):
            given = {address: rng.randrange(256) for address in others}
            a = tuple(rng.randrange(256) for _ in state)
            b = tuple(rng.randrange(256) for _ in state)
            c = tuple(x ^ y for x, y in zip(a, b))
            steps = [step(values, given) for values in (zero, a, b, c)]
            if any(s is None for s in steps):
                return None
            (f0, _), (fa, ra), (fb, rb), (fc, rc) = steps
            if any(w ^ x ^ y ^ z for w, x, y, z in zip(f0, fa, fb, fc)):
                return None
            results += [(a, fa, ra), (b, fb, rb), (c, fc, rc)]

        # With some feedback: a bit that depends on two or more
        given = {address: rng.randrange(256) for address in others}
        stepped = step(zero, given)
        if stepped is None:
            return None
        f0 = stepped[0]
        depends = [set() for _ in range(8 * len(state))]
        for i in range(8 * len(state)):
            values = tuple((1 << (i % 8)) if j == i // 8 else 0 for j in range(len(state)))
            stepped = step(values, given)
            if stepped is None:
                return None
            for j in range(8 * len(state)):
                if (stepped[0][j // 8] ^ f0[j // 8]) >> (j % 8) & 1:
                    depends[j].add(i)
        if max(len(d) for d in depends) < 2:
            return None
        # (And each byte changed)
        if any(all(len(depends[8 * k + bit]) == 1 and (8 * k + bit) in depends[8 * k + bit] for bit in range(8))
               for k in range(len(state))):
            return None

        # The bytes it only reads that change what it does (its taps): each
        # changed alone
        taps = []
        values = tuple(rng.randrange(256) for _ in state)
        base = {address: rng.randrange(256) for address in others}
        first = step(values, base)
        if first is None:
            return None
        for address in others:
            for _ in range(4):
                given = dict(base)
                given[address] = rng.randrange(256)
                changed = step(values, given)
                if changed is None:
                    return None
                if changed[0] != first[0]:
                    taps.append(address)
                    break

        # What it leaves in A
        left_in_a = None
        for k, address in enumerate(state):
            if all(r["A"] == f[k] for _, f, r in results):
                left_in_a = address
                break
        self._random_left_in_a = left_in_a

        names = info["names"]
        text = utils.LazyString("Step the random number generator in %s", self._random_range(state, names, entry))
        basic = None
        if not taps and len(state) == 5 and state == list(range(state[0], state[0] + 5)):
            basic = next((steps for steps in range(1, 41) if all(_basic_rnd(v, steps) == f for v, f, _ in results)), None)
        if basic == 32:
            text += ", as BBC BASIC's RND does (32 steps of a 33-bit shift register)"
        elif basic is not None:
            text += " (%s of BBC BASIC's 33-bit shift register, of which RND makes 32)" % (
                "1 step" if basic == 1 else "%d steps" % basic)
        else:
            text += " (a %d-bit shift register)" % (8 * len(state))
        if taps:
            text += utils.LazyString(", with its taps in %s", self._random_range(taps, names, entry))
        if left_in_a is not None:
            text += utils.LazyString(", and set A to %s", self._random_name(left_in_a, names, entry))
        return text

    def _random_name(self, address, names, entry):
        """A byte's name, as the code names it (or its label, for one it
        only reads or writes at an index)."""
        if address not in names:
            return disassembly.get_label(RuntimeAddr(address), BinaryAddr(entry), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        binary_addr, length = names[address]
        return classification.get_address8(binary_addr + 1) if length == 2 else classification.get_address16(binary_addr + 1)

    def _random_range(self, addresses, names, entry):
        """Bytes' names: 'l0050 to l0052' for bytes next to each other,
        else each, e.g. 'l0050, l0060 and l0061'."""
        if addresses == list(range(addresses[0], addresses[0] + len(addresses))):
            if len(addresses) == 1:
                return self._random_name(addresses[0], names, entry)
            if len(addresses) == 2:
                return utils.LazyString("%s and %s", self._random_name(addresses[0], names, entry), self._random_name(addresses[1], names, entry))
            return utils.LazyString("%s to %s", self._random_name(addresses[0], names, entry), self._random_name(addresses[-1], names, entry))
        parts = [self._random_name(address, names, entry) for address in addresses]
        fmt = ", ".join(["%s"] * (len(parts) - 1)) + " and %s"
        return utils.LazyString(fmt, *parts)
