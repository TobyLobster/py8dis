#!/usr/bin/env python3
"""
Z80 state tests

Tests for what py8dis knows about the Z80's registers and flags across the
code (py8dis/analysisz80.py: what's known at labels, at the starts of
subroutines, and after calls), run by run_tests.py -c when all the tests are
run.

Random programs are made of a main routine and subroutines that call each
other (only later ones, so that every run ends), with the Z80's register
instructions (loads, copies, INC and DEC, arithmetic and logic, rotates,
shifts, BIT, RES, SET, the 16 bit ones, IX and IY, EX DE,HL, EXX, EX
AF,AF'), PUSH and POP (sometimes into another pair, so a pair is copied),
EX (SP),HL, conditional jumps forwards (JR cc, JP cc), DJNZ loops, CALL and
CALL cc, RET cc, and jumps into a later subroutine (tail calls). Each is
traced by py8dis, then run from random states (the registers, the flags
and the alternate set): at each instruction run, everything py8dis says it
knows for certain before it must be so (a value, a register's set of values,
or the few values a register pair can have). The instructions that don't change
the way on are run with cpuz80state.update_state() (with everything known,
it's exact: see claude/z80-plan-2026-10-30.md); jumps, calls, returns and
the stack are run here.

The tests are randomised with a fixed seed, so they're the same each run.

Usage: ./z80_state_tests.py   (exits with 1 if any fail)
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "py8dis"))

failures = []

# How many times a register pair known to be one of a few values was checked
pair_checks = [0]


def fail(message):
    failures.append(message)
    if len(failures) <= 20:
        print("FAIL: " + message)


# Encodings (see the Z80's opcode tables)
R8 = [0, 1, 2, 3, 4, 5, 7]          # B, C, D, E, H, L, A (not (HL))


def simple_instruction(rng):
    """The bytes of a random instruction that only changes registers and
    flags."""
    kind = rng.randrange(20)
    r, s = rng.choice(R8), rng.choice(R8)
    n = rng.choice([0, 1, 2, 0x7f, 0x80, 0xff, rng.randrange(256)])
    if kind == 0:
        return [0x06 | r << 3, n]                       # ld r,n
    if kind == 1:
        return [0x40 | r << 3 | s]                      # ld r,r'
    if kind == 2:
        return [rng.choice([0x04, 0x05]) | r << 3]      # inc r, dec r
    if kind == 3:
        return [0x80 | rng.randrange(8) << 3 | r]       # add a,r ... cp r
    if kind == 4:
        return [0xc6 | rng.randrange(8) << 3, n]        # add a,n ... cp n
    if kind == 5:
        return [rng.choice([0x07, 0x0f, 0x17, 0x1f, 0x2f, 0x37, 0x3f, 0x27])]
    if kind == 6:
        return [rng.choice([0xeb, 0xd9, 0x08])]         # ex de,hl, exx, ex af,af'
    if kind == 7:
        p = rng.randrange(3)
        return [rng.choice([0x03, 0x0b]) | p << 4]      # inc rp, dec rp
    if kind == 8:
        p = rng.randrange(3)
        return [0x01 | p << 4, n, rng.randrange(256)]   # ld rp,nn
    if kind == 9:
        return [0x09 | rng.randrange(3) << 4]           # add hl,rp
    if kind == 10:
        return [0xed, rng.choice([0x44, 0x42, 0x4a, 0x52, 0x5a, 0x62, 0x6a])]   # neg, sbc/adc hl,rp
    if kind == 11:
        return [0xcb, rng.randrange(256) & ~7 | r]      # rotates, shifts, bit, res, set of r
    if kind == 12:
        prefix = rng.choice([0xdd, 0xfd])
        return rng.choice([[prefix, 0x21, n, rng.randrange(256)], [prefix, 0x23], [prefix, 0x7c], [prefix, 0x2e, n],
                           [prefix, 0x44], [prefix, 0x65]])
    if kind == 13:
        return [0x3e, n]                                # ld a,n
    if kind == 14:
        return [0xaf]                                   # xor a
    if kind == 15:
        return [0xb7]                                   # or a
    return [0x06 | r << 3, n]


class Program:
    """A program being made: its bytes from $8000, with labels to fill in
    (two bytes, or a relative offset)."""

    def __init__(self):
        self.code = []
        self.labels = {}
        self.fixups = []        # (offset, label, 'abs' or 'rel')

    def here(self):
        return len(self.code)

    def emit(self, *bytes_):
        self.code.extend(bytes_)

    def emit_abs(self, opcode, label):
        self.code.append(opcode)
        self.fixups.append((len(self.code), label, "abs"))
        self.code.extend([0, 0])

    def emit_rel(self, opcode, label):
        self.code.append(opcode)
        self.fixups.append((len(self.code), label, "rel"))
        self.code.append(0)

    def label(self, name):
        self.labels[name] = len(self.code)

    def assemble(self, base=0x8000):
        for offset, label, how in self.fixups:
            target = self.labels[label]
            if how == "abs":
                addr = base + target
                self.code[offset] = addr & 0xff
                self.code[offset + 1] = addr >> 8
            else:
                delta = target - (offset + 1)
                assert -128 <= delta <= 127, delta
                self.code[offset] = delta & 0xff
        return bytes(self.code)


def make_routine(rng, prog, name, index, count, depth_budget):
    """A routine (the main one if index is 0) of random items, calling (or
    jumping into) the later ones."""
    prog.label(name)
    pushed = []                 # (the pairs pushed, in order)
    items = rng.randrange(3, 12)
    uid = [0]

    def new_label():
        uid[0] += 1
        return "%s_%d" % (name, uid[0])

    def body_item(allow_flow=True):
        kind = rng.randrange(16)
        if kind < 6 or not allow_flow:
            prog.emit(*simple_instruction(rng))
        elif kind == 6:
            # push a pair
            p = rng.randrange(5)
            if p == 4:
                prog.emit(0xdd, 0xe5)
                pushed.append("ix")
            else:
                prog.emit(0xc5 | p << 4)
                pushed.append(p)
        elif kind == 7 and pushed:
            # pop into the same pair, or another
            pushed.pop()
            p = rng.randrange(5)
            if p == 4:
                prog.emit(0xdd, 0xe1)
            else:
                prog.emit(0xc1 | p << 4)
        elif kind == 8 and pushed:
            prog.emit(0xe3)                             # ex (sp),hl
        elif kind in (14, 15):
            # a compare (or AND, or a decrement), then a conditional jump
            # forwards on the carry or zero: so what's known about a
            # register is a set of values on each way (see valuesets.py)
            skip = new_label()
            prog.emit(*rng.choice([[0xfe, rng.randrange(256)], [0xfe, rng.randrange(16)], [0xe6, rng.randrange(256)],
                                   [0xd6, rng.randrange(16)], [0x3d], [0x05], [0xcb, 0x3f], [0xb7]]))
            prog.emit_rel(0x20 | rng.randrange(4) << 3, skip)
            for _ in range(rng.randrange(1, 4)):
                prog.emit(*rng.choice([simple_instruction(rng), [0x87], [0xcb, 0x3f], [0x3c], [0xe6, rng.randrange(256)],
                                       [0xfe, rng.randrange(256)], [0x2f], [0xed, 0x44], [0xcb, 0x27], [0x47], [0x4f], [0x78]]))
            prog.label(skip)
        elif kind == 9:
            # a conditional jump forwards over a few instructions
            skip = new_label()
            if rng.randrange(2):
                prog.emit_rel(0x20 | rng.randrange(4) << 3, skip)
            else:
                prog.emit_abs(0xc2 | rng.randrange(8) << 3, skip)
            for _ in range(rng.randrange(1, 4)):
                prog.emit(*simple_instruction(rng))
            prog.label(skip)
        elif kind == 10:
            # a DJNZ loop
            loop = new_label()
            prog.emit(0x06, rng.randrange(1, 5))
            prog.label(loop)
            for _ in range(rng.randrange(0, 3)):
                # (Not changing B)
                prog.emit(*rng.choice([[0x3c], [0x3d], [0x0c], [0x87], [0xc6, rng.randrange(256)], [0x07], [0xaf], [0x1c], [0xeb]]))
            prog.emit_rel(0x10, loop)
        elif kind in (11, 12) and index + 1 < count:
            # a call, or CALL cc, to a later routine
            target = "sub%d" % rng.randrange(index + 1, count)
            if kind == 11:
                prog.emit_abs(0xcd, target)
            else:
                prog.emit_abs(0xc4 | rng.randrange(8) << 3, target)
        elif kind == 13 and index > 0 and not pushed:
            prog.emit(0xc0 | rng.randrange(8) << 3)     # ret cc
        else:
            prog.emit(*simple_instruction(rng))

    for _ in range(items):
        body_item()
    while pushed:
        pushed.pop()
        p = rng.randrange(5)
        if p == 4:
            prog.emit(0xdd, 0xe1)
        else:
            prog.emit(0xc1 | p << 4)
    if index > 0 and index + 1 < count and rng.randrange(4) == 0:
        prog.emit_abs(0xc3, "sub%d" % rng.randrange(index + 1, count))     # a tail call
    else:
        prog.emit(0xc9)


def make_program(rng):
    count = rng.randrange(2, 6)
    prog = Program()
    for i in range(count):
        make_routine(rng, prog, "main" if i == 0 else "sub%d" % i, i, count, 3)
    prog.labels["main"] = 0
    return prog.assemble()


def traced(program_bytes):
    """The CPU of a session with the Z80 program (bytes at $8000) traced
    from $8000."""
    import commands
    import os
    import session
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(program_bytes)
        filename = f.name
    try:
        session.new_session(assembler="z88dk")
        commands.load(0x8000, filename, "Z80")
        commands.entry(0x8000)
        cpu = session.current().cpu
        cpu.trace()
    finally:
        os.unlink(filename)
    return cpu


def random_state(rng):
    import cpuz80state
    state = cpuz80state.CpuState()
    for name in cpuz80state.ALL:
        if name in cpuz80state.FLAGS or name in cpuz80state.ALTERNATE_FLAGS:
            state[name] = bool(rng.randrange(2))
        elif name == "sp":
            state[name] = 0xf000
        else:
            state[name] = rng.randrange(256)
    return state


def run(cpu, program, rng, checks):
    """Run the program from a random state, checking what py8dis knows at
    each instruction run."""
    import analysisz80
    import classification
    import cpuz80
    import cpuz80state
    memory = {}
    state = random_state(rng)
    # (The return address of the main routine: a run ends when it returns
    # there)
    sentinel = 0xfff0
    sp = 0xf000

    def push(value):
        nonlocal sp
        sp = (sp - 1) & 0xffff
        memory[sp] = value >> 8
        sp = (sp - 1) & 0xffff
        memory[sp] = value & 0xff

    def pop():
        nonlocal sp
        lo = memory.get(sp, 0)
        sp = (sp + 1) & 0xffff
        hi = memory.get(sp, 0)
        sp = (sp + 1) & 0xffff
        return lo | hi << 8

    def pair(name):
        if name == "af":
            f = sum(1 << bit for bit, flag in ((7, "s"), (6, "z"), (4, "hc"), (2, "pv"), (1, "n"), (0, "cy")) if state[flag])
            return state["a"] << 8 | f
        hi, lo = analysisz80.PAIRS[name]
        return state[hi] << 8 | state[lo]

    def set_pair(name, value):
        if name == "af":
            state["a"] = value >> 8
            for bit, flag in ((7, "s"), (6, "z"), (4, "hc"), (2, "pv"), (1, "n"), (0, "cy")):
                state[flag] = bool(value & 1 << bit)
            return
        hi, lo = analysisz80.PAIRS[name]
        state[hi], state[lo] = value >> 8, value & 0xff

    push(sentinel)
    pc = 0x8000
    memory_binary = program
    for _ in range(5000):
        if pc == sentinel:
            return
        import memorymanager
        pc = int(pc)
        b = memorymanager.BinaryAddr(pc)
        known = cpu.states_before.get(b) if cpu.states_before is not None else None
        if known is not None:
            for name, value in known.values.items():
                if value is None:
                    continue
                actual = sp if name == "sp" else state[name]
                checks[0] += 1
                if actual != value:
                    fail("program %s: at $%04x, py8dis says %s is %s, but it's %s" % (program.hex(), b, name, value, actual))
                    return
            # (And a register known to be one of a set of values is one of
            # them)
            # (and a register pair known to be one of a few values is one of
            # them)
            import valuesets
            import cpuz80state
            for name, possible in known.possible.items():
                checks[0] += 1
                if name in cpuz80state.PAIRS:
                    hi, lo = cpuz80state.PAIRS[name]
                    pair_checks[0] += 1
                    if (state[hi] << 8 | state[lo]) not in possible:
                        fail("program %s: at $%04x, py8dis says %s is one of %s, but it's %04x" % (
                            program.hex(), b, name, " ".join("%04x" % v for v in sorted(possible)), state[hi] << 8 | state[lo]))
                        return
                elif not possible >> state[name] & 1:
                    fail("program %s: at $%04x, py8dis says %s is %s, but it's %s" % (program.hex(), b, name, valuesets.describe(possible), state[name]))
                    return
        c = classification.get_classification(b)
        if not isinstance(c, cpuz80.CpuZ80.Opcode):
            fail("program %s: $%04x isn't code" % (program.hex(), b))
            return
        nxt = (pc + c.length()) & 0xffff
        cond = analysisz80.condition(c)

        def is_met():
            if cond == "djnz":
                return state["b"] != 0
            flag, value = cond
            return state[flag] == value

        mnemonic = c.mnemonic
        text = c.operands[0] if c.operands and isinstance(c.operands[0], str) else ""
        if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
            pc = c.target(b)
        elif c.kind in (cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC):
            if cond == "djnz":
                state["b"] = (state["b"] - 1) & 0xff
            pc = c.target(b) if is_met() else nxt
        elif c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
            if cond is None or is_met():
                push(nxt)
                pc = c.target(b)
            else:
                pc = nxt
        elif mnemonic == "ret":
            if cond is None or is_met():
                pc = pop()
            else:
                pc = nxt
        elif mnemonic == "push":
            push(pair(text))
            pc = nxt
        elif mnemonic == "pop":
            set_pair(text, pop())
            pc = nxt
        elif mnemonic == "ex" and text == "(sp),hl":
            top = pop()
            push(pair("hl"))
            set_pair("hl", top)
            pc = nxt
        else:
            if len(c.key) == 3:
                operands = [memory_binary[b + 2 - 0x8000]]
            else:
                operands = [memory_binary[b + i - 0x8000] for i in range(len(c.key), c.length())]
            cpuz80state.update_state(state, c.key, operands, nxt)
            for name, value in state.values.items():
                if value is None and name != "sp":
                    fail("program %s: at $%04x, the reference lost %s" % (program.hex(), b, name))
                    return
            pc = nxt
    fail("program %s: didn't end" % program.hex())


def test_programs(rng, programs=300, runs=20):
    checks = [0]
    for _ in range(programs):
        program = make_program(rng)
        cpu = traced(program)
        for _ in range(runs):
            run(cpu, program, rng, checks)
            if failures:
                return checks[0]
    return checks[0]


def main():
    rng = random.Random(1)
    checks = test_programs(rng)
    if failures:
        print("Z80 state tests: %d failed" % len(failures))
        sys.exit(1)
    print("Z80 state tests: all passed (%d values checked, %d of them register pairs known to be one of a few values)" % (checks, pair_checks[0]))


if __name__ == "__main__":
    main()
