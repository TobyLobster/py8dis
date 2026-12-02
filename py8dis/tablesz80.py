"""
Tables in Z80 code: jump tables, and tables of data that the code indexes

Z80Tables, which cpuz80.CpuZ80 inherits, follows each straight run of code
(see CpuZ80.straight_runs()) with symbols for what the registers hold, rather
than values (see _SymbolicRun): e.g. after 'ld hl,table : add hl,de', where
DE is 0 to 7 (an index), HL holds 'table + 0 to 7', and after 'ld a,(hl) :
inc hl : ld h,(hl) : ld l,a', the word at that address. Then:

- a jump through such a word, with JP (HL), JP (IX) or JP (IY), or with
  'push hl : ret' (or a RET, or a jump to a subroutine that returns, with
  the address pushed before), is a jump table (see find_jump_tables_z80()),
  which is marked if what the index can be is known (e.g. after 'cp 5 : jr
  nc,bad', or 'and 7'), or otherwise gets a note with the control file
  lines that would mark it (see suggest_jump_tables_z80()). A table can
  also be of one-byte offsets, each from itself to where it points (after
  'ld e,(hl) : ld d,0 : add hl,de', as in the ZX Spectrum's ROM: see
  _mark_offset_table()), which ends where it runs into what its entries
  point to, even if the index can be more (see _offset_entries());
- a byte read, written or changed at such an address, where what the index
  can be is known, is part of a table of data, which is marked as for the
  6502 (see cpu.Cpu._size_data_tables(), and _table_uses()).

Tables of data are also found from each run followed on into the run it
jumps or runs on into (see _onward_paths()), e.g. the Spectrum ROM's
commands' offsets to their parameter tables at $1A48, read after 'jr
get_param'.

What an index can be comes from what's done to it in the run: a value it's
loaded with that isn't known (from memory, or a register that isn't known
at the start of the run) can be anything, 'and n' leaves only the bits of n,
'cp n' and then a jump, return or call if not carry (or if carry) away from
the run leaves it less than n (or at least n), as 'sub n' or 'add a,n' and
then one leaves it what it can be with the carry clear (or set), as it does
a copy of it in another register (e.g. C after 'ld c,a : cp $20 : jr nc'),
and 'add a,a', 'srl a', 'inc a' and the like change its values accordingly.
A call keeps what the subroutine called doesn't change (see
analysisz80.Z80Analysis), and nothing else.
"""

import classification
import config
import disassembly
import memorymanager
import movemanager
import session
import utils
from align import Align
from memorymanager import BinaryAddr, RuntimeAddr

# The 8 bit registers followed (and the alternate A, for 'ex af,af''), and
# the register pairs, as their halves
_REG8 = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl", "a'")
_PAIRS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
# The arithmetic and logic operations on A
_ALU = ("add", "adc", "sub", "sbc", "and", "xor", "or", "cp")


def _index(values, name):
    """A new symbol for a value that isn't known, which can be an index (see
    _SymbolicRun's 'i'). Each is a new object, so that a copy of it in
    another register (e.g. after 'ld c,a') can be told by its identity, and
    narrowed with it (see Z80Tables._follow_run())."""
    return ("i", values, name)


def _values(values, fn):
    """The values (a tuple, or None if they aren't known) after fn() is
    done to each, as 8 bit values, in order, without repeats."""
    if values is None:
        return None
    return tuple(sorted({fn(v) & 0xff for v in values}))


class _SymbolicRun:
    """What the registers hold, as symbols, as a straight run of code is
    followed (see Z80Tables._follow_run()).

    An 8 bit register holds ('c', n), the value n (or ('c', n, origin),
    a half of a value loaded with 'ld rr,nn', where origin is (the binary
    address of the operand, its value), so that the operand can be named
    as the table's address); ('i', values, name), a
    value that isn't known, which can be an index, with the values it can
    have (a tuple), or None if they aren't known, and the register it was
    in when it became one; ('m', address, values, name, origin), the byte
    at address plus the index (whose values and name are as for 'i', and
    origin is as for 'P', below); ('h',
    symbol) or ('l', symbol), the high or low byte of a 16 bit symbol (see
    below); or None, something that can't be an index.

    A 16 bit symbol (in a register pair) is ('C', n, origin), the value n
    (with its origin, as above, or None); ('I', values, name), an index (as
    for 'i', but 16 bits, e.g. DE after 'ld e,a : ld d,0'); ('P', address,
    values, name, origin), address plus an index, where origin is that of
    the value the address was worked out from (or None); ('W', address,
    values, name, origin), the word (low byte first) at address plus an
    index; ('S', low_address, high_address, values, name, (low origin, high
    origin)), the address whose low byte is at low_address plus an index,
    and whose high byte is at high_address plus the same index; ('B',
    address, values, name, origin), the byte at address plus an index, as
    a 16 bit value (e.g. DE after 'ld e,(hl) : ld d,0'); ('R', address,
    values, name, origin), the address of the byte at address plus an
    index, plus that byte (e.g. HL after 'ld e,(hl) : add hl,de', as in a
    table of one-byte offsets, each from itself to where it points); or
    None."""

    def __init__(self, state, fixed=None):
        import valuesets
        self.regs = {}
        for name in _REG8:
            value = state[name]
            if value is not None:
                self.regs[name] = ("c", value)
            else:
                # (A set of values known for it, e.g. 0 to 9 after 'cp 10 :
                # jr nc,big', can be an index's)
                possible = state.possible.get(name, valuesets.FULL)
                self.regs[name] = ("i", None if possible == valuesets.FULL else tuple(valuesets.values(possible)), name)
        # (A register pair taken to hold one of the values it's known to be
        # one of, see Z80Tables._address_sets())
        for pair, value in (fixed or {}).items():
            self.set16(pair, ("C", value, None))
        self.stack = []
        # Whether the carry is set, as a function of A's value, after the
        # last instruction if it was 'cp n', 'sub n' or 'add a,n' on an
        # index in A, for a conditional jump on the carry after it (or None)
        self.compared = None

    def get16(self, pair):
        hi, lo = _PAIRS[pair]
        h, l = self.regs[hi], self.regs[lo]
        if h is None or l is None:
            return None
        if h[0] == "h" and l[0] == "l" and h[1] is l[1]:
            return h[1]
        if h[0] == "c" and l[0] == "c":
            origin = h[2] if len(h) > 2 and len(l) > 2 and h[2] is l[2] else None
            return ("C", h[1] << 8 | l[1], origin)
        if h[0] == "c" and h[1] == 0 and l[0] == "i":
            return ("I", l[1], l[2])
        if h[0] == "c" and h[1] == 0 and l[0] == "m":
            return ("B", l[1], l[2], l[3], l[4])
        if h[0] == "m" and l[0] == "m" and h[2] == l[2]:
            if h[1] == (l[1] + 1) & 0xffff:
                return ("W", l[1], l[2], l[3], l[4])
            return ("S", l[1], h[1], l[2], l[3], (l[4], h[4]))
        return None

    def set16(self, pair, symbol):
        hi, lo = _PAIRS[pair]
        if symbol is None:
            self.regs[hi] = self.regs[lo] = None
        elif symbol[0] == "C":
            origin = symbol[2:3] if symbol[2] is not None else ()
            self.regs[hi], self.regs[lo] = ("c", (symbol[1] >> 8) & 0xff) + origin, ("c", symbol[1] & 0xff) + origin
        elif symbol[0] == "I" and symbol[1] is not None and max(symbol[1]) < 0x100:
            self.regs[hi], self.regs[lo] = ("c", 0), ("i", symbol[1], symbol[2])
        else:
            self.regs[hi], self.regs[lo] = ("h", symbol), ("l", symbol)

    def address(self, pair, displacement=0):
        """The address in the register pair (plus the displacement), as a
        'P' symbol (the address plus an index), or None."""
        symbol = self.get16(pair)
        if symbol is None:
            return None
        if symbol[0] == "C":
            return ("P", (symbol[1] + displacement) & 0xffff, (0,), None, symbol[2])
        if symbol[0] == "P":
            return ("P", (symbol[1] + displacement) & 0xffff, symbol[2], symbol[3], symbol[4])
        return None

    def read(self, pair, displacement, dest):
        """What a byte read from the address in the register pair (plus the
        displacement) into the register 'dest' holds."""
        address = self.address(pair, displacement)
        if address is not None and address[3] is not None:
            return ("m", address[1], address[2], address[3], address[4])
        # (A byte from an address that's fixed, or isn't known: it can be an
        # index)
        return ("i", None, dest)


class Z80Tables:
    """Jump tables and data tables in Z80 code (see the module's docs)."""

    def init_tables(self):
        """Start with no jump tables found."""
        # The jumps through tables found (see find_jump_tables_z80()), by
        # (the binary address of the JP or RET, the table's low bytes'
        # runtime address): (its high bytes', the index's values or None,
        # the index's register, what jumps, e.g. 'JP (HL)', why it wasn't
        # marked or None)
        self.jump_table_candidates = {}
        # Those that have been marked
        self.jump_tables_marked = set()

    # ********************************************************************************************
    # Following the runs

    def _address_sets(self, binary_addr):
        """The register pairs known to be one of a few values before the
        instruction at binary_addr (see cpuz80state.CpuState.
        get_pair_possible()), where those values could be addresses (one is
        $100 or more: a pair whose values are all less is an index, from its
        halves, see _SymbolicRun), as {pair: the values, in order}, for
        following a run once for each of them (see _follow_run()), e.g. HL
        after 'ld hl,table1 : ... ld hl,table2', then code that can come from
        either."""
        state = self.state_before(binary_addr)
        return {pair: sorted(values) for pair, values in state.possible.items()
                if pair in _PAIRS and max(values) >= 0x100}

    def _pair_loads(self, pair, value):
        """The origins (see _SymbolicRun) of the 'ld rr,nn' instructions in
        the code that load the value into the register pair, as a set of
        (the operand's binary address, its value), so that those that load
        a table's address can be written as its label, when it's found from
        a pair known to be one of a few values (see _address_sets())."""
        import cpuz80
        import inlinez80
        loads = getattr(self, "_pair_loads_cache", None)
        if loads is None:
            import collections
            loads = self._pair_loads_cache = collections.defaultdict(set)
            memory_binary = session.current().memory.binary
            for run in self.straight_runs():
                for binary_addr in run:
                    c = classification.get_classification(binary_addr)
                    if c.mnemonic != "ld":
                        continue
                    text = inlinez80._text(c)
                    if text[:2] in _PAIRS and text[2:] == ",NNNN":
                        offset = binary_addr + c.part(cpuz80.Imm16).offset
                        n = memory_binary[offset] | memory_binary[offset + 1] << 8
                        loads[(text[:2], n)].add((offset, n))
        return loads.get((pair, value), set())

    def _follow_run(self, run, on_instruction=None, taken=(), fixed=None):
        """Follow the straight run (a list of binary addresses) with
        _SymbolicRun, calling on_instruction(binary address, the
        instruction, its operand's text (see inlinez80._text()), the
        _SymbolicRun before it) for each instruction, and return the
        _SymbolicRun after the last. The run goes on after a conditional
        jump or return with its condition not met, unless the jump's
        binary address is in 'taken' (then the jump's target is the next
        instruction in the run, see _jump_table_dispatches()). 'fixed'
        gives values for register pairs at the start ({pair: value}, see
        _address_sets())."""
        import cpuz80
        import inlinez80
        import analysisz80
        memory_binary = session.current().memory.binary
        s = _SymbolicRun(self.state_before(run[0]), fixed)
        for i, binary_addr in enumerate(run):
            c = classification.get_classification(binary_addr)
            text = inlinez80._text(c)
            if on_instruction is not None:
                on_instruction(binary_addr, c, text, s)
            mnemonic = c.mnemonic
            regs = s.regs
            if len(c.key) == 3:
                operands = [memory_binary[binary_addr + 2]]
            else:
                operands = [memory_binary[binary_addr + j] for j in range(len(c.key), c.length())]

            def displacement():
                part = c.part(cpuz80.Index)
                d = memory_binary[binary_addr + part.offset]
                return part.register, d - 256 if d >= 128 else d

            def memory_pair(where):
                """The register pair and displacement of a memory operand
                ('(hl)', '(IDX)' etc.), or None for '(NN)'."""
                if where == "(IDX)":
                    return displacement()
                if where in ("(hl)", "(bc)", "(de)"):
                    return where[1:-1], 0
                return None

            def read(where, dest):
                at = memory_pair(where)
                return ("i", None, dest) if at is None else s.read(at[0], at[1], dest)

            compared = s.compared
            s.compared = None
            cond = analysisz80.condition(c)
            if cond == "djnz":
                regs["b"] = _index(None, "b")
                continue
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                self._after_call(s, c, binary_addr, run[i + 1] if i + 1 < len(run) else None)
                continue
            if cond is not None:
                # (A conditional jump or return away from the run: the run
                # goes on if the condition isn't met)
                flag, value = cond
                a = regs["a"]
                if flag == "cy" and compared is not None and a is not None and a[0] == "i":
                    # (The carry is set or clear, so A is one of the values
                    # that leave it so: e.g. less than n after 'cp n', or 0
                    # to $31 after 'sub $ce' with the carry clear. So is any
                    # other register that holds a copy of it, e.g. C after
                    # 'ld c,a : cp $20 : jr nc,big')
                    carry = value if binary_addr in taken else not value
                    values = a[1] if a[1] is not None else range(256)
                    narrowed = _index(tuple(v for v in values if compared(v) == carry), a[2])
                    for name in regs:
                        if regs[name] is a:
                            regs[name] = narrowed
                continue
            if c.kind != cpuz80.FLOW_NEXT:
                continue
            if mnemonic == "ld":
                dest, source = text.split(",", 1)
                if dest in _PAIRS and source == "NNNN":
                    value = operands[0] | operands[1] << 8
                    s.set16(dest, ("C", value, (binary_addr + c.part(cpuz80.Imm16).offset, value)))
                elif dest in _PAIRS:
                    s.set16(dest, None)
                elif dest in regs:
                    if source == "N":
                        regs[dest] = ("c", operands[-1])
                    elif source in regs:
                        regs[dest] = regs[source]
                    elif source.startswith("("):
                        regs[dest] = read(source, dest)
                    else:
                        # ('ld a,i' or 'ld a,r')
                        regs[dest] = ("i", None, dest)
                continue
            if mnemonic == "ex" and text == "de,hl":
                for x, y in (("d", "h"), ("e", "l")):
                    regs[x], regs[y] = regs[y], regs[x]
                continue
            if mnemonic == "ex" and text == "af,af'":
                regs["a"], regs["a'"] = regs["a'"], regs["a"]
                continue
            if mnemonic == "exx":
                for name in ("b", "c", "d", "e", "h", "l"):
                    regs[name] = None
                continue
            if mnemonic == "push":
                s.stack.append(("af", regs["a"]) if text == "af" else ("rr", s.get16(text)))
                continue
            if mnemonic == "pop":
                kind, value = s.stack.pop() if s.stack else (None, None)
                if text == "af":
                    regs["a"] = value if kind == "af" else _index(None, "a")
                else:
                    s.set16(text, value if kind == "rr" else None)
                continue
            if mnemonic in ("inc", "dec") and text in _PAIRS:
                symbol = s.get16(text)
                step = 1 if mnemonic == "inc" else -1
                if symbol is not None and symbol[0] == "C":
                    s.set16(text, ("C", (symbol[1] + step) & 0xffff, None))
                elif symbol is not None and symbol[0] == "P":
                    s.set16(text, ("P", (symbol[1] + step) & 0xffff, symbol[2], symbol[3], symbol[4]))
                else:
                    s.set16(text, None)
                continue
            if mnemonic == "add" and text[:2] in ("hl", "ix", "iy") and text[2] == ",":
                dest, source = text[:2], text[3:]
                if source == "sp":
                    s.set16(dest, None)
                    continue
                s.set16(dest, self._add16(s.get16(dest), s.get16(source), dest, source))
                continue
            if mnemonic in ("adc", "sbc") and text[:3] in ("hl,", "ix,", "iy,"):
                s.set16(text[:2], None)
                continue
            if mnemonic in _ALU and text.startswith("a,"):
                text = text[2:]
            if mnemonic in _ALU:
                a = regs["a"]
                if text == "a" and mnemonic in ("and", "or", "cp"):
                    # (A is as it was)
                    continue
                if text == "a" and mnemonic in ("xor", "sub"):
                    regs["a"] = ("c", 0)
                    continue
                if text == "N":
                    n = operands[-1]
                elif text in regs and regs[text] is not None and regs[text][0] == "c":
                    n = regs[text][1]
                elif mnemonic == "add" and text == "a":
                    n = None
                else:
                    if mnemonic != "cp":
                        regs["a"] = _index(None, "a")
                    continue
                if mnemonic == "cp":
                    if a is not None and a[0] == "i" and n is not None:
                        s.compared = lambda v, n=n: v < n
                    continue
                if a is None:
                    continue
                if a[0] == "c" and n is not None:
                    v = a[1]
                    result = {"add": v + n, "sub": v - n, "and": v & n, "or": v | n, "xor": v ^ n}.get(mnemonic)
                    regs["a"] = ("c", result & 0xff) if result is not None else _index(None, "a")
                    continue
                if a[0] == "i" and mnemonic == "add" and n is None:
                    regs["a"] = ("i", _values(a[1], lambda v: 2 * v), a[2])
                elif a[0] == "i" and mnemonic == "and":
                    values = a[1] if a[1] is not None else range(256)
                    regs["a"] = ("i", tuple(sorted({v & n for v in values})), a[2])
                elif a[0] == "i" and mnemonic in ("add", "sub", "or", "xor"):
                    fn = {"add": lambda v: v + n, "sub": lambda v: v - n, "or": lambda v: v | n, "xor": lambda v: v ^ n}[mnemonic]
                    regs["a"] = ("i", _values(a[1], fn), a[2])
                    # (The carry, from what A is afterwards: after 'sub n' it's
                    # set if A was less than n, so A is now 256 - n or more;
                    # after 'add a,n', if A is now less than n)
                    if mnemonic == "sub":
                        s.compared = lambda v, n=n: v >= 256 - n
                    elif mnemonic == "add":
                        s.compared = lambda v, n=n: v < n
                else:
                    regs["a"] = _index(None, "a")
                continue
            if mnemonic in ("inc", "dec") and text in regs:
                r = regs[text]
                step = 1 if mnemonic == "inc" else -1
                if r is not None and r[0] == "c":
                    regs[text] = ("c", (r[1] + step) & 0xff)
                elif r is not None and r[0] == "i":
                    regs[text] = ("i", _values(r[1], lambda v: v + step), r[2])
                else:
                    regs[text] = ("i", None, text)
                continue
            if mnemonic in ("sla", "srl", "rlca", "rrca") and text in ("a", ""):
                a = regs["a"]
                if a is not None and a[0] == "i" and a[1] is not None:
                    if mnemonic in ("sla", "rlca") and (mnemonic == "sla" or max(a[1]) < 0x80):
                        regs["a"] = ("i", _values(a[1], lambda v: 2 * v), a[2])
                        continue
                    if mnemonic in ("srl", "rrca") and (mnemonic == "srl" or all(v % 2 == 0 for v in a[1])):
                        regs["a"] = ("i", _values(a[1], lambda v: v >> 1), a[2])
                        continue
                regs["a"] = _index(None, "a")
                continue
            # Anything else: the registers it writes can be anything
            _, writes, _ = self._effects(c, binary_addr)
            for name in writes:
                if name in regs:
                    regs[name] = ("i", None, name)
        return s

    @staticmethod
    def _onward_paths(runs):
        """Each of the straight runs (see CpuZ80.straight_runs()) with the run
        it goes on into after it, as a path for _follow_run(), for those that
        go on into one: the run that the JP or JR at its end jumps to (from
        where it jumps to), or the run it runs on into (at a label). This is
        for a table whose entry is worked out in one run and used in the
        next, e.g. the ZX Spectrum ROM's commands' offsets to their parameter
        tables at $1A48, read after 'jr get_param'."""
        import cpuz80
        where = {binary_addr: (run, i) for run in runs for i, binary_addr in enumerate(run)}
        for run in runs:
            last_addr = run[-1]
            last = classification.get_classification(last_addr)
            if last.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
                target = last.target(BinaryAddr(last_addr))
                onward = movemanager.r2b(target)[0] if target is not None else None
            elif not last.is_block_end():
                onward = last_addr + last.length()
            else:
                continue
            if onward in where:
                onward_run, i = where[onward]
                yield run + onward_run[i:]

    @staticmethod
    def _add16(a, b, a_pair, b_pair):
        """What 'add hl,rr' (or IX, IY) leaves, from the symbols added, a in
        a_pair (e.g. "hl") and b in b_pair. An address plus an index in a
        register pair is indexed by that pair (e.g. "indexed by DE")."""
        if a is None or b is None:
            return None
        if a[0] == "C" and b[0] == "C":
            return ("C", (a[1] + b[1]) & 0xffff, None)
        if b[0] == "C":
            a, b, a_pair, b_pair = b, a, b_pair, a_pair
        if a[0] == "C" and b[0] == "I":
            return ("P", a[1], b[1], b_pair, a[2])
        if a[0] == "C" and b[0] == "P":
            return ("P", (a[1] + b[1]) & 0xffff, b[2], b[3], b[4] or a[2])
        if a_pair == b_pair and a[0] == "I":
            return ("I", None if a[1] is None else tuple(2 * v for v in a[1]), a_pair)
        if b[0] == "P":
            a, b = b, a
        if a[0] == "P" and b[0] == "B" and a[1:4] == b[1:4]:
            # (The address of a byte in a table, plus that byte: a table of
            # one-byte offsets, each from itself)
            return ("R", a[1], a[2], a[3], a[4] or b[4])
        return None

    def _after_call(self, s, c, binary_addr, next_binary_addr):
        """What's known after a call (or RST): what the subroutine doesn't
        change (if that's known, see analysisz80.py), and the values known
        after it."""
        target = c.target(binary_addr)
        callee, _ = movemanager.r2b(target)
        exits = self.subroutine_exits.get(callee) if callee is not None else None
        written = set(_REG8) if exits is None else exits[0].written
        after = self.state_before(next_binary_addr) if next_binary_addr is not None else None
        for name in _REG8:
            if name in written:
                value = None if after is None else after[name]
                s.regs[name] = ("c", value) if value is not None else ("i", None, name)
        if exits is None:
            s.stack = []
        s.compared = None

    # ********************************************************************************************
    # Jump tables

    def _plausible_code_start(self, binary_addr):
        """Whether the byte at binary_addr, which isn't classified yet, could
        start an instruction that a jump table points to (see
        cpu.Cpu._jump_table_entries()): not 0 (NOP) or $FF (RST $38), which
        are more likely to be padding."""
        byte = session.current().memory.binary[binary_addr]
        return byte not in (0x00, 0xff) and self.opcode_at(binary_addr) is not None

    def _jump_table_dispatches(self):
        """The jumps through tables of addresses, as {(the binary address of
        the JP or RET, the low bytes' runtime address): (the high bytes'
        runtime address, the index's values (a tuple) or None, the index's
        register, what jumps, e.g. 'JP (HL)', the origins of the values the
        table's addresses were worked out from (see _SymbolicRun))}. A jump is JP (HL), JP (IX)
        or JP (IY), or a RET after 'push hl' (or another pair), or after
        'ex (sp),hl' (or IX, IY). If where the table is isn't known from
        the run the jump is in alone, the run is followed after each way
        into it: the code that runs into it, and each jump to it (each
        with the run it's in up to there), e.g. for 'ld hl,table1 : jr
        dispatch' and 'ld hl,table2 : dispatch: ...'."""
        runs = list(self.straight_runs())
        # (The code may have changed since the last time, see _pair_loads())
        self._pair_loads_cache = None
        # (Where each instruction is: its run, and its place in it)
        where = {binary_addr: (run, i) for run in runs for i, binary_addr in enumerate(run)}
        labels = session.current().labels.labels
        result = {}
        for run in runs:
            last = classification.get_classification(run[-1])
            if last.mnemonic == "jp" and last.operands and last.operands[0] in ("(hl)", "(ix)", "(iy)"):
                pair, what, before = last.operands[0][1:-1], "JP " + last.operands[0].upper(), run[:-1]
            elif last.mnemonic == "ret" and len(last.key) == 1 and len(run) >= 2:
                c = classification.get_classification(run[-2])
                if c.mnemonic == "push" and c.operands[0] != "af":
                    pair, before = c.operands[0], run[:-2]
                elif c.mnemonic == "ex" and c.operands[0].startswith("(sp),"):
                    pair, before = c.operands[0][5:], run[:-2]
                else:
                    # (What was pushed before, e.g. 'push hl : ld hl,(k_cur)
                    # : ret')
                    pair, before = "stack", run[:-1]
                what = "RET"
            elif last.kind in ("jp", "jr") and self._returns_to_stack(last.target(BinaryAddr(run[-1]))):
                # (A jump to a subroutine, which returns to what was pushed
                # before, e.g. 'push hl : jp po_fetch')
                pair, what, before = "stack", "JP", run[:-1]
            else:
                continue
            # The table from the run alone
            alone = self._table_at(before, (), pair) if before else None
            if alone is not None and alone[2] is not None:
                result[(run[-1], alone[0])] = (alone[1], alone[2], alone[3], what, alone[4])
                continue
            # From each way into the run (the code that runs into it, and
            # each jump to it), unless code can come there some other way
            # (e.g. an entry point, or an address in a table), which could
            # be with anything in the registers
            ways = []
            other_way = run[0] in self.explicit_entry_points
            label = labels.get(movemanager.b2r(BinaryAddr(run[0])))
            for ref in ([] if label is None else label.references):
                c = classification.get_classification(ref.binary_addr)
                if (ref.binary_addr not in where or not isinstance(c, self.Opcode) or c.kind not in ("jp", "jp_cc", "jr", "jr_cc")
                        or c.target(ref.binary_addr) != movemanager.b2r(BinaryAddr(run[0]))):
                    other_way = True
                    continue
                prior, i = where[ref.binary_addr]
                ways.append(self._table_at(prior[:i + 1] + before, (ref.binary_addr,), pair))
            for b in range(run[0] - 4, run[0]):
                if b in where and where[b][1] == len(where[b][0]) - 1 and b + classification.get_classification(b).length() == run[0]:
                    prior = where[b][0]
                    if not classification.get_classification(prior[-1]).is_block_end():
                        ways.append(self._table_at(prior + before, (), pair))
            if not ways:
                if alone is not None:
                    result[(run[-1], alone[0])] = (alone[1], alone[2], alone[3], what, alone[4])
                elif before:
                    # (A table whose address is one of a few, from code
                    # further back, e.g. before a call: see _address_sets())
                    self._add_tables(result, run[-1], what, self._tables_from_address_sets(before, pair) or [], False)
                continue
            if alone is not None:
                # (The table is the same whichever way the code comes, but
                # what the index can be may depend on it)
                same = all(way is not None and way[0] == alone[0] and way[2] is not None for way in ways)
                values = tuple(sorted(set().union(*(way[2] for way in ways)))) if same and not other_way else None
                result[(run[-1], alone[0])] = (alone[1], values, alone[3], what, alone[4])
                continue
            # (Each way can be to a different table, with an index that can
            # be what it can be that way: but if code can come some way that
            # isn't known, the index can be anything)
            if all(way is None for way in ways) and before:
                # (Or the table's address is one of a few, from code further
                # back: see _address_sets())
                forked = self._tables_from_address_sets(before, pair)
                if forked is not None:
                    self._add_tables(result, run[-1], what, forked, False)
                    continue
            self._add_tables(result, run[-1], what, ways, other_way)
        return result

    @staticmethod
    def _add_tables(result, jump, what, ways, other_way):
        """Add the tables of addresses that the jump at the binary address
        'jump' goes through, one for each way into its run (each as
        _table_at() gives it, or None for a way it isn't known), to
        'result' (see _jump_table_dispatches()). Each way can be to a
        different table, with an index that can be what it can be that way;
        but if code can come some way that isn't known (other_way, or a way
        that's None), the index can be anything."""
        tables = {}
        for way in ways:
            if way is None:
                other_way = True
                continue
            lo, hi, values, name, origins = way
            if lo in tables:
                origins = origins | tables[lo][3]
                if tables[lo][1] is None or values is None:
                    values = None
                else:
                    values = tuple(sorted(set(tables[lo][1]) | set(values)))
            tables[lo] = (hi, values, name, origins)
        for lo, (hi, values, name, origins) in tables.items():
            result[(jump, lo)] = (hi, None if other_way else values, name, what, origins)

    def _table_at(self, path, taken, pair, fixed=None):
        """The table of addresses whose entry the register pair holds after
        the path (see _follow_run(), and its 'fixed'), or for "stack", what
        was last pushed, as (the low bytes' runtime address, the high
        bytes', the index's values or None, the index's register, the
        origins of the values its addresses were worked out from, see
        _SymbolicRun), or None. For a table of one-byte offsets (see
        _SymbolicRun's 'R'), the high bytes' address is None."""
        s = self._follow_run(path, taken=taken, fixed=fixed)
        if pair == "stack":
            symbol = s.stack[-1][1] if s.stack and s.stack[-1][0] == "rr" else None
        else:
            symbol = s.get16(pair)
        if symbol is None:
            return None
        if symbol[0] == "W":
            return symbol[1], (symbol[1] + 1) & 0xffff, symbol[2], symbol[3], {symbol[4]} - {None}
        if symbol[0] == "S":
            return symbol[1], symbol[2], symbol[3], symbol[4], set(symbol[5]) - {None}
        if symbol[0] == "R":
            return symbol[1], None, symbol[2], symbol[3], {symbol[4]} - {None}
        return None

    def _tables_from_address_sets(self, path, pair):
        """The tables of addresses whose entry the register pair holds after
        the path, when the path starts with a register pair known to be one
        of a few addresses (see _address_sets()): following the path once
        for each of them, the tables (each as _table_at() gives it), if
        each of them gives one, for the first such pair that does; or
        None."""
        for start_pair, values in self._address_sets(path[0]).items():
            tables = [self._table_at(path, (), pair, {start_pair: value}) for value in values]
            if all(table is not None for table in tables):
                # (With the loads of the values as origins)
                return [table[:4] + (table[4] | self._pair_loads(start_pair, value),) for table, value in zip(tables, values)]
        return None

    def _returns_to_stack(self, target):
        """Whether a jump to the runtime address 'target' goes to a
        subroutine that returns to what's on the stack (one whose use of the
        stack is known, see analysisz80.py), so that it returns to what was
        pushed before the jump."""
        if target is None:
            return False
        callee, _ = movemanager.r2b(target)
        return callee is not None and callee in self.subroutine_exits

    def _offset_entries(self, table, values, guess=None):
        """The entries of a table of one-byte offsets (see _SymbolicRun's
        'R'), at table + each of the values in order, each the offset from
        itself to where it points (unsigned, so forwards), as (entries, end):
        entries is [(its runtime address, its binary address, where it
        points as a runtime address)], up to where the table ends. That's at
        the first that's at or after where an entry before it points, since
        the table can't run on into what it points to (e.g. the ZX
        Spectrum's parameter classes at $1C01, 12 of them, though the index
        can be 0 to 31), or the first that's classified already or has an
        expression; and 'end' is then (its runtime address, the index in
        entries of the entry that points there, or None for one that's
        classified), or None if the table has an entry for every value.
        Otherwise, why not, as a string: 'not loaded' (an entry isn't
        loaded) or 'marked' (the first is classified already or has an
        expression), as for cpu.Cpu._table_entries().

        For a table that wasn't marked (see suggest_jump_tables_z80()),
        'guess' is a function that says whether where an entry points could
        be what the table points to, and the table ends at the first that
        isn't loaded, or where 'guess' says no (with None for the index in
        'end')."""
        memory_binary = session.current().memory.binary
        expressions = session.current().classifications.expressions
        entries = []
        for v in values:
            runtime_addr = table + v
            binary_addr = None
            if runtime_addr <= 0xffff:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                if guess is None:
                    return "not loaded"
                return entries, (runtime_addr, None)
            if entries:
                nearest = min(range(len(entries)), key=lambda i: entries[i][2])
                if runtime_addr >= entries[nearest][2]:
                    return entries, (runtime_addr, nearest)
            if classification.is_classified(binary_addr) or binary_addr in expressions:
                if not entries and guess is None:
                    return "marked"
                return entries, (runtime_addr, None)
            target = (runtime_addr + memory_binary[binary_addr]) & 0xffff
            if guess is not None and not guess(target):
                return entries, (runtime_addr, None)
            entries.append((runtime_addr, binary_addr, target))
        return entries, None

    def _offset_table_end(self, values, entries, end):
        """For the comment before a table of one-byte offsets that ends
        before the last of the index's values (see _offset_entries()), why,
        e.g. 'Its index can be 0 to 31, but the table ends at $1c0d, where
        its 4th entry points'; or '' if it doesn't."""
        if end is None:
            return ""
        hex = config.get_assembler().hex
        end_addr, nearest = end
        if nearest is not None:
            why = "where its {0} entry points".format(utils.ordinal(nearest + 1))
        else:
            binary_addr, _ = movemanager.r2b(RuntimeAddr(end_addr))
            c = classification.get_classification(binary_addr)
            why = "which is code" if c is not None and c.is_code(binary_addr) else "which is data"
        return ". Its index can be {0}, but the table ends at {1}, {2}".format(utils.describe_index_values(sorted(values)), hex(end_addr), why)

    def _mark_offset_table(self, entries, code, what, end_text=""):
        """Mark the entries of a table of one-byte offsets (see
        _offset_entries()): each as a byte written as 'label - $' (where it
        points, less its own address), with the code there traced if
        'code', with a comment before the table, e.g. 'A jump table of 9
        offsets (for the RET at $0f9f)', from 'what' (e.g. 'jump table of 9
        offsets (for ...)'), and end_text after it, if the table ends before
        the last of the index's values (see _offset_table_end())."""
        import commands
        from binaryaddrtype import BinaryAddrType
        for runtime_addr, binary_addr, target in entries:
            commands.byte(runtime_addr)
            if code:
                label = commands.entry(target, warn=False)
            else:
                label = disassembly.get_label(RuntimeAddr(target), BinaryAddr(binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            commands.expr(runtime_addr, label + " - $")
        text = what[0].upper() + what[1:] + ", each the offset from itself to where it points" + end_text
        disassembly.comment_binary(min(entry[1] for entry in entries), text, word_wrap=bool(end_text), align=Align.BEFORE_LABEL, auto_generated=True)

    def find_jump_tables_z80(self):
        """Mark the jump tables (see the module's docs) whose index's values
        are known, at most MAX_JUMP_TABLE_ENTRIES of them: each entry as a
        code pointer (see commands.code_ptr()), so that the code it points
        to is traced, with a comment before the table (or for a table of
        one-byte offsets, see _mark_offset_table(), as many as it has before
        it ends, see _offset_entries()). Each is marked only
        once (see jump_tables_marked); the others are kept in
        jump_table_candidates, for suggest_jump_tables_z80(). Called (from
        find_entry_points_from_effects()) each time the code found so far
        has been traced. Turned off with config.set_find_jump_tables(False)."""
        if not config.get_find_jump_tables():
            return
        import commands
        memory_binary = session.current().memory.binary
        for (dispatch, lo), (hi, values, name, what, origins) in self._jump_table_dispatches().items():
            if (dispatch, lo) in self.jump_tables_marked:
                continue
            reason = None
            if values is None:
                reason = "unknown index"
            elif len(values) > self.MAX_JUMP_TABLE_ENTRIES:
                reason = "too many"
            elif hi is None:
                # (A table of one-byte offsets, which can end before the last
                # of the index's values, see _offset_entries())
                walked = self._offset_entries(lo, sorted(values))
                if isinstance(walked, str):
                    reason = walked
                else:
                    entries, end = walked
                    table_bytes = set(entry[1] for entry in entries)
                    for _, _, target in entries:
                        code_binary, _ = movemanager.r2b(RuntimeAddr(target))
                        if code_binary is not None and memorymanager.is_data_loaded_at_binary_addr(code_binary):
                            c = classification.get_classification(code_binary)
                            if code_binary in table_bytes:
                                reason = "into table"
                            elif not (c is None or c.is_code(code_binary)):
                                reason = "into data"
                            elif c is None and end is not None and not self._plausible_code_start(code_binary):
                                # (A table that ends early is only as good as
                                # what its entries point to)
                                reason = "not code"
                    if end is not None and len(entries) < 2:
                        reason = "too few"
            else:
                entries = self._table_entries(lo, hi, values)
                if isinstance(entries, str):
                    reason = entries
                else:
                    table_bytes = set(binary_addr for entry in entries for _, binary_addr in entry)
                    for (_, lo_binary), (_, hi_binary) in entries:
                        code = memory_binary[hi_binary] << 8 | memory_binary[lo_binary]
                        code_binary, _ = movemanager.r2b(RuntimeAddr(code))
                        if code_binary is not None and memorymanager.is_data_loaded_at_binary_addr(code_binary):
                            c = classification.get_classification(code_binary)
                            if code_binary in table_bytes:
                                reason = "into table"
                            elif not (c is None or c.is_code(code_binary)):
                                reason = "into data"
            self.jump_table_candidates[(dispatch, lo)] = (hi, values, name, what, reason)
            if reason == "marked":
                # (E.g. by the control file: the 'ld rr,nn' that loads its
                # address is still written as its label)
                self._name_classified_table(origins, lo, hi, values)
            if reason is not None:
                continue
            if hi is None:
                n = len(entries)
                where = config.get_assembler().hex(movemanager.b2r(BinaryAddr(dispatch)))
                self._mark_offset_table(entries, True, "a jump table of {0} {1} (for the {2} at {3})".format(
                    n, "offset" if n == 1 else "offsets", what, where), self._offset_table_end(values, entries, end))
                self.jump_tables_marked.add((dispatch, lo))
                self._name_table_address(origins, lo, lo + min(values))
                continue
            for (lo_runtime, _), (hi_runtime, _) in entries:
                commands.code_ptr(lo_runtime, hi_runtime)
            self.jump_tables_marked.add((dispatch, lo))
            self._name_table_address(origins, lo, lo + min(values))
            if hi != lo + 1:
                self._name_table_address(origins, hi, hi + min(values))
            n = len(entries)
            where = config.get_assembler().hex(movemanager.b2r(BinaryAddr(dispatch)))
            self._comment_address_table(entries, "a jump table of {0} {1} (for the {2} at {3})".format(n, "entry" if n == 1 else "entries", what, where), "jump table")

    def _name_table_address(self, origins, base, start):
        """Write each 'ld rr,nn' operand that loads 'base', the address an
        index is added to (one of 'origins', which are (the operand's binary
        address, its value), see _SymbolicRun), as the label of where the
        table starts, 'start' (base plus the index's lowest value), less
        what the index's lowest value is, e.g. 'ed_keys_t - 7', unless it
        has an expression already."""
        from binaryaddrtype import BinaryAddrType
        difference = start - base
        for operand_binary_addr, value in sorted(origins):
            if value != base:
                continue
            label = disassembly.get_label(RuntimeAddr(start), BinaryAddr(operand_binary_addr), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            if difference > 0:
                label += " - {0}".format(difference)
            elif difference < 0:
                label += " + {0}".format(-difference)
            classification.add_expression(BinaryAddr(operand_binary_addr), label, force=False, auto_generated=False)

    def _classified_table_start(self, start):
        """Whether the runtime address 'start', where a table found from the
        code starts, is the start of data that's classified already (e.g. a
        table the control file marked, so that py8dis didn't mark it): data,
        not code, and either with a label already, or after something that
        isn't data (code, or bytes that aren't classified), so that the
        operand that loads its address can be written as its label without
        a new label inside data (see _name_table_address())."""
        if not 0 <= start <= 0xffff:
            return False
        binary_addr, _ = movemanager.r2b(RuntimeAddr(start))
        if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
            return False
        c = classification.get_classification(binary_addr)
        if c is None or c is classification.INSIDE_A_CLASSIFICATION or c.is_code(binary_addr):
            return False
        if RuntimeAddr(start) in session.current().labels.labels:
            return True
        # (What comes before it: the start of the classification the byte
        # before is in)
        before = binary_addr - 1
        while before >= 0 and classification.get_classification(before) is classification.INSIDE_A_CLASSIFICATION:
            before -= 1
        if before < 0 or not memorymanager.is_data_loaded_at_binary_addr(before):
            return True
        c = classification.get_classification(before)
        return c is None or c.is_code(before)

    def _name_classified_table(self, origins, lo, hi, values):
        """For a table found from the code that's classified already (e.g. a
        table the control file marked), with its low bytes (or its words, or
        its one-byte offsets) at lo plus the index and its high bytes at hi
        plus the index (or hi None), write the 'ld rr,nn' operands that load
        its address as its label (see _name_table_address()), if the index's
        values are known (see _name_classified_base())."""
        if values is None:
            return
        self._name_classified_base(origins, lo, lo + min(values))
        if hi is not None and hi != lo + 1:
            self._name_classified_base(origins, hi, hi + min(values))

    def _name_classified_base(self, origins, base, start):
        """Write the 'ld rr,nn' operands (of 'origins') that load 'base',
        the address an index is added to, for a table that's classified
        already, starting at 'start' (base plus the index's lowest value),
        as the label of base, if a table the control file marked starts
        there (see _classified_table_start()), or otherwise of start, less
        the difference, if one starts there (e.g. 'ed_keys_t - 7', where
        $0F99 is code); or leave them, if neither does."""
        if self._classified_table_start(base):
            self._name_table_address(origins, base, base)
        elif self._classified_table_start(start):
            self._name_table_address(origins, base, start)

    def suggest_jump_tables_z80(self):
        """For each jump through a table that find_jump_tables_z80() found
        but couldn't mark because what the index can be isn't known (or it
        can be too many values), print a note with the control file lines
        that would mark the entries it seems to have (see
        cpu.Cpu._jump_table_entries()), e.g.:

            note: $0e3e: the JP (HL) there jumps through the table at $0d5b,
            but what its index can be isn't known. It seems to have 58
            entries; to mark them, put this in the control file:
                for i in range(0, 116, 2): code_ptr(0x0d5b + i)

        or for a table of one-byte offsets (see _suggest_offset_table()):

            note: $1b6e: the RET there jumps through a table of one-byte
            offsets at $1c01 (each the offset from itself to where it
            points), but what its index can be isn't known. It seems to have
            12 entries; to mark them, put this in the control file:
                for a in range(0x1c01, 0x1c0d): byte(a); expr(a, entry(a + get_u8_runtime(a)) + " - $")

        Nothing is said for a table that's already marked (e.g. by the
        control file), or that seems to have fewer than two entries. Turned
        off with config.set_jump_table_suggestions(False)."""
        if not (config.get_find_jump_tables() and config.get_jump_table_suggestions()):
            return
        hex = config.get_assembler().hex
        for (dispatch, lo), (hi, values, name, what, reason) in sorted(self.jump_table_candidates.items()):
            if (dispatch, lo) in self.jump_tables_marked or reason not in ("unknown index", "too many"):
                continue
            if hi is None:
                self._suggest_offset_table(dispatch, lo, values, what)
                continue
            indexes = self._jump_table_entries(lo, hi, values, 0)
            # (A table can't run into another one)
            others = [other for _, other in self.jump_table_candidates if other > lo]
            if others:
                indexes = [i for i in indexes if lo + i < min(others)]
            if len(indexes) < 2:
                continue
            if hi == lo + 1:
                how = "the table at {0}".format(hex(lo))
            else:
                how = "a table (the low bytes at {0} and the high bytes at {1})".format(hex(lo), hex(hi))
            known = "what its index can be isn't known" if values is None else "its index can be any of {0} values".format(len(values))
            utils.note("{0}: the {1} there jumps through {2}, but {3}. It seems to have {4} entries; to mark them, put this in the control file:\n"
                       "    {5}".format(hex(movemanager.b2r(BinaryAddr(dispatch))), what, how, known, len(indexes), self._jump_table_lines(lo, hi, 0, indexes)))

    def _suggest_offset_table(self, dispatch, lo, values, what):
        """The note (see suggest_jump_tables_z80()) for a jump through a table
        of one-byte offsets at lo that wasn't marked because what its index
        can be isn't known (values is None) or it can be too many values:
        the entries it seems to have are from the first of the index's
        values (or 0), up to where the table ends (see _offset_entries()),
        or the first that points somewhere that isn't loaded, or isn't the
        start of an instruction (or a byte that isn't classified yet, and
        could start one, see _plausible_code_start())."""
        hex = config.get_assembler().hex

        def guess(target):
            binary_addr, _ = movemanager.r2b(RuntimeAddr(target))
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                return False
            c = classification.get_classification(binary_addr)
            if c is None:
                return self._plausible_code_start(binary_addr)
            return c.is_code(binary_addr)

        walked = self._offset_entries(lo, range(256) if values is None else sorted(values), guess)
        if isinstance(walked, str):
            return
        entries, _ = walked
        # (A table can't run into another one)
        others = [other for _, other in self.jump_table_candidates if other > lo]
        if others:
            entries = [entry for entry in entries if entry[0] < min(others)]
        if len(entries) < 2:
            return
        addresses = [entry[0] for entry in entries]
        if addresses == list(range(addresses[0], addresses[-1] + 1)):
            loop = "range(0x{0:04x}, 0x{1:04x})".format(addresses[0], addresses[-1] + 1)
        else:
            loop = "({0})".format(", ".join("0x{0:04x}".format(a) for a in addresses))
        known = "what its index can be isn't known" if values is None else "its index can be any of {0} values".format(len(values))
        utils.note("{0}: the {1} there jumps through a table of one-byte offsets at {2} (each the offset from itself to where it points), "
                   "but {3}. It seems to have {4} entries; to mark them, put this in the control file:\n"
                   "    for a in {5}: byte(a); expr(a, entry(a + get_u8_runtime(a)) + \" - $\")".format(
                       hex(movemanager.b2r(BinaryAddr(dispatch))), what, hex(lo), known, len(entries), loop))

    # ********************************************************************************************
    # Data tables

    # The block instructions, which read through HL, and those that write
    # through DE
    _BLOCK_READS = ("ldi", "ldd", "ldir", "lddr", "cpi", "cpd", "cpir", "cpdr", "outi", "outd", "otir", "otdr")
    _BLOCK_WRITES = ("ldi", "ldd", "ldir", "lddr")

    def _find_pointer_tables_z80(self):
        """Mark the tables of pointers that the code reads an entry of and
        then uses as a pointer, e.g. 'ld hl,messages : add hl,de : ld a,(hl)
        : inc hl : ld h,(hl) : ld l,a : ld a,(hl)', with an index whose
        values are known (at most MAX_JUMP_TABLE_ENTRIES of them), in one
        straight run (see _follow_run()), or one and the run it goes on into
        (see _onward_paths()): each entry as the address of the
        data it points to (see commands.data_ptr()), written as its label,
        with a comment before the table, e.g. 'A table of 4 pointers (for
        the LD at $8115)', and the 'ld rr,nn' that loads the table's address
        written as its label. As for jump tables, the low and high bytes can
        be in tables of their own, or together as words; or it can be a
        table of one-byte offsets, each from itself to where it points
        (e.g. 'ld hl,table : add hl,de : ld e,(hl) : add hl,de : ld a,(hl)',
        see _mark_offset_table(), which ends where it runs into what its
        entries point to, see _offset_entries()). A table isn't
        marked if any of its bytes is already classified (e.g. the control
        file marked it) or has an expression, or if its entries overlap."""
        import commands
        import cpuz80
        hex = config.get_assembler().hex
        found = {}

        def on_instruction(binary_addr, c, text, s):
            if c.kind != cpuz80.FLOW_NEXT or c.mnemonic in ("jp", "push", "pop", "ex"):
                return
            pairs = []
            if "(IDX)" in text:
                pairs.append(c.part(cpuz80.Index).register)
            for pair in ("hl", "bc", "de"):
                if "(" + pair + ")" in text:
                    pairs.append(pair)
            if c.mnemonic in self._BLOCK_READS:
                pairs.append("hl")
            if c.mnemonic in self._BLOCK_WRITES:
                pairs.append("de")
            for pair in pairs:
                symbol = s.get16(pair)
                if symbol is None or symbol[0] not in ("W", "S", "R"):
                    continue
                if symbol[0] == "W":
                    lo, hi, values, origins = symbol[1], (symbol[1] + 1) & 0xffff, symbol[2], {symbol[4]}
                elif symbol[0] == "R":
                    # (A table of one-byte offsets)
                    lo, hi, values, origins = symbol[1], None, symbol[2], {symbol[4]}
                else:
                    lo, hi, values, origins = symbol[1], symbol[2], symbol[3], set(symbol[5])
                if values is None or len(values) > self.MAX_JUMP_TABLE_ENTRIES:
                    continue
                table = found.setdefault((lo, hi), (set(), set(), []))
                table[0].update(values)
                table[1].update(origins - {None})
                table[2].append(binary_addr)

        runs = list(self.straight_runs())
        for run in runs:
            self._follow_run(run, on_instruction)
        # (And each on into the run it goes on into, for an entry worked out
        # in one and used in the other)
        for path in self._onward_paths(runs):
            self._follow_run(path, on_instruction)
        for (lo, hi), (values, origins, users) in sorted(found.items(), key=lambda item: (item[0][0], item[0][1] or 0)):
            first = min(users)
            user = "{0} at {1}".format(classification.get_classification(first).mnemonic.upper(), hex(movemanager.b2r(BinaryAddr(first))))
            if hi is None:
                walked = self._offset_entries(lo, sorted(values))
                if walked == "marked":
                    # (E.g. by the control file: the 'ld rr,nn' that loads
                    # its address is still written as its label)
                    self._name_classified_table(origins, lo, None, values)
                if isinstance(walked, str):
                    continue
                entries, end = walked
                table_bytes = set(entry[1] for entry in entries)
                if any(movemanager.r2b(RuntimeAddr(target))[0] in table_bytes for _, _, target in entries):
                    continue
                if end is not None and len(entries) < 2:
                    continue
                n = len(entries)
                self._mark_offset_table(entries, False, "a table of {0} {1} (for the {2})".format(n, "offset" if n == 1 else "offsets", user),
                                        self._offset_table_end(sorted(values), entries, end))
                self._name_table_address(origins, lo, lo + min(values))
                continue
            entries = self._table_entries(lo, hi, sorted(values))
            if entries == "marked":
                self._name_classified_table(origins, lo, hi, values)
            if isinstance(entries, str):
                continue
            table_bytes = set(binary_addr for entry in entries for _, binary_addr in entry)
            memory_binary = session.current().memory.binary
            if any(movemanager.r2b(RuntimeAddr(memory_binary[hi_binary] << 8 | memory_binary[lo_binary]))[0] in table_bytes
                   for (_, lo_binary), (_, hi_binary) in entries):
                # (An entry that points into the table: not a table of
                # pointers after all)
                continue
            for (lo_runtime, _), (hi_runtime, _) in entries:
                commands.data_ptr(lo_runtime, hi_runtime)
            n = len(entries)
            self._comment_address_table(entries, "a table of {0} {1} (for the {2})".format(n, "pointer" if n == 1 else "pointers", user), "table of pointers")
            self._name_table_address(origins, lo, lo + min(values))
            if hi != lo + 1:
                self._name_table_address(origins, hi, hi + min(values))

    # How a data table is used, by mnemonic: those that change it (read it
    # and write it back)
    _MEMORY_CHANGES_Z80 = {"inc", "dec", "rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl", "res", "set"}

    def _table_uses(self):
        """The instructions that use tables with an index whose possible
        values are known (at least two, and at most
        MAX_DATA_TABLE_INDEX_VALUES), for cpu.Cpu._size_data_tables(): (uses,
        {}), where uses is {the table's runtime address: [(the instruction's
        binary address, the index's register, its possible values (a list),
        how it uses the table: 'read', 'written' or 'changed')]}, from each
        straight run, and each followed on into the run it goes on into (see
        _onward_paths()). (There are no tables used through a pointer in
        memory, as there are for the 6502.)"""
        import collections
        uses = collections.defaultdict(list)
        # (The origins of the tables' addresses, see _SymbolicRun, and the
        # addresses an index is added to that each is used for, by origin)
        self._data_table_origins = set()
        self._data_table_bases = collections.defaultdict(set)
        self._pair_loads_cache = None
        memory_operand = ("(hl)", "(bc)", "(de)", "(IDX)")

        def on_instruction(binary_addr, c, text, s):
            import cpuz80
            if c.kind != cpuz80.FLOW_NEXT or c.mnemonic in ("jp", "push", "pop", "ex"):
                return
            operand = next((m for m in memory_operand if m in text), None)
            if operand is None:
                return
            if operand == "(IDX)":
                part = c.part(cpuz80.Index)
                d = session.current().memory.binary[binary_addr + part.offset]
                address = s.address(part.register, d - 256 if d >= 128 else d)
            else:
                address = s.address(operand[1:-1])
            if address is None or address[2] is None or address[3] is None:
                return
            values = list(address[2])
            if len(values) < 2 or len(values) > self.MAX_DATA_TABLE_INDEX_VALUES:
                return
            if c.mnemonic == "ld":
                kind = "written" if text.startswith(operand) else "read"
            elif c.mnemonic in self._MEMORY_CHANGES_Z80:
                kind = "changed"
            else:
                kind = "read"
            uses[address[1]].append((binary_addr, address[3], values, kind))
            if address[4] is not None:
                self._data_table_origins.add(address[4])
                self._data_table_bases[address[4]].add(address[1])

        runs = list(self.straight_runs())
        for run in runs:
            self._follow_run(run, on_instruction)
            # (And once for each address a register pair could hold at the
            # start, for a table whose address is one of a few: see
            # _address_sets())
            for pair, values in self._address_sets(run[0]).items():
                for value in values:
                    self._follow_run(run, on_instruction, fixed={pair: value})
                    self._data_table_origins |= self._pair_loads(pair, value)
        # (And each on into the run it goes on into, for a table whose
        # entry's address is worked out in one and used in the other)
        for path in self._onward_paths(runs):
            self._follow_run(path, on_instruction)
        # (Without the same use twice, from following a run more than once)
        for table, table_uses in uses.items():
            uses[table] = list(dict.fromkeys((b, name, tuple(values), kind) for b, name, values, kind in table_uses))
            uses[table] = [(b, name, list(values), kind) for b, name, values, kind in uses[table]]
        # (For naming the 'ld rr,nn' operands, see find_data_tables())
        self._data_table_uses = uses
        return uses, {}

    def find_data_tables(self):
        """Mark the tables of data that the code indexes, where what the
        index can be is known, after tracing: first tables of pointers (see
        _find_pointer_tables_z80()), then tables of bytes (see _table_uses()
        and cpu.Cpu._size_data_tables()). Turned off with
        config.set_find_data_tables(False)."""
        if not config.get_find_data_tables():
            return
        self._find_pointer_tables_z80()
        marked = self._size_data_tables()
        # (The 'ld rr,nn' operands that load the address an index is added
        # to for a table are written as its label, less the index's lowest
        # value if that isn't 0, e.g. 'table - 5' (see
        # _name_table_address()): for a table that was marked, and for one
        # that was classified already, e.g. by the control file (see
        # _name_classified_base()). Those that load an address that a
        # register pair could be one of where a run starts (see
        # _address_sets()) are taken to load the address the index is added
        # to)
        uses = self._data_table_uses
        for origin in sorted(self._data_table_origins):
            for base in sorted(self._data_table_bases.get(origin, {origin[1]})):
                if base not in uses:
                    continue
                # (Where the table starts: the label's written less the
                # difference from the address loaded, which can include a
                # displacement, e.g. for '(ix+2)')
                start = base + min(min(use[2]) for use in uses[base])
                if base in marked:
                    self._name_table_address({origin}, origin[1], start)
                else:
                    self._name_classified_base({origin}, origin[1], start)
