"""
What's known about the Z80's registers and flags across the code

cpuz80state.py works out what's known after each instruction from the
instruction before it, knowing nothing at a label (where code can come from
elsewhere) or after a CALL or RST (since the subroutine could change
anything). Z80Analysis, which CpuZ80 inherits, does better, as Cpu6502 does
for the 6502:

- join_states_at_labels(): what's known at a label is what all the ways into
  it agree on (the instruction before it, if the code runs on into it, the
  jumps to it, with the condition of a conditional one as it is when it's
  taken, and the calls to it), worked out until it settles, round loops;
- subroutine_summaries(): what each subroutine (each address a CALL or RST
  in the code goes to) leaves behind, whoever calls it: the registers and
  flags it doesn't change (counting those it saves with PUSH and gets back
  with POP, and the subroutines it calls), and what's known at all its
  returns, so that after a call to it, more is known.

The states are kept as CpuStates (see cpuz80state.py), whose values are each
known for certain or None.
"""

import collections
import heapq

import classification
import config
import cpuz80state
import memorymanager
import valuesets
import movemanager
import session
import utils
from memorymanager import BinaryAddr, RuntimeAddr
from valuesets import FULL

# The 8 bit registers, which can be known as sets of values
REG8_SET = frozenset(cpuz80state.REG8)
# The register pairs, by their halves (e.g. ("h", "l"): "hl")
PAIR_OF_HALVES = {halves: pair for pair, halves in cpuz80state.PAIRS.items()}



# The registers and flags whose values a subroutine's summary follows (see
# Z80Summary.exit_holds): all of them but SP, which a subroutine that's
# understood leaves as it was
HOLD_NAMES = tuple(name for name in cpuz80state.ALL if name != "sp")
HOLD_INDEX = {name: i for i, name in enumerate(HOLD_NAMES)}
IDENTITY = HOLD_NAMES

# The registers each register pair's name in an operand stands for (PUSH,
# POP, EX (SP),rr), and those in an operand of a declared exit (see
# Z80Analysis.declared_exits_z80())
PAIRS = {"af": ("a",) + cpuz80state.FLAGS, "bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"),
         "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
EIGHT_BIT = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl", "i")

# The names a declared exit can give a flag (see
# Z80Analysis.declared_exits_z80()): the words the notes use (e.g. 'carry'),
# and the flags' own names (e.g. 'cy'), but not 'c' or 'h', which are
# registers
FLAG_NAMES = {"sign": "s", "s": "s", "zero": "z", "z": "z", "half carry": "hc", "hc": "hc",
              "parity/overflow": "pv", "parity": "pv", "overflow": "pv", "p/v": "pv", "pv": "pv",
              "subtract": "n", "n": "n", "carry": "cy", "cy": "cy"}

# What EXX and EX AF,AF' swap with the alternate set
EXX_NAMES = ("b", "c", "d", "e", "h", "l")
EX_AF_NAMES = ("a",) + cpuz80state.FLAGS


def condition(c):
    """For an instruction whose way on depends on a condition (JR cc, JP cc,
    CALL cc, RET cc), (the flag, its value when the condition is met), as
    cpuz80state.CONDITIONS has it; 'djnz' for DJNZ; otherwise None."""
    if len(c.key) != 1:
        return None
    op = c.key[0]
    if op == 0x10:
        return "djnz"
    x, y, z = op >> 6, (op >> 3) & 7, op & 7
    if x == 0 and z == 0 and y >= 4:
        return cpuz80state.CONDITIONS[y - 4]
    if x == 3 and z in (0, 2, 4):
        return cpuz80state.CONDITIONS[y]
    return None


def met(state, c, is_met=True):
    """A copy of 'state' (what's known before the conditional instruction
    c) with c's condition met (or not, if not 'is_met'): its flag set
    accordingly, or for DJNZ (met: the jump is taken), B one less (and not
    0, or 0 if not met). None if that can't be, from what's known (e.g. the
    condition is NZ, and Z is known to be set)."""
    cond = condition(c)
    if cond == "djnz":
        b = state.get_possible("b")
        # (Taken: B wasn't 1, and is one less, so not 0; not taken: it was 1,
        # and is 0)
        after = valuesets.rotate(b, -1) & (FULL ^ 1) if is_met else 1
        if is_met and not after or not is_met and not b & 2:
            return None
        result = state.copy()
        result.block_end = False
        result.set_possible("b", after)
        return result
    result = state.copy()
    result.block_end = False
    if cond is not None:
        flag, value = cond
        wanted = value if is_met else not value
        if state[flag] is not None and state[flag] != wanted:
            return None
        result.assume(flag, wanted)
    return result


def join(a, b):
    """What two CpuStates agree on: each value that's the same in both, for
    an 8 bit register, the set of values it could have in either (see
    cpuz80state.CpuState.get_possible()), and for a register pair, the few
    values it could have in either (see get_pair_possible()), if there are
    at most cpuz80state.MAX_PAIR_VALUES of them."""
    result = a.copy()
    result.block_end = False
    values = result.values
    other = b.values
    a_possible, b_possible = a.possible, b.possible
    possible = {}
    for name in (cpuz80state.REG8 if a_possible or b_possible or values != other else ()):
        x, y = values[name], other[name]
        if x is not None and x == y:
            continue
        sx = a_possible.get(name, FULL) if x is None else valuesets.exact(x)
        if sx == FULL:
            continue
        sy = b_possible.get(name, FULL) if y is None else valuesets.exact(y)
        union = sx | sy
        if union != FULL:
            possible[name] = union
    if a_possible or b_possible or values != other:
        for pair in cpuz80state.PAIRS:
            sa = a.get_pair_possible(pair)
            if sa is None:
                continue
            sb = b.get_pair_possible(pair)
            if sb is None or sa == sb and len(sa) == 1:
                continue
            union = sa | sb
            if len(union) <= cpuz80state.MAX_PAIR_VALUES:
                possible[pair] = union
    for name, value in values.items():
        if value is not None and other[name] != value:
            values[name] = None
    result.possible = possible
    if a.flag_source != b.flag_source:
        result.flag_source = None
    return result


def same(a, b):
    """Whether two CpuStates know the same."""
    return a.values == b.values and a.possible == b.possible and a.flag_source == b.flag_source


class Z80Summary:
    """What a subroutine leaves behind, whoever calls it (see
    Z80Analysis.subroutine_summaries()).

    entry is its binary address. body is the binary addresses of its
    instructions (following jumps both ways at a conditional one, and
    stepping over the subroutines it calls); edges, where each goes next;
    depth, how many register pairs it has pushed before each. returns is
    its RETs (and RET cc's), tail_calls the entries of the subroutines it
    jumps (or runs on) into, external_exits its jumps out of the code (to
    code outside the binary, or JP (HL), JP (IX) or JP (IY)), each taken to
    return to its caller, as (binary address, target's runtime address or
    None), and calls its CALLs and RSTs, as (binary address, callee's entry
    or None).

    exit_holds says, for each of HOLD_NAMES (in that order), which register
    or flag's value at the entry it holds at all its returns (its own, if
    it doesn't change it, or e.g. B's after 'ld a,b : ret'), or None; and
    written is those that don't hold their own. valid is False if what it
    does to the stack isn't understood (e.g. it pops more than it pushed,
    returns with something still pushed, changes SP, or uses RETI or RETN),
    or if it calls such a subroutine, or runs into data; then nothing is
    known after a call to it."""

    def __init__(self, entry):
        self.entry = entry
        self.body = set()
        self.edges = {}
        self.depth = {}
        self.returns = []
        self.tail_calls = set()
        self.external_exits = []
        self.calls = []
        self.exit_holds = IDENTITY
        self.written = set()
        self.valid = True
        self.pushes = 0


class Z80Analysis:
    """The Z80's analysis across the code (see the module docstring), for
    CpuZ80 to inherit."""

    # How many times what's known before an instruction can change, while
    # what's known at labels is worked out, before the sets of values that
    # keep changing there are given up on (see join_states_at_labels())
    _SET_CHANGES = 4

    def init_analysis(self):
        """Set up what the analysis keeps (called by CpuZ80.__init__())."""
        # What's known for certain before each instruction, by binary
        # address, from join_states_at_labels() (or None if it isn't used)
        self.states_before = None
        # The subroutine each CALL or RST calls (binary addresses; None if
        # it's not in the traced code), and what each subroutine leaves
        # behind: (summary, what's known at all its returns), by its entry
        self.call_callees = {}
        self.subroutine_exits = {}
        # Where the code goes on after each CALL or RST (binary addresses),
        # as tracing found it: after the call, or where a subroutine hook
        # says (e.g. after data), or None if the subroutine doesn't return
        self.call_continuations = {}
        # The calls to subroutines with hooks
        self.hooked_calls = set()
        self.expression_addrs = set()
        # The registers the notes leave out (see comment_subroutine_notes()),
        # since the machine keeps them fixed, e.g. IY on the ZX Spectrum (see
        # spectrum.spectrum48())
        self.notes_leave_out = set()
        # (What each subroutine reads, the subroutines each instruction is
        # in, and where they return to, while the notes are made: see
        # comment_subroutine_notes())
        self._callee_reads_cache = {}
        self._routines_at = None
        self._return_sites_cache = {}

    def calculate_cpu_states(self):
        """Work out what's known after each instruction (see
        cpu.Cpu.calculate_cpu_states()), then, with
        config.set_join_states_at_labels(True) (the default), again with
        what's known at labels and after calls (see
        join_states_at_labels())."""
        self.states_before = None
        super().calculate_cpu_states()
        if config.get_join_states_at_labels():
            self.join_states_at_labels()

    def state_before(self, binary_addr):
        """What's known for certain (a CpuState) just before the instruction
        at binary_addr: from join_states_at_labels() if it's used, otherwise
        what's known after the instruction before it (nothing at a label,
        after data, or after the end of a block)."""
        if self.states_before is not None:
            state = self.states_before.get(binary_addr)
            return self.CpuState() if state is None else state
        if movemanager.b2r(BinaryAddr(binary_addr)) in session.current().labels.labels:
            return self.CpuState()
        for length in (1, 2, 3, 4):
            if binary_addr - length < 0:
                break
            c = classification.get_classification(binary_addr - length)
            if isinstance(c, self.Opcode) and c.length() == length and self.cpu_states[binary_addr - length] is not None:
                state = self.cpu_states[binary_addr - length]
                return self.CpuState() if state.block_end else state
        return self.CpuState()

    # ********************************************************************************************
    # Declared exits

    def declared_exits_z80(self):
        """What the subroutines given with subroutine() declare they leave
        behind, by runtime address: the registers and flags they preserve
        (names from cpuz80state.ALL), from on_exit descriptions of exactly
        '(preserved)', for a register ('a', 'b' etc.), a register pair
        ('bc', 'de', 'hl', 'ix', 'iy', 'af'), 'f' (all the flags), or a
        flag (see FLAG_NAMES, e.g. 'carry'), or those of the alternate set
        (e.g. "bc'"). Only those that declare something are included. (For
        the values they declare, see declared_exit_values_z80().)"""
        return self._declared_z80()[0]

    def declared_exit_values_z80(self):
        """The values of the registers and flags that the subroutines given
        with subroutine() declare they leave, by runtime address, as {name
        (from cpuz80state.ALL): its value}: from on_exit descriptions of
        '(clear)' or '(set)' for a flag (see FLAG_NAMES, e.g. {'carry':
        '(clear)'}), or a number for a register (0 to 255) or a register
        pair (0 to $ffff, except AF), e.g. {'a': '0', 'hl': '$4000'} (see
        utils.declared_number()). Only those that declare one are
        included."""
        return self._declared_z80()[1]

    def _declared_z80(self):
        """What declared_exits_z80() and declared_exit_values_z80() give,
        worked out together (again only when a subroutine has been added
        since)."""
        subroutines = session.current().trace.subroutines_list
        cached = getattr(self, "_declared_exits_z80", None)
        if cached is not None and cached[0] == len(subroutines):
            return cached[1]
        preserved_result = {}
        values_result = {}
        for sub in subroutines:
            preserved = set()
            values = {}
            for key, description in sub.on_exit.items():
                name = str(key).strip().lower()
                prime = "'" if name.endswith("'") else ""
                base = name[:-1] if prime else name
                keyword = str(description).strip().lower()
                number = utils.declared_number(keyword)
                if base in FLAG_NAMES:
                    flag = FLAG_NAMES[base] + prime
                    if keyword == "(preserved)":
                        preserved.add(flag)
                    elif keyword in ("(clear)", "(set)"):
                        values[flag] = keyword == "(set)"
                    continue
                if base == "f":
                    halves = tuple(f + prime for f in cpuz80state.FLAGS)
                elif base in PAIRS:
                    halves = tuple(r + prime for r in PAIRS[base])
                elif base in EIGHT_BIT:
                    halves = (name,)
                else:
                    continue
                if not all(r in cpuz80state.ALL for r in halves):
                    # (IX, IY, their halves and I have no alternates)
                    continue
                if keyword == "(preserved)":
                    preserved.update(halves)
                elif number is not None and len(halves) == 1 and number <= 0xff:
                    values[halves[0]] = number
                elif number is not None and len(halves) == 2 and number <= 0xffff:
                    values[halves[0]], values[halves[1]] = number >> 8, number & 0xff
            if preserved:
                preserved_result.setdefault(sub.runtime_addr, set()).update(preserved)
            if values:
                values_result.setdefault(sub.runtime_addr, {}).update(values)
        self._declared_exits_z80 = (len(subroutines), (preserved_result, values_result))
        return preserved_result, values_result

    # ********************************************************************************************
    # Subroutine summaries

    def _node_at(self, runtime_addr, move_id, node_set):
        """The binary address of the instruction at runtime_addr (looked for
        in move_id first), if it's one of node_set, otherwise None."""
        binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr), move_id)
        if binary_addr is None or binary_addr not in node_set:
            binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
        return binary_addr if binary_addr in node_set else None

    def _outside_binary(self, runtime_addr):
        """Whether nothing is loaded at runtime_addr (e.g. a ROM routine
        called by a program)."""
        binary_addr, _ = movemanager.r2b(RuntimeAddr(runtime_addr))
        return binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr, 1)

    def subroutine_summaries(self, nodes, node_set):
        """A Z80Summary for each subroutine (each instruction a traced CALL
        or RST goes to), by its binary address (see
        join_states_at_labels())."""
        import cpuz80
        move_ids = session.current().moves.move_id_for_binary_addr
        hooks = self.subroutine_hooks

        # Each call's callee, and the calls to subroutines with hooks
        entries = {}
        callee_of = {}
        hooked_calls = set()
        for b in nodes:
            c = classification.get_classification(b)
            if c.kind not in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                continue
            target = c.target(b)
            callee = self._node_at(target, move_ids[b], node_set)
            callee_of[b] = callee
            if target in hooks:
                hooked_calls.add(b)
            if callee is not None:
                summary = entries.setdefault(callee, Z80Summary(callee))
                if target in hooks:
                    summary.valid = False
        self.call_callees = callee_of
        self.hooked_calls = hooked_calls

        for summary in entries.values():
            self._walk_subroutine(summary, entries, node_set, hooked_calls, callee_of)

        # Which are valid: a call to an invalid one (unless it has a hook,
        # when it's taken to be like code outside the binary), or a tail
        # call to one, makes the caller invalid too
        changed = True
        while changed:
            changed = False
            for summary in entries.values():
                if not summary.valid:
                    continue
                if (any(callee is not None and b not in hooked_calls and not entries[callee].valid for b, callee in summary.calls)
                        or any(not entries[t].valid for t in summary.tail_calls)):
                    summary.valid = False
                    changed = True

        # What each leaves in each register and flag, until it settles
        # (for subroutines that call each other): starting with each
        # leaving everything as it was, so that what's found is only what
        # they may change
        declared = self.declared_exits_z80()
        valid = [summary for summary in entries.values() if summary.valid]
        for _ in range(100):
            changed = False
            for summary in valid:
                exit_holds = self._exit_holds(summary, entries, callee_of, hooked_calls, declared)
                if exit_holds != summary.exit_holds:
                    summary.exit_holds = exit_holds
                    changed = True
            if not changed:
                break
        for summary in valid:
            summary.written = {name for name, held in zip(HOLD_NAMES, summary.exit_holds) if held != name}
        return entries

    def _walk_subroutine(self, summary, entries, node_set, hooked_calls, callee_of):
        """Follow the subroutine's code from its entry (see Z80Summary),
        filling in its body, edges, depths, returns, tail calls, external
        exits and calls, and whether it's valid."""
        import cpuz80
        move_ids = session.current().moves.move_id_for_binary_addr
        entry = summary.entry
        depth = summary.depth
        depth[entry] = 0
        todo = [entry]
        edges = summary.edges
        while todo and summary.valid:
            b = todo.pop()
            d = depth[b]
            if b != entry and b in entries:
                # (Into another subroutine: a tail call)
                if d != 0:
                    summary.valid = False
                summary.tail_calls.add(b)
                continue
            c = classification.get_classification(b)
            summary.body.add(b)
            mnemonic = c.mnemonic
            operands = c.operands
            following = None
            if mnemonic == "push":
                d += 1
            elif mnemonic == "pop":
                d -= 1
                if d < 0:
                    summary.valid = False
                    break
            elif mnemonic == "ex" and operands and isinstance(operands[0], str) and operands[0].startswith("(sp)") and d == 0:
                # (It changes the return address)
                summary.valid = False
                break
            elif c.kind == cpuz80.FLOW_NEXT and mnemonic not in ("ret", "push", "pop"):
                _, writes, _ = self._effects(c, b)
                if "sp" in writes:
                    # (LD SP, INC SP, DEC SP: what's on the stack isn't
                    # followed)
                    summary.valid = False
                    break
            if c.kind == cpuz80.FLOW_RET:
                if mnemonic != "ret" or d != 0:
                    # (RETI or RETN, or a return with something still
                    # pushed)
                    summary.valid = False
                    break
                summary.returns.append(b)
                edges[b] = []
                continue
            if mnemonic == "ret":
                # (RET cc)
                if d != 0:
                    summary.valid = False
                    break
                summary.returns.append(b)
                following = [b + c.length()]
            elif c.kind == cpuz80.FLOW_NEXT:
                following = [b + c.length()]
            elif c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC):
                target = c.target(b)
                node = self._node_at(target, move_ids[b], node_set)
                following = [] if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR) else [b + c.length()]
                if node is not None:
                    following.append(node)
                elif c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC) and self._outside_binary(target):
                    # (A jump to code outside the binary, e.g. a ROM
                    # routine, which is taken to return to the caller)
                    if d != 0:
                        summary.valid = False
                        break
                    summary.external_exits.append((b, target))
                else:
                    summary.valid = False
                    break
            elif c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                summary.calls.append((b, callee_of.get(b)))
                if b in hooked_calls:
                    # (Where the hook says the code goes on: e.g. after
                    # data. Nowhere if the subroutine doesn't return)
                    cont = self.call_continuations.get(b, b + c.length())
                    following = [] if cont is None else [cont]
                else:
                    following = [b + c.length()]
            elif c.kind == cpuz80.FLOW_JP_IND:
                # (A jump to an address that isn't known, taken to return to
                # the caller)
                if d != 0:
                    summary.valid = False
                    break
                summary.external_exits.append((b, None))
                edges[b] = []
                continue
            else:
                summary.valid = False
                break
            edges[b] = following
            for f in following:
                if f is None or f not in node_set:
                    summary.valid = False
                    break
                if f in depth:
                    if depth[f] != d:
                        summary.valid = False
                        break
                else:
                    depth[f] = d
                    todo.append(f)
        summary.pushes = max(depth.values()) if depth else 0

    def _move_holds(self, c, b, holds, stack):
        """What the instruction c at b (one that goes on to the next
        instruction, not a call) does to 'holds' (a list, changed in place:
        which value at the subroutine's entry each of HOLD_NAMES holds, or
        None) and 'stack' (a tuple of what each pushed pair holds), returning
        the new stack, for _exit_holds()."""
        mnemonic = c.mnemonic
        operands = c.operands
        text = operands[0] if operands and isinstance(operands[0], str) else ""
        index = HOLD_INDEX
        if mnemonic == "push":
            return stack + (self._pushed(holds, text),)
        if mnemonic == "pop":
            self._popped(holds, text, stack[-1])
            return stack[:-1]
        if mnemonic == "exx":
            for name in EXX_NAMES:
                i, j = index[name], index[name + "'"]
                holds[i], holds[j] = holds[j], holds[i]
            return stack
        if mnemonic == "ex" and text == "af,af'":
            for name in EX_AF_NAMES:
                i, j = index[name], index[name + "'"]
                holds[i], holds[j] = holds[j], holds[i]
            return stack
        if mnemonic == "ex" and text == "de,hl":
            for x, y in (("d", "h"), ("e", "l")):
                holds[index[x]], holds[index[y]] = holds[index[y]], holds[index[x]]
            return stack
        if mnemonic == "ex" and text.startswith("(sp),"):
            pair = text[5:]
            mine = self._pushed(holds, pair)
            self._popped(holds, pair, stack[-1])
            return stack[:-1] + (mine,)
        _, writes, _ = self._effects(c, b)
        move = None
        if mnemonic == "ld" and len(operands) == 1 and text.count(",") == 1:
            dst, src = text.split(",")
            if dst in EIGHT_BIT and src in EIGHT_BIT:
                # (A register copied to another: it holds what that held)
                move = (dst, holds[index[src]])
        for name in writes:
            if name in index:
                holds[index[name]] = None
        if move is not None:
            holds[index[move[0]]] = move[1]
        return stack

    @staticmethod
    def _pushed(holds, pair):
        """What pushing the register pair (e.g. 'bc', 'af') saves, from
        'holds' (see _move_holds()): what its high byte holds, and what its
        low byte holds, which for AF is the flags, as ('f', what each of
        cpuz80state.FLAGS holds)."""
        hi, lo = PAIRS[pair][0], PAIRS[pair][1]
        if pair == "af":
            return (holds[HOLD_INDEX["a"]], ("f",) + tuple(holds[HOLD_INDEX[flag]] for flag in cpuz80state.FLAGS))
        return (holds[HOLD_INDEX[hi]], holds[HOLD_INDEX[lo]])

    @staticmethod
    def _popped(holds, pair, slot):
        """Pop what a push saved (see _pushed()) into the register pair, in
        'holds': the flags only get back what's known if AF was pushed (a
        register's value as the flags, or the flags as a register, isn't
        followed)."""
        high, low = slot
        if pair == "af":
            holds[HOLD_INDEX["a"]] = None if isinstance(high, tuple) else high
            for i, flag in enumerate(cpuz80state.FLAGS):
                holds[HOLD_INDEX[flag]] = low[i + 1] if isinstance(low, tuple) else None
            return
        hi, lo = PAIRS[pair]
        holds[HOLD_INDEX[hi]] = None if isinstance(high, tuple) else high
        holds[HOLD_INDEX[lo]] = None if isinstance(low, tuple) else low

    def _call_holds(self, b, holds, entries, callee_of, hooked_calls, declared):
        """What 'holds' (see _move_holds()) is after the call at b returns,
        as a new list: from what the callee leaves (see
        Z80Summary.exit_holds), or for a subroutine with a hook, or outside
        the binary, what its subroutine() declares it preserves."""
        callee = callee_of.get(b)
        if callee is not None and b not in hooked_calls:
            exit_holds = entries[callee].exit_holds
            return [None if src is None else holds[HOLD_INDEX[src]] for src in exit_holds]
        target = classification.get_classification(b).target(b)
        preserved = declared.get(target, set())
        return [held if name in preserved else None for name, held in zip(HOLD_NAMES, holds)]

    def _exit_holds(self, summary, entries, callee_of, hooked_calls, declared):
        """Which value at the entry each of HOLD_NAMES holds at all the
        subroutine's returns (see Z80Summary.exit_holds), from what its
        callees leave as it's worked out so far."""
        import cpuz80
        entry = summary.entry
        edges = summary.edges
        state_in = {entry: (list(IDENTITY), ())}
        todo = [entry]
        exits = []

        def add_exit(holds):
            exits.append(holds)

        def merge(f, holds, stack):
            old = state_in.get(f)
            if old is None:
                state_in[f] = (list(holds), stack)
                todo.append(f)
                return
            old_holds, old_stack = old
            new_holds = [h if h == o else None for h, o in zip(holds, old_holds)]
            new_stack = tuple(tuple(x if x == y else None for x, y in zip(s, t)) for s, t in zip(stack, old_stack))
            if new_holds != old_holds or new_stack != old_stack:
                state_in[f] = (new_holds, new_stack)
                todo.append(f)

        external = dict(summary.external_exits)
        returns = set(summary.returns)
        while todo:
            b = todo.pop()
            holds, stack = state_in[b]
            holds = list(holds)
            c = classification.get_classification(b)
            if b in returns:
                add_exit(holds)
            if b in external:
                target = external[b]
                preserved = declared.get(target, set()) if target is not None else set()
                add_exit([held if name in preserved else None for name, held in zip(HOLD_NAMES, holds)])
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                after = self._call_holds(b, holds, entries, callee_of, hooked_calls, declared)
                if condition(c) is not None:
                    # (CALL cc: the call may not be made)
                    after = [x if x == y else None for x, y in zip(after, holds)]
                holds = after
            elif c.kind == cpuz80.FLOW_NEXT and c.mnemonic != "ret":
                stack = self._move_holds(c, b, holds, stack)
            elif condition(c) == "djnz":
                # (DJNZ counts B down, whether or not it jumps)
                holds[HOLD_INDEX["b"]] = None
            for f in edges.get(b, []):
                if f != entry and f in entries:
                    # (A tail call: what the subroutine it jumps to leaves)
                    t = entries[f]
                    add_exit([None if src is None else holds[HOLD_INDEX[src]] for src in t.exit_holds])
                    continue
                merge(f, holds, stack)
        if not exits:
            # (It never returns)
            return IDENTITY
        result = list(exits[0])
        for e in exits[1:]:
            result = [x if x == y else None for x, y in zip(result, e)]
        return tuple(result)

    # ********************************************************************************************
    # Joining states

    def join_states_at_labels(self):
        """Work out what's known for certain after each instruction again,
        so that at a label it's what all the ways in agree on, rather than
        nothing, and after a call to a subroutine whose summary is known
        (see subroutine_summaries()), what it leaves.

        The ways into an instruction are the instruction before it, if the
        code runs on from it (for a CALL or RST, once the subroutine
        returns), and, if the instruction has a label, the jumps to it (JR,
        JP, DJNZ: for a conditional one, with its condition met), and (with
        config.set_subroutine_entry_states(True), the default) the CALLs and
        RSTs to it (for CALL cc, with its condition met). Nothing is known
        at an entry point, a label that an expression names, one that
        anything else refers to (e.g. 'ld hl,(label)'), or that nothing
        refers to, a label reached from another move, or an instruction
        after data.

        After a call, what the subroutine doesn't change is as it was before
        the call (or, if it leaves a register holding another's value, e.g.
        'ld a,b : ret', that value), and the rest is what's known at all its
        returns; after a call to code outside the binary, or to a subroutine
        with a hook, what its subroutine() declares it preserves is as it
        was. After CALL cc, it's what both ways agree on."""
        import cpuz80
        labels = session.current().labels.labels
        move_ids = session.current().moves.move_id_for_binary_addr
        self.expression_addrs = self._addresses_in_expressions()
        expression_addrs = self.expression_addrs
        entry_states = config.get_subroutine_entry_states()

        nodes = []
        for range_start, range_end in memorymanager.loaded_ranges():
            for b in range(range_start, range_end):
                if self.cpu_states[b] is not None:
                    c = classification.get_classification(b)
                    if isinstance(c, self.Opcode):
                        nodes.append(BinaryAddr(b))
        node_set = set(nodes)

        # The ways into each instruction
        ways_in = {}
        previous = None
        for b in nodes:
            ways = []
            if previous is not None:
                pc = classification.get_classification(previous)
                if previous + pc.length() == b and not pc.is_block_end() and not (previous in self.call_continuations and self.call_continuations[previous] != b):
                    ways.append((previous, "fall"))
            previous = b
            runtime_addr = movemanager.b2r(BinaryAddr(b))
            if runtime_addr in labels:
                label = labels[runtime_addr]
                if b in self.explicit_entry_points or runtime_addr in expression_addrs or not label.references:
                    ways = None
                else:
                    for ref in label.references:
                        ref_addr = ref.binary_addr
                        c = classification.get_classification(ref_addr)
                        kind = None
                        if isinstance(c, self.Opcode) and ref_addr in node_set and ref.move_id == move_ids[b]:
                            if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC) and c.target(ref_addr) == runtime_addr:
                                kind = "taken"
                            elif entry_states and c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST) and c.target(ref_addr) == runtime_addr:
                                kind = "jump"
                        if kind is None:
                            ways = None
                            break
                        if (ref_addr, kind) not in ways:
                            ways.append((ref_addr, kind))
            if ways is not None and len(ways) == 0:
                ways = None
            ways_in[b] = ways

        ways_out = collections.defaultdict(list)
        for b, ways in ways_in.items():
            for p, kind in ways or []:
                ways_out[p].append(b)

        summaries = self.subroutine_summaries(nodes, node_set) if config.get_subroutine_summaries() else {}
        declared = self.declared_exits_z80()
        callee_of = self.call_callees
        hooked_calls = self.hooked_calls

        # For each return (and jump out), the calls whose way on it affects:
        # those to the subroutines it returns from, and to those that tail
        # call them
        calls_to = collections.defaultdict(list)
        for p, callee in callee_of.items():
            if callee is not None:
                calls_to[callee].append(p)
        tail_callers = collections.defaultdict(set)
        for summary in summaries.values():
            for t in summary.tail_calls:
                tail_callers[t].add(summary.entry)
        affected_by_return = collections.defaultdict(set)
        for summary in summaries.values():
            if not summary.valid:
                continue
            routines = {summary.entry}
            todo = [summary.entry]
            while todo:
                for caller in tail_callers[todo.pop()]:
                    if caller not in routines:
                        routines.add(caller)
                        todo.append(caller)
            tail_jumps = [b for b, fs in summary.edges.items() if any(f != summary.entry and f in summaries for f in fs)]
            for r in summary.returns + [b for b, _ in summary.external_exits] + tail_jumps:
                for routine in routines:
                    affected_by_return[r].update(calls_to[routine])

        empty = self.CpuState()
        state_in = {}
        state_after = {}

        declared_values = self.declared_exit_values_z80()

        def apply_declared(before, target):
            """What's known after code outside the binary (or with a hook)
            at runtime address 'target' (or None, for one that isn't known)
            returns: what it's declared to preserve, as before, and the
            values it's declared to leave (see declared_exit_values_z80())."""
            preserved = declared.get(target, set()) if target is not None else set()
            result = before.copy()
            result.block_end = False
            for name in cpuz80state.ALL:
                if name != "sp" and name not in preserved:
                    result[name] = None
            return with_declared_values(result, target)

        def with_declared_values(state, target):
            """The state with the values the subroutine at runtime address
            'target' is declared to leave (see declared_exit_values_z80()),
            e.g. A 0 or the carry clear, whatever's worked out."""
            values = declared_values.get(target) if target is not None else None
            if not values or state is None or state == "unknown":
                return state
            state = state.copy()
            for name, value in values.items():
                state[name] = value
            return state

        def exit_state(entry, visiting=()):
            """What's known at every return from the subroutine at entry (and
            the subroutines it tail calls, and its jumps out of the code),
            or None if none has been worked out yet."""
            summary = summaries[entry]
            result = None
            for r in summary.returns:
                s = state_in.get(r)
                if s is not None:
                    c = classification.get_classification(r)
                    if condition(c) is not None:
                        s = met(s, c)
                    if s is not None:
                        result = s if result is None else join(result, s)
            for b, fs in summary.edges.items():
                for f in fs:
                    if f != entry and f in summaries and f not in visiting:
                        s = state_in.get(b)
                        if s is None:
                            continue
                        c = classification.get_classification(b)
                        if condition(c) is not None and f != b + c.length():
                            s = met(s, c)
                        if s is None:
                            continue
                        s = apply_summary(s, f, visiting + (entry,))
                        if s is not None and s != "unknown":
                            result = s if result is None else join(result, s)
            for b, target in summary.external_exits:
                s = state_in.get(b)
                if s is not None:
                    c = classification.get_classification(b)
                    if condition(c) is not None:
                        s = met(s, c)
                    if s is not None:
                        s = apply_declared(s, target)
                        result = s if result is None else join(result, s)
            return result

        def apply_summary(before, entry, visiting=()):
            """What's known after the subroutine at entry returns, with
            'before' known at the call (see the docstring), or None if
            nothing's been worked out at its returns yet, or 'unknown' if
            it isn't understood."""
            summary = summaries[entry]
            if not summary.valid:
                return "unknown"
            at_exit = exit_state(entry, visiting)
            if at_exit is None:
                return None
            result = at_exit.copy()
            result.block_end = False
            holds = dict(zip(HOLD_NAMES, summary.exit_holds))
            for name, src in holds.items():
                if src is not None:
                    if name in REG8_SET and src in REG8_SET:
                        result.set_possible(name, before.get_possible(src))
                    else:
                        result[name] = before[src]
            # (A pair whose halves hold a pair's from before the call: the
            # few values that pair could have)
            for pair, (hi, lo) in cpuz80state.PAIRS.items():
                src = PAIR_OF_HALVES.get((holds.get(hi), holds.get(lo)))
                if src is not None and src in before.possible:
                    result.possible[pair] = before.possible[src]
            result["sp"] = before["sp"]
            return result

        def after_call(p):
            """What's known after the CALL or RST at p returns (None: nothing
            yet)."""
            c = classification.get_classification(p)
            before = state_in.get(p)
            if before is None:
                return None
            cond = condition(c)
            called = met(before, c) if cond is not None else before
            not_called = met(before, c, False) if cond is not None else None
            if called is None:
                # (CALL cc whose condition is known not to be met)
                return not_called
            callee = callee_of.get(p)
            if callee is None or p in hooked_calls:
                result = apply_declared(called, c.target(p))
            else:
                result = apply_summary(called, callee)
                if result == "unknown":
                    result = empty
                elif result is None:
                    return None
                # (With the values its subroutine() says it leaves)
                result = with_declared_values(result, c.target(p))
            if not_called is not None:
                # (CALL cc: or not called)
                result = join(result, not_called)
            return result

        def way_state(p, kind):
            """What's known on the way from p (None: nothing yet)."""
            before = state_in.get(p)
            if before is None:
                return None
            c = classification.get_classification(p)
            if kind == "taken":
                return met(before, c) if condition(c) is not None else before
            if kind == "jump":
                result = met(before, c) if condition(c) is not None else before.copy()
                if result is not None and result["sp"] is not None:
                    result["sp"] = (result["sp"] - 2) & 0xffff
                return result
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                return after_call(p)
            if condition(c) is not None and met(before, c, False) is None:
                # (A conditional jump or return whose condition is known to
                # be met: the code never runs on from it)
                return None
            return state_after.get(p)

        memory_binary = session.current().memory.binary

        def update(b):
            """Work out what's known after b, from what's known before it."""
            c = classification.get_classification(b)
            state = state_in[b].copy()
            state.block_end = False
            if len(c.key) == 3:
                operands = [memory_binary[b + 2]]
            else:
                operands = [memory_binary[b + i] for i in range(len(c.key), c.length())]
            runtime_addr = movemanager.b2r(BinaryAddr(b))
            next_addr = (runtime_addr + c.length()) & 0xffff
            cpuz80state.update_state(state, c.key, operands, next_addr)
            state_after[b] = state

        worklist = list(nodes)
        heapq.heapify(worklist)
        queued = set(nodes)
        # (How many times what's known before each instruction has changed,
        # and the registers whose sets of values are no longer followed
        # there)
        changes = {}
        widen = {}
        first = set(nodes)
        limit = 200 * len(nodes) + 1000
        unreached = iter(nodes)
        while True:
            if not worklist:
                b = next((b for b in unreached if b not in state_in), None)
                if b is None:
                    break
                ways_in[b] = None
                heapq.heappush(worklist, b)
                queued.add(b)
            limit -= 1
            if limit < 0:
                utils.warn("working out what's known at labels didn't settle, so it's what's known going straight through")
                self.states_before = None
                return
            b = heapq.heappop(worklist)
            queued.discard(b)
            ways = ways_in[b]
            if ways is None:
                new = empty
            else:
                new = None
                for p, kind in ways:
                    s = way_state(p, kind)
                    if s is not None:
                        new = s if new is None else join(new, s)
            if new is None:
                continue
            old = state_in.get(b)

            def widened(state):
                """The state without the sets of values given up on at b."""
                names = widen.get(b)
                if names and any(name in state.possible for name in names):
                    state = state.copy()
                    for name in names:
                        state.possible.pop(name, None)
                return state

            new = widened(new)
            if b in first:
                first.discard(b)
            elif old is not None and same(old, new):
                continue
            elif old is not None:
                # (A set of values that keeps changing, e.g. a loop's
                # counter, is given up on after a few times, so that this
                # settles)
                changes[b] = changes.get(b, 0) + 1
                if changes[b] > self._SET_CHANGES:
                    widen.setdefault(b, set()).update(name for name in set(new.possible) | set(old.possible) if old.possible.get(name) != new.possible.get(name))
                    new = widened(new)
                    if same(old, new):
                        continue
            state_in[b] = new
            update(b)
            successors = ways_out[b]
            returns_to = affected_by_return.get(b)
            if returns_to:
                successors = list(successors)
                for p in returns_to:
                    successors.extend(ways_out[p])
            for successor in successors:
                if successor not in queued:
                    queued.add(successor)
                    heapq.heappush(worklist, successor)

        self.states_before = state_in
        self.subroutine_exits = {entry: (summary, exit_state(entry)) for entry, summary in summaries.items() if summary.valid}
        for b in nodes:
            after = state_after.get(b)
            if after is None:
                self.cpu_states[b] = self.CpuState()
                continue
            c = classification.get_classification(b)
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                returned = after_call(b)
                if returned is not None:
                    after = returned.copy()
            self.cpu_states[b] = after

    # ********************************************************************************************
    # What subroutines read, and the notes after their labels

    # (How deep _reads_from() looks into the subroutines that the code it
    # follows calls, and how many instructions it looks at, at most)
    _CALL_DEPTH = 3
    _READS_STEPS = 256

    # The registers whose values are noted as moved (see _reads_from()'s
    # stop()): not the flags
    _MOVABLE = frozenset(name for name in HOLD_NAMES if name.rstrip("'") not in cpuz80state.FLAGS)

    def _routines_containing(self, binary_addr):
        """The entries of the subroutines whose summaries are known whose
        code includes the instruction at binary_addr, as a frozenset."""
        if self._routines_at is None:
            routines_at = collections.defaultdict(set)
            for entry, (summary, _) in self.subroutine_exits.items():
                for b in summary.body:
                    routines_at[b].add(entry)
            self._routines_at = {b: frozenset(entries) for b, entries in routines_at.items()}
        return self._routines_at.get(binary_addr, frozenset())

    def _return_sites(self, routines):
        """Where the code goes on when it returns from one of 'routines'
        (entries of subroutines whose summaries are known): after each call
        to one of them, or to a subroutine that tail calls one (and so on),
        as a list of the calls' binary addresses."""
        result = self._return_sites_cache.get(routines)
        if result is None:
            tail_callers = collections.defaultdict(set)
            callers = collections.defaultdict(list)
            for entry, (summary, _) in self.subroutine_exits.items():
                for t in summary.tail_calls:
                    tail_callers[t].add(entry)
            for call, callee in self.call_callees.items():
                if call not in self.hooked_calls:
                    callers[callee].append(call)
            returning = set(routines)
            todo = list(routines)
            while todo:
                for caller in tail_callers[todo.pop()]:
                    if caller not in returning:
                        returning.add(caller)
                        todo.append(caller)
            result = sorted(call for entry in returning for call in callers[entry])
            self._return_sites_cache[routines] = result
        return result

    def _read_after(self, binary_addr):
        """The registers and flags (names from HOLD_NAMES) that the code
        after the call at binary_addr reads before changing them (see
        _reads_from()), as a dict: for each, where it's read, as a tuple of
        binary addresses (the instruction that reads it, or a call and then
        where the subroutine reads it, or a return and then where the code
        after a call reads it)."""
        c = classification.get_classification(binary_addr)
        return self._reads_from(binary_addr + c.length(), 0, frozenset(), self._routines_containing(binary_addr))

    def _call_effects(self, call, depth, visiting):
        """What the subroutine the CALL or RST at 'call' calls does, for
        _reads_from() to step over it: (what it reads, as a dict as
        _reads_from() gives it, or None if that isn't known, what it may
        change, as a set of names, and what each of HOLD_NAMES may hold when
        it returns, as a tuple of sets of names held at its entry, or None
        if that isn't known), or None if what it changes isn't known."""
        callee = self.call_callees.get(call)
        if callee is not None and call not in self.hooked_calls and callee in self.subroutine_exits:
            summary, _ = self.subroutine_exits[callee]
            if depth >= self._CALL_DEPTH or callee in visiting:
                reads, gets_back = {}, None
            else:
                effects = self._callee_reads_cache.get(callee)
                if effects is None:
                    returned = [frozenset()] * len(HOLD_NAMES)
                    reads = self._reads_from(callee, depth + 1, visiting | {callee}, returned=returned)
                    effects = self._callee_reads_cache[callee] = (reads, tuple(returned))
                reads, gets_back = effects
            return reads, set(summary.written), gets_back
        if callee is not None and call not in self.hooked_calls:
            # (A subroutine that isn't understood)
            return None
        target = classification.get_classification(call).target(call)
        preserved = self.declared_exits_z80().get(target, set())
        return None, set(HOLD_NAMES) - preserved, None

    def _reads_from(self, binary_addr, depth, visiting, routines=frozenset(), only_moved=False, returned=None):
        """The registers and flags (names from HOLD_NAMES) whose values at
        binary_addr the code from there reads, as for _read_after(): going
        on through the code that follows, both ways at a conditional jump
        (which reads its flag; only one way, if the flag is known), until a
        return, a jump to an address that isn't known, or a call that isn't
        understood, on each way (up to _READS_STEPS instructions in all).

        What each register holds is followed: one copied to another (e.g.
        'ld a,b') is read when the copy is, and one pushed is read when it's
        popped back (into any pair) and read, as are those that EX DE,HL,
        EXX, EX AF,AF' and EX (SP),HL swap. Where the code stops (e.g. at a
        call that isn't understood), a value that's been moved into another
        register, or pushed, is taken to be read, since it may have been
        moved for what comes next.

        A call is stepped over, if what the subroutine changes is known (see
        _call_effects()): what it reads (looked for in the same way from
        its entry, 'depth' calls deep, up to _CALL_DEPTH, and not in a
        subroutine in 'visiting') is read at the call, and what it may
        change is changed. 'routines', 'only_moved' and 'returned' are as
        for Cpu6502._reads_from(): at a return, the code goes on after the
        calls to 'routines' (keeping only what's been moved, with
        'only_moved'), or what's held there is added to 'returned'."""
        import cpuz80
        index = HOLD_INDEX
        empty = frozenset()
        result = {}
        get_classification = classification.get_classification
        movable = self._MOVABLE

        def use(held_names, where):
            for name in held_names:
                if name not in result:
                    result[name] = where

        def slot_names(slot):
            names = set()
            for part in slot:
                if isinstance(part, tuple):
                    for held in part[1:]:
                        names |= held
                else:
                    names |= part
            return names

        def use_moved(held, where):
            for name, held_names in zip(HOLD_NAMES, held):
                if name in movable and held_names and held_names != frozenset([name]):
                    use(held_names - frozenset([name]), where)

        def stop(held, stack, where):
            use_moved(held, where)
            for slot in stack:
                for part in slot:
                    if not isinstance(part, tuple):
                        use(part, where)

        def do_return(held, stack, here):
            if routines and not stack:
                if only_moved:
                    held = tuple(held_names - frozenset([name]) for name, held_names in zip(HOLD_NAMES, held))
                for call in self._return_sites(routines):
                    cont = self.call_continuations.get(call, call + get_classification(call).length())
                    if cont is not None:
                        todo.append((cont, held, (), here, self._routines_containing(call)))
            elif returned is not None and not stack:
                for i, held_names in enumerate(held):
                    returned[i] = returned[i] | held_names
            else:
                stop(held, stack, here)

        def pushed(held, pair):
            hi, lo = PAIRS[pair][0], PAIRS[pair][1]
            if pair == "af":
                return (held[index["a"]], ("f",) + tuple(held[index[flag]] for flag in cpuz80state.FLAGS))
            return (held[index[hi]], held[index[lo]])

        def popped(held, pair, slot):
            high, low = slot
            def as_byte(part):
                if isinstance(part, tuple):
                    return empty.union(*part[1:])
                return part
            if pair == "af":
                held[index["a"]] = as_byte(high)
                for i, flag in enumerate(cpuz80state.FLAGS):
                    held[index[flag]] = low[i + 1] if isinstance(low, tuple) else as_byte(low)
                return
            hi, lo = PAIRS[pair]
            held[index[hi]] = as_byte(high)
            held[index[lo]] = as_byte(low)

        start = tuple(frozenset([name]) for name in HOLD_NAMES)
        todo = collections.deque([(binary_addr, start, (), (), routines)])
        seen = set()
        steps = 0
        while todo and steps < self._READS_STEPS:
            binary_addr, held, stack, returns, routines = todo.popleft()
            held = list(held)
            while steps < self._READS_STEPS:
                key = (binary_addr, tuple(held), stack, routines)
                if key in seen:
                    break
                seen.add(key)
                if not any(held) and not any(slot_names(slot) for slot in stack):
                    break
                c = get_classification(binary_addr)
                if not isinstance(c, self.Opcode):
                    break
                steps += 1
                here = returns + (binary_addr,)
                mnemonic = c.mnemonic
                operands = c.operands
                text = operands[0] if operands and isinstance(operands[0], str) else ""
                following = binary_addr + c.length()
                cond = condition(c)
                known = None
                if cond is not None:
                    # (The condition, and whether it's known to be met)
                    flag = "b" if cond == "djnz" else cond[0]
                    use(held[index[flag]], here)
                    before = self.state_before(binary_addr)
                    met_state, not_met_state = met(before, c), met(before, c, False)
                    known = True if not_met_state is None else (False if met_state is None else None)
                if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR, cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC):
                    if cond == "djnz":
                        held[index["b"]] = empty
                    target = c.target(binary_addr)
                    node, _ = movemanager.r2b(target, session.current().moves.move_id_for_binary_addr[binary_addr])
                    is_jump = c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR)
                    if known is not False or is_jump:
                        # (The jump is, or may be, taken)
                        if node is None or not isinstance(get_classification(node), self.Opcode):
                            if self._outside_binary(target) and c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JP_CC):
                                # (To code outside the binary, which returns to
                                # the caller)
                                effects = self.declared_exits_z80().get(target, set())
                                taken_held = list(held)
                                use_moved(taken_held, here)
                                for name in HOLD_NAMES:
                                    if name not in effects:
                                        taken_held[index[name]] = empty
                                do_return(tuple(taken_held), stack, here)
                            else:
                                stop(held, stack, here)
                        elif is_jump:
                            binary_addr = node
                            continue
                        else:
                            todo.append((node, tuple(held), stack, returns, routines))
                    if is_jump or known is True:
                        break
                    binary_addr = following
                    continue
                if c.kind == cpuz80.FLOW_JP_IND:
                    use(held[index["h"]] | held[index["l"]] if text == "(hl)" else held[index[PAIRS[text[1:3]][0]]] | held[index[PAIRS[text[1:3]][1]]], here)
                    stop(held, stack, here)
                    break
                if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                    if known is False:
                        binary_addr = following
                        continue
                    if cond is not None and known is None:
                        # (CALL cc: the way where it isn't called)
                        todo.append((following, tuple(held), stack, returns, routines))
                    effects = self._call_effects(binary_addr, depth, visiting)
                    if effects is None:
                        stop(held, stack, here)
                        break
                    reads, writes, gets_back = effects
                    if reads is None:
                        use_moved(held, here)
                    else:
                        for name, where in reads.items():
                            use(held[index[name]], here + where)
                    before_call = list(held)
                    for name in writes:
                        i = index[name]
                        if gets_back is None:
                            held[i] = empty
                        else:
                            held[i] = empty.union(*(before_call[index[n]] for n in gets_back[i]))
                    if binary_addr in self.hooked_calls:
                        cont = self.call_continuations.get(binary_addr, following)
                        if cont is None:
                            break
                        following = cont
                    binary_addr = following
                    continue
                if mnemonic == "ret":
                    if c.kind == cpuz80.FLOW_RET or known is True:
                        if c.kind == cpuz80.FLOW_RET and len(c.key) > 1:
                            # (RETI or RETN)
                            stop(held, stack, here)
                        else:
                            do_return(tuple(held), stack, here)
                        break
                    if known is None:
                        do_return(tuple(held), stack, here)
                    binary_addr = following
                    continue
                if mnemonic == "push":
                    stack = stack + (pushed(held, text),)
                    binary_addr = following
                    continue
                if mnemonic == "pop":
                    if not stack:
                        # (Its own return address: not followed)
                        stop(held, stack, here)
                        break
                    popped(held, text, stack[-1])
                    stack = stack[:-1]
                    binary_addr = following
                    continue
                if mnemonic == "exx":
                    for name in EXX_NAMES:
                        i, j = index[name], index[name + "'"]
                        held[i], held[j] = held[j], held[i]
                    binary_addr = following
                    continue
                if mnemonic == "ex" and text == "af,af'":
                    for name in EX_AF_NAMES:
                        i, j = index[name], index[name + "'"]
                        held[i], held[j] = held[j], held[i]
                    binary_addr = following
                    continue
                if mnemonic == "ex" and text == "de,hl":
                    for x, y in (("d", "h"), ("e", "l")):
                        held[index[x]], held[index[y]] = held[index[y]], held[index[x]]
                    binary_addr = following
                    continue
                if mnemonic == "ex" and text.startswith("(sp),"):
                    if not stack:
                        stop(held, stack, here)
                        break
                    pair = text[5:]
                    mine = pushed(held, pair)
                    popped(held, pair, stack[-1])
                    stack = stack[:-1] + (mine,)
                    binary_addr = following
                    continue
                if c.kind != cpuz80.FLOW_NEXT:
                    stop(held, stack, here)
                    break
                reads, writes, _ = self._effects(c, binary_addr)
                if "sp" in writes:
                    stop(held, stack, here)
                    break
                if mnemonic == "ld" and len(operands) == 1 and text.count(",") == 1 and all(x in EIGHT_BIT for x in text.split(",")):
                    # (A register copied to another)
                    dst, src = text.split(",")
                    moved = held[index[src]]
                    for name in writes:
                        if name in index and name != dst:
                            held[index[name]] = empty
                    held[index[dst]] = moved
                    binary_addr = following
                    continue
                for name in reads:
                    if name in index:
                        use(held[index[name]], here)
                for name in writes:
                    if name in index:
                        held[index[name]] = empty
                binary_addr = following
        return result

    # The names the notes give the registers and flags (see
    # _note_names()), and the pairs
    _FLAG_WORDS = {"s": "sign", "z": "zero", "hc": "half carry", "pv": "parity/overflow", "n": "subtract", "cy": "carry"}
    _NOTE_ORDER = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl", "i", "cy", "z", "s", "pv", "hc", "n")
    _NOTE_PAIRS = (("b", "c", "BC"), ("d", "e", "DE"), ("h", "l", "HL"), ("ixh", "ixl", "IX"), ("iyh", "iyl", "IY"))

    def _note_names(self, names):
        """The registers and flags in 'names' (names from HOLD_NAMES), as the
        notes write them, in order: a register pair whose two halves are
        both there as one (e.g. 'BC'), a register on its own (e.g. 'A',
        'IXH'), a flag as a word (e.g. 'carry'), and those of the alternate
        set with a "'" (e.g. "BC'"); as (text, the names it stands for)."""
        result = []
        for prime in ("", "'"):
            present = [name[:-1] if prime else name for name in names if name.endswith("'") == bool(prime)]
            done = set()
            for name in self._NOTE_ORDER:
                if name not in present or name in done:
                    continue
                pair = next(((hi, lo, text) for hi, lo, text in self._NOTE_PAIRS if name in (hi, lo)), None)
                if pair is not None and pair[0] in present and pair[1] in present:
                    result.append((pair[2] + prime, (pair[0] + prime, pair[1] + prime)))
                    done.update(pair[:2])
                elif name in self._FLAG_WORDS:
                    result.append((self._FLAG_WORDS[name] + prime, (name + prime,)))
                    done.add(name)
                else:
                    result.append((name.upper() + prime, (name + prime,)))
                    done.add(name)
        return result

    # What config.set_subroutine_notes_all(True) notes (see
    # comment_subroutine_notes())
    _ALL_NOTED = ("a", "b", "c", "d", "e", "h", "l", "ixh", "ixl", "iyh", "iyl") + cpuz80state.FLAGS

    def stack_use(self, entry, visiting=frozenset()):
        """How many bytes of the stack the subroutine at binary address
        'entry' (one whose summary is known) uses after its return address,
        at most, with the subroutines it calls (two bytes for each call's
        return address, and what the subroutine uses) and those it jumps
        into: as (bytes, whether that's all), where it isn't all if it calls
        code whose use isn't known (outside the binary, with a hook, or
        calling itself), when it's what it uses itself."""
        cache = self._stack_use_cache
        if entry in cache:
            return cache[entry]
        summary, _ = self.subroutine_exits[entry]
        used = 2 * summary.pushes
        complete = True
        for call, callee in summary.calls:
            depth = 2 * summary.depth.get(call, 0)
            if callee is None or call in self.hooked_calls or callee not in self.subroutine_exits or callee in visiting:
                used = max(used, depth + 2)
                complete = False
            else:
                callee_used, callee_complete = self.stack_use(callee, visiting | {entry})
                used = max(used, depth + 2 + callee_used)
                complete = complete and callee_complete
        for t in summary.tail_calls:
            if t not in self.subroutine_exits or t in visiting:
                complete = False
            else:
                t_used, t_complete = self.stack_use(t, visiting | {entry})
                used = max(used, t_used)
                complete = complete and t_complete
        if summary.external_exits:
            complete = False
        if not visiting:
            cache[entry] = (used, complete)
        return used, complete

    def comment_subroutine_notes(self):
        """Note, after each subroutine's label (indented, before the other
        comments there), what it relies on at its start and what it leaves
        behind that the code after a call to it relies on, as Cpu6502 does
        (see Cpu6502.comment_subroutine_notes()).

        'On Entry' notes list the registers and flags it reads (see
        _reads_from()), with what's known about each from all the calls
        (see join_states_at_labels()): e.g. 'HL: $4000', 'A: 7', 'carry:
        set', and then, on one line, those about which nothing is known,
        e.g. 'A and BC are inputs'. 'On Exit' notes list what it leaves
        behind (see subroutine_summaries()) that the code after a call to it
        reads: a value known at all its returns (e.g. 'A: 0', 'carry:
        clear'), and then, on one line, those it doesn't change (e.g. 'BC
        and DE are preserved'). With config.set_subroutine_notes_all(True),
        'On Exit' lists everything it leaves, whether or not a caller reads
        it, and how much of the stack it uses (see stack_use()), e.g.
        'Stack: 6 bytes'. Neither is made for a subroutine whose notes are
        given with subroutine(). The registers in notes_leave_out (e.g.
        IY on the ZX Spectrum, which the ROM keeps fixed) aren't noted.
        With config.set_subroutine_exit_uses(True), the notes also say where
        each thing noted is read."""
        if not config.get_subroutine_summaries() or self.states_before is None:
            return
        import disassembly
        from align import Align
        declared = {}
        for subroutine in session.current().trace.subroutines_list:
            declared[subroutine.runtime_addr] = subroutine
        callers = collections.defaultdict(list)
        for call, callee in self.call_callees.items():
            if callee is not None and call not in self.hooked_calls:
                callers[callee].append(call)
        self._callee_reads_cache = {}
        self._routines_at = None
        self._return_sites_cache = {}
        self._stack_use_cache = {}
        notes_all = config.get_subroutine_notes_all()
        assembler = config.get_assembler()
        indent = config.get_indent_string()

        def value_text(value, bits=8):
            if value <= 9:
                return str(value)
            return assembler.hex(value) if bits == 8 else assembler.hex4_for_comment(value)

        def known_text(state, names):
            """What's known about the register (or pair, or flag) in
            'state', as the notes write it, or None."""
            if state is None:
                return None
            if len(names) == 2:
                hi, lo = state[names[0]], state[names[1]]
                if hi is not None and lo is not None:
                    return value_text(hi << 8 | lo, 16)
                # (One of a few values, e.g. '$4000 or $5800')
                pair = PAIR_OF_HALVES.get(tuple(names))
                values = sorted(state.possible.get(pair, ())) if pair is not None else []
                if 2 <= len(values) <= 4:
                    return ", ".join(value_text(v, 16) for v in values[:-1]) + " or " + value_text(values[-1], 16)
                return None
            value = state[names[0]]
            if names[0].rstrip("'") in self._FLAG_WORDS:
                return None if value is None else "set" if value else "clear"
            if value is not None:
                return value_text(value)
            # (One of a set of values, as the 6502's notes give it: e.g. '1
            # or 2', or '0 to 9', if that's short)
            possible = state.possible.get(names[0], FULL)
            if possible == FULL:
                return None
            values = valuesets.values(possible)
            if len(values) <= 4:
                return ", ".join(value_text(v) for v in values[:-1]) + " or " + value_text(values[-1])
            if possible == valuesets.from_range(values[0], values[-1]):
                return value_text(values[0]) + " to " + value_text(values[-1])
            return None

        def names_line(texts, singular, plural):
            """e.g. 'A is an input' or 'BC and DE are preserved', word wrapped
            (see utils.wrap_note_line()), keeping a name of two words (e.g.
            'half carry') on one line."""
            texts = [text.replace(" ", "\u00a0") for text in texts]
            text = texts[0] if len(texts) == 1 else ", ".join(texts[:-1]) + " and " + texts[-1]
            return utils.wrap_note_line(text + " " + (singular if len(texts) == 1 else plural), indent).replace("\u00a0", " ")

        def step(binary_addr):
            c = classification.get_classification(binary_addr)
            return "{0} {1}".format(assembler.hex(movemanager.b2r(BinaryAddr(binary_addr))), c.mnemonic.lower() if config.get_lower_case() else c.mnemonic.upper())

        import commands
        for entry in sorted(set(callers) | set(self.subroutine_exits)):
            runtime_addr = movemanager.b2r(BinaryAddr(entry))
            subroutine = declared.get(runtime_addr)
            move_id = session.current().moves.move_id_for_binary_addr[entry]
            sections = []
            use_sections = []
            # (What its subroutine() gives for On Entry and On Exit, which
            # are given instead of what's worked out)
            declared_sections = commands.declared_note_sections(subroutine) if subroutine is not None else (None, None)

            # On Entry
            if subroutine is not None and subroutine.on_entry:
                sections.append(declared_sections[0])
            else:
                routines = frozenset([entry]) if entry in self.subroutine_exits else frozenset()
                read = self._reads_from(entry, 0, frozenset([entry]), routines, only_moved=True)
                before = self.states_before.get(entry)
                lines = []
                inputs = []
                read = {name: where for name, where in read.items() if name not in self.notes_leave_out}
                for text, names in self._note_names([name for name in read]):
                    known = known_text(before, names)
                    if known is None:
                        inputs.append(text)
                    else:
                        lines.append(text + ": " + known)
                if inputs:
                    lines.append(names_line(inputs, "is an input", "are inputs"))
                if lines:
                    sections.append("On Entry:\n" + "\n".join(indent + line for line in lines))
                    use_lines = ["{0}: {1}".format(text, " -> ".join(step(b) for b in read[names[0]])) for text, names in self._note_names(list(read))]
                    use_sections.append("Used on entry:\n" + "\n".join(indent + line for line in use_lines))

            # On Exit
            if subroutine is not None and subroutine.on_exit:
                sections.append(declared_sections[1])
            elif entry in self.subroutine_exits:
                summary, at_exit = self.subroutine_exits[entry]
                uses = [(call, self._read_after(call)) for call in sorted(callers[entry])]
                relied_on = set()
                for _, read in uses:
                    relied_on |= set(read)
                if notes_all:
                    # (Everything it leaves, whether or not a caller reads it:
                    # the alternate set too, if it changes any of it)
                    relied_on |= set(self._ALL_NOTED)
                    if any(name.endswith("'") for name in summary.written):
                        relied_on |= set(cpuz80state.ALTERNATE_REGISTERS + cpuz80state.ALTERNATE_FLAGS)
                relied_on -= self.notes_leave_out
                lines = []
                preserved = []
                noted = []
                # (What it writes, if it's known at all its returns, and then
                # what it doesn't write, so that a pair one of whose halves it
                # writes is noted a half at a time)
                for text, names in self._note_names([name for name in relied_on if name in summary.written]):
                    known = known_text(at_exit, names)
                    if known is not None:
                        lines.append(text + ": " + known)
                        noted.append((text, names))
                for text, names in self._note_names([name for name in relied_on if name not in summary.written]):
                    preserved.append(text)
                    noted.append((text, names))
                if preserved:
                    lines.append(names_line(preserved, "is preserved", "are preserved"))
                if notes_all:
                    used, complete = self.stack_use(entry)
                    lines.append(utils.wrap_note_line("Stack: {0} byte{1}{2}".format(used, "" if used == 1 else "s", "" if complete else ", and what the code it calls outside the program uses"), indent))
                if lines:
                    sections.append("On Exit:\n" + "\n".join(indent + line for line in lines))
                    use_lines = []
                    # (In the order the notes write them, see _note_names())
                    noted.sort(key=lambda noted_names: (noted_names[1][0].endswith("'"), self._NOTE_ORDER.index(noted_names[1][0].rstrip("'"))))
                    for text, names in noted:
                        for call, read in uses:
                            where = next((read[name] for name in names if name in read), None)
                            if where is not None:
                                use_lines.append("{0}: {1} -> {2}".format(text, assembler.hex(movemanager.b2r(BinaryAddr(call))), " -> ".join(step(b) for b in where)))
                    if use_lines:
                        use_sections.append("Used after the calls (call -> use):\n" + "\n".join(indent + line for line in use_lines))

            if not sections:
                continue
            text = "\n".join(sections)
            if config.get_subroutine_exit_uses() and use_sections:
                text += "\n\n" + "\n".join(use_sections)
            binary_loc = movemanager.BinaryLocation(BinaryAddr(entry), move_id)
            disassembly.comment_binary(binary_loc, text, word_wrap=False, indent=1, align=Align.AFTER_LABEL, auto_generated=True, priority=-1)
            # (Its subroutine()'s On Entry and On Exit are done: see
            # cpu.Cpu.comment_declared_notes())
            self.declared_notes_done.add(runtime_addr)

    def comment_always_jumps(self):
        """Comment each conditional jump (JR cc, JP cc, DJNZ) whose condition
        is known to be met (see join_states_at_labels()), 'ALWAYS branch',
        as for the 6502, with a blank line after it, since the code never
        runs on from it."""
        if self.states_before is None:
            return
        import cpuz80
        import disassembly
        from align import Align
        for b, before in self.states_before.items():
            c = classification.get_classification(b)
            if not isinstance(c, self.Opcode) or c.kind not in (cpuz80.FLOW_JR_CC, cpuz80.FLOW_JP_CC):
                continue
            if c.target(b) == (movemanager.b2r(b) + c.length()) & 0xffff:
                continue
            if met(before, c, False) is None and met(before, c) is not None:
                binary_loc = movemanager.BinaryLocation(b, session.current().moves.move_id_for_binary_addr[b])
                disassembly.comment_binary(binary_loc, "ALWAYS branch", align=Align.INLINE, auto_generated=True)
                disassembly.add_raw_annotation(binary_loc, "", align=Align.AFTER_LINE)
