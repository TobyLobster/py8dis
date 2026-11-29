"""
Data after a Z80 CALL

As inline6502.py does for the 6502: some subroutines use the bytes after the
CALL (or RST) that calls them, e.g. one that prints the string after the
call, which it finds from its return address on the stack (with 'pop hl', or
'ex (sp),hl'), and then returns after the string. Tracing needs to know
where such a subroutine returns to, or it takes the string to be code.
hook_subroutine() says this for a subroutine (see commands.py); this module
finds it out for those without a hook, by following what the subroutine
does for each call to it (see follow_call()), as far as it can with what's
known: the bytes of the binary, and what the code itself puts in the
registers and memory.

cpu.Cpu.inline_data_hook() uses it while tracing (see
config.set_find_inline_data()). The registers and flags are a
cpuz80state.CpuState (with None for what isn't known), run by
cpuz80state.update_state() for the instructions that only use them; the
stack, memory, and the way on are followed here.
"""

import re

import cpuz80state
import memorymanager
import movemanager
import session
from inline6502 import Result, WINDOW

# The stack pointer before the call, if nothing's loaded below it (any value
# would do: what matters is where the return address is, relative to it):
# see _stack_pointer()
_SP_CANDIDATES = (0xf000, 0xc000, 0x8000, 0x4000, 0x1000)
# How far below it the stack can go: half of it for the subroutine's stack,
# and half for a new one that the subroutine sets SP to (see
# _Follower.set_sp())
_STACK_SIZE = 0x400


def _stack_pointer():
    """The stack pointer before the call: the first of _SP_CANDIDATES with
    nothing loaded in the _STACK_SIZE bytes below it (and a few above it),
    so that the stack doesn't hide the binary's bytes."""
    memory_binary = session.current().memory.binary
    for sp in _SP_CANDIDATES:
        if all(memory_binary[binary_addr] is None for binary_addr in range(sp - _STACK_SIZE, sp + 0x10)):
            return sp
    return _SP_CANDIDATES[0]


class _Stop(Exception):
    """Following the code stops: with a Result."""

    def __init__(self, result):
        super().__init__()
        self.result = result


def _text(c):
    """The operand of the instruction c (an Opcode) as text, with a
    placeholder for each part: 'IDX' for (IX+d) or (IY+d)'s index register
    and displacement, 'NN' for a 16 bit address, 'NNNN' for a 16 bit
    immediate value, 'N' for an 8 bit one, 'P' for a port, 'T' for a jump's
    target. (E.g. 'a,(IDX)', '(NN),hl', 'sp,NNNN'.)"""
    import cpuz80
    out = []
    for x in c.operands:
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, cpuz80.Index):
            out.append("IDX")
        elif isinstance(x, cpuz80.Addr):
            out.append("NN")
        elif isinstance(x, cpuz80.Imm16):
            out.append("NNNN")
        elif isinstance(x, cpuz80.Imm8):
            out.append("N")
        elif isinstance(x, cpuz80.Port):
            out.append("P")
        else:
            out.append("T")
    return "".join(out)


# An operand in memory: (HL), (BC), (DE), (IX+d), (IY+d) or (nn)
_MEMORY = re.compile(r"\((hl|bc|de|IDX|NN)\)")
# The register pairs, by name, as their halves
_PAIRS = {"bc": ("b", "c"), "de": ("d", "e"), "hl": ("h", "l"), "ix": ("ixh", "ixl"), "iy": ("iyh", "iyl")}
# The flags' bits in F
_FLAG_BITS = ((7, "s"), (6, "z"), (4, "hc"), (2, "pv"), (1, "n"), (0, "cy"))
# The operations on A, by the opcode's y field
_ALU = ("add", "adc", "sub", "sbc", "and", "xor", "or", "cp")
# The CB opcodes' rotates and shifts
_CB = ("rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl")
# The block instructions that read (HL) and compare it with A, that read a
# port into (HL), and that write (HL) to a port
_BLOCK_COMPARE = ("cpi", "cpd", "cpir", "cpdr")
_BLOCK_IN = ("ini", "ind", "inir", "indr")
_BLOCK_OUT = ("outi", "outd", "otir", "otdr")


def follow_call(cpu, target, call_addr, call_length, max_steps=8000, max_paths=32, untouched_steps=1000, checking_steps=2000):
    """Follow what the subroutine at runtime address 'target' does when it's
    called by the call ('call_length' bytes long: a CALL, or a one byte
    RST) at runtime address 'call_addr', for at most 'max_steps'
    instructions in all, and return a Result (see inline6502.py) for each
    way through it that was followed, or only the first that returns to the
    instruction after the call, if one does (since then the call is taken
    to return there, see cpu.Cpu._inline_data_call()). If no way through it
    has used its return address after 'untouched_steps' instructions, it's
    taken not to (and the rest isn't followed); and once a way through it
    has returned later on after the call, the other ways are followed for at
    most 'checking_steps' more instructions.

    Nothing is known at the start except the return address (on the stack,
    where the call puts it) and the bytes of the binary; what the code puts
    in the registers and memory is followed from there. At a jump, call or
    return on a condition that isn't known, both ways are followed, until
    there are 'max_paths' ways; after that, one way is followed (see
    _Follower.choose()). An instruction it doesn't follow (RETI, RETN,
    HALT), a jump to an address that isn't known, or a call to a subroutine
    with a hook, stops that way (as 'unknown'). A call to code outside the
    binary (e.g. a ROM routine) leaves what its subroutine() declares it
    preserves (see analysisz80.Z80Analysis.declared_exits_z80()) and nothing
    else known in the registers, and memory as it was (the code after it
    relies on what it put there).

    A way through the subroutine that sets SP to a value that isn't on its
    stack (e.g. 'ld sp,(saved_sp)', to recover from an error) can't return
    to the caller the usual way: if it doesn't jump to after the call
    (through a register, e.g. 'jp (hl)'), it's taken never to return
    ('no_return'), having read the data after the call that it read."""
    first = _Follower(cpu, target, call_addr, call_length)
    todo = [first]
    results = []
    budget = [max_steps]
    # (Whether any way through it has used its return address: see run())
    first.touched_any = [False]
    first.untouched_budget = max_steps - untouched_steps
    while todo:
        follower = todo.pop()
        follower.todo = todo
        follower.budget = budget
        follower.max_paths = max_paths
        follower.paths = len(results) + len(todo) + 1
        result = follower.run()
        if result.outcome == "return" and result.continuation == call_addr + call_length:
            return [result]
        results.append(result)
        if result.outcome == "return" and budget[0] > checking_steps:
            budget[0] = checking_steps
        if not first.touched_any[0] and budget[0] <= first.untouched_budget:
            break
    return results


def touches_return_address(cpu, target, limit=500, memo=None):
    """Whether the subroutine at runtime address 'target' might use its
    return address, for cpu.Cpu.inline_data_hook(), from its code alone
    (quickly, before following it with follow_call()): whether it reaches
    it on the stack (see stack_reach()). 'memo' keeps what's found, by
    address."""
    return stack_reach(cpu, target, limit, memo) >= 1


# What stack_reach() gives for a subroutine that reads SP
_ANYWHERE = 0x100


def stack_reach(cpu, target, limit=500, memo=None, visiting=frozenset()):
    """How far up the stack the subroutine at runtime address 'target'
    might reach, from its code alone, following it both ways at each
    conditional jump, in words (two bytes) from where SP is when it's
    called: 0 if it only uses what it pushes itself; 1 if it pops (or uses
    with EX (SP)) its return address (e.g. 'pop hl' at its start); 2 if it
    also pops the word before that (e.g. its caller's return address); and
    so on; or _ANYWHERE if it reads SP (e.g. 'add hl,sp'). A subroutine
    it calls reaches as far as that one's reach (from the call's return
    address on the stack), and one found to use the data after the call to
    it (whose hook is cpu.Cpu._inline_data_call) reaches anywhere, since
    where it returns to isn't known without following it. (At most 'limit'
    instructions are looked at in each subroutine.) 'memo' keeps what's
    found, by address."""
    if memo is None:
        memo = {}
    if target in memo:
        return memo[target]
    result = memo[target] = _stack_reach(cpu, target, limit, memo, visiting | {target})
    return result


def _stack_reach(cpu, target, limit, memo, visiting):
    """stack_reach() for one subroutine."""
    import cpuz80
    seen = set()
    todo = [(target, 0)]
    steps = 0
    reach = 0
    while todo and steps < limit:
        # (depth: the words it has pushed, less those it has popped, so that
        # the word on the top of the stack is 1 - depth words up)
        pc, depth = todo.pop()
        while steps < limit:
            if (pc, depth) in seen:
                break
            seen.add((pc, depth))
            steps += 1
            binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(pc))
            if binary_addr is None:
                break
            c = cpu.opcode_at(binary_addr)
            if c is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr, c.length()):
                break
            mnemonic = c.mnemonic
            text = _text(c)
            following = (pc + c.length()) & 0xffff
            if mnemonic == "pop":
                reach = max(reach, 1 - depth)
                depth -= 1
            elif mnemonic == "push":
                depth += 1
            elif mnemonic == "ex" and text.startswith("(sp),"):
                reach = max(reach, 1 - depth)
            elif (mnemonic in ("add", "adc", "sbc") and text.endswith(",sp")) or (mnemonic == "ld" and text == "(NN),sp"):
                return _ANYWHERE
            elif mnemonic in ("inc", "dec", "ld") and text.startswith("sp"):
                # (A change to SP: what's popped after it isn't known)
                break
            if c.kind in (cpuz80.FLOW_RET, cpuz80.FLOW_JP_IND):
                break
            if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
                dest = c.target(binary_addr)
                hook = cpu.subroutine_hooks.get(dest)
                if hook is not None:
                    # (One found to use the data after the call to it, which
                    # follow_call() can follow; or one with a hook from the
                    # control file, after which where the code goes isn't
                    # known)
                    if hook == cpu._inline_data_call:
                        return _ANYWHERE
                    break
                dest_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(dest))
                if dest not in visiting and dest_binary is not None and memorymanager.is_data_loaded_at_binary_addr(dest_binary, 1):
                    # (Its word k is this one's word k - depth - 1)
                    reach = max(reach, stack_reach(cpu, dest, limit, memo, visiting) - depth - 1)
                    if reach >= _ANYWHERE:
                        return _ANYWHERE
            elif c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
                following = c.target(binary_addr)
            elif c.kind in (cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC):
                todo.append((c.target(binary_addr), depth))
            # (RET cc: and on, if it doesn't return)
            pc = following
    return reach


class _Follower:
    """The state of follow_call() as it goes."""

    def __init__(self, cpu, target, call_addr, call_length):
        self.cpu = cpu
        self.target = target
        self.call_addr = call_addr
        self.after = call_addr + call_length
        self.pc = target
        self.state = cpuz80state.CpuState()
        # What the code has written (by runtime address): a byte, None if
        # it isn't known, or ('f', flags) for the flags that PUSH AF pushed
        self.written = {}
        # The return address, where the call puts it. 'base' is the stack
        # pointer before the call (or what SP was set to, see set_sp()).
        self.sp0 = self.base = _stack_pointer()
        return_addr = (call_addr + call_length) & 0xffff
        self.written[self.sp0 - 1] = return_addr >> 8
        self.written[self.sp0 - 2] = return_addr & 0xff
        self.sp = self.sp0 - 2
        self.stack_reset = False
        self.touched = False
        # The instructions run, and the return addresses of the calls
        # followed (shared by all the ways through the code)
        self.executed = set()
        self.call_returns = set()
        self.data_end = self.after
        self.memory_binary = session.current().memory.binary
        self.io_ranges = session.current().disassembly.io_ranges
        self.hooks = cpu.subroutine_hooks
        self.declared = cpu.declared_exits_z80()
        self.pending = None

    # ---- memory ----

    def loaded_byte(self, addr):
        """The byte of the binary at runtime address addr, or None if
        nothing's loaded there."""
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(addr & 0xffff))
        if binary_addr is None:
            return None
        return self.memory_binary[binary_addr]

    def is_loaded(self, addr):
        return self.loaded_byte(addr) is not None

    def in_window(self, addr):
        """Whether addr is after the call, where the data and the code the
        subroutine returns to can be: from the call's return address, for
        WINDOW bytes (and two more, for the code after the data), but not
        as far as the subroutine itself."""
        end = self.after + WINDOW + 2
        if self.target > self.call_addr:
            end = min(end, self.target)
        return self.after <= addr < end

    def in_stack(self, addr):
        """Whether addr is in the stack (see _stack_pointer())."""
        return self.sp0 - _STACK_SIZE <= addr < self.sp0 + 0x10

    def read(self, addr, computed=True):
        """A data read of the byte at addr (None if it isn't known):
        'computed' if the code worked out the address (through a register
        pair or index register), so that if it's after the call, it's data
        that the subroutine uses (not, e.g., 'ld a,(nn)' for a byte that
        happens to be there)."""
        if addr is None:
            return None
        addr &= 0xffff
        if computed and self.in_window(addr) and addr < self.after + WINDOW:
            self.data_end = max(self.data_end, addr + 1)
        if addr in (self.sp0 - 2, self.sp0 - 1):
            # (The return address, read through SP)
            self.touched = True
        if addr in self.written:
            value = self.written[addr]
            return value if isinstance(value, int) else None
        if self.in_stack(addr):
            # (The stack, other than what the code pushed: the caller's)
            return None
        if any(start <= addr < end for start, end in self.io_ranges):
            return None
        return self.loaded_byte(addr)

    def write(self, addr, value):
        """Write a byte (or None, if it isn't known) at addr (None if it
        isn't known: nothing the code wrote, other than on the stack, is
        then known)."""
        if addr is None:
            for written_addr in [a for a in self.written if not self.in_stack(a)]:
                self.written[written_addr] = None
            return
        self.written[addr & 0xffff] = value

    # ---- the stack ----

    def push_bytes(self, hi, lo):
        self.sp = (self.sp - 1) & 0xffff
        self.written[self.sp] = hi
        self.sp = (self.sp - 1) & 0xffff
        self.written[self.sp] = lo

    def pop_bytes(self):
        """The two bytes on the top of the stack, (high, low), popped."""
        if self.sp >= self.base:
            self.stop("unknown", "pops more than was pushed")
        if self.sp >= self.sp0 - 2:
            self.touched = True
        lo = self.written.get(self.sp)
        hi = self.written.get((self.sp + 1) & 0xffff)
        self.sp = (self.sp + 2) & 0xffff
        return hi, lo

    def push16(self, value):
        self.push_bytes(None if value is None else value >> 8, None if value is None else value & 0xff)

    def pop16(self):
        hi, lo = self.pop_bytes()
        return lo | hi << 8 if isinstance(lo, int) and isinstance(hi, int) else None

    def set_sp(self, value):
        """Set SP: to a value on the stack (e.g. one worked out from SP, or
        saved from it), or else to somewhere new (e.g. from 'ld
        sp,(saved_sp)', which isn't known), which is then the stack, below
        which the subroutine can't return (see follow_call())."""
        if value is not None and self.sp0 - _STACK_SIZE // 2 <= value <= self.sp0:
            self.sp = value
            return
        self.stack_reset = True
        self.base = self.sp = self.sp0 - _STACK_SIZE // 2
        for addr in range(self.base - _STACK_SIZE // 2, self.base):
            self.written.pop(addr, None)

    # ---- registers ----

    def get16(self, pair):
        if pair == "sp":
            return self.sp
        hi, lo = _PAIRS[pair]
        h, l = self.state[hi], self.state[lo]
        return None if h is None or l is None else h << 8 | l

    def set16(self, pair, value):
        if pair == "sp":
            self.set_sp(value)
            return
        hi, lo = _PAIRS[pair]
        self.state[hi] = None if value is None else (value >> 8) & 0xff
        self.state[lo] = None if value is None else value & 0xff

    def flags_value(self):
        """What PUSH AF pushes for the flags: ('f', the flags' values)."""
        return ("f", tuple(self.state[flag] for _, flag in _FLAG_BITS))

    def set_flags(self, value):
        """The flags, from what POP AF pops: what PUSH AF pushed (see
        flags_value()), or a byte (bit 7 is S, and so on), or None."""
        if isinstance(value, tuple):
            for (_, flag), v in zip(_FLAG_BITS, value[1]):
                self.state[flag] = v
            return
        for bit, flag in _FLAG_BITS:
            self.state[flag] = None if value is None else bool(value & 1 << bit)

    def forget_flags(self):
        for flag in cpuz80state.FLAGS:
            self.state[flag] = None

    # ---- stopping, and the way on ----

    def stop(self, outcome, reason=None, continuation=None):
        if outcome == "unknown" and self.stack_reset and self.touched:
            # (It can't return the usual way, see follow_call())
            outcome = "no_return"
        raise _Stop(Result(outcome, self.touched, continuation, self.data_end, reason))

    def fork(self):
        """A copy of this way through the code, to follow separately."""
        other = _Follower.__new__(_Follower)
        other.__dict__.update(self.__dict__)
        other.state = self.state.copy()
        other.written = dict(self.written)
        return other

    def go_to(self, dest, computed=False):
        """A jump, call or return to runtime address dest. If it's after the
        call (see in_window()) and 'computed' (a return, or a jump through
        a register, whose address the code worked out): if it's the call's
        return address (with anything on the stack, e.g. registers it saves
        for the caller), or later on, with the stack as it was before the
        call, the subroutine has returned there. (A return there with
        something else on the stack isn't followed. A call or jump to a
        fixed address there is followed as code, e.g. of a subroutine it
        calls that's between the call and the subroutine, as is a return to
        after a call that it made, or to code it has run already.)"""
        if dest is None:
            self.stop("unknown", "a jump to an address that isn't known")
        dest &= 0xffff
        if computed and self.in_window(dest) and dest not in self.executed and dest not in self.call_returns:
            if dest == self.after or self.sp == self.sp0:
                self.stop("return", continuation=dest)
            self.stop("unknown", "a jump to after the call, with something else on the stack")
        self.pc = dest

    def run(self):
        """Follow this way through the code (from self.pc, or first going to
        self.pending, a way on that a copy was made to follow), and return
        its Result."""
        try:
            if self.pending is not None:
                dest, self.pending = self.pending, None
                self.go_to(dest)
            while self.budget[0] > 0:
                self.budget[0] -= 1
                self.step()
                if self.touched:
                    self.touched_any[0] = True
                elif not self.touched_any[0] and self.budget[0] <= self.untouched_budget:
                    self.stop("unknown", "doesn't use its return address")
            self.stop("unknown", "too many instructions")
        except _Stop as e:
            return e.result

    def choose(self, met_way, unmet_way, set_condition, prefer_met):
        """At a jump, call or return whose condition isn't known: follow
        both ways, with met_way(follower) in a copy (and the condition taken
        to be met there, with set_condition(follower, True)), and
        unmet_way(follower) here (with the condition taken not to be met).
        But if there are 'max_paths' ways already, only one is followed: the
        one met_way() takes if 'prefer_met' (e.g. a return), otherwise the
        other, so that it's followed to the end if it can be."""
        if self.paths < self.max_paths:
            other = self.fork()
            set_condition(other, True)
            other.pending = met_way
            self.todo.append(other)
            self.paths += 1
            set_condition(self, False)
            unmet_way(self)
            return
        set_condition(self, prefer_met)
        if prefer_met:
            self.go_to(met_way)
        else:
            unmet_way(self)

    def external_call(self, dest):
        """A call to code outside the binary (see follow_call())."""
        preserved = self.declared.get(dest, set())
        for name in cpuz80state.ALL:
            if name != "sp" and name not in preserved:
                self.state[name] = None

    def call(self, dest, following):
        """A call (or RST) to dest that returns to 'following'."""
        hook = self.hooks.get(dest)
        if hook is not None and hook != self.cpu._inline_data_call:
            # (One found to use the data after the call can be followed)
            self.stop("unknown", "a call to a subroutine with a hook")
        if not self.is_loaded(dest):
            self.external_call(dest)
            self.pc = following
            return
        self.push16(following)
        self.call_returns.add(following)
        self.go_to(dest)

    # ---- running an instruction ----

    def step(self):
        import analysisz80
        import cpuz80
        cpu = self.cpu
        pc = self.pc
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(pc))
        if binary_addr is None or self.memory_binary[binary_addr] is None:
            # (A jump to code outside the binary, e.g. 'jp rom_routine' at the
            # end of a subroutine: it returns to the caller)
            if pc in self.hooks:
                self.stop("unknown", "a jump to a subroutine with a hook")
            self.external_call(pc)
            self.go_to(self.pop16(), computed=True)
            return
        c = cpu.opcode_at(binary_addr)
        if c is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr, c.length()):
            self.stop("unknown", "runs into code that isn't known")
        length = c.length()
        if any((pc + i) & 0xffff in self.written for i in range(length)):
            self.stop("unknown", "runs into code that it changed")
        self.executed.add(pc)
        following = (pc + length) & 0xffff
        mnemonic = c.mnemonic
        text = _text(c)
        if len(c.key) == 3:
            # (DD CB d op: the displacement)
            operands = [self.memory_binary[binary_addr + 2]]
        else:
            operands = [self.memory_binary[binary_addr + i] for i in range(len(c.key), length)]
        state = self.state
        cond = analysisz80.condition(c)

        def met():
            """Whether the condition is met: True, False, or None if it
            isn't known."""
            if cond is None:
                return True
            if cond == "djnz":
                b = state["b"]
                return None if b is None else b != 0
            flag, value = cond
            v = state[flag]
            return None if v is None else v == value

        def set_condition(follower, is_met):
            """Record in the follower that the condition is met (or not)."""
            if cond is not None and cond != "djnz":
                flag, value = cond
                follower.state[flag] = value if is_met else not value

        def go_on(follower):
            follower.pc = following

        # The way on
        if c.kind in (cpuz80.FLOW_JP, cpuz80.FLOW_JR):
            self.go_to(c.target(binary_addr))
            return
        if c.kind in (cpuz80.FLOW_JP_CC, cpuz80.FLOW_JR_CC):
            if cond == "djnz":
                b = state["b"]
                state["b"] = None if b is None else (b - 1) & 0xff
            dest = c.target(binary_addr)
            is_met = met()
            if is_met is None:
                # (One way, if only one is followed: to code this hasn't
                # been to, if only one has, e.g. out of a loop; otherwise on)
                self.choose(dest, go_on, set_condition, dest not in self.executed and following in self.executed)
            elif is_met:
                self.go_to(dest)
            else:
                self.pc = following
            return
        if c.kind in (cpuz80.FLOW_CALL, cpuz80.FLOW_RST):
            dest = c.target(binary_addr)
            is_met = met()
            if is_met is None:
                # (The call in a copy, as a jump with the return address
                # pushed)
                def call_way(follower):
                    follower.call(dest, following)
                self.choose_call(call_way, go_on, set_condition)
            elif is_met:
                self.call(dest, following)
            else:
                self.pc = following
            return
        if c.kind == cpuz80.FLOW_JP_IND:
            self.go_to(self.get16(text[1:-1]), computed=True)
            return
        if mnemonic in ("reti", "retn", "halt"):
            self.stop("unknown", "an instruction that isn't followed (%s)" % mnemonic)
        if mnemonic == "ret":
            is_met = met()
            if is_met is None:
                def return_way(follower):
                    follower.go_to(follower.pop16(), computed=True)
                self.choose_call(return_way, go_on, set_condition, prefer_met=True)
            elif is_met:
                self.go_to(self.pop16(), computed=True)
            else:
                self.pc = following
            return

        self.pc = following

        # The stack
        if mnemonic == "push":
            if text == "af":
                self.push_bytes(state["a"], self.flags_value())
            else:
                self.push16(self.get16(text))
            return
        if mnemonic == "pop":
            if text == "af":
                a, f = self.pop_bytes()
                state["a"] = a if isinstance(a, int) else None
                self.set_flags(f)
            else:
                self.set16(text, self.pop16())
            return
        if mnemonic == "ex" and text.startswith("(sp),"):
            pair = text[5:]
            top = self.pop16()
            self.push16(self.get16(pair))
            self.set16(pair, top)
            return
        if mnemonic in ("inc", "dec") and text == "sp":
            self.sp = (self.sp + (1 if mnemonic == "inc" else -1)) & 0xffff
            return
        if mnemonic == "ld" and text.startswith("sp,"):
            source = text[3:]
            if source in _PAIRS:
                self.set_sp(self.get16(source))
            elif source == "NNNN":
                self.set_sp(operands[0] | operands[1] << 8)
            else:
                addr = operands[0] | operands[1] << 8
                lo, hi = self.read(addr, False), self.read(addr + 1, False)
                self.set_sp(None if lo is None or hi is None else lo | hi << 8)
            return

        # The block instructions
        if mnemonic in ("ldi", "ldd", "ldir", "lddr") + _BLOCK_COMPARE + _BLOCK_IN + _BLOCK_OUT:
            self.block(mnemonic)
            return
        if mnemonic in ("rld", "rrd"):
            hl = self.get16("hl")
            a, m = state["a"], self.read(hl)
            if a is None or m is None:
                state["a"] = None
                self.write(hl, None)
                self.forget_flags()
                return
            if mnemonic == "rld":
                state["a"], m = (a & 0xf0) | (m >> 4), ((m << 4) | (a & 0x0f)) & 0xff
            else:
                state["a"], m = (a & 0xf0) | (m & 0x0f), ((a & 0x0f) << 4) | (m >> 4)
            self.write(hl, m)
            # (The flags are as for 'or a', with the carry as it was)
            carry = state["cy"]
            cpuz80state.update_state(state, (0xb7,), [], None)
            state["cy"] = carry
            return

        # Memory
        memory = _MEMORY.search(text)
        if memory is not None:
            where = memory.group(1)
            computed = True
            if where in ("hl", "bc", "de"):
                addr = self.get16(where)
            elif where == "IDX":
                index = c.part(cpuz80.Index)
                base = self.get16(index.register)
                d = self.memory_binary[binary_addr + index.offset]
                addr = None if base is None else (base + (d - 256 if d >= 128 else d)) & 0xffff
            else:
                part = c.part(cpuz80.Addr)
                addr = self.memory_binary[binary_addr + part.offset] | self.memory_binary[binary_addr + part.offset + 1] << 8
                computed = False
            self.memory_instruction(c, mnemonic, text, memory, addr, computed, operands)
            return

        # Everything else only uses the registers (and SP, for 'add hl,sp')
        state["sp"] = self.sp
        cpuz80state.update_state(state, c.key, operands, following)
        state["sp"] = None
        state.block_end = False

    def choose_call(self, met_way, unmet_way, set_condition, prefer_met=False):
        """choose() for a conditional call or return, whose met way isn't
        just a jump: met_way(follower) does it."""
        if self.paths < self.max_paths:
            other = self.fork()
            set_condition(other, False)
            other.pending = self.pc_after(unmet_way)
            self.todo.append(other)
            self.paths += 1
            set_condition(self, True)
            met_way(self)
            return
        set_condition(self, prefer_met)
        if prefer_met:
            met_way(self)
        else:
            unmet_way(self)

    def pc_after(self, way):
        """Where way(follower) (which only sets follower.pc) goes."""
        saved = self.pc
        way(self)
        result, self.pc = self.pc, saved
        return result

    def block(self, mnemonic):
        """A block instruction: LDI, CPI, INI, OUTI and the like, and those
        that repeat (e.g. LDIR), as far as what's known allows (with what
        it changes taken not to be known otherwise)."""
        state = self.state
        step = 1 if mnemonic[-1] == "i" or mnemonic[-2:] == "ir" else -1
        repeats = mnemonic.endswith("r")
        counter = "b" if mnemonic in _BLOCK_IN + _BLOCK_OUT else "bc"
        if mnemonic in ("ldir", "lddr"):
            hl, de, count = self.get16("hl"), self.get16("de"), self.get16("bc")
            if count is not None and not 0 < count <= 0x100:
                # (A long copy, e.g. to clear the screen: what it writes
                # isn't followed)
                count = count or 0x10000
                self.write(None, None)
                self.set16("hl", None if hl is None else hl + step * count)
                self.set16("de", None if de is None else de + step * count)
                self.set16("bc", 0)
                state["hc"] = state["n"] = state["pv"] = False
                return
        while True:
            hl = self.get16("hl")
            count = state["b"] if counter == "b" else self.get16("bc")
            if mnemonic in ("ldi", "ldd", "ldir", "lddr"):
                de = self.get16("de")
                value = self.read(hl)
                self.write(de, value)
                if de is None:
                    self.write(None, None)
                self.set16("de", None if de is None else de + step)
            elif mnemonic in _BLOCK_COMPARE:
                value = self.read(hl)
            elif mnemonic in _BLOCK_IN:
                self.write(hl, None)
            else:
                self.read(hl)
            self.set16("hl", None if hl is None else hl + step)
            if count is not None:
                count = (count - 1) & (0xff if counter == "b" else 0xffff)
            if counter == "b":
                state["b"] = count
            else:
                self.set16("bc", count)
            if mnemonic in _BLOCK_COMPARE:
                a = state["a"]
                found = None if a is None or value is None else a == value
                state["z"] = found
                state["n"] = True
                state["s"] = state["hc"] = None
                state["pv"] = None if count is None else count != 0
            elif mnemonic in _BLOCK_IN + _BLOCK_OUT:
                self.forget_flags()
                state["z"] = None if count is None else count == 0
            else:
                state["hc"] = state["n"] = False
                state["pv"] = None if count is None else count != 0
            if not repeats:
                return
            if count is None or (mnemonic in _BLOCK_COMPARE and found is None):
                # (How many times it repeats isn't known: what it reads and
                # writes isn't known either)
                if mnemonic in ("ldir", "lddr") + _BLOCK_IN:
                    self.write(None, None)
                for name in ("h", "l", "d", "e", "b", "c") if mnemonic in ("ldir", "lddr") else ("h", "l", "b", "c"):
                    state[name] = None
                if mnemonic in _BLOCK_COMPARE:
                    state["z"] = state["pv"] = None
                return
            if count == 0 or (mnemonic in _BLOCK_COMPARE and found):
                return
            if self.budget[0] <= 0:
                self.stop("unknown", "too many instructions")
            self.budget[0] -= 1

    def memory_instruction(self, c, mnemonic, text, memory, addr, computed, operands):
        """An instruction with an operand in memory (see step()), at addr
        (None if it isn't known)."""
        state = self.state
        if mnemonic == "ld":
            if text.startswith("("):
                # (A store)
                source = text[memory.end() + 1:]
                if source == "N":
                    self.write(addr, operands[-1])
                elif source in _PAIRS or source == "sp":
                    value = self.get16(source)
                    self.write(addr, None if value is None else value & 0xff)
                    self.write(None if addr is None else addr + 1, None if value is None else value >> 8)
                else:
                    self.write(addr, state[source])
                return
            dest = text[:text.index(",")]
            if dest in _PAIRS:
                lo = self.read(addr, computed)
                hi = self.read(None if addr is None else addr + 1, computed)
                self.set16(dest, None if lo is None or hi is None else lo | hi << 8)
            else:
                state[dest] = self.read(addr, computed)
            return
        value = self.read(addr, computed)
        if mnemonic in _ALU:
            # (As the instruction with an immediate value, or with (HL) if the
            # value isn't known)
            y = _ALU.index(mnemonic)
            if value is None:
                cpuz80state.update_state(state, (0x86 | y << 3,), [], None)
            else:
                cpuz80state.update_state(state, (0xc6 | y << 3,), [value], None)
            return
        if mnemonic in ("inc", "dec") or mnemonic in _CB or mnemonic in ("bit", "res", "set"):
            # (Worked out in A, in a copy of the state)
            scratch = state.copy()
            scratch["a"] = value
            if mnemonic in ("inc", "dec"):
                cpuz80state.update_state(scratch, (0x3c if mnemonic == "inc" else 0x3d,), [], None)
            else:
                op = c.key[-1] if len(c.key) == 3 else c.key[1]
                cpuz80state.update_state(scratch, (0xcb, (op & 0xf8) | 7), [], None)
            for flag in cpuz80state.FLAGS:
                state[flag] = scratch[flag]
            if mnemonic != "bit":
                self.write(addr, scratch["a"])
                if len(c.key) == 3 and c.key[-1] & 7 != 6:
                    # (DD CB d op, which also copies the result to a register)
                    state[cpuz80state.R[c.key[-1] & 7]] = scratch["a"]
            return
        self.stop("unknown", "an instruction with memory that isn't followed (%s)" % mnemonic)
