"""
Data after a 6502 JSR

Some subroutines use the bytes after the JSR that calls them: e.g. one that
prints the string after the call, which it finds from its return address
on the stack, and then returns after the string. Tracing needs to know
where such a subroutine returns to, or it takes the string to be code.
hook_subroutine() says this for a subroutine (see commands.py); this module
finds it out for those without a hook, by following what the subroutine
does for each call to it (see follow_call()), as far as it can with what's
known: the bytes of the binary, and what the code itself puts in the
registers and memory.

cpu.Cpu.inline_data_hook() uses it while tracing (see
config.set_find_inline_data()).
"""

import memorymanager
import movemanager
import session

# The stack pointer before the JSR (any value would do: what matters is
# where the return address is, relative to it)
_SP_BEFORE_CALL = 0xf0

# How far after the JSR the data can go
WINDOW = 0x100


# The branches: the flag each depends on, and its value when the branch is
# taken (BRA: always)
_BRANCHES = {"bpl": ("n", False), "bmi": ("n", True), "bvc": ("v", False), "bvs": ("v", True),
             "bcc": ("c", False), "bcs": ("c", True), "bne": ("z", False), "beq": ("z", True),
             "bra": (None, None)}


class Result:
    """What follow_call() found for one call.

    'touched' is whether the subroutine used its return address (pulling it,
    or reading it through TSX) before it stopped being followed: if not,
    what it does is the same for every call, since nothing else it could
    see depends on the call. 'outcome' is:

    - 'return': it returned (with RTS, or a jump) to 'continuation' (a
      runtime address) after the call (the instruction after the JSR, or
      later on, with the stack as it was before the call: the bytes from
      the JSR's return address up to there are data);
    - 'no_return': it never returns (it ended with a BRK that doesn't
      return), having read the bytes after the call up to 'data_end'
      (exclusive), if any;
    - 'unknown': it couldn't be followed to the end ('reason' says why).

    'data_end' is the address after the last byte after the call that it
    read (or the JSR's return address, if it read none)."""

    def __init__(self, outcome, touched, continuation=None, data_end=None, reason=None):
        self.outcome = outcome
        self.touched = touched
        self.continuation = continuation
        self.data_end = data_end
        self.reason = reason

    def data_length(self, jsr_runtime_addr):
        """How many bytes of data follow the JSR, from what it found: up to
        where it returns, or else (if it doesn't return) the bytes it read;
        or None if it couldn't be followed."""
        after = jsr_runtime_addr + 3
        if self.outcome == "return":
            return self.continuation - after
        if self.outcome == "no_return":
            return self.data_end - after
        return None

    def __repr__(self):
        return "Result({0}, touched={1}, continuation={2}, data_end={3}, reason={4})".format(
            self.outcome, self.touched, None if self.continuation is None else hex(self.continuation),
            None if self.data_end is None else hex(self.data_end), self.reason)


class _Stop(Exception):
    """Following the code stops: with a Result."""

    def __init__(self, result):
        super().__init__()
        self.result = result


def follow_call(cpu, target, jsr_runtime_addr, max_steps=8000, max_paths=32):
    """Follow what the subroutine at runtime address 'target' does when it's
    called by the JSR at 'jsr_runtime_addr', for at most 'max_steps'
    instructions in all, and return a Result for each way through it (at
    most 'max_paths'), or only the first that returns to the instruction
    after the JSR, if one does (since then the call is taken to return
    there, see cpu.Cpu._inline_data_call()).

    Nothing is known at the start except the return address (on the stack,
    where the JSR puts it) and the bytes of the binary; what the code puts in
    the registers and memory is followed from there. At a branch on
    something that isn't known, both ways are followed. An instruction it
    doesn't follow (RTI, an undocumented opcode), a jump to an address that
    isn't known, or a call to a subroutine with a hook, stops that way (as
    'unknown'). A call to code outside the binary (e.g. an OS routine)
    leaves what its subroutine() declares it preserves (see
    Cpu6502.declared_exits()) and nothing else known in the registers, and
    memory as it was (the code after it relies on what it put there). The
    decimal flag is taken to be clear, if it isn't known."""
    first = _Follower(cpu, target, jsr_runtime_addr)
    todo = [first]
    results = []
    budget = [max_steps]
    while todo:
        follower = todo.pop()
        follower.todo = todo
        follower.budget = budget
        follower.max_paths = max_paths
        follower.paths = len(results) + len(todo) + 1
        result = follower.run()
        if result.outcome == "return" and result.continuation == jsr_runtime_addr + 3:
            return [result]
        results.append(result)
    return results


def touches_return_address(cpu, target, limit=500, memo=None, visiting=frozenset()):
    """Whether the subroutine at runtime address 'target' might use its
    return address, for cpu.Cpu.inline_data_hook(), from its code alone
    (quickly, before following it with follow_call()): whether, following
    its code both ways at each branch, it pulls more than it has pushed
    (e.g. 'pla' at its start), or has a TSX, or calls a subroutine that
    might use its own return address (since where that returns to isn't
    known without following it: e.g. one that prints the string after the
    call to it). (At most 'limit' instructions are looked at in each.)
    'memo' keeps the answers, by address."""
    if memo is None:
        memo = {}
    if target in memo:
        return memo[target]
    result = memo[target] = _touches_return_address(cpu, target, limit, memo, visiting | {target})
    return result

def _touches_return_address(cpu, target, limit, memo, visiting):
    """touches_return_address() for one subroutine."""
    memory_binary = session.current().memory.binary
    seen = set()
    todo = [(target, 0)]
    steps = 0
    while todo and steps < limit:
        pc, depth = todo.pop()
        while steps < limit:
            if (pc, depth) in seen:
                break
            seen.add((pc, depth))
            steps += 1
            binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(pc))
            if binary_addr is None or memory_binary[binary_addr] is None:
                break
            c = cpu.opcodes.get(memory_binary[binary_addr])
            if c is None:
                break
            mnemonic = c.mnemonic.lower()
            following = (pc + c.length()) & 0xffff
            if mnemonic in ("pla", "plx", "ply", "plp"):
                if depth == 0:
                    return True
                depth -= 1
            elif mnemonic in ("pha", "phx", "phy", "php"):
                depth += 1
            elif mnemonic == "tsx":
                return True
            elif mnemonic == "jsr":
                lo, hi = memory_binary[binary_addr + 1], memory_binary[binary_addr + 2]
                if lo is None or hi is None:
                    break
                dest = lo + 256 * hi
                hook = cpu.subroutine_hooks.get(dest)
                if hook is not None:
                    # (One found to use the data after the call to it, which
                    # follow_call() can follow; or one with a hook from the
                    # control file, after which where the code goes isn't
                    # known)
                    if hook == cpu._inline_data_call:
                        return True
                    break
                dest_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(dest))
                if dest not in visiting and dest_binary is not None and memory_binary[dest_binary] is not None:
                    if touches_return_address(cpu, dest, limit, memo, visiting):
                        return True
            elif mnemonic in ("rts", "rti", "brk") or (mnemonic == "jmp" and c.addr_mode != cpu.mode_addr):
                break
            elif mnemonic == "jmp":
                lo, hi = memory_binary[binary_addr + 1], memory_binary[binary_addr + 2]
                if lo is None or hi is None:
                    break
                following = lo + 256 * hi
            elif mnemonic in _BRANCHES:
                offset = memory_binary[binary_addr + 1]
                if offset is None:
                    break
                todo.append(((following + (offset - 256 if offset >= 128 else offset)) & 0xffff, depth))
                if mnemonic == "bra":
                    break
            pc = following
    return False


class _Follower:
    """The state of follow_call() as it goes."""

    def __init__(self, cpu, target, jsr_runtime_addr):
        self.cpu = cpu
        self.jsr = jsr_runtime_addr
        self.target = target
        self.after = jsr_runtime_addr + 3
        self.pc = target
        self.a = self.x = self.y = None
        # (The flags: True, False or None if not known)
        self.flags = {"n": None, "v": None, "d": None, "i": None, "z": None, "c": None}
        # What the code has written (by runtime address): a byte, None if
        # it isn't known, or ('p', flags) for what PHP pushed
        self.written = {}
        # Whether everything in zero page that isn't in 'written' is
        # unknown (after a call to code that may write anywhere there)
        self.zero_page_unknown = False
        # The return address, where JSR puts it
        sp = _SP_BEFORE_CALL
        return_addr = (jsr_runtime_addr + 2) & 0xffff
        self.written[0x100 + sp] = return_addr >> 8
        self.written[0x100 + sp - 1] = return_addr & 0xff
        self.sp = sp - 2
        self.touched = False
        self.executed = set()
        self.data_end = self.after
        self.memory_binary = session.current().memory.binary
        # (The binary's bytes by runtime address, kept for all the follows,
        # since what's loaded where doesn't change while the code is traced)
        self.byte_cache = cpu.__dict__.setdefault("inline_byte_cache", {})
        self.io_ranges = session.current().disassembly.io_ranges
        self.hooks = cpu.subroutine_hooks
        self.declared = cpu.declared_exits()
        self.is_65c02 = "65c02" in type(cpu).__name__.lower()

    # ---- memory ----

    def loaded_byte(self, addr):
        """The byte of the binary at runtime address addr, or None if
        nothing's loaded there."""
        cache = self.byte_cache
        if addr in cache:
            return cache[addr]
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(addr))
        value = None if binary_addr is None else self.memory_binary[binary_addr]
        cache[addr] = value
        return value

    def is_loaded(self, addr):
        return self.loaded_byte(addr) is not None

    def read(self, addr, computed=False):
        """A data read of the byte at addr: 'computed' if the code worked
        out the address (through a pointer, or an operand it wrote), so that
        if it's after the call, it's data that the subroutine uses (not, e.g.,
        'bit $1234' for a byte that happens to be there)."""
        if addr is None:
            return None
        addr &= 0xffff
        if computed and self.in_window(addr) and addr < self.after + WINDOW:
            self.data_end = max(self.data_end, addr + 1)
        if addr in (0x100 + _SP_BEFORE_CALL - 1, 0x100 + _SP_BEFORE_CALL):
            # (The return address, read through TSX)
            self.touched = True
        if addr in self.written:
            value = self.written[addr]
            return value if not isinstance(value, tuple) else None
        if addr < 0x200:
            # (Zero page, other than what the code wrote, isn't known: it's
            # workspace, even if the binary covers it; and the stack, other
            # than what the code pushed, is the caller's)
            return None
        if any(start <= addr < end for start, end in self.io_ranges):
            return None
        return self.loaded_byte(addr)

    def write(self, addr, value):
        if addr is None:
            # (Anywhere: zero page may have changed, but take the stack not to
            # have)
            self.forget_zero_page()
            return
        self.written[addr & 0xffff] = value

    def forget_zero_page(self, addresses=None):
        """Forget what's known about zero page (or the given addresses)."""
        if addresses is None:
            for addr in [a for a in self.written if a < 0x100]:
                del self.written[addr]
            self.zero_page_unknown = True
        else:
            for addr in addresses:
                self.written[addr] = None

    def code_byte(self, addr):
        """A byte of an instruction: what the code wrote there, or the
        binary's."""
        addr &= 0xffff
        if addr in self.written:
            value = self.written[addr]
            return value if isinstance(value, int) else None
        return self.loaded_byte(addr)

    # ---- the stack ----

    def push(self, value):
        self.written[0x100 + self.sp] = value
        self.sp = (self.sp - 1) & 0xff

    def pull(self):
        self.sp = (self.sp + 1) & 0xff
        if self.sp > _SP_BEFORE_CALL:
            self.stop("unknown", "pulls more than was pushed")
        if self.sp >= _SP_BEFORE_CALL - 1:
            self.touched = True
        return self.written.get(0x100 + self.sp)

    # ---- stopping ----

    def stop(self, outcome, reason=None, continuation=None):
        raise _Stop(Result(outcome, self.touched, continuation, self.data_end, reason))

    def fork(self):
        """A copy of this way through the code, to follow separately."""
        other = _Follower.__new__(_Follower)
        other.__dict__.update(self.__dict__)
        other.flags = dict(self.flags)
        other.written = dict(self.written)
        return other

    def set_nz(self, value):
        if value is None:
            self.flags["n"] = self.flags["z"] = None
        else:
            self.flags["n"] = value >= 0x80
            self.flags["z"] = value == 0

    # ---- control ----

    def go_to(self, dest, computed=False):
        """A jump, branch or return to runtime address dest. If it's after
        the call (see in_window()) and 'computed' (an RTS or an indirect
        jump, whose address the code worked out): if it's the JSR's return
        address (with anything on the stack, e.g. registers it saves for the
        caller), or later on, with the stack as it was before the call, the
        subroutine has returned there. (A return there with something else
        on the stack isn't followed. A JSR, JMP or branch to a fixed address
        there is followed as code, e.g. of a subroutine it calls that's
        between the call and the subroutine.)"""
        if dest is None:
            self.stop("unknown", "a jump to an address that isn't known")
        dest &= 0xffff
        if computed and self.in_window(dest) and dest not in self.executed:
            if dest == self.after or self.sp == _SP_BEFORE_CALL:
                self.stop("return", continuation=dest)
            self.stop("unknown", "a jump to after the call, with something else on the stack")
        self.pc = dest

    def in_window(self, addr):
        """Whether addr is after the call, where the data and the code the
        subroutine returns to can be: from the JSR's return address, for
        WINDOW bytes (and two more, for the code after the data), but not
        as far as the subroutine itself."""
        end = self.after + WINDOW + 2
        if self.target > self.jsr:
            end = min(end, self.target)
        return self.after <= addr < end

    def run(self):
        """Follow this way through the code (from self.pc, or first going to
        self.pending, a branch's target), and return its Result."""
        try:
            pending = getattr(self, "pending", None)
            if pending is not None:
                self.pending = None
                self.go_to(pending)
            while self.budget[0] > 0:
                self.budget[0] -= 1
                self.step()
            self.stop("unknown", "too many instructions")
        except _Stop as e:
            return e.result

    def computed(self, c, pc):
        """Whether the address the instruction at pc uses is worked out by
        the code: through a pointer, or in an operand the code wrote."""
        cpu = self.cpu
        return (c.addr_mode in (cpu.mode_indirect_indexed, cpu.mode_indexed_indirect, cpu.mode_indirect_zp)
                or (pc + 1) & 0xffff in self.written or (pc + 2) & 0xffff in self.written)

    def operand_address(self, c, pc):
        """The address the instruction at pc uses (None if not known), for
        a mode that uses memory; for immediate, ('imm', value)."""
        cpu = self.cpu
        mode = c.addr_mode
        b1 = self.code_byte(pc + 1)
        if mode == cpu.mode_immediate:
            return ("imm", b1)
        if b1 is None:
            return None
        if mode == cpu.mode_zp:
            return b1
        if mode in (cpu.mode_zp_indexed_x, cpu.mode_zp_indexed_y):
            index = self.x if mode == cpu.mode_zp_indexed_x else self.y
            return None if index is None else (b1 + index) & 0xff
        if mode == cpu.mode_indexed_indirect:
            if self.x is None:
                return None
            ptr = (b1 + self.x) & 0xff
            lo, hi = self.read(ptr), self.read((ptr + 1) & 0xff)
            return None if lo is None or hi is None else lo + 256 * hi
        if mode in (cpu.mode_indirect_indexed, cpu.mode_indirect_zp):
            lo, hi = self.read(b1), self.read((b1 + 1) & 0xff)
            if lo is None or hi is None:
                return None
            if mode == cpu.mode_indirect_zp:
                return lo + 256 * hi
            return None if self.y is None else (lo + 256 * hi + self.y) & 0xffff
        b2 = self.code_byte(pc + 2)
        if b2 is None:
            return None
        base = b1 + 256 * b2
        if mode == cpu.mode_addr:
            return base
        if mode in (cpu.mode_abs_indexed_x, cpu.mode_abs_indexed_y):
            index = self.x if mode == cpu.mode_abs_indexed_x else self.y
            return None if index is None else (base + index) & 0xffff
        return None

    def step(self):
        cpu = self.cpu
        pc = self.pc
        opcode = self.code_byte(pc)
        if opcode is None and not self.is_loaded(pc) and pc not in self.written:
            # (A jump to code outside the binary, e.g. 'jmp OSBYTE' at the
            # end of a subroutine: it returns to the caller)
            if pc in self.hooks:
                self.stop("unknown", "a jump to a subroutine with a hook")
            self.external_call(pc)
            self.op_rts_return()
            return
        if opcode is None:
            self.stop("unknown", "runs into code that isn't known")
        c = cpu.opcodes.get(opcode)
        if c is None:
            self.stop("unknown", "an opcode that isn't traced")
        self.executed.add(pc)
        mnemonic = c.mnemonic.lower()
        length = c.length()
        following = (pc + length) & 0xffff
        mode = c.addr_mode
        flags = self.flags

        handler = getattr(self, "op_" + mnemonic, None)
        branch = _BRANCHES.get(mnemonic)
        if branch is not None:
            offset = self.code_byte(pc + 1)
            if offset is None:
                self.stop("unknown", "a branch whose offset isn't known")
            dest = (following + (offset - 256 if offset >= 128 else offset)) & 0xffff
            flag_name, when = branch
            known = True if flag_name is None else self.flags[flag_name]
            if known is None:
                # (Both ways: the branch is taken in a copy)
                if self.paths >= self.max_paths:
                    self.stop("unknown", "too many ways through the code")
                other = self.fork()
                other.flags[flag_name] = when
                other.pending = dest
                self.todo.append(other)
                self.paths += 1
                self.flags[flag_name] = not when
                self.pc = following
                return
            taken = flag_name is None or known == when
            if taken:
                self.go_to(dest)
            else:
                self.pc = following
            return
        if mnemonic == "jmp":
            if mode == cpu.mode_addr:
                lo, hi = self.code_byte(pc + 1), self.code_byte(pc + 2)
                self.go_to(None if lo is None or hi is None else lo + 256 * hi)
                return
            lo, hi = self.code_byte(pc + 1), self.code_byte(pc + 2)
            if lo is None or hi is None:
                self.stop("unknown", "an indirect jump whose address isn't known")
            ptr = lo + 256 * hi
            if mode == cpu.mode_indexed_abs:
                if self.x is None:
                    self.stop("unknown", "an indirect jump whose address isn't known")
                ptr = (ptr + self.x) & 0xffff
                ptr_hi = (ptr + 1) & 0xffff
            elif not self.is_65c02 and (ptr & 0xff) == 0xff:
                # (The NMOS 6502 doesn't carry into the high byte)
                ptr_hi = ptr & 0xff00
            else:
                ptr_hi = (ptr + 1) & 0xffff
            lo, hi = self.read(ptr), self.read(ptr_hi)
            self.go_to(None if lo is None or hi is None else lo + 256 * hi, computed=True)
            return
        if mnemonic == "jsr":
            lo, hi = self.code_byte(pc + 1), self.code_byte(pc + 2)
            if lo is None or hi is None:
                self.stop("unknown", "a call to an address that isn't known")
            dest = lo + 256 * hi
            if dest in self.hooks and self.hooks[dest] != self.cpu._inline_data_call:
                # (One found to use the data after the call can be followed)
                self.stop("unknown", "a call to a subroutine with a hook")
            if not self.is_loaded(dest):
                self.external_call(dest)
                self.pc = following
                return
            return_addr = (pc + 2) & 0xffff
            self.push(return_addr >> 8)
            self.push(return_addr & 0xff)
            self.go_to(dest)
            return
        if mnemonic == "rts":
            self.op_rts_return()
            return
        if mnemonic == "brk":
            binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(pc))
            brk_returns = None if binary_addr is None else cpu.brk_returns(binary_addr)
            if brk_returns is False:
                self.stop("no_return")
            if brk_returns is True:
                self.forget_zero_page()
                self.pc = (pc + 2) & 0xffff
                return
            self.stop("unknown", "a BRK, which may or may not return")
        if handler is None:
            self.stop("unknown", "an instruction that isn't followed ({0})".format(mnemonic))
        handler(c, pc, mode)
        if self.pc == pc:
            self.pc = following

    def op_rts_return(self):
        """RTS: pull the address and go there (plus one)."""
        lo = self.pull()
        hi = self.pull()
        if not isinstance(lo, int) or not isinstance(hi, int):
            self.stop("unknown", "a return to an address that isn't known")
        self.go_to((lo + 256 * hi + 1) & 0xffff, computed=True)

    def external_call(self, dest):
        """A call to code outside the binary (see follow_call())."""
        declared = self.declared.get(dest)
        preserved, values, zero_page = declared if declared is not None else (set(), {}, None)
        if "a" not in preserved:
            self.a = None
        if "x" not in preserved:
            self.x = None
        if "y" not in preserved:
            self.y = None
        for name in self.flags:
            if name in values:
                self.flags[name] = bool(values[name])
            elif name not in preserved:
                self.flags[name] = None
        # (Memory is taken to be as it was: the code after the call relies on
        # what it put there, so the routine can't change it, whatever it's
        # declared to write. E.g. a filing system ROM keeps a pointer in
        # zero page that OSASCI could change, but doesn't.)

    # ---- operands ----

    def value(self, c, pc, mode):
        """The value an instruction reads: its immediate operand, A (for
        the accumulator mode) or the byte at its address."""
        if mode == self.cpu.mode_accumulator or mode == self.cpu.mode_implied:
            return self.a
        addr = self.operand_address(c, pc)
        if isinstance(addr, tuple):
            return addr[1]
        return self.read(addr, self.computed(c, pc))

    def store(self, c, pc, value):
        addr = self.operand_address(c, pc)
        if addr is None:
            # (Somewhere it isn't known: with an absolute address and an index
            # that isn't known, somewhere in the 256 bytes from the address,
            # which may not include zero page)
            cpu = self.cpu
            if c.addr_mode in (cpu.mode_abs_indexed_x, cpu.mode_abs_indexed_y):
                lo, hi = self.code_byte(pc + 1), self.code_byte(pc + 2)
                if lo is not None and hi is not None and lo + 256 * hi >= 0x100:
                    base = lo + 256 * hi
                    for a in [a for a in self.written if base <= a <= base + 0xff]:
                        self.written[a] = None
                    return
        self.write(addr, value)

    def read_modify_write(self, c, pc, mode, fn):
        """ASL, ROL, INC etc.: fn(value) gives (result, carry or None for
        unchanged)."""
        if mode in (self.cpu.mode_accumulator, self.cpu.mode_implied):
            result, carry = fn(self.a)
            self.a = result
        else:
            addr = self.operand_address(c, pc)
            result, carry = fn(self.read(addr, self.computed(c, pc)))
            self.write(addr, result)
        self.set_nz(result)
        if carry != "keep":
            self.flags["c"] = carry

    # ---- instructions ----

    def op_lda(self, c, pc, mode):
        self.a = self.value(c, pc, mode)
        self.set_nz(self.a)

    def op_ldx(self, c, pc, mode):
        self.x = self.value(c, pc, mode)
        self.set_nz(self.x)

    def op_ldy(self, c, pc, mode):
        self.y = self.value(c, pc, mode)
        self.set_nz(self.y)

    def op_sta(self, c, pc, mode):
        self.store(c, pc, self.a)

    def op_stx(self, c, pc, mode):
        self.store(c, pc, self.x)

    def op_sty(self, c, pc, mode):
        self.store(c, pc, self.y)

    def op_stz(self, c, pc, mode):
        self.store(c, pc, 0)

    def op_tax(self, c, pc, mode):
        self.x = self.a
        self.set_nz(self.x)

    def op_tay(self, c, pc, mode):
        self.y = self.a
        self.set_nz(self.y)

    def op_txa(self, c, pc, mode):
        self.a = self.x
        self.set_nz(self.a)

    def op_tya(self, c, pc, mode):
        self.a = self.y
        self.set_nz(self.a)

    def op_tsx(self, c, pc, mode):
        self.x = self.sp
        self.set_nz(self.x)

    def op_txs(self, c, pc, mode):
        if self.x is None:
            self.stop("unknown", "TXS with X not known")
        self.sp = self.x

    def _incdec(self, value, delta):
        return None if value is None else (value + delta) & 0xff

    def op_inx(self, c, pc, mode):
        self.x = self._incdec(self.x, 1)
        self.set_nz(self.x)

    def op_iny(self, c, pc, mode):
        self.y = self._incdec(self.y, 1)
        self.set_nz(self.y)

    def op_dex(self, c, pc, mode):
        self.x = self._incdec(self.x, -1)
        self.set_nz(self.x)

    def op_dey(self, c, pc, mode):
        self.y = self._incdec(self.y, -1)
        self.set_nz(self.y)

    def op_inc(self, c, pc, mode):
        self.read_modify_write(c, pc, mode, lambda v: (self._incdec(v, 1), "keep"))

    def op_dec(self, c, pc, mode):
        self.read_modify_write(c, pc, mode, lambda v: (self._incdec(v, -1), "keep"))

    def op_asl(self, c, pc, mode):
        self.read_modify_write(c, pc, mode, lambda v: (None, None) if v is None else ((v << 1) & 0xff, v >= 0x80))

    def op_lsr(self, c, pc, mode):
        self.read_modify_write(c, pc, mode, lambda v: (None, None) if v is None else (v >> 1, bool(v & 1)))

    def op_rol(self, c, pc, mode):
        carry = self.flags["c"]
        self.read_modify_write(c, pc, mode, lambda v: (None, None if v is None else v >= 0x80) if v is None or carry is None else (((v << 1) | int(carry)) & 0xff, v >= 0x80))

    def op_ror(self, c, pc, mode):
        carry = self.flags["c"]
        self.read_modify_write(c, pc, mode, lambda v: (None, None if v is None else bool(v & 1)) if v is None or carry is None else ((v >> 1) | (0x80 if carry else 0), bool(v & 1)))

    def op_and(self, c, pc, mode):
        m = self.value(c, pc, mode)
        if m == 0 or self.a == 0:
            self.a = 0
        else:
            self.a = None if m is None or self.a is None else self.a & m
        self.set_nz(self.a)

    def op_ora(self, c, pc, mode):
        m = self.value(c, pc, mode)
        if m == 0xff or self.a == 0xff:
            self.a = 0xff
        else:
            self.a = None if m is None or self.a is None else self.a | m
        self.set_nz(self.a)

    def op_eor(self, c, pc, mode):
        m = self.value(c, pc, mode)
        self.a = None if m is None or self.a is None else self.a ^ m
        self.set_nz(self.a)

    def _add(self, m):
        if self.flags["d"]:
            self.stop("unknown", "ADC or SBC in decimal mode")
        a, carry = self.a, self.flags["c"]
        if a is None or m is None or carry is None:
            self.a = None
            self.flags["c"] = self.flags["v"] = None
            self.set_nz(None)
            return
        total = a + m + int(carry)
        result = total & 0xff
        self.flags["c"] = total > 0xff
        self.flags["v"] = bool((a ^ result) & (m ^ result) & 0x80)
        self.a = result
        self.set_nz(result)

    def op_adc(self, c, pc, mode):
        self._add(self.value(c, pc, mode))

    def op_sbc(self, c, pc, mode):
        m = self.value(c, pc, mode)
        self._add(None if m is None else m ^ 0xff)

    def _compare(self, register, m):
        if register is None or m is None:
            self.flags["c"] = None
            self.set_nz(None)
            return
        self.flags["c"] = register >= m
        self.set_nz((register - m) & 0xff)

    def op_cmp(self, c, pc, mode):
        self._compare(self.a, self.value(c, pc, mode))

    def op_cpx(self, c, pc, mode):
        self._compare(self.x, self.value(c, pc, mode))

    def op_cpy(self, c, pc, mode):
        self._compare(self.y, self.value(c, pc, mode))

    def op_bit(self, c, pc, mode):
        m = self.value(c, pc, mode)
        self.flags["z"] = None if m is None or self.a is None else (m & self.a) == 0
        if mode != self.cpu.mode_immediate:
            self.flags["n"] = None if m is None else m >= 0x80
            self.flags["v"] = None if m is None else bool(m & 0x40)

    def op_trb(self, c, pc, mode):
        addr = self.operand_address(c, pc)
        m = self.read(addr)
        self.flags["z"] = None if m is None or self.a is None else (m & self.a) == 0
        self.write(addr, None if m is None or self.a is None else m & ~self.a & 0xff)

    def op_tsb(self, c, pc, mode):
        addr = self.operand_address(c, pc)
        m = self.read(addr)
        self.flags["z"] = None if m is None or self.a is None else (m & self.a) == 0
        self.write(addr, None if m is None or self.a is None else m | self.a)

    def op_pha(self, c, pc, mode):
        self.push(self.a)

    def op_phx(self, c, pc, mode):
        self.push(self.x)

    def op_phy(self, c, pc, mode):
        self.push(self.y)

    def op_php(self, c, pc, mode):
        self.push(("p", dict(self.flags)))

    def _pulled(self):
        value = self.pull()
        return value if isinstance(value, int) else None

    def op_pla(self, c, pc, mode):
        self.a = self._pulled()
        self.set_nz(self.a)

    def op_plx(self, c, pc, mode):
        self.x = self._pulled()
        self.set_nz(self.x)

    def op_ply(self, c, pc, mode):
        self.y = self._pulled()
        self.set_nz(self.y)

    def op_plp(self, c, pc, mode):
        value = self.pull()
        if isinstance(value, tuple):
            self.flags = dict(value[1])
        elif isinstance(value, int):
            self.flags = {"n": bool(value & 0x80), "v": bool(value & 0x40), "d": bool(value & 0x08),
                          "i": bool(value & 0x04), "z": bool(value & 0x02), "c": bool(value & 0x01)}
        else:
            self.flags = dict.fromkeys(self.flags)

    def op_clc(self, c, pc, mode):
        self.flags["c"] = False

    def op_sec(self, c, pc, mode):
        self.flags["c"] = True

    def op_cli(self, c, pc, mode):
        self.flags["i"] = False

    def op_sei(self, c, pc, mode):
        self.flags["i"] = True

    def op_cld(self, c, pc, mode):
        self.flags["d"] = False

    def op_sed(self, c, pc, mode):
        self.flags["d"] = True

    def op_clv(self, c, pc, mode):
        self.flags["v"] = False

    def op_nop(self, c, pc, mode):
        pass
