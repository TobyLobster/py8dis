"""
Acorn: calls to routines that wrap OSBYTE or OSWORD

Programs often have a routine that sets A (and perhaps Y) and calls OSBYTE
or OSWORD, leaving X (and Y) to the caller, e.g. a key test:

    inkey
        lda #&81
        ldy #&ff
        jsr OSBYTE
        cpx #&ff
        rts

The call to OSBYTE in it is commented as usual, but only with what's known
there ('Read a specific key (or read machine type)'). Each call to such a
routine is commented as the call to OSBYTE or OSWORD it makes, with what the
caller sets up (see comment_wrapper_calls()):

    ldx #inkey_key_space EOR 128 ...
    jsr inkey                       ; Test for SPACE key pressed

A wrapper is a routine (a JSR target in the binary) that starts with loads
of immediate values (LDA, and perhaps LDX and LDY), with A among them, then
JMP OSBYTE (or OSWORD), or JSR then up to three compares with immediate
values (CPX, CPY, CMP) and RTS. A call to it is commented only if what the
caller sets up is known: X (or X and Y for OSWORD, the parameter block's
address), loaded with an immediate value, so that the comment says more
than the call in the routine does. The OS call's hook (acornosbyte.py's
osbyte_hook(), acorn.osword_hook()) does the commenting, from a CPU state
that's the routine's for the registers it sets and the caller's for the
rest: so the caller's LDX gets a constant's name (e.g. a key), or a
parameter block a label and its fields comments, as for a direct call. What
the OS call returns isn't commented at the caller (the routine may change
it before it returns).
"""

import classification
import memorymanager
import movemanager
import session
from memorymanager import BinaryAddr, RuntimeAddr

# The OS calls whose wrappers are looked for, and the registers a call to
# one needs from the caller, at least one of which must be known
_WRAPPED = {0xfff4: "x", 0xfff1: "xy"}

# The most compares between the JSR and the RTS
_MAX_COMPARES = 3


class _Mixed:
    """A CpuStateDisposition-like view: the registers in 'inner' (e.g. 'ay')
    from one disposition (the routine's), the rest from another (the
    caller's); flags from the routine's."""

    def __init__(self, inner_disposition, outer_disposition, inner):
        self.inner_disposition = inner_disposition
        self.outer_disposition = outer_disposition
        self.inner = inner

    def __getitem__(self, key):
        if key in "axy" and key not in self.inner:
            return self.outer_disposition[key]
        return self.inner_disposition[key]


class _MixedState:
    """A CpuState-like view for a hook (see find_subroutine_calls()): the
    routine's state before its OS call, for the registers it sets, and the
    caller's before the call to it, for the rest. Where registers are next
    used isn't known (what the OS call returns isn't commented)."""

    def __init__(self, inner_state, outer_state, inner):
        self.optimistic = _Mixed(inner_state.optimistic, outer_state.optimistic, inner)
        self.pessimistic = _Mixed(inner_state.pessimistic, outer_state.pessimistic, inner)
        self.next_use = {'a': None, 'x': None, 'y': None}
        self.next_instruction = None
        self.always_branch = False


def _wrapper(cpu, start):
    """If the routine at start (a binary address) wraps an OS call (see the
    module's docs), (the OS call's runtime address, the registers the
    routine sets, the binary address of its JSR or JMP), else None."""
    sets = ""
    binary_addr = start
    while True:
        c = classification.get_classification(binary_addr)
        if not isinstance(c, cpu.Opcode):
            return None
        mnemonic = c.mnemonic.lower()
        if mnemonic in ("lda", "ldx", "ldy") and "#" in c.instruction_template:
            if mnemonic[2] in sets:
                return None
            sets += mnemonic[2]
            binary_addr += c.length()
            continue
        break
    if "a" not in sets or mnemonic not in ("jsr", "jmp") or "(" in c.instruction_template:
        return None
    memory_binary = session.current().memory.binary
    target = memory_binary[binary_addr + 1] | memory_binary[binary_addr + 2] << 8
    if target not in _WRAPPED:
        return None
    call_addr = binary_addr
    if mnemonic == "jsr":
        binary_addr += c.length()
        for _ in range(_MAX_COMPARES + 1):
            c = classification.get_classification(binary_addr)
            if not isinstance(c, cpu.Opcode):
                return None
            mnemonic = c.mnemonic.lower()
            if mnemonic == "rts":
                break
            if mnemonic not in ("cmp", "cpx", "cpy") or "#" not in c.instruction_template:
                return None
            binary_addr += c.length()
        else:
            return None
    return target, sets, call_addr


def comment_wrapper_calls():
    """Comment each call to a routine that wraps OSBYTE or OSWORD as the OS
    call it makes (see the module's docs). (An analysis hook, run once the
    code has been traced: acorn.mos_labels() adds it.)"""
    cpu = session.current().cpu
    hooks = {sub.runtime_addr: sub for sub in session.current().trace.subroutines_list
             if sub.runtime_addr in _WRAPPED and sub.hook_function is not None}
    if not hooks:
        return
    # The JSRs in the code, by the binary address of their target
    calls = {}
    classifications = session.current().classifications.classifications
    for range_start, range_end in memorymanager.loaded_ranges():
        binary_addr = range_start
        while binary_addr < range_end:
            c = classifications[binary_addr]
            if not isinstance(c, cpu.Opcode):
                binary_addr += 1
                continue
            if c.mnemonic.lower() == "jsr" and cpu.cpu_states[binary_addr] is not None:
                target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
                if target is not None:
                    calls.setdefault(target, []).append(binary_addr)
            binary_addr += c.length()
    for target, callers in sorted(calls.items()):
        wrapper = _wrapper(cpu, target)
        if wrapper is None:
            continue
        os_call, sets, call_addr = wrapper
        if os_call not in hooks:
            continue
        before_call = cpu._before(call_addr)
        if before_call is None or cpu.cpu_states[before_call] is None:
            continue
        inner_state = cpu.cpu_states[before_call]
        needs = [register for register in _WRAPPED[os_call] if register not in sets]
        for caller in callers:
            before = cpu._before(caller)
            if before is None or cpu.cpu_states[before] is None:
                continue
            outer_state = cpu.cpu_states[before]
            # (Only if what the caller sets up is known)
            if not needs or any(outer_state.pessimistic[register].get_previous_load_imm_operand() is None for register in needs):
                continue
            state = _MixedState(inner_state, outer_state, sets)
            hooks[os_call].hook_function(movemanager.b2r(BinaryAddr(caller)), state, hooks[os_call])
