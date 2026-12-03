"""
Small idioms that both CPUs share: used by idioms6502.py and idiomsz80.py

- hex digits: code that turns a number from 0 to 15 into the character of
  its hex digit, found by following it for each number (see hex_end() and
  hex_text());
- joined(): whether other code comes into an instruction, so a comment for
  the run of instructions before it doesn't describe that code's run;
- number(): how a comment shows a byte's value.
"""

import config
import movemanager
import session
from memorymanager import BinaryAddr

# The hex digits, as characters in each way of writing them, and what a
# comment says of each
HEX_DIGITS = [
    ([ord(x) for x in "0123456789ABCDEF"], "('0' to '9', 'A' to 'F')"),
    ([ord(x) for x in "0123456789abcdef"], "('0' to '9', 'a' to 'f')"),
    ([ord(x) | 0x80 for x in "0123456789ABCDEF"], "('0' to '9', 'A' to 'F', with bit 7 set)"),
]

# The most instructions followed for a hex digit
MAX_HEX_STEPS = 16


def number(value):
    """How a comment shows a byte's value: e.g. '7' or '$1d'."""
    if value < 10:
        return str(value)
    return config.get_assembler().hex2(value)


def joined(cpu, binary_addr):
    """Whether other code comes into the instruction at binary_addr, rather
    than only the instruction before it running on into it: a label there
    that something refers to, or an entry point."""
    if binary_addr in cpu.explicit_entry_points:
        return True
    label = session.current().labels.labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
    return label is not None and bool(label.references)


def hex_end(traces, digits):
    """Where code that turns a number into the character of its hex digit
    has done it: given the code's trace for each number ('traces', in order
    from 0: each a list of (binary address, A before the instruction
    there), from the first instruction), the first binary address after
    the first that the code reaches for every number with A holding the
    character of the number's low 4 bits (as 'digits' writes them), or
    None if there isn't one."""
    firsts = []
    for trace in traces:
        seen = {}
        for binary_addr, a in trace:
            seen.setdefault(binary_addr, a)
        firsts.append(seen)
    for binary_addr, _ in traces[0][1:]:
        if all(seen.get(binary_addr) == digits[value & 15] for value, seen in enumerate(firsts)):
            return binary_addr
    return None


def hex_conversion(trace_fn, start):
    """If the code from start turns the number in A into the character of
    its hex digit (following it with trace_fn(start, value), which gives
    its trace, see hex_end(), and the binary addresses of the instructions
    in it that added or subtracted in decimal mode): (the binary address
    where it has, the comment), else None. The comment is e.g. "Convert A
    (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')", or if any value of
    A works, using its low 4 bits, 'Convert the low 4 bits of A to a hex
    digit (...)'; with ', using decimal mode' if it does that before it's
    done."""
    # (A quick look first, at 0 and 10, which most code isn't)
    zero, _ = trace_fn(start, 0)
    ten, _ = trace_fn(start, 10)
    if not any(a == digits[0] for _, a in zero for digits, _ in HEX_DIGITS):
        return None
    if not any(a == digits[10] for _, a in ten for digits, _ in HEX_DIGITS):
        return None
    results = [trace_fn(start, value) for value in range(16)]
    for digits, digits_text in HEX_DIGITS:
        end = hex_end([trace for trace, _ in results], digits)
        if end is None:
            continue
        what = "A (0 to 15)"
        results_all = [trace_fn(start, value) for value in range(256)]
        if hex_end([trace for trace, _ in results_all], digits) == end:
            what = "the low 4 bits of A"
        decimal = ""
        for trace, decimal_addrs in results:
            before = [binary_addr for binary_addr, _ in trace[:[b for b, _ in trace].index(end)]]
            if any(binary_addr in decimal_addrs for binary_addr in before):
                decimal = ", using decimal mode"
        return end, "Convert {0} to a hex digit {1}{2}".format(what, digits_text, decimal)
    return None
