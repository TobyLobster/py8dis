"""
Linear forms, for comments on code that multiplies by a constant

A Lin is a sum of inputs (each times a whole number) and a constant: e.g. A
x 10 + quadrant, for 'sta t : asl a : asl a : adc t : asl a : adc quadrant'.
The 6502's (arith6502.py) and the Z80's (arithz80.py) evaluators follow a
straight run of code with Lins for what's in the registers and memory, and
multiply_text() says what the run does, if it multiplies by a constant that
isn't a power of two (e.g. 'Multiply A by 10'), or makes a 16-bit number
from a byte (e.g. 'Set HL to crctab + A * 4 (16 bits)'). Arithmetic is on
whole numbers, as the code means it (no overflow: what's added or shifted
fits).
"""

import classification
import config
import expression
import session
import utils
from memorymanager import BinaryAddr


class Lin:
    """A linear form: the sum of 'terms' ({input's key: its multiplier}) and
    'const'. 'parts' are the immediate operands the constant was made from,
    unchanged, as (the binary address of the operand, its shift (0, or 8
    for a high byte), its size in bytes), for showing it as written (e.g.
    '<table' and '>table' as 'table')."""

    __slots__ = ("terms", "const", "parts")

    def __init__(self, terms=None, const=0, parts=()):
        self.terms = {key: n for key, n in (terms or {}).items() if n}
        self.const = const
        self.parts = tuple(parts)

    @staticmethod
    def input(key):
        """The form for an input."""
        return Lin({key: 1})

    @staticmethod
    def constant(value, part=None):
        """The form for a constant (from an immediate operand, 'part', if
        it's (binary address, shift, size))."""
        return Lin({}, value, () if part is None else (part,))

    def plus(self, other, sign=1):
        """This plus (or minus) another form."""
        terms = dict(self.terms)
        for key, n in other.terms.items():
            terms[key] = terms.get(key, 0) + sign * n
        return Lin(terms, self.const + sign * other.const, self.parts + other.parts if sign > 0 else self.parts)

    def plus_constant(self, n):
        """This plus a number."""
        return Lin(self.terms, self.const + n, self.parts)

    def times(self, n):
        """This times a whole number. (Times 256 keeps the parts, shifted, as
        for a high byte.)"""
        parts = tuple((addr, shift + 8, size) for addr, shift, size in self.parts) if n == 256 else ()
        return Lin({key: m * n for key, m in self.terms.items()}, self.const * n, parts)

    def same(self, other):
        """Whether two forms are the same."""
        return self.terms == other.terms and self.const == other.const


def adjusted(form, delta, amount_text, inputs, stop):
    """Before a run's first shift, an input changed by a constant, 'delta'
    (e.g. -1 for 'dex', or $20 for 'clc : adc #$20', shown as
    'amount_text'), becomes an input of its own, shown as e.g. 'X - 1' (so
    that '(X - 1) * 32' isn't 'X * 32 - 32'); changed again, e.g. 'X - 2'.
    'inputs' is as for multiply_text(); raises 'stop' if the form isn't an
    input (or one changed like this)."""
    if form.const != 0 or list(form.terms.values()) != [1]:
        raise stop()
    base = next(iter(form.terms))
    if isinstance(base, tuple) and base[0] == "adjusted":
        _, base, before = base
        delta += before
        amount_text = number(abs(delta))
        if delta == 0:
            return Lin.input(base)
    key = ("adjusted", base, delta)
    inputs[key] = utils.LazyString("%s %s %s", inputs[base], "+" if delta > 0 else "-", amount_text)
    return Lin.input(key)


def places_read(form):
    """The places (registers, or places in memory) whose values before a
    run a form uses: its inputs' keys, without the 'reg' (and for an
    adjusted input, its input's)."""
    places = set()
    for key in form.terms:
        if key[0] == "adjusted":
            key = key[1]
        places.add(key[1] if key[0] == "reg" else key)
    return frozenset(places)


def _power_of_two(n):
    return n > 0 and n & (n - 1) == 0


def number(value):
    """A number as a comment shows it: e.g. 5, or $0140."""
    if value < 10:
        return str(value)
    if value <= 0xff:
        return config.get_assembler().hex2(value)
    return config.get_assembler().hex4(value)


def constant_text(form):
    """How a comment shows a form's constant (its absolute value): as the
    immediate operand it came from if there's one (e.g. a constant's name),
    or two, the low and high bytes of a label (e.g. '#<table' and
    '#>table'); otherwise as a number. (Worked out when it's output, once
    the operands' expressions are all known.)"""
    return utils.LazyString("%s", lambda: str(_constant_text(form)))


def _constant_text(form):
    value = abs(form.const)
    memory_binary = session.current().memory.binary
    # (With all the parts, or leaving out those that are 0, e.g. 'ld h,0'
    # for HL)
    every = list(dict.fromkeys(form.parts))
    for parts in (every, [part for part in every if _part_value(memory_binary, part) != 0]):
        if form.const <= 0 or not parts or sum(_part_value(memory_binary, part) for part in parts) != form.const:
            continue
        if len(parts) == 1 and parts[0][1] == 0:
            addr, _, size = parts[0]
            addr = BinaryAddr(addr)
            return classification.get_constant8(addr) if size == 1 else classification.get_constant16(addr)
        if len(parts) == 2:
            low, high = sorted(parts, key=lambda part: part[1])
            if low[1:] == (0, 1) and high[1:] == (8, 1):
                label = _label_from_bytes(BinaryAddr(low[0]), BinaryAddr(high[0]))
                if label is not None:
                    return label
    return number(value)


def _part_value(memory_binary, part):
    addr, shift, size = part
    value = memory_binary[addr] if size == 1 else memory_binary[addr] | memory_binary[addr + 1] << 8
    return value << shift


def _label_from_bytes(low_addr, high_addr):
    """The label whose low and high bytes the operands at these binary
    addresses are (expressions such as '<table' and '>table'), or None."""
    expressions = session.current().classifications.expressions
    low, high = expressions.get(low_addr), expressions.get(high_addr)
    if not (isinstance(low, expression.Unary) and isinstance(high, expression.Unary)):
        return None
    if low.op != "<" or high.op != ">":
        return None
    low_name, high_name = low.operand, high.operand
    if isinstance(low_name, expression.LazyLeaf) and isinstance(high_name, expression.LazyLeaf):
        low_runtime = getattr(low_name.lazy_string, "runtime_addr", None)
        if low_runtime is not None and low_runtime == getattr(high_name.lazy_string, "runtime_addr", None):
            return low_name.lazy_string
    if isinstance(low_name, expression.Name) and isinstance(high_name, expression.Name) and low_name.name == high_name.name:
        return low_name.name
    return None


def multiply_text(form, wide, output, inputs, pair_name, bits=True):
    """The comment for a run of code that leaves 'form' (a Lin) in 'output',
    or None if it doesn't multiply a number by a constant that isn't a
    power of two (or make a 16-bit number ('wide') from a byte times 4 or
    more). Any other numbers in it must be added or subtracted as they are
    (e.g. 'X * 10 + quadrant'). 'output' is (how it's shown, e.g. 'A' or 'ptr', and
    the input keys of its bytes, low byte first, so that a number that's
    only multiplied is 'Multiply A by 10', and one with something added to
    it 'Add Y * 6 to ptr'). 'inputs' is {key: how it's shown}, in the order
    they were read, and 'pair_name(high, low)' is how a number made of two
    inputs is shown, if they're its bytes (e.g. the low byte's name, for
    bytes in memory next to each other, or 'HL'), or None (for e.g.
    'h:l'). A 16-bit result has '(16 bits)' at the end, if 'bits'."""
    numbers = _numbers(form, inputs)
    if not numbers:
        return None
    main = max(numbers, key=lambda number: abs(number[1]))
    k = main[1]
    widening = wide and len(main[0]) == 1
    if k < 2 or (_power_of_two(k) and not (widening and k >= 4)):
        return None
    others = [number for number in numbers if number is not main]
    if any(abs(n) != 1 for _, n in others):
        return None

    def name(number_keys):
        if len(number_keys) == 1:
            return inputs[number_keys[0]]
        low, high = number_keys
        named = pair_name(high, low)
        if named is not None:
            return named
        return utils.LazyString("%s:%s", inputs[high], inputs[low])

    def term(number, first):
        number_keys, n = number
        sign = "-" if n < 0 else ("" if first else "+")
        if abs(n) == 1:
            text = name(number_keys)
        else:
            text = utils.LazyString("%s * %d", _Bracketed(name(number_keys)), abs(n))
        if first:
            return utils.LazyString("%s%s", sign, text)
        return utils.LazyString(" %s %s", sign, text)

    bits = " (16 bits)" if wide and bits else ""
    output_text, output_keys = output
    output_keys = tuple(output_keys)
    if not others and form.const == 0 and output_keys == tuple(main[0]):
        return utils.LazyString("Multiply %s by %d%s", name(main[0]), k, bits)
    # (The number the result's put in, if it's added to as it is: 'Add Y *
    # 6 to ptr')
    added_to = next((number for number in others if number[1] == 1 and tuple(number[0]) == output_keys), None)
    pieces = [term(main, True)] + [term(number, False) for number in others if number is not added_to]
    if form.const:
        pieces.append(utils.LazyString(" %s %s", "-" if form.const < 0 else "+", constant_text(form)))
    if added_to is not None:
        return utils.LazyString("Add " + "%s" * len(pieces) + " to %s%s", *pieces, output_text, bits)
    return utils.LazyString("Set %s to " + "%s" * len(pieces) + "%s", output_text, *pieces, bits)


def _numbers(form, inputs):
    """The numbers in a form, as [(keys, multiplier)], in the order their
    inputs were read: a pair of inputs whose multipliers are n and 256 * n
    is a 16-bit number ((low byte's key, high byte's), n); any other input
    is a number on its own ((key,), n)."""
    keys = [key for key in inputs if key in form.terms]
    numbers = []
    used = set()
    for low in keys:
        if low in used:
            continue
        n = form.terms[low]
        high = next((key for key in keys if key not in used and key != low and form.terms[key] == 256 * n), None)
        if high is not None:
            numbers.append(((low, high), n))
            used |= {low, high}
    for key in keys:
        if key not in used:
            numbers.append(((key,), form.terms[key]))
    order = {key: i for i, key in enumerate(keys)}
    return sorted(numbers, key=lambda number: min(order[key] for key in number[0]))


class _Bracketed(utils.LazyString):
    """A name, in brackets if it has a space or an operator in it (e.g.
    'write + 1'), so that 'write + 1 * 4' isn't misread."""

    def __init__(self, text):
        super().__init__("%s", text)

    def __str__(self):
        text = super().__str__()
        if any(ch in text for ch in " +-*/"):
            return "(" + text + ")"
        return text
