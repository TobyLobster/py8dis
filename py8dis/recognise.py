"""
Recognising whole routines by testing them: what routines6502.py and
routinesz80.py share

A CPU's module runs a routine many times, with random values in the places
it reads (registers and bytes of memory), and gives what it read and what
it left in the places it wrote (see find()). The numbers in those places
(a byte, or bytes making a bigger number, e.g. two bytes next to each
other in memory, low byte first, or a register pair) are then tested
against what some well-known routines work out, e.g. the product of two
numbers. A routine is recognised if, for some numbers it reads and leaves,
every run agrees (and there are enough runs that tell, with different
results), e.g. 'Set product (16 bits) to num1 * num2', 'Divide
temp_counter by divisor, giving the quotient in temp_counter and the
remainder in A', or 'Set root to the square root of n (16 bits), rounded
down'.

What's tested (see _TESTS), in the runs where the result fits in the
number that would hold it:
- the product of two numbers;
- the product divided by 256 or 65536, rounded down (as a fraction times a
  number is done);
- the quotient and remainder of one number divided by another (not by 0);
- the square root, rounded down;
- a number in binary-coded decimal (as long as it fits), and back;
- signed (two's complement): the product, and divided by 256 (rounded
  down), the quotient and remainder (rounded towards 0, as dividing the
  sizes and giving the results their signs does), the negative and the
  absolute value, e.g. 'Set product (16 bits) to num1 * num2 (signed)',
  'Negate HL:HL'', 'Set b (16 bits) to its absolute value' (other than
  negating, only for a routine that tests a sign, and only with enough
  runs with negative numbers whose result the unsigned test wouldn't give:
  a product's low bytes are the same either way);
- and in the flags it leaves (see find_flags()), comparing two numbers
  (the carry if one is less, the zero flag if they're the same; signed,
  the carry or N), or whether a number is 0, e.g. 'Compare HL with DE: the
  carry set if HL < DE, the zero flag if they're the same', 'Compare a (16
  bits) with b (16 bits) (signed): the N flag set if a < b'.

A CPU's module can also give a routine that reads or writes through a
pointer (or a register pair) a scratch area of its own for each, whose
bytes are numbers too (e.g. 'the 16 bits at temp0+Y'), and say what blocks
of memory it can copy or fill (see find_blocks()), e.g. 'Copy Y bytes from
the address in src to the address in dst', or 'Set B bytes at HL to A'.

The runs are random, but the same each time (seeded with the routine's
address), so that the output doesn't change from one disassembly to the
next.
"""

import math
import random
import re
import utils

# How many times runs() runs a routine (if not told), and how many runs
# must tell (a result worked out, that fits), with how many different
# results, for it to be recognised
RUNS = 96
MIN_RUNS = 16
MIN_RESULTS = 6

# The runs that come first (their kinds, see _values()), then how many
# more, and how many with numbers chosen for each test that could be what
# a routine works out (see test()), of which the MAX_GROUPS that most runs
# tell are tried
FIRST_KINDS = ("small", 0, "small", "bcd", 0.3, "small", 0, "tiny", 0.6, "bcd", "small", 0, "small", 0.3, "small", 0, "tiny", 0.6, "bcd")
MORE_RUNS = 24
CHOSEN_RUNS = 48
MAX_GROUPS = 8

# How many times each answer of a flag's test must come up (see
# find_flags()), and for how many numbers (or pairs of them), and with how
# many runs each, test() makes them the same, or nearly, or one of them 0
# (or a number 0, 1 or the like), most of the time
MIN_FLAG_ANSWERS = 4
MAX_FLAG_GROUPS = 4
FLAG_RUNS = 24
FLAG_KINDS = (0, "ends", "small", "tiny", "ends", 0.3)

# The most bytes a block can be (see find_blocks()), and how many runs
# must tell, with how many different counts
MAX_BLOCK = 4096
MIN_BLOCK_RUNS = 12
MIN_BLOCK_COUNTS = 4

# The kinds of run (see _values()), in turn: how often a place is 0, or
# "tiny", "bcd" or "small"
RUN_KINDS = (0, "small", 0.3, "tiny", 0, "small", 0.6, "bcd")

# More of each, for a routine that tests a sign (see test())
SIGNED_KINDS = ("any", "small", "any", "any", "small", "any")

# The same, for a routine that reads or writes through pointers (see
# test())
POINTER_FIRST_KINDS = ("small", "tiny", "small", 0.6, "small", "tiny", "bcd", "small", "tiny", "small", 0.6, "small",
                       "tiny", "bcd", "small", "tiny", "small", 0.6, "small")
POINTER_RUN_KINDS = ("small", "tiny", "small", 0.6, "small", "bcd")

# How many runs must tell with a result different from every number the
# test takes (so that e.g. 'X mod Y:A', which is X unless Y:A is no more
# than X, isn't taken for a routine that leaves X as it is); in those runs,
# each number taken must change in its high byte too (see find())
MIN_DIFFERENT = 8

# How many of those must have a negative number taken, for a signed test
# that has an unsigned one (see _TESTS), and a result the unsigned test
# wouldn't give
MIN_NEGATIVE = 4

# The most numbers read and left that are tried
MAX_INPUTS = 48
MAX_OUTPUTS = 96


# What a run function gives for a run that takes too long (e.g. a copy of
# many bytes): the run is left out, rather than the routine (see runs())
TOO_LONG = "too long"


class Number:
    """A number in some of the places a routine reads or leaves: 'places'
    (the keys of its bytes, low byte first, e.g. ('A',) or (0x70, 0x71)),
    and 'name', how a comment names it (a string or lazy string)."""

    def __init__(self, places, name):
        self.places = tuple(places)
        self.name = name
        self.bits = 8 * len(self.places)

    def value(self, values):
        """Its value, from the values of the places (or None if one isn't
        known)."""
        total = 0
        for i, place in enumerate(self.places):
            byte = values.get(place)
            if byte is None:
                return None
            total |= byte << (8 * i)
        return total


def random_byte(rng):
    """A byte for a place in a run: usually any byte, but often a small
    number, a byte in binary-coded decimal, 0, $7f, $80, $ff, or a power of
    2, which are where routines go wrong."""
    r = rng.random()
    if r < 0.5:
        return rng.randrange(256)
    if r < 0.65:
        return rng.randrange(17)
    if r < 0.8:
        return (rng.randrange(10) << 4) | rng.randrange(10)
    if r < 0.9:
        return rng.choice((0, 1, 0x7f, 0x80, 0xfe, 0xff))
    return 1 << rng.randrange(8)


def runs(seed, run_fn, places, count=RUNS, rng=None, kinds=None, highs=()):
    """Run a routine 'count' times (run_fn(values, rng) gives (the values
    of the places it left, or None if the run failed): 'values' is a random
    byte for each of 'places' (see random_byte()), and 'rng' gives more for
    places the run reads that aren't in it, which run_fn() adds to
    'values'; or TOO_LONG, for a run that's left out). Returns [(values,
    left)], or None if a run failed (or more than half took too long). ('rng',
    if given, carries on from earlier runs, rather than starting from
    'seed'. The runs are of each of 'kinds' in turn, see _values(), with
    'highs' the places that are high bytes.)"""
    if rng is None:
        rng = random.Random(seed)
    if kinds is None:
        kinds = RUN_KINDS
    results = []
    too_long = 0
    for k in range(count):
        values = _values(places, rng, kinds[k % len(kinds)], highs)
        left = run_fn(values, rng)
        if left is None:
            return None
        if left is TOO_LONG:
            too_long += 1
            # (No more runs if more than half have taken too long)
            if too_long * 2 > count:
                return None
            continue
        results.append((values, left))
    return results


def test(seed, run_fn, places, numbers_fn, highs=(), pointers=False, flags_fn=None, sign_flag="the N flag", signs=True):
    """Run a routine (see runs()) and say what it works out (see find(),
    with the numbers it reads and leaves from numbers_fn(), called after
    the runs, which gives (inputs, outputs, blocks), 'blocks' being for
    find_blocks(), or None), and what the flags it leaves say (see
    find_flags(); only if flags_fn(), called after the runs, is true: not
    for a routine that reads memory at an address it's given, whose flags
    say something about that memory; 'sign_flag' is what the CPU calls
    the flag a signed comparison may leave), or None. Signed tests (but
    negating) are only tried if 'signs': the routine tests a number's sign
    (e.g. with BMI), as signed calculations do. A few runs first: if
    nothing could be what it works out, that's it. Otherwise more runs, and for each test and the
    numbers it takes that could be it, runs with numbers for which its
    result fits (see _chosen()), e.g. two numbers whose product fits in 16
    bits, which random 16-bit numbers seldom are. 'highs' are the places
    that are the high bytes of numbers (e.g. H of HL), which "small" runs
    make small (see _values()). For a routine that reads or writes through
    pointers ('pointers'), the runs are mostly small, so that a count of
    bytes to copy, say, is small enough for the scratch areas."""
    rng = random.Random(seed)
    first_kinds, run_kinds = (POINTER_FIRST_KINDS, POINTER_RUN_KINDS) if pointers else (FIRST_KINDS, RUN_KINDS)
    if signs:
        # (More runs with any bytes, half of them negative)
        first_kinds += SIGNED_KINDS
        run_kinds += SIGNED_KINDS
    first = runs(seed, run_fn, places, len(first_kinds), rng, first_kinds, highs)
    if first is None:
        return None
    inputs, outputs, blocks = numbers_fn()
    # (Bytes that only some runs read, e.g. a number's low byte, read only
    # if it's negative, get values in every run from now on)
    known = set(places)
    places = list(places) + sorted({place for number in inputs for place in number.places if place not in known}, key=str)
    possible = find(first, inputs, outputs, strict=False, signs=signs)
    blocks_possible = blocks is not None and find_blocks(first, blocks, strict=False)
    flags_possible = find_flags(first, inputs, strict=False, signs=signs) if flags_fn is None or flags_fn() else []
    if not possible and not blocks_possible and not flags_possible:
        return None
    more = runs(seed, run_fn, places, MORE_RUNS, rng, run_kinds, highs)
    if more is None:
        return None
    flag_lines = []
    if flags_possible:
        # (Runs with the numbers a comparison takes the same, or one more or
        # less, or the same but for a byte or the top bit, or one of them 0,
        # or a number 0, 1, $100 or the like, or each byte 0 or $ff, which
        # random ones seldom are)
        # (Numbers in memory first, then the widest: as a comparison of
        # memory may be, rather than registers that happen to be the same
        # in runs where everything's 0)
        def order(group):
            places_ = [place for number in group for place in number]
            return (any(isinstance(place, str) for place in places_), -len(places_), sorted(map(str, group)))
        groups = sorted({frozenset(a.places for a in args) for _, args in flags_possible}, key=order)
        equal = []
        groups = groups[:MAX_FLAG_GROUPS]
        for group in groups:
            arg_places = sorted(group, key=str)
            bits = 8 * len(arg_places[0])
            for k in range(FLAG_RUNS):
                # (A different kind of run for each sort of number each time
                # round, one of them "ends")
                values = _values(places, rng, FLAG_KINDS[k % len(FLAG_KINDS)], highs)
                base, other = rng.getrandbits(bits), rng.getrandbits(bits)
                # (Each byte 0 or $ff, e.g. $ffff00ff)
                ends = sum(rng.choice((0, 0xff)) << (8 * i) for i in range(bits // 8))
                byte = 8 * rng.randrange(bits // 8)
                if len(arg_places) == 1:
                    chosen = [(0, 1, ends, 0, 1 << byte, base, ends, base)[k % 8]]
                else:
                    mask = (1 << bits) - 1
                    # (Or the same but for one byte)
                    one_byte = (base & ~(0xff << byte)) | (other & (0xff << byte))
                    zero = (0, other) if k // 8 % 2 else (other, 0)
                    # (Or the same but for the top bit, which a signed
                    # comparison and an unsigned one see differently)
                    near = (base, one_byte) if k // 8 % 2 else (base, base ^ (1 << (bits - 1)))
                    chosen = ((base, other), (base, base), (base, (base + 1) & mask), (base, base), (base, (base - 1) & mask),
                              zero, near, (ends, ends))[k % 8]
                for arg, number in zip(arg_places, chosen):
                    for i, place in enumerate(arg):
                        values[place] = (number >> (8 * i)) & 0xff
                left = run_fn(values, rng)
                if left is None:
                    return None
                if left is not TOO_LONG:
                    equal.append((values, left))
        inputs, _, _ = numbers_fn()
        if flags_fn is None or flags_fn():
            flag_lines = _flag_lines(find_flags(first + more + equal, inputs, only=set(groups)), sign_flag)
    block_lines = []
    if blocks_possible:
        _, _, blocks = numbers_fn()
        block_lines = find_blocks(first + more, blocks)
    # (The tests and numbers that could still be it after the runs so far,
    # those that most runs tell first)
    if possible:
        inputs, outputs, _ = numbers_fn()
        keys = {(name, tuple(a.places for a in args), out.places) for name, args, out, _ in possible}
        possible = find(first + more, inputs, outputs, strict=False, candidates=keys)
    groups = {}
    support = {}
    for name, args, out, told in possible:
        key = (name, tuple(a.places for a in args))
        groups.setdefault(key, set()).add(out.places)
        support[key] = max(support.get(key, 0), told)
    chosen_groups = sorted(groups, key=lambda key: (-support[key], str(key)))[:MAX_GROUPS]
    # (A number left in memory could be wider than the first runs show, if
    # its high bytes were the same in all of them: e.g. a 16-bit result
    # whose high byte is 0 for small numbers; so the next bytes too, if
    # they're written)
    _, outputs, _ = numbers_fn()
    all_out_places = {number.places for number in outputs}
    for key in chosen_groups:
        for out in list(groups[key]):
            if all(isinstance(place, int) for place in out):
                for more_bytes in range(1, 4):
                    wider = out + tuple(out[-1] + i for i in range(1, more_bytes + 1))
                    if wider in all_out_places:
                        groups[key].add(wider)
    found = []
    for name, arg_places in chosen_groups:
        out_places = groups[(name, arg_places)]
        bits = 8 * max(len(places_) for places_ in out_places)
        chosen = []
        for k in range(CHOSEN_RUNS):
            values = _values(places, rng, RUN_KINDS[k % len(RUN_KINDS)], highs)
            for arg, number in zip(arg_places, _chosen(name, [8 * len(a) for a in arg_places], bits, rng)):
                for i, place in enumerate(arg):
                    values[place] = (number >> (8 * i)) & 0xff
            left = run_fn(values, rng)
            if left is None:
                return None
            if left is TOO_LONG:
                continue
            chosen.append((values, left))
            # (Half way, a look at whether it could still be this, to save
            # the rest of the runs if not)
            if k == CHOSEN_RUNS // 2:
                inputs, outputs, _ = numbers_fn()
                keys = {(name, arg_places, out) for out in out_places}
                inputs = [number for number in inputs if number.places in arg_places]
                outputs = [number for number in outputs if number.places in out_places]
                if not find(chosen, inputs, outputs, strict=False, candidates=keys):
                    break
        all_inputs, outputs, _ = numbers_fn()
        keys = {(name, arg_places, out) for out in out_places}
        inputs = [number for number in all_inputs if number.places in arg_places]
        outputs = [number for number in outputs if number.places in out_places]
        found += [finding for finding in find(first + more + chosen, inputs, outputs, candidates=keys)
                  if not (finding[0] == "negative" and _negates_more(first + more + chosen, finding[1][0], all_inputs))]
    found = sorted(_best(found), key=lambda finding: (_TEST_ORDER[finding[0]], str([a.places for a in finding[1]]), str(finding[2].places)))
    # (What the flags say only if the routine doesn't work something out,
    # whose flags are by the way)
    lines = _lines(found) + block_lines + (flag_lines if not found else [])
    if not lines:
        return None
    return utils.LazyString("\n".join(["%s"] * len(lines)), *lines)


def high_bytes(addresses):
    """Which of the bytes of memory are taken to be high bytes, for
    "small" runs (see _values()): in each run of addresses one after
    another, every other one from the second (e.g. of two 16-bit numbers one
    after the other, the second and fourth)."""
    highs = set()
    previous = None
    position = 0
    for address in sorted(addresses):
        position = position + 1 if previous is not None and address == previous + 1 else 0
        if position % 2:
            highs.add(address)
        previous = address
    return highs


def _values(places, rng, kind, highs):
    """Random bytes for the places, for a run (see runs()) of the 'kind':
    as random_byte() gives them, with this share of them 0 (e.g. 0.3); or
    "tiny" (0 to 3); or "ends" (0 or $ff); or "any" (any byte, all as
    likely); or "bcd" (in binary-coded
    decimal); or "small": the high bytes of numbers ('highs') mostly 0
    (otherwise 1 to 3), the rest mostly 2 to 15 (otherwise 0 or 1), so that
    big numbers are often small enough for a product to fit, without being
    0 or 1 (which a product would be the same as one of the numbers for)."""
    if kind == "tiny":
        return {place: rng.randrange(4) for place in places}
    if kind == "ends":
        return {place: rng.choice((0, 0xff)) for place in places}
    if kind == "any":
        return {place: rng.randrange(256) for place in places}
    if kind == "bcd":
        return {place: (rng.randrange(10) << 4) | rng.randrange(10) for place in places}
    if kind == "small":
        return {place: (0 if rng.random() < 0.7 else rng.randrange(1, 4)) if place in highs else
                (rng.randrange(2, 16) if rng.random() < 0.9 else rng.randrange(2)) for place in places}
    return {place: 0 if rng.random() < kind else random_byte(rng) for place in places}


def _chosen(name, widths, bits, rng):
    """Numbers for a test to take (as wide as 'widths'), for which its
    result fits in 'bits' bits (see test())."""
    def number(width):
        size = rng.randint(1, width)
        return rng.getrandbits(size) | (1 << (size - 1))

    def signed(size, width):
        # (A number of 'size' bits, made negative half the time, as a
        # number of 'width' bits)
        value = rng.getrandbits(size) | (1 << (size - 1))
        return (-value if rng.random() < 0.5 else value) & ((1 << width) - 1)
    if name in ("signed_product", "signed_product256"):
        budget = bits - 1 + (8 if name == "signed_product256" else 0)
        first = rng.randint(1, max(1, min(widths[0] - 1, budget - 1)))
        second = rng.randint(1, max(1, min(widths[1] - 1, budget - first)))
        return [signed(first, widths[0]), signed(second, widths[1])]
    if name.startswith("signed_") or name in ("negative", "absolute"):
        return [signed(rng.randint(1, width - 1), width) for width in widths]
    if name.startswith("product"):
        budget = bits + {"product": 0, "product256": 8, "product65536": 16}[name]
        first = rng.randint(1, max(1, min(widths[0], budget - 1)))
        second = rng.randint(1, max(1, min(widths[1], budget - first)))
        return [rng.getrandbits(first) | (1 << (first - 1)), rng.getrandbits(second) | (1 << (second - 1))]
    if name == "bcd":
        return [rng.randrange(min(10 ** (bits // 4), 1 << widths[0]))]
    if name == "from_bcd":
        digits = widths[0] // 4
        return [sum(rng.randrange(10) << (4 * i) for i in range(digits - 1)) | (rng.randrange(1, 10) << (4 * (digits - 1)))]
    return [number(width) for width in widths]


def _isqrt(n):
    return math.isqrt(n)


def _to_bcd(n):
    result = 0
    shift = 0
    while n:
        result |= (n % 10) << shift
        n //= 10
        shift += 4
    return result


def _from_bcd(n):
    result = 0
    scale = 1
    while n:
        digit = n & 15
        if digit > 9:
            return None
        result += digit * scale
        n >>= 4
        scale *= 10
    return result


class _Left:
    """What a run leaves ('left'), with a byte it doesn't write as it was
    ('given'), for Number.value()."""

    def __init__(self, given, left):
        self.given = given
        self.left = left

    def get(self, place):
        value = self.left.get(place)
        return self.given.get(place) if value is None else value


def _towards_0(a, b):
    """a / b, rounded towards 0 (as a signed division usually is, dividing
    the sizes and then giving the quotient its sign)."""
    q = a // b
    return q + 1 if q < 0 and q * b != a else q


# The tests: (name, how many numbers it takes, the function (None if it
# isn't defined for them), whether the order of the numbers doesn't
# matter, and whether the numbers are signed (two's complement), the
# result too). A run only tells if the result fits in the number that would
# hold it: e.g. the Spectrum's HL-MULT gives up when HL * DE doesn't fit
# in HL, and many routines leave only a product's low bytes.
_TESTS = [
    ("product", 2, lambda a, b: a * b, True, False),
    ("product256", 2, lambda a, b: (a * b) >> 8, True, False),
    ("product65536", 2, lambda a, b: (a * b) >> 16, True, False),
    ("quotient", 2, lambda a, b: None if b == 0 else a // b, False, False),
    ("remainder", 2, lambda a, b: None if b == 0 else a % b, False, False),
    ("root", 1, _isqrt, False, False),
    ("bcd", 1, _to_bcd, False, False),
    ("from_bcd", 1, _from_bcd, False, False),
    ("signed_product", 2, lambda a, b: a * b, True, True),
    ("signed_product256", 2, lambda a, b: (a * b) >> 8, True, True),
    ("signed_quotient", 2, lambda a, b: None if b == 0 else _towards_0(a, b), False, True),
    ("signed_remainder", 2, lambda a, b: None if b == 0 else a - b * _towards_0(a, b), False, True),
    ("negative", 1, lambda a: -a, False, True),
    ("absolute", 1, abs, False, True),
]


# (The order of the tests, for the order of the lines of a comment)
_TEST_ORDER = {test[0]: i for i, test in enumerate(_TESTS)}

# The unsigned tests that signed ones are the same as for numbers that
# aren't negative (see find())
_UNSIGNED = {"signed_product": "product", "signed_product256": "product256", "signed_quotient": "quotient",
             "signed_remainder": "remainder"}
_UNSIGNED_FUNCTIONS = {name: next(test[2] for test in _TESTS if test[0] == unsigned) for name, unsigned in _UNSIGNED.items()}



def _signed(value, bits):
    """A number of 'bits' bits as a signed (two's complement) number."""
    return value - (1 << bits) if value >> (bits - 1) else value


def find(results, inputs, outputs, strict=True, candidates=None, signs=True):
    """What the routine works out, from its runs ('results', see runs()),
    the numbers it reads ('inputs') and those it leaves ('outputs'): [(the
    test's name, the numbers it takes, the number its result is in)], the
    best of them (see _best()), empty if there are too many numbers to
    try. If not 'strict', it's whatever agrees with every run, even if too
    few runs tell, as long as three do, two with a result different from
    the numbers it takes (or six, one), with how many tell: [(the test's name, the numbers
    it takes, the number its result is in, how many runs tell)] (for
    test()'s first look). With 'candidates' ({(the
    test's name, the places of the numbers it takes, the places of the
    number its result is in)}), only those are tried. Signed tests (but
    negating) only if 'signs'."""
    if len(inputs) > MAX_INPUTS or len(outputs) > MAX_OUTPUTS:
        return []
    count = len(results)
    in_values = {number: [number.value(values) for values, _ in results] for number in inputs}
    # (A number taken must change in its high byte in the runs that tell,
    # with a result different from the numbers taken, too: not e.g. a
    # 32-bit one whose high bytes are 0 whenever the result fits, unless
    # the other number's 0)
    tops = {number: [values.get(number.places[-1]) for values, _ in results] for number in inputs}
    signed_values = {number: [None if x is None else _signed(x, number.bits) for x in in_values[number]] for number in inputs}
    # (A byte a run doesn't write is left as it was)
    out_values = {number: [number.value(_Left(given, left)) for given, left in results] for number in outputs}
    # (A number left must change from run to run, in each of its bytes,
    # e.g. not a register that's always 0 at the end, nor a quotient with
    # such a register as its high byte)
    outputs = [number for number in outputs if all(
        len({left.get(place, given.get(place)) for given, left in results}) > 1 for place in number.places)]
    # (The numbers left, by size, run and value, to find those a result
    # could be in quickly)
    by_value = {}
    for number in outputs:
        for t, value in enumerate(out_values[number]):
            by_value.setdefault((number.bits, t, value), []).append(number)
    sizes = sorted({number.bits for number in outputs})
    # (The pairs of numbers read that don't share a byte, in both orders)
    pairs = [(i, j) for i, a in enumerate(inputs) for j, b in enumerate(inputs)
             if i != j and not set(a.places) & set(b.places)]
    wanted = None if candidates is None else {(key[0], key[1]) for key in candidates}
    found = []
    for name, arity, function, commutative, signed in _TESTS:
        if signed and not signs and name != "negative":
            continue
        if arity == 1:
            choices = [(a,) for a in inputs]
        else:
            choices = [(inputs[i], inputs[j]) for i, j in pairs if not (commutative and j < i)]
        values_of = signed_values if signed else in_values
        for args in choices:
            arg_places = tuple(a.places for a in args)
            if wanted is not None and (name, arg_places) not in wanted:
                continue
            columns = [values_of[a] for a in args]
            expected = [None if None in numbers else function(*numbers) for numbers in zip(*columns)]
            # (For each size of number left, the first run that tells, and
            # the numbers left that have its result then, looked up from a
            # result that isn't 0 if one tells, as many numbers left are 0)
            starts = []
            for bits in sizes:
                mask = (1 << bits) - 1
                low, high = (-(1 << (bits - 1)), 1 << (bits - 1)) if signed else (0, mask + 1)
                first = next((t for t, e in enumerate(expected) if e is not None and low <= e < high), None)
                if first is None:
                    continue
                key = next((t for t in range(first, count) if expected[t] is not None and low <= expected[t] < high
                            and expected[t] & mask), first)
                outs = [out for out in by_value.get((bits, key, expected[key] & mask), ())
                        if (candidates is None or (name, arg_places, out.places) in candidates) and _sensible(name, args, out)]
                if outs:
                    starts.append((bits, mask, low, high, first, outs))
            if not starts:
                continue
            arg_values = [in_values[a] for a in args]
            # (For a signed test, the runs with a number taken negative; and
            # what the unsigned test gives, e.g. the same low byte of a
            # product, which a run must differ from to say it's signed)
            negatives = [any(column[t] is not None and column[t] < 0 for column in columns) for t in range(count)] if signed else None
            unsigned = None
            if name in _UNSIGNED:
                unsigned_function = _UNSIGNED_FUNCTIONS[name]
                unsigned = [None if x is None or y is None else unsigned_function(x, y)
                            for x, y in zip(in_values[args[0]], in_values[args[1]])]
            for bits, mask, low, high, first, outs in starts:
                # (What the result is in a number of this size, in the runs
                # where it fits)
                fits = [None if e is None or not low <= e < high else e & mask for e in expected]
                for out in outs:
                    told = different = negative = 0
                    seen = set()
                    top_seen = [set() for _ in args]
                    ok = True
                    got = out_values[out]
                    for t in range(first, count):
                        e = fits[t]
                        if e is None:
                            continue
                        if got[t] != e:
                            ok = False
                            break
                        told += 1
                        seen.add(e)
                        if all(e != v[t] for v in arg_values):
                            different += 1
                            for i, a in enumerate(args):
                                top_seen[i].add(tops[a][t])
                            if signed and negatives[t] and (unsigned is None or unsigned[t] is None or unsigned[t] & mask != e):
                                negative += 1
                    if not ok:
                        continue
                    # (A signed test must tell with negative numbers, or
                    # it's no different from the unsigned one)
                    if name in _UNSIGNED and negative < (MIN_NEGATIVE if strict else 1):
                        continue
                    if strict and told >= MIN_RUNS and len(seen) >= MIN_RESULTS and different >= MIN_DIFFERENT and all(
                            len(values) > 1 for values in top_seen):
                        found.append((name, args, out))
                    elif not strict and ((different >= 2 and told >= 3) or (different >= 1 and told >= 6)):
                        found.append((name, args, out, told))
    return _best(found) if strict else found


def _negates_more(results, number, inputs):
    """Whether a routine that negates 'number' negates a bigger number it's
    part of: whether another number it reads (not sharing a byte) is left
    as its negation less the borrow from negating 'number', in every run
    (e.g. a 32-bit number's high bytes, in a number high byte first, or in
    registers that aren't numbers here), so that 'Negate' would say only
    part of it."""
    for other in inputs:
        if set(other.places) & set(number.places):
            continue
        mask = (1 << other.bits) - 1
        told = 0
        for given, left in results:
            value, rest, rest_left = number.value(given), other.value(given), other.value(left)
            if value is None or rest is None or rest_left is None:
                continue
            if rest_left != (-rest - (value != 0)) & mask:
                break
            told += 1
        else:
            if told >= MIN_RUNS:
                return True
    return False


# The tests of flags a routine leaves: (name, how many numbers it takes,
# the flag (see the CPU's module: "c" the carry, "z" the zero flag), the
# function)
_FLAG_TESTS = [
    ("less", 2, "c", lambda a, b, bits: a < b),
    ("not_less", 2, "c", lambda a, b, bits: a >= b),
    ("equal", 2, "z", lambda a, b, bits: a == b),
    ("zero", 1, "z", lambda a, bits: a == 0),
    ("signed_less", 2, "c", lambda a, b, bits: _signed(a, bits) < _signed(b, bits)),
    ("signed_not_less", 2, "c", lambda a, b, bits: _signed(a, bits) >= _signed(b, bits)),
    ("signed_less_n", 2, "n", lambda a, b, bits: _signed(a, bits) < _signed(b, bits)),
]

# The comparisons that are signed or not: one must tell (as find_flags()
# says) in runs where the other would give the other answer, so as not to
# be said for a comparison that's the other kind
_ORDERED = {"less", "not_less", "signed_less", "signed_not_less", "signed_less_n"}


def find_flags(results, inputs, strict=True, only=None, signs=True):
    """What the flags a routine leaves say about the numbers it's given (see
    _FLAG_TESTS), from its runs, as [(the test's name, the numbers it
    takes)]: e.g. the carry set if one number is less than another (of the
    same size), the zero flag if they're the same, or for a number of more
    than one byte, the zero flag if it's 0. (Not a byte's: a load or the
    like leaves Z, which says nothing; nor a byte of memory next to
    another that's read, which is part of a bigger number, e.g. the borrow
    from a 16-bit number's low byte.) Every run must agree, with at least
    MIN_RUNS telling, and both answers at least MIN_FLAG_ANSWERS times
    each (if not 'strict', at least six telling, with both answers, for
    test()'s first look). Only the numbers 'only' (if not None) are
    tested: a set of frozensets of the places of the numbers a test takes;
    and signed comparisons only if 'signs'. Of tests that hold for numbers
    one inside another, only the widest is kept (but for test()'s first
    look, all of them, so that each gets runs of its own)."""
    count = len(results)
    flags = {flag: [left.get(("flag", flag)) for _, left in results] for flag in ("c", "z", "n")}
    read = set()
    for number in inputs:
        read.update(place for place in number.places if isinstance(place, int))
    numbers = [n for n in inputs if not (len(n.places) == 1 and isinstance(n.places[0], int)
                                          and (n.places[0] - 1 in read or n.places[0] + 1 in read))]
    values = {n: [n.value(given) for given, _ in results] for n in numbers}
    found = []
    for name, arity, flag, function in _FLAG_TESTS:
        if name.startswith("signed") and not signs:
            continue
        got = flags[flag]
        if all(g is None for g in got):
            continue
        if arity == 1:
            choices = [(a,) for a in numbers if a.bits >= 16]
        else:
            choices = [(a, b) for a in numbers for b in numbers
                       if a is not b and a.bits == b.bits and not set(a.places) & set(b.places)]
        for args in choices:
            if only is not None and frozenset(a.places for a in args) not in only:
                continue
            told = trues = apart = 0
            ordered = name in _ORDERED
            for t in range(count):
                vals = [values[a][t] for a in args]
                if None in vals or got[t] is None:
                    continue
                expected = function(*vals, args[0].bits)
                if expected != got[t]:
                    break
                told += 1
                trues += expected
                # (Runs where signed and unsigned numbers are in different
                # orders)
                if ordered and (vals[0] < vals[1]) != (_signed(vals[0], args[0].bits) < _signed(vals[1], args[0].bits)):
                    apart += 1
            else:
                if (strict and told >= MIN_RUNS and min(trues, told - trues) >= MIN_FLAG_ANSWERS
                        and (not ordered or apart >= MIN_FLAG_ANSWERS)) or (
                        not strict and told >= 6 and 0 < trues < told):
                    found.append((name, args))
    # (The widest of numbers one inside another)
    def inside(args, other_args):
        return len(args) == len(other_args) and all(set(a.places) <= set(b.places) for a, b in zip(args, other_args)) and any(
            set(a.places) < set(b.places) for a, b in zip(args, other_args))
    if not strict:
        return found
    return [f for f in found if not any(g[0] == f[0] and inside(f[1], g[1]) for g in found)]


class _Short(utils.LazyString):
    """A number's name without the ' (16 bits)' or the like at its end, for
    a comment that's already said it."""

    def __init__(self, name):
        super().__init__("%s", name)

    def __str__(self):
        if self.resolved is None:
            self.resolved = re.sub(r" \(\d+ bits\)$", "", str(self._args[0]))
        return self.resolved


def _flag_lines(found, sign_flag="the N flag"):
    """The lines of the comment for the flags (see find_flags()): e.g.
    'Compare num1 with num2: the carry set if num1 < num2, the zero flag if
    they're the same', 'Compare a with b (signed): the N flag set if a <
    b' (with 'sign_flag' the CPU's name for it), or 'Set the zero flag if
    count (16 bits) is 0'."""
    lines = []
    keys = {(name, tuple(a.places for a in args)) for name, args in found}
    done = set()
    # (The bytes each zero flag's test is of, so as not to say the same of
    # e.g. HL':HL and DE':DE as of HL:HL' and DE:DE')
    zero_bytes = set()
    # (Comparisons first, so that the zero flag's test goes with them)
    for name, args in sorted(found, key=lambda finding: finding[0] not in _ORDERED):
        key = (name, tuple(a.places for a in args))
        if key in done:
            continue
        done.add(key)
        bytes_ = ("zero" if name == "zero" else "equal", frozenset(frozenset(a.places) for a in args))
        if name in ("equal", "zero"):
            if bytes_ in zero_bytes:
                continue
            zero_bytes.add(bytes_)
        if name in _ORDERED:
            same = {("equal", key[1]), ("equal", key[1][::-1])}
            how = ">=" if "not_less" in name else "<"
            flag = sign_flag if name.endswith("_n") else "the carry"
            signed = " (signed)" if name.startswith("signed") else ""
            if same & keys:
                done.update(same)
                zero_bytes.add(("equal", frozenset(frozenset(a.places) for a in args)))
                lines.append(utils.LazyString("Compare %s with %s%s: %s set if %s %s %s, the zero flag if they're the same",
                                              args[0].name, args[1].name, signed, flag, _Short(args[0].name), how, _Short(args[1].name)))
            elif signed:
                lines.append(utils.LazyString("Compare %s with %s%s: %s set if %s %s %s",
                                              args[0].name, args[1].name, signed, flag, _Short(args[0].name), how, _Short(args[1].name)))
            else:
                lines.append(utils.LazyString("Set the carry if %s %s %s", args[0].name, how, args[1].name))
        elif name == "equal":
            if ("equal", key[1][::-1]) in done:
                continue
            done.add(("equal", key[1][::-1]))
            lines.append(utils.LazyString("Set the zero flag if %s and %s are the same", args[0].name, args[1].name))
        else:
            lines.append(utils.LazyString("Set the zero flag if %s is 0", args[0].name))
    return lines


class Blocks:
    """What find_blocks() looks for: 'pointers' ({key: how a comment
    names the address in it, e.g. 'the address in src', or 'HL'}: a run's
    values and what it leaves have the bytes at it, ('at', key, offset),
    and what it leaves has the offsets written, ('written', key)), and
    the numbers a count or a byte to fill with could be in ('counts' and
    'bytes')."""

    def __init__(self, pointers, counts, bytes_):
        self.pointers = pointers
        self.counts = counts
        self.bytes = bytes_


def find_blocks(results, blocks, strict=True):
    """What a routine does to blocks of memory at pointers (see Blocks),
    from its runs: copying them ('Copy X bytes from the address in src to
    the address in dst', or N bytes, N being a number) or filling them
    with a byte ('Set X bytes at the address in dst to A', 'Clear ...');
    as lines of a comment. A run tells if the count isn't 0 (and the
    block fits in the scratch area, see the CPU's module): then the bytes
    written must be those from the pointer for the count's bytes (or one
    more, for 'X + 1 bytes'), each the byte at the same place from the
    other pointer, or the byte to fill with. At least MIN_BLOCK_RUNS runs
    must tell, with MIN_BLOCK_COUNTS different counts (if not 'strict',
    two runs, for test()'s first look: then it's a list of what could be
    it)."""
    found = []
    pointers = sorted(blocks.pointers, key=str)
    for count in blocks.counts:
        counts = [count.value(values) for values, _ in results]
        for plus in (0, 1):
            for dest in pointers:
                writes = [left.get(("written", dest), frozenset()) for _, left in results]
                told_runs = []
                ok = True
                for t, n in enumerate(counts):
                    if n is None or n + plus == 0 or n + plus > MAX_BLOCK:
                        continue
                    if writes[t] != frozenset(range(n + plus)):
                        ok = False
                        break
                    told_runs.append(t)
                if not ok or len(told_runs) < (MIN_BLOCK_RUNS if strict else 2):
                    continue
                if strict and len({counts[t] for t in told_runs}) < MIN_BLOCK_COUNTS:
                    continue
                what = _block_what(results, told_runs, counts, plus, dest, pointers, blocks.bytes)
                if what is not None:
                    found.append((count, plus, dest, what))
    if not strict:
        return found
    lines = []
    for count, plus, dest, what in found:
        if any(other[2] == dest and other is not (count, plus, dest, what) and _wider(other[0], count) for other in found):
            continue
        lines.append(_block_line(count, plus, blocks.pointers[dest], what, blocks.pointers))
    return lines


def _wider(number, other):
    """Whether 'number' holds more than 'other' (e.g. a 16-bit count rather
    than its low byte), for the same block."""
    return set(other.places) < set(number.places)


def _block_what(results, told_runs, counts, plus, dest, pointers, bytes_):
    """What the bytes written at 'dest' are, in the runs that tell: ('copy',
    the pointer they're from), ('fill', the number holding the byte), or
    ('fill', the byte, if it's always the same), or None."""
    for source in pointers:
        if source != dest and all(
                all(left.get(("at", dest, k)) == values.get(("at", source, k)) is not None
                    for k in range(counts[t] + plus))
                for t, (values, left) in ((t, results[t]) for t in told_runs)):
            return ("copy", source)
    for number in bytes_:
        if all(all(left.get(("at", dest, k)) == number.value(values) for k in range(counts[t] + plus))
               for t, (values, left) in ((t, results[t]) for t in told_runs)):
            if len({number.value(results[t][0]) for t in told_runs}) >= 2:
                return ("fill", number)
    first = results[told_runs[0]][1].get(("at", dest, 0))
    if all(all(left.get(("at", dest, k)) == first for k in range(counts[t] + plus))
           for t, (values, left) in ((t, results[t]) for t in told_runs)):
        return ("fill", first)
    return None


def _block_line(count, plus, dest_name, what, pointer_names):
    """The comment line for a block finding (see find_blocks())."""
    register = len(count.places) == 1 and isinstance(count.places[0], str) and not any(c in str(count.name) for c in "'(")
    if register:
        how_many = utils.LazyString("%s%s bytes", count.name, " + 1" if plus else "")
        after = ""
    else:
        how_many = "N bytes"
        after = utils.LazyString(", N being %s%s", count.name, " + 1" if plus else "")
    kind, thing = what
    if kind == "copy":
        return utils.LazyString("Copy %s from %s to %s%s", how_many, pointer_names[thing], dest_name, after)
    if isinstance(thing, Number):
        return utils.LazyString("Set %s at %s to %s%s", how_many, dest_name, thing.name, after)
    if thing == 0:
        return utils.LazyString("Clear %s at %s%s", how_many, dest_name, after)
    return utils.LazyString("Set %s at %s to %s%s", how_many, dest_name, _hex(thing), after)


def _hex(value):
    """A byte as a comment shows it, e.g. '7' or '$20'."""
    import config
    return str(value) if value < 10 else config.get_assembler().hex2(value)


def _sensible(name, args, out):
    """Whether a test's result could be in 'out', as wide as it can be
    (e.g. not a byte for the product of two 16-bit numbers, which would
    tell only when it's less than 256)."""
    widest = max(a.bits for a in args)
    if name.startswith("signed_"):
        name = name[len("signed_"):]
    if name in ("negative", "absolute"):
        return out.bits >= args[0].bits
    if name == "product":
        return out.bits >= widest
    if name in ("product256", "product65536"):
        return out.bits >= 8 and sum(a.bits for a in args) > (8 if name == "product256" else 16)
    if name in ("quotient", "remainder") and args[0].bits < args[1].bits:
        # (e.g. not a 16-bit number divided by a 32-bit one, which looks
        # like the high word of a quotient)
        return False
    if name == "quotient":
        # (e.g. not a byte for a 32-bit number divided by a 16-bit one,
        # which only tells when the quotient is less than 256)
        return out.bits >= args[0].bits - args[1].bits
    if name == "remainder":
        return out.bits >= args[1].bits
    if name == "root":
        return out.bits >= args[0].bits // 2
    if name == "bcd":
        return out.bits > 8 or args[0].bits == 8
    return True


def _best(found):
    """The findings worth saying (see find()): for each test and numbers it
    takes, one number that holds the result (the widest; of those, bytes
    of memory rather than registers, and registers rather than a mix);
    and none that another finding with the same test implies, taking wider
    numbers (each of its own bytes in one of the other's) with a result in
    some of the other's result's bytes (e.g. the low byte of a 16-bit
    product's being the product of the numbers' low bytes, or a 16-bit
    quotient's high byte the dividend's high byte divided by the divisor),
    nor a product divided by 256 (or 65536) that's the high bytes of a
    product (or a product divided by 256) found, nor an unsigned product
    that's the low bytes of a signed one."""
    def kind(number):
        registers = sum(1 for place in number.places if isinstance(place, str))
        return 0 if registers == 0 else 1 if registers == len(number.places) else 2

    def implied(finding, other):
        name, args, out = finding
        other_name, other_args, other_out = other
        if other is finding or len(args) != len(other_args) or not set(out.places) <= set(other_out.places):
            return False
        shifts = {"product": ("", 0), "product256": ("", 8), "product65536": ("", 16),
                  "signed_product": ("signed", 0), "signed_product256": ("signed", 8)}
        # (A product's low bytes are the same whether it's signed or not)
        low_bytes = name == "product" and other_name == "signed_product" and out.places == other_out.places[:len(out.places)]
        if other_name != name and not low_bytes and not (name in shifts and other_name in shifts
                                                         and shifts[other_name][0] == shifts[name][0]
                                                         and shifts[other_name][1] < shifts[name][1]):
            return False
        if not all(set(a.places) <= set(b.places) for a, b in zip(args, other_args)) and not (
                len(args) == 2 and all(set(a.places) <= set(b.places) for a, b in zip(args, reversed(other_args)))):
            return False
        return (set(out.places) < set(other_out.places) or any(set(a.places) < set(b.places) for a, b in zip(args, other_args))
                or any(set(a.places) < set(b.places) for a, b in zip(args, reversed(other_args))) or name != other_name)

    kept = [finding for finding in found if not any(implied(finding, other) for other in found)]
    best = {}
    for finding in kept:
        name, args, out = finding
        key = (name, frozenset(a.places for a in args))
        if key not in best or (-out.bits, kind(out)) < (-best[key][2].bits, kind(best[key][2])):
            best[key] = finding
    return [finding for finding in kept if best[(finding[0], frozenset(a.places for a in finding[1]))] is finding]


def _lines(found):
    """The lines of the comment for what's been found (see find())."""
    lines = []
    done = set()
    by_args = {}

    def key(name, args, out):
        return (name, tuple(a.places for a in args), out.places)

    for name, args, out in found:
        by_args.setdefault((name, tuple(a.places for a in args)), []).append(out)
    for name, args, out in found:
        if key(name, args, out) in done:
            continue
        done.add(key(name, args, out))
        if name in ("quotient", "remainder"):
            other = "remainder" if name == "quotient" else "quotient"
            others = by_args.get((other, tuple(a.places for a in args)), [])
            if others:
                q, r = (out, others[0]) if name == "quotient" else (others[0], out)
                done.add(key(other, args, others[0]))
                lines.append(_Line("Divide %s by %s, giving the quotient in %s and the remainder in %s",
                                   args[0].name, args[1].name, q.name, r.name))
                continue
            if name == "quotient" and out.places == args[0].places:
                lines.append(_Line("Divide %s by %s, rounded down", args[0].name, args[1].name))
            elif name == "quotient":
                lines.append(_Line("Set %s to %s / %s, rounded down", out.name, args[0].name, args[1].name))
            else:
                lines.append(_Line("Set %s to %s mod %s", out.name, args[0].name, args[1].name))
        elif name == "product":
            # (e.g. 'Multiply HL by DE' if the product is left in HL)
            if args[1].places == out.places:
                args = (args[1], args[0])
            if args[0].places == out.places:
                lines.append(_Line("Multiply %s by %s", args[0].name, args[1].name))
            else:
                lines.append(_Line("Set %s to %s * %s", out.name, args[0].name, args[1].name))
        elif name == "product256":
            lines.append(_Line("Set %s to %s * %s / 256, rounded down", out.name, args[0].name, args[1].name))
        elif name == "product65536":
            lines.append(_Line("Set %s to %s * %s / 65536, rounded down", out.name, args[0].name, args[1].name))
        elif name == "root":
            lines.append(_Line("Set %s to the square root of %s, rounded down", out.name, args[0].name))
        elif name == "bcd" and out.places == args[0].places:
            lines.append(_Line("Convert %s to binary-coded decimal", args[0].name))
        elif name == "bcd":
            lines.append(_Line("Set %s to %s in binary-coded decimal", out.name, args[0].name))
        elif name == "from_bcd" and out.places == args[0].places:
            lines.append(_Line("Convert %s from binary-coded decimal", args[0].name))
        elif name == "from_bcd":
            lines.append(_Line("Set %s to %s, converted from binary-coded decimal", out.name, args[0].name))
        elif name in ("signed_quotient", "signed_remainder"):
            other = "signed_remainder" if name == "signed_quotient" else "signed_quotient"
            others = by_args.get((other, tuple(a.places for a in args)), [])
            if others:
                q, r = (out, others[0]) if name == "signed_quotient" else (others[0], out)
                done.add(key(other, args, others[0]))
                lines.append(_Line("Divide %s by %s (signed, rounded towards 0), giving the quotient in %s and the remainder in %s",
                                   args[0].name, args[1].name, q.name, r.name))
            elif name == "signed_quotient" and out.places == args[0].places:
                lines.append(_Line("Divide %s by %s (signed), rounded towards 0", args[0].name, args[1].name))
            elif name == "signed_quotient":
                lines.append(_Line("Set %s to %s / %s (signed), rounded towards 0", out.name, args[0].name, args[1].name))
            else:
                lines.append(_Line("Set %s to the remainder of %s / %s (signed, rounded towards 0)", out.name, args[0].name, args[1].name))
        elif name == "signed_product":
            if args[1].places == out.places:
                args = (args[1], args[0])
            if args[0].places == out.places:
                lines.append(_Line("Multiply %s by %s (signed)", args[0].name, args[1].name))
            else:
                lines.append(_Line("Set %s to %s * %s (signed)", out.name, args[0].name, args[1].name))
        elif name == "signed_product256":
            lines.append(_Line("Set %s to %s * %s / 256 (signed), rounded down", out.name, args[0].name, args[1].name))
        elif name == "negative" and out.places == args[0].places:
            lines.append(_Line("Negate %s", args[0].name))
        elif name == "negative":
            lines.append(_Line("Set %s to -%s", out.name, args[0].name))
        elif name == "absolute" and out.places == args[0].places:
            lines.append(_Line("Set %s to its absolute value", args[0].name))
        elif name == "absolute":
            lines.append(_Line("Set %s to the absolute value of %s", out.name, args[0].name))
    return lines


def _Line(format, *args):
    """A line of a comment: a format and its arguments, which may be lazy
    strings (worked out when it's output)."""
    return utils.LazyString(format, *args)

