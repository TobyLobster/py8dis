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
  a product's low bytes are the same either way; and negating or making
  positive isn't said alone for a routine that changes other memory too);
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

A CPU's module can also say what a routine prints (through a routine
that prints, e.g. OSWRCH) and what it writes at a buffer at an index it
reads, and these, and what it writes through a pointer, are tested as a
number written in decimal or hex (see find_digits()), e.g. 'Print A in
decimal', 'Write A in decimal at l0101+l00b2, adding the number of
characters to l00b2', 'Print A as 2 hex digits', 'Print the low 4 bits of
A as a hex digit', or for a routine that's only right for numbers up to a
limit, 'Print BC in decimal (up to 9999)'.

A routine that reads through a pointer is also given text there, to see
whether it reads a number from it (see find_reads()), e.g. 'Read a hex
number from the text at os_text_ptr+Y into l00bc (16 bits)', and strings,
to see what it does with them (see find_strings()), e.g. 'Copy the string
at src+Y, and the CR at its end, to dst+Y'; one whose runs with random
bytes mostly take too long (reading up to an end they seldom have) has
only those.

A division only right for a divisor less than its top bit says so (see
_LIMITED), e.g. 'Divide ACL (32 bits) by AUXL (16 bits), giving the
quotient in ACL (16 bits) and the remainder in XTNDL (16 bits), for AUXL
up to $7fff'.

What's found can be only part of what a routine does (see
Recognised.partial): it's still said, but the routine isn't named from it.

A routine that's recognised can be named from what it does (see
add_label_name()), e.g. 'multiply_hl_by_de', 'multiply_num1_by_num2'
(with the names the control file gives numbers in memory), 'negate' or
'write_a_in_decimal'.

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

# How many more tests, each with another seed, confirm the numbers a
# routine works out (see confirmed())
CONFIRM_SEEDS = 2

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

# The most characters a number written in decimal or hex can be, with
# what's before and after it (see find_digits()): a number of up to 32 bits
# has at most 10 decimal digits
MAX_DIGITS_CHARS = 16

# How many runs test() makes with chosen values of a number a routine may
# write in decimal or hex (see _digit_values()), at most, for at most how
# many numbers
DIGIT_RUNS = 48
MAX_DIGIT_NUMBERS = 3

# How many runs test() makes with text for a routine that reads through a
# pointer (see find_reads()): for the first look, and then more
TEXT_FIRST_RUNS = 24
TEXT_MORE_RUNS = 32

# How many digits a run's text has (see _text()), each as likely: mostly
# few enough for a 16-bit number
_TEXT_DIGITS = (1, 2, 2, 3, 3, 4, 4, 5, 6, 8)

# What can come after the digits in a run's text (see _text())
_TEXT_ENDS = (0x0d, 0x0d, 0x20, 0x2c)

# How many runs test() makes with strings for a routine that reads through
# a pointer (see find_strings()): for the first look, and then more
STRING_FIRST_RUNS = 24
STRING_MORE_RUNS = 32

# How long a run's strings are (see _strings()), each as likely, and what
# they end with
_STRING_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 8, 10, 12)
_STRING_ENDS = (0x0d, 0x00)
_STRING_END_NAMES = {0x0d: "a CR", 0x00: "a 0"}

# Characters a string's often has (see _strings()), which a routine may
# stop at
_STRING_STOPS = tuple(b":;,.\"&*#")

# What hex digits from 10 can be written as (see Digits), for each that 0
# can be: 'A' or 'a', with bit 7 set or not
_HEX_LETTERS = {0x30: (0x41, 0x61), 0xb0: (0xc1, 0xe1)}

# The kinds of run (see _values()), in turn: how often a place is 0, or
# "tiny", "bcd" or "small"
RUN_KINDS = (0, "small", 0.3, "tiny", 0, "small", 0.6, "bcd")

# More of each, for a routine that tests a sign (see test()): some with
# every number negative, so that the first look sees some
SIGNED_KINDS = ("any", "small", "negative", "any", "small", "negative")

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


def test(seed, run_fn, places, numbers_fn, highs=(), pointers=False, flags_fn=None, sign_flag="the N flag", signs=True,
         partial_fn=None):
    """Run a routine (see runs()) and say what it works out (see find(),
    with the numbers it reads and leaves from numbers_fn(), called after
    the runs, which gives (inputs, outputs, blocks), 'blocks' being for
    find_blocks(), or None), and what the flags it leaves say (see
    find_flags(); only if flags_fn(), called after the runs, is true: not
    for a routine that reads memory at an address it's given, whose flags
    say something about that memory; 'sign_flag' is what the CPU calls
    the flag a signed comparison may leave), or None. Signed tests (but
    negating) are only tried if 'signs': the routine tests a number's sign
    (e.g. with BMI), as signed calculations do. If partial_fn(), called
    after the runs, is true, the routine stores where it's told to (e.g. a
    digit at the end of a buffer, at an index it reads), which the numbers
    here can't say, so what's found is only part of what it does (see
    Recognised.partial). A few runs first: if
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
    # (If most of those take too long, a routine that reads through a
    # pointer may be reading up to an end, e.g. a CR, which random bytes
    # seldom have: only runs with text and strings, then)
    only_text = first is None
    if only_text:
        _, _, blocks = numbers_fn()
        if blocks is None or not blocks.pointers:
            return None
        first = []
    inputs, outputs, blocks = numbers_fn()
    # (Bytes that only some runs read, e.g. a number's low byte, read only
    # if it's negative, get values in every run from now on)
    known = set(places)
    places = list(places) + sorted({place for number in inputs for place in number.places if place not in known}, key=str)
    possible = find(first, inputs, outputs, strict=False, signs=signs)
    blocks_possible = blocks is not None and find_blocks(first, blocks, strict=False)
    digits_possible = blocks is not None and find_digits(first, inputs, blocks, strict=False)
    flags_possible = find_flags(first, inputs, strict=False, signs=signs) if flags_fn is None or flags_fn() else []
    # (For a routine that compares, numbers that could be the same, by the
    # zero flag, though no run has had them the same: random numbers of
    # more than a byte seldom are, e.g. for a routine that compares two
    # 16-bit numbers a byte at a time, whose carry says nothing)
    if not flags_possible and flags_fn is not None and flags_fn():
        flags_possible = find_flags(first, inputs, strict=False, signs=signs, unseen=True)
    # (Runs with text for a routine that reads through a pointer, which may
    # read a number from it, as random bytes are seldom a number's digits)
    text_runs = []
    reads_possible = []
    if blocks is not None and blocks.pointers:
        text_runs = _text_runs(run_fn, places, rng, highs, TEXT_FIRST_RUNS)
        if text_runs is None:
            return None
        inputs, outputs, blocks = numbers_fn()
        reads_possible = find_reads(text_runs, inputs, outputs, blocks, strict=False)
    # (And with strings, for one that may work out a string's length, copy
    # one, or compare two)
    string_runs = []
    strings_possible = []
    if blocks is not None and blocks.pointers:
        string_runs = _string_runs(run_fn, places, rng, highs, STRING_FIRST_RUNS)
        if string_runs is None:
            return None
        inputs, outputs, blocks = numbers_fn()
        strings_possible = find_strings(string_runs, inputs, outputs, blocks, strict=False)
    if (not possible and not blocks_possible and not flags_possible and not digits_possible and not reads_possible
            and not strings_possible):
        return None
    more = [] if only_text else runs(seed, run_fn, places, MORE_RUNS, rng, run_kinds, highs)
    if more is None:
        return None
    flags_found = []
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
        groups = groups[:MAX_FLAG_GROUPS]
        equal = _flag_runs(groups, run_fn, places, rng, highs)
        if equal is None:
            return None
        inputs, _, _ = numbers_fn()
        if flags_fn is None or flags_fn():
            flags_found = find_flags(first + more + equal, inputs, only=set(groups))
    blocks_found = []
    pointer_names = {}
    buffer_names = {}
    if blocks_possible:
        _, _, blocks = numbers_fn()
        blocks_found = find_blocks(first + more, blocks)
        pointer_names = blocks.pointers
    digits_found = []
    if digits_possible:
        # (Runs with the numbers it may write as 105, $a0f and the like,
        # which zeros left out or not show, e.g. a routine that leaves out
        # zeros in the middle, or doesn't know whether to, which random
        # numbers seldom tell)
        digit_runs = []
        numbers = []
        for finding in digits_possible:
            if all(finding.number.places != number.places for number in numbers):
                numbers.append(finding.number)
        for number in numbers[:MAX_DIGIT_NUMBERS]:
            for value in _digit_values(number.bits, rng):
                values = _values(places, rng, 0.3, highs)
                for i, place in enumerate(number.places):
                    values[place] = (value >> (8 * i)) & 0xff
                left = run_fn(values, rng)
                if left is None:
                    return None
                if left is not TOO_LONG:
                    digit_runs.append((values, left))
        inputs, _, blocks = numbers_fn()
        digits_found = find_digits(first + more + digit_runs, inputs, blocks)
        pointer_names = blocks.pointers
        buffer_names = blocks.buffers
    reads_found = []
    if reads_possible:
        more_text = _text_runs(run_fn, places, rng, highs, TEXT_MORE_RUNS, probes=True)
        if more_text is None:
            return None
        inputs, outputs, blocks = numbers_fn()
        reads_found = find_reads(text_runs + more_text, inputs, outputs, blocks)
        pointer_names = blocks.pointers
    strings_found = []
    if strings_possible:
        more_strings = _string_runs(run_fn, places, rng, highs, STRING_MORE_RUNS)
        if more_strings is None:
            return None
        inputs, outputs, blocks = numbers_fn()
        strings_found = find_strings(string_runs + more_strings, inputs, outputs, blocks)
        pointer_names = blocks.pointers
        buffer_names = blocks.buffers
    # (The tests and numbers that could still be it after the runs so far,
    # those that most runs tell first)
    if possible:
        inputs, outputs, _ = numbers_fn()
        keys = {(name, tuple(a.places for a in args), out.places) for name, args, out, _ in possible}
        possible = find(first + more, inputs, outputs, strict=False, candidates=keys, signs=signs)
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
                if not find(chosen, inputs, outputs, strict=False, candidates=keys, signs=signs):
                    break
        all_inputs, outputs, _ = numbers_fn()
        keys = {(name, arg_places, out) for out in out_places}
        inputs = [number for number in all_inputs if number.places in arg_places]
        outputs = [number for number in outputs if number.places in out_places]
        found += [finding for finding in find(first + more + chosen, inputs, outputs, candidates=keys, signs=signs)
                  if not (finding[0] == "negative" and _negates_more(first + more + chosen, finding[1][0], all_inputs))]
    found = sorted(_best(found), key=lambda finding: (_TEST_ORDER[finding[0]], str([a.places for a in finding[1]]), str(finding[2].places)))
    # (What's found isn't all a routine does if it stores where it's told
    # to, e.g. ANFS's at &978D, which leaves Y mod A in Y, but also stores
    # the digit of Y / A at the end of a buffer, at l0101+l00b2)
    partial = partial_fn is not None and partial_fn() and not blocks_found
    # (Nor if it writes characters that aren't a number in decimal, e.g.
    # ANFS's at &978D, which writes a digit of a number and leaves the rest
    # in Y)
    explained = {finding.where for finding in digits_found}
    if any(finding.kind == "print" for finding in strings_found):
        explained.add(("printed", None))
    # (Or, for one that reads text, if it writes through a pointer other
    # than where it copies a string to, e.g. BASIC 4's at &8DA8, which
    # moves a string down, after A)
    if (strings_found or reads_found) and not (found or blocks_found or digits_found):
        copied = {finding.dest[1] for finding in strings_found if finding.kind == "copy" and finding.dest[0] == "pointer"}
        for _, _, left in string_runs + text_runs:
            if any(isinstance(key, tuple) and key[0] == "written" and value and key[1] not in copied for key, value in left.items()):
                partial = True
    for _, left in first + more + [(given, left) for _, given, left in string_runs + text_runs]:
        if left.get("printed") and ("printed", None) not in explained:
            partial = True
        partial = partial or any(isinstance(key, tuple) and key[0] == "buffer written" and value and ("buffer", key[1:]) not in explained
                                 for key, value in left.items())
    # (Nor is negating a number, or making it positive, if it changes other
    # memory too: e.g. LISP's DIVPM makes AUXL and ACL positive, then
    # divides them, which isn't a test here, as it divides XTNDL:ACL, with
    # XTNDL 0 only where it's called)
    if found and not blocks_found and all(finding[0] in ("negative", "absolute") for finding in found):
        _, outputs, _ = numbers_fn()
        covered = {place for finding in found for place in finding[2].places}
        rest = {place for number in outputs for place in number.places if not isinstance(place, str)} - covered
        partial = partial or any(_changes(first + more, place) for place in rest)
    # (Not dividing by 10 or the like for a routine that writes digits or
    # reads them, or works with strings: that's how it does it, e.g. 'Set E
    # to A mod 10' for the last digit of one that prints A in decimal; nor
    # for one that prints, or changes other memory, e.g. Countdown's, which
    # writes Y:X's digits at l0701 and leaves Y:X mod 100 in l0070, or Dead
    # or Alive's, which draws them on the screen)
    if any(_divided_by(finding[0]) is not None for finding in found):
        _, outputs, _ = numbers_fn()
        covered = {place for finding in found for place in finding[2].places}
        rest = {place for number in outputs for place in number.places if not isinstance(place, str)} - covered
        if (digits_found or reads_found or strings_found or any(left.get("printed") for _, left in first + more)
                or any(_changes(first + more, place) for place in rest)):
            found = [finding for finding in found if _divided_by(finding[0]) is None]
    # (What the flags say only if the routine doesn't work something out,
    # whose flags are by the way)
    if found or digits_found or reads_found or strings_found:
        flags_found = []
    if not (found or blocks_found or flags_found or digits_found or reads_found or strings_found):
        return None
    return Recognised(found, blocks_found, pointer_names, flags_found, sign_flag, partial, digits_found, buffer_names,
                      reads_found, strings_found)


# Label names for recognised routines (see label_name()): for the first
# finding's test, the name for numbers that have names (with '{a}' and
# '{b}' their names, see _label_part()), and for others
_LABEL_NAMES = {
    "product": ("multiply_{a}_by_{b}", "multiply"),
    "product256": ("multiply_{a}_by_{b}_high", "multiply_high"),
    "product65536": ("multiply_{a}_by_{b}_high", "multiply_high"),
    "quotient": ("divide_{a}_by_{b}", "divide"),
    "remainder": ("{a}_mod_{b}", "modulo"),
    "quotient_limited": ("divide_{a}_by_{b}", "divide"),
    "remainder_limited": ("{a}_mod_{b}", "modulo"),
    "root": ("square_root_{a}", "square_root"),
    "bcd": ("{a}_to_bcd", "to_bcd"),
    "from_bcd": ("{a}_from_bcd", "from_bcd"),
    "signed_product": ("signed_multiply_{a}_by_{b}", "signed_multiply"),
    "signed_product256": ("signed_multiply_{a}_by_{b}_high", "signed_multiply_high"),
    "signed_quotient": ("signed_divide_{a}_by_{b}", "signed_divide"),
    "signed_remainder": ("signed_{a}_mod_{b}", "signed_modulo"),
    "negative": ("negate_{a}", "negate"),
    "absolute": ("abs_{a}", "absolute_value"),
    "copy": (None, "copy_bytes"),
    "fill": (None, "fill_bytes"),
    "clear": (None, "clear_bytes"),
    "compare": ("compare_{a}_with_{b}", "compare"),
    "signed_compare": ("signed_compare_{a}_with_{b}", "signed_compare"),
    "zero": ("test_{a}_zero", "test_zero"),
    "print_decimal": ("print_{a}_in_decimal", "print_in_decimal"),
    "write_decimal": ("write_{a}_in_decimal", "write_in_decimal"),
    "print_decimal_space": ("print_space_and_{a}_in_decimal", "print_space_and_decimal"),
    "write_decimal_space": ("write_space_and_{a}_in_decimal", "write_space_and_decimal"),
    "print_hex": ("print_{a}_in_hex", "print_in_hex"),
    "write_hex": ("write_{a}_in_hex", "write_in_hex"),
    "print_hex_space": ("print_space_and_{a}_in_hex", "print_space_and_hex"),
    "write_hex_space": ("write_space_and_{a}_in_hex", "write_space_and_hex"),
    "print_decimal_and_space": ("print_{a}_in_decimal_and_space", "print_in_decimal_and_space"),
    "write_decimal_and_space": ("write_{a}_in_decimal_and_space", "write_in_decimal_and_space"),
    "print_hex_and_space": ("print_{a}_in_hex_and_space", "print_in_hex_and_space"),
    "write_hex_and_space": ("write_{a}_in_hex_and_space", "write_in_hex_and_space"),
    "print_hex_digit": (None, "print_hex_digit"),
    "read_decimal": (None, "read_decimal_number"),
    "read_hex": (None, "read_hex_number"),
    "read_decimal_digit": (None, "read_decimal_digit"),
    "string_length": (None, "string_length"),
    "string_end": (None, "find_string_end"),
    "copy_string": (None, "copy_string"),
    "print_string": (None, "print_string"),
    "compare_strings": (None, "compare_strings"),
    "read_hex_digit": (None, "read_hex_digit"),
    "print_decimal_digit": (None, "print_decimal_digit"),
    "write_decimal_digit": (None, "write_decimal_digit"),
    "write_hex_digit": (None, "write_hex_digit"),
}


def label_name(recognised):
    """A label name for a routine that's recognised (a Recognised, see
    test()), from what it does: e.g. 'multiply_hl_by_de' or
    'multiply_num1_by_num2', with the names of the numbers it takes if each
    has one (see _label_part(): a register or register pair, or bytes of
    memory the control file names), otherwise e.g. 'multiply'. For a
    routine that works out several things, the first's (in the order of
    _TESTS); for one that copies or fills a block of memory, 'copy_bytes',
    'fill_bytes' or 'clear_bytes'; for a comparison, 'compare' (or
    'signed_compare', if it's signed, even if it's also unsigned), or
    'test_zero'. The product divided by 256 or 65536 is e.g.
    'multiply_high', as it's the high bytes of the product."""
    if recognised.digits_found:
        finding = recognised.digits_found[0]
        action = "print" if finding.where[0] == "printed" else "write"
        if (finding.low_digits() and finding.width == 1) or finding.one_digit():
            kind = action + ("_hex_digit" if finding.base == 16 else "_decimal_digit")
        else:
            kind = action + ("_decimal" if finding.base == 10 else "_hex") + (
                "_space" if finding.prefix == (0x20,) else "_and_space" if finding.suffix == (0x20,) and not finding.prefix else "")
        args = (finding.number,)
    elif recognised.strings_found:
        kind = {"length": "string_length", "end": "string_end", "copy": "copy_string", "print": "print_string",
                "compare": "compare_strings"}[recognised.strings_found[0].kind]
        args = ()
    elif recognised.reads_found:
        finding = recognised.reads_found[0]
        kind = ("read_decimal" if finding.base == 10 else "read_hex") + ("_digit" if finding.digits == 1 else "")
        args = ()
    elif recognised.found:
        kind, args, out = recognised.found[0]
        # (In the order the comment has them: 'Multiply HL by DE' for the
        # product of DE and HL left in HL)
        if len(args) == 2 and args[1].places == out.places:
            args = (args[1], args[0])
    elif recognised.blocks_found:
        _, _, _, (what, thing) = recognised.blocks_found[0]
        kind, args = ("clear" if thing == 0 else what), ()
    elif recognised.flags_found:
        # (A comparison's numbers in its order, rather than the zero flag's,
        # and a signed one's if it's both, as the unsigned carry comes
        # with subtracting)
        ordered = [f for f in recognised.flags_found if f[0] in _ORDERED]
        name, args = next((f for f in ordered if f[0].startswith("signed")), ordered[0] if ordered else recognised.flags_found[0])
        kind = "zero" if name == "zero" else ("signed_compare" if name.startswith("signed") else "compare")
    else:
        return None
    named, other = _LABEL_NAMES[kind]
    names = [_label_part(number) for number in args]
    if named is not None and args and None not in names:
        return named.format(a=names[0], b=names[-1])
    return other


def titled_subroutines():
    """The runtime addresses of the subroutines the control file gives a
    title (see commands.subroutine()), whose calls are commented with it (by
    its hook), so not again with what's recognised."""
    import session
    return {int(s.runtime_addr) for s in session.current().trace.subroutines_list if s.title}


def _label_part(number):
    """A number's name in a label name (see label_name()), in lower case, or
    None: a register's or register pair's (e.g. 'hl'); or for bytes of
    memory, the name the control file gives them (or a symbol file, or the
    machine's labels, see _given_name()), the name their bytes' names share
    if each has one (e.g. 'product' for 'product_lo' and 'product_hi', see
    arith6502._common_name()), else the low byte's. Not a name py8dis makes
    up (e.g. 'l0070'), which isn't made yet, and says nothing, nor a
    register with a byte of memory."""
    places = number.places
    if all(isinstance(place, str) for place in places):
        name = str(number.name)
        return name.lower() if re.fullmatch("[A-Z]{1,3}", name) else None
    if not all(isinstance(place, int) for place in places):
        return None
    texts = [_given_name(place) for place in places]
    if texts[0] is None:
        return None
    name = None
    if len(texts) > 1 and None not in texts:
        import arith6502
        name = arith6502._common_name(texts)
    if name is None:
        name = texts[0]
    return name.lower() if re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", name) else None


def _given_name(runtime_addr):
    """The first name given to the byte of memory at runtime_addr (e.g. with
    label() in the control file, or from a symbol file or the machine's
    labels: not one py8dis made up), or None."""
    import session
    labels = session.current().labels.labels
    if runtime_addr not in labels:
        return None
    for names in labels[runtime_addr].explicit_names.values():
        for name in names:
            if not name.is_autogenerated:
                return name.text
    return None


def add_label_name(binary_addr, recognised):
    """Give the routine at binary_addr that's recognised a label name from
    what it does (see label_name()), as an optional label: used if nothing
    else names it (e.g. the control file), with a number after it if
    another label has the name ('multiply_2'). Not if what's found is only
    part of what it does (Recognised.partial): 'y_mod_a' for a routine that
    also writes a digit at the end of a buffer would say it's all it does."""
    base = label_name(recognised)
    if base is None or recognised.partial:
        return
    add_routine_name(binary_addr, base)


def add_routine_name(binary_addr, base):
    """Give the routine at binary_addr the label name 'base' (e.g.
    'multiply') as an optional label: used if nothing else names it (e.g.
    the control file), with a number after it if another label has the name
    ('multiply_2'). (See add_label_name(), and acornhardware.py.)"""
    import disassembly
    import movemanager
    import session
    from memorymanager import BinaryAddr
    runtime_addr = movemanager.b2r(BinaryAddr(binary_addr))
    optional_labels = session.current().disassembly.optional_labels
    if runtime_addr in optional_labels:
        return
    taken = {optional_label.name.lower() for optional_label in optional_labels.values()}
    for label in session.current().labels.labels.values():
        for name_list in label.explicit_names.values():
            taken.update(name.text.lower() for name in name_list if not name.is_autogenerated)
    name, n = base, 1
    while name in taken:
        n += 1
        name = "%s_%d" % (base, n)
    disassembly.add_optional_label(runtime_addr, name)


def _changes(results, place):
    """Whether runs change what's at a place (a byte of memory), to what
    isn't always the same."""
    values = {left.get(place, given.get(place)) for given, left in results}
    return len(values) > 1 and any(left.get(place, given.get(place)) != given.get(place) for given, left in results)


def verify(seed, run_fn, places, numbers_fn, found, highs=(), pointers=False, signs=True):
    """Which of the numbers worked out that test() found ('found') hold in
    more runs, with another seed: runs as test()'s first and more runs, and
    for each test and the numbers it takes, its chosen runs (see
    _chosen()), as find() (strictly) takes them; far fewer runs than test()
    makes, with no looking for what else it could be. Returns a set of
    (test, its arguments' places, the result's places). The same for what
    the flags say (see find_flags()), as (test, the numbers it takes, None)
    in 'found', with runs for them (see _flag_runs()); a set of (test, its
    arguments' places, None) for those."""
    flags = [(name, args) for name, args, out in found if out is None]
    found = [finding for finding in found if finding[2] is not None]
    rng = random.Random(seed)
    first_kinds, run_kinds = (POINTER_FIRST_KINDS, POINTER_RUN_KINDS) if pointers else (FIRST_KINDS, RUN_KINDS)
    if signs:
        first_kinds += SIGNED_KINDS
        run_kinds += SIGNED_KINDS
    # (As test()'s first runs, mostly small numbers, which a slow routine
    # finishes, e.g. one that divides by subtracting; then its more runs:
    # those that take too long left out, however many, as test() has
    # already said the routine's quick enough)
    more = []
    for kinds, count in ((first_kinds, len(first_kinds)), (run_kinds, MORE_RUNS)):
        for k in range(count):
            values = _values(places, rng, kinds[k % len(kinds)], highs)
            left = run_fn(values, rng)
            if left is None:
                return set()
            if left is not TOO_LONG:
                more.append((values, left))
    inputs, _, _ = numbers_fn()
    known = set(places)
    places = list(places) + sorted({place for number in inputs for place in number.places if place not in known}, key=str)
    groups = {}
    for name, args, out in found:
        groups.setdefault((name, tuple(a.places for a in args)), set()).add(out.places)
    kept = set()
    for (name, arg_places), out_places in sorted(groups.items(), key=str):
        bits = 8 * max(len(places_) for places_ in out_places)
        chosen = []
        for k in range(CHOSEN_RUNS):
            values = _values(places, rng, RUN_KINDS[k % len(RUN_KINDS)], highs)
            for arg, number in zip(arg_places, _chosen(name, [8 * len(a) for a in arg_places], bits, rng)):
                for i, place in enumerate(arg):
                    values[place] = (number >> (8 * i)) & 0xff
            left = run_fn(values, rng)
            if left is None:
                return set()
            if left is not TOO_LONG:
                chosen.append((values, left))
        all_inputs, outputs, _ = numbers_fn()
        keys = {(name, arg_places, out) for out in out_places}
        inputs = [number for number in all_inputs if number.places in arg_places]
        outputs = [number for number in outputs if number.places in out_places]
        for finding in find(more + chosen, inputs, outputs, candidates=keys, signs=signs):
            kept.add((finding[0], tuple(a.places for a in finding[1]), finding[2].places))
    if flags:
        groups = sorted({frozenset(a.places for a in args) for _, args in flags}, key=lambda group: sorted(map(str, group)))
        equal = _flag_runs(groups, run_fn, places, rng, highs)
        if equal is None:
            return kept
        inputs, _, _ = numbers_fn()
        wanted = {(name, tuple(a.places for a in args)) for name, args in flags}
        for name, args in find_flags(more + equal, inputs, only=set(groups), signs=signs):
            if (name, tuple(a.places for a in args)) in wanted:
                kept.add((name, tuple(a.places for a in args), None))
    return kept


def confirmed(recognised, again, seeds=None):
    """recognised (from test()), with only the numbers worked out ('found')
    that each of 'seeds' (CONFIRM_SEEDS) more sets of runs, each with
    another seed (again(k, found): which of 'found' hold, as verify() gives
    them, for k = 0, 1, ...), find too: a by-product of what a routine
    works out that's right for most numbers but not all can get through one
    set of runs (e.g. Starship's 'Set temp8 to segment_angle * temp8 (24
    bits) / 65536', wrong for 6% of them). The same for what the flags say
    (passed to again() as (test, the numbers it takes, None)): e.g. 'the
    zero flag set if l0070 (16 bits) is 0' for a routine that works out
    l0070 * 52 + l0071 * 13 and leaves Z for that, which only some runs
    find isn't so. The rest of what's found (blocks, digits, numbers read
    from text and strings) comes from runs made for it, and is kept.
    Returns None if nothing's left."""
    if recognised is None or not (recognised.found or recognised.flags_found):
        return recognised

    def key(finding):
        name, args, out = finding
        return name, tuple(a.places for a in args), None if out is None else out.places

    def findings(r):
        return list(r.found) + [(name, args, None) for name, args in r.flags_found]

    everything = findings(recognised)
    kept = {key(finding) for finding in everything}
    for k in range(CONFIRM_SEEDS if seeds is None else seeds):
        kept &= again(k, [finding for finding in everything if key(finding) in kept]) or set()
        if not kept:
            break
    if kept == {key(finding) for finding in everything}:
        return recognised
    found = [f for f in recognised.found if key(f) in kept]
    flags_found = [(name, args) for name, args in recognised.flags_found if key((name, args, None)) in kept]
    if not (found or recognised.blocks_found or recognised.digits_found or recognised.reads_found
            or recognised.strings_found or flags_found):
        return None
    return Recognised(found, recognised.blocks_found, recognised.pointer_names, flags_found,
                      recognised.sign_flag, recognised.partial, recognised.digits_found, recognised.buffer_names,
                      recognised.reads_found, recognised.strings_found)


class Recognised(utils.LazyString):
    """What test() finds a routine works out, as its comment's lines: the
    findings of find() ('found'), find_blocks() ('blocks_found', with the
    names of the pointers, 'pointer_names'), find_digits()
    ('digits_found'), find_reads() ('reads_found'), find_strings()
    ('strings_found') and find_flags()
    ('flags_found', with 'sign_flag', see test()); which can be said again
    with other names (see renamed()), e.g. at a call to the routine.
    'partial' if that's known to be only part of what the routine does
    (see test()): still worth saying at the routine, but not at a call to
    it (which should say all of what the call does, or nothing), nor a name
    for the routine (see add_label_name()); 'limited' if it's only for
    numbers up to a limit (see Digits, and _LIMITED), which isn't said at a
    call either."""

    def __init__(self, found, blocks_found, pointer_names, flags_found, sign_flag, partial=False, digits_found=(),
                 buffer_names=None, reads_found=(), strings_found=()):
        self.partial = partial
        self.digits_found = list(digits_found)
        self.reads_found = list(reads_found)
        self.strings_found = list(strings_found)
        # (Whether it's only for numbers up to a limit, e.g. 'Print BC in
        # decimal (up to 9999)': which a call can't say it keeps to)
        self.limited = (any(finding.limit is not None for finding in self.digits_found)
                        or any(finding[0] in _LIMITED for finding in found))
        self.buffer_names = buffer_names or {}
        self.found = found
        self.blocks_found = blocks_found
        self.pointer_names = pointer_names
        self.flags_found = flags_found
        self.sign_flag = sign_flag
        lines = self._lines(found, blocks_found, pointer_names, flags_found, self.digits_found)
        super().__init__("\n".join(["%s"] * len(lines)), *lines)

    def _lines(self, found, blocks_found, pointer_names, flags_found, digits_found):
        return (_lines(found) + _block_lines(blocks_found, pointer_names)
                + _digits_lines(digits_found, self.buffer_names, pointer_names)
                + _reads_lines(self.reads_found, pointer_names) + _strings_lines(self.strings_found, pointer_names, self.buffer_names)
                + _flag_lines(flags_found, self.sign_flag))

    def renamed(self, number_name, pointer_name):
        """The comment's lines, with the numbers the routine takes renamed
        by number_name(number) ((its value, the new name), or None to keep
        it), e.g. a register's value, known where the routine's called, and
        the pointers (for a block) by pointer_name(key) (a new name, or
        None); as a lazy string, or None if nothing's renamed. (Not a number
        the routine leaves, whose name says where it goes: 'Multiply HL by
        DE' stays so; nor a count of bytes of 0, which may mean 256.)"""
        left = set()
        for _, _, out in self.found:
            left.update(out.places)
        renamed = [False]

        def rename(number, count=False):
            if number is None or not isinstance(number, Number) or set(number.places) & left:
                return number
            known = number_name(number)
            if known is None or (count and known[0] == 0):
                return number
            renamed[0] = True
            return Number(number.places, known[1])
        found = [(name, tuple(rename(a) for a in args), out) for name, args, out in self.found]
        blocks_found = [(rename(count, True), plus, dest, (what[0], rename(what[1]) if isinstance(what[1], Number) else what[1]))
                        for count, plus, dest, what in self.blocks_found]
        pointer_names = {}
        for key, name in self.pointer_names.items():
            new = pointer_name(key)
            renamed[0] = renamed[0] or new is not None
            pointer_names[key] = name if new is None else new
        flags_found = [(name, tuple(rename(a) for a in args)) for name, args in self.flags_found]
        digits_found = [finding.with_number(rename(finding.number)) for finding in self.digits_found]
        lines = self._lines(found, blocks_found, pointer_names, flags_found, digits_found)
        if not renamed[0]:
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
    likely); or "negative" (with bit 7 set); or "bcd" (in binary-coded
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
    if kind == "negative":
        return {place: rng.randrange(0x80, 0x100) for place in places}
    if kind == "bcd":
        return {place: (rng.randrange(10) << 4) | rng.randrange(10) for place in places}
    if kind == "small":
        return {place: (0 if rng.random() < 0.7 else rng.randrange(1, 4)) if place in highs else
                (rng.randrange(2, 16) if rng.random() < 0.9 else rng.randrange(2)) for place in places}
    return {place: 0 if rng.random() < kind else random_byte(rng) for place in places}


def _digit_values(bits, rng):
    """Values of a number of 'bits' bits, for runs of a routine that may
    write it in decimal or hex (see test()): with 0 digits in the middle and
    at the end, and the like (e.g. 105, 200, $a0f), and every one up to 16
    (for one that's only right for one digit), shuffled, at most
    DIGIT_RUNS."""
    top = (1 << bits) - 1
    values = set(range(17)) | {top}
    for base in (10, 16):
        for k in range(1, 10):
            for m in (1, 2, base - 1):
                for r in (0, 1, base // 2, base - 1, base, base + 1):
                    values.add(m * base ** k + r)
    values = sorted(v for v in values if v <= top)
    rng.shuffle(values)
    return values[:DIGIT_RUNS]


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
    if name in _LIMITED:
        # (A divisor from its top bit half the time, to see the routine's
        # wrong for those, and a dividend whose quotient fits)
        top = 1 << (widths[1] - 1)
        divisor = rng.randrange(top, 1 << widths[1]) if rng.random() < 0.5 else rng.randrange(1, top)
        quotient = rng.getrandbits(max(1, widths[0] - widths[1]) if widths[0] > widths[1] else widths[0])
        return [(quotient * divisor + rng.randrange(divisor)) & ((1 << widths[0]) - 1), divisor]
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
    # (The same, for a divisor less than its top bit, see _LIMITED)
    ("quotient_limited", 2, lambda a, b: None if b == 0 else a // b, False, False),
    ("remainder_limited", 2, lambda a, b: None if b == 0 else a % b, False, False),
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

# Numbers a routine may divide by that it doesn't take but has itself (e.g.
# the 10 of a routine that divides by 10 to print in decimal): tests of the
# quotient and remainder for each, 'quotient_10' and 'remainder_10' (see
# _divided_by()). (Not powers of 2, which are shifts.)
DIVISORS = (3, 5, 6, 7, 9, 10, 12, 24, 25, 40, 60, 100, 1000, 10000)
for _divisor in DIVISORS:
    _TESTS.append(("quotient_%d" % _divisor, 1, lambda a, k=_divisor: a // k, False, False))
    _TESTS.append(("remainder_%d" % _divisor, 1, lambda a, k=_divisor: a % k, False, False))
    _LABEL_NAMES["quotient_%d" % _divisor] = ("divide_{a}_by_%d" % _divisor, "divide_by_%d" % _divisor)
    _LABEL_NAMES["remainder_%d" % _divisor] = ("{a}_mod_%d" % _divisor, "modulo_%d" % _divisor)


def _divided_by(name):
    """For a test of dividing by a number a routine has itself (see
    DIVISORS), ('quotient' or 'remainder', the number), else None."""
    base, _, divisor = name.partition("_")
    if base in ("quotient", "remainder") and divisor.isdigit():
        return base, int(divisor)
    return None


# How many runs find() looks at first, for each test and the numbers it
# takes
_HEAD = 4

# (The order of the tests, for the order of the lines of a comment)
_TEST_ORDER = {test[0]: i for i, test in enumerate(_TESTS)}

# Tests that are only for the second number less than its top bit, e.g.
# Woz's division (LISP's DIV), which is wrong for a 16-bit divisor of 32768
# or more, as it loses the top bit of the remainder (see find()), and the
# tests they're the same as otherwise
_LIMITED = {"quotient_limited": "quotient", "remainder_limited": "remainder"}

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
    # (For each size of number left, its mask and the results it can hold,
    # unsigned and signed)
    bounds = {False: [(bits, (1 << bits) - 1, 0, 1 << bits) for bits in sizes],
              True: [(bits, (1 << bits) - 1, -(1 << (bits - 1)), 1 << (bits - 1)) for bits in sizes]}
    heads = {False: {number: in_values[number][:_HEAD] for number in inputs},
             True: {number: signed_values[number][:_HEAD] for number in inputs}}
    found = []
    # (Whether a test's result could be in a number left, by the sizes of
    # the numbers, see _sensible())
    sensible_sizes = {}

    def sensible(name, arg_bits, args, out):
        key = (name, arg_bits, out.bits)
        if key not in sensible_sizes:
            sensible_sizes[key] = _sensible(name, args, out)
        return sensible_sizes[key]
    for name, arity, function, commutative, signed in _TESTS:
        # (A limited test only for a routine that doesn't test a sign, for
        # which the top bit could be the sign: e.g. LISP's DIVPM, which
        # makes the divisor positive first)
        if name in _LIMITED and signs:
            continue
        if signed and not signs and name != "negative":
            continue
        if arity == 1:
            choices = [(a,) for a in inputs]
        else:
            choices = [(inputs[i], inputs[j]) for i, j in pairs if not (commutative and j < i)]
        values_of = signed_values if signed else in_values
        head_of = heads[signed]
        size_bounds = bounds[signed]
        for args in choices:
            if wanted is not None and (name, tuple(a.places for a in args)) not in wanted:
                continue
            # (A look at the first few runs first: for most numbers taken,
            # a run that tells has a result no number left has, for every
            # size of number)
            if arity == 1:
                head = [None if x is None else function(x) for x in head_of[args[0]]]
            else:
                head = [None if x is None or y is None else function(x, y) for x, y in zip(head_of[args[0]], head_of[args[1]])]
            # (A limited test only tells for the second number less than its
            # top bit)
            bound = 1 << (args[-1].bits - 1) if name in _LIMITED else None
            if bound is not None:
                head = [None if y is None or y >= bound else e for e, y in zip(head, head_of[args[1]])]
            # (For a limited test, the remainder of a number at least twice
            # as wide as the divisor only tells when the quotient fits in
            # the difference, as for long division, e.g. LISP's DIV's 32
            # bits by 16)
            fits_quotient = None
            if name == "remainder_limited" and args[0].bits >= 2 * args[1].bits:
                fits_quotient = 1 << (args[0].bits - args[1].bits)
                head = [None if x is None or y is None or not y or x // y >= fits_quotient else e
                        for e, x, y in zip(head, head_of[args[0]], head_of[args[1]])]
            live = False
            for bits, mask, low, high in size_bounds:
                for t, e in enumerate(head):
                    if e is not None and low <= e < high:
                        if (bits, t, e & mask) in by_value:
                            live = True
                        break
                else:
                    live = True
                if live:
                    break
            if not live:
                continue
            arg_places = tuple(a.places for a in args)
            columns = [values_of[a] for a in args]
            expected = [None if None in numbers else function(*numbers) for numbers in zip(*columns)]
            if fits_quotient is not None:
                expected = [None if x is None or y is None or not y or x // y >= fits_quotient else e
                            for e, x, y in zip(expected, columns[0], columns[1])]
            full = expected
            if bound is not None:
                expected = [None if y is None or y >= bound else e for e, y in zip(expected, columns[1])]
            # (For each size of number left, the first run that tells, and
            # the numbers left that have its result then, looked up from a
            # result that isn't 0 if one tells, as many numbers left are 0)
            starts = []
            for bits, mask, low, high in size_bounds:
                first = key = None
                for t, e in enumerate(expected):
                    if e is not None and low <= e < high:
                        if first is None:
                            first = t
                        if e & mask:
                            key = t
                            break
                if first is None:
                    continue
                if key is None:
                    key = first
                outs = by_value.get((bits, key, expected[key] & mask))
                if not outs:
                    continue
                arg_bits = tuple(a.bits for a in args)
                outs = [out for out in outs
                        if (candidates is None or (name, arg_places, out.places) in candidates) and sensible(name, arg_bits, args, out)]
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
                    # (A limited test must be wrong in some run with the
                    # second number from its top bit, or it's no different
                    # from the test it's the same as otherwise)
                    if strict and bound is not None and not any(
                            e is not None and low <= e < high and got[t] != e & mask for t, e in enumerate(full) if expected[t] is None):
                        continue
                    # (A signed test must tell with negative numbers, or
                    # it's no different from the unsigned one)
                    if name in _UNSIGNED and negative < (MIN_NEGATIVE if strict else 1):
                        continue
                    # (A remainder by a small number has fewer results: e.g.
                    # 0 to 4 for 'mod 5')
                    divided = _divided_by(name)
                    results_needed = min(MIN_RESULTS, divided[1]) if divided and divided[0] == "remainder" else MIN_RESULTS
                    if strict and told >= MIN_RUNS and len(seen) >= results_needed and different >= MIN_DIFFERENT and all(
                            len(values) > 1 for values in top_seen):
                        found.append((name, args, out))
                    elif not strict and ((different >= 2 and told >= 3) or (different >= 1 and told >= 6)
                                         # (Fewer for a limited test, for which
                                         # few random runs tell, e.g. a 32-bit
                                         # number by a 16-bit one less than
                                         # $8000, with the quotient fitting)
                                         or (bound is not None and different >= 1 and told >= 2)):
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


def _flag_runs(groups, run_fn, places, rng, highs):
    """Runs (see runs()) for what the flags say about each of 'groups'
    (each a frozenset of the places of the numbers a flag's test takes, see
    find_flags()): FLAG_RUNS each, with the numbers it takes the same, or
    one more or less, or the same but for a byte or the top bit, or one of
    them 0; or a number 0, 1, $80, $100 or the like, every byte the same (as a
    routine that compares a number's two bytes leaves the zero flag as if
    it's testing for 0 whenever they're both 0), or each byte 0 or $ff;
    which random ones seldom are. None if the routine can't be run."""
    results = []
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
                same = ((base & 0xff) or 1) * sum(1 << (8 * i) for i in range(bits // 8))
                # (Or one bit, sometimes the top bit of the low byte, or
                # another byte's: which a routine that works out a multiple
                # of the number and leaves the zero flag for that loses,
                # e.g. 52 * $80, as a byte)
                bit = (1 << byte, 0x80, 0x80 << byte)[k // 8 % 3]
                chosen = [(0, 1, ends, 0, bit, base, ends, same)[k % 8]]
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
                results.append((values, left))
    return results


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


def find_flags(results, inputs, strict=True, only=None, signs=True, unseen=False):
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
    look, all of them, so that each gets runs of its own). With 'unseen'
    (and not 'strict'), only numbers the zero flag could say are the same,
    though they never were: the zero flag clear in at least six runs that
    tell, and never set."""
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
        if (name.startswith("signed") and not signs) or (unseen and name != "equal"):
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
                        not strict and told >= 6 and (trues == 0 if unseen else 0 < trues < told)):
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
    'bytes'); and for find_digits(), 'buffers' and 'prints'."""

    def __init__(self, pointers, counts, bytes_, buffers=None, prints=False):
        self.pointers = pointers
        self.counts = counts
        self.bytes = bytes_
        # (For find_digits(): buffers at an index the routine reads, {(the
        # buffer's address, the index's): how a comment names it, e.g.
        # 'l0101+l00b2'}, in what a run leaves as ('buffer', the buffer's
        # address, the index's, offset) and ('buffer written', the buffer's
        # address, the index's): the offsets written; and whether the
        # routine prints, what a run leaves having 'printed': the
        # characters)
        self.buffers = buffers or {}
        self.prints = prints


def find_blocks(results, blocks, strict=True):
    """What a routine does to blocks of memory at pointers (see Blocks),
    from its runs: copying them ('Copy X bytes from the address in src to
    the address in dst', or N bytes, N being a number) or filling them
    with a byte ('Set X bytes at the address in dst to A', 'Clear ...');
    as [(the count, whether it's one more, the pointer written through,
    what's written, see _block_what())], for _block_lines(). A run tells
    if the count isn't 0 (and the block fits in the scratch area, see the
    CPU's module): then the bytes written must be those from the pointer
    for the count's bytes (or one more, for 'X + 1 bytes'), each the byte
    at the same place from the other pointer, or the byte to fill with.
    At least MIN_BLOCK_RUNS runs must tell, with MIN_BLOCK_COUNTS
    different counts (if not 'strict', two runs, for test()'s first look:
    then it's a list of what could be it). Of counts one inside another
    for the same block, only the widest is kept."""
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
    return [finding for finding in found
            if not any(other[2] == finding[2] and other is not finding and _wider(other[0], finding[0]) for other in found)]


def _block_lines(found, pointer_names):
    """The lines of the comment for find_blocks()'s findings."""
    return [_block_line(count, plus, pointer_names[dest], what, pointer_names) for count, plus, dest, what in found]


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


class Digits:
    """A number written in decimal or hex (see find_digits()): 'number',
    where ('printed', None), ('buffer', (the buffer's address, the index's))
    or ('pointer', the pointer's key), 'base' (10 or 16), 'style' ('plain',
    'zeros' or 'spaces', with 'width' for the last two: in hex, 'zeros' can
    be fewer digits than the number has, its low digits, e.g. one for the
    low 4 bits of A), 'digit' (what '0' is written as, e.g. $30), 'letter'
    (in hex, what 10 is written as, e.g. $41 for 'A'), 'prefix' and
    'suffix' (characters before and after it, the same each time),
    'advance' (whether a buffer's index goes up by how many characters it
    writes), and 'limit' (None, or the most it's right for, e.g. 9999)."""

    def __init__(self, number, where, base, style, width, digit, letter, prefix, suffix, advance, limit=None):
        self.number = number
        self.where = where
        self.base = base
        self.style = style
        self.width = width
        self.digit = digit
        self.letter = letter
        self.prefix = prefix
        self.suffix = suffix
        self.advance = advance
        self.limit = limit

    def with_number(self, number):
        return Digits(number, self.where, self.base, self.style, self.width, self.digit, self.letter, self.prefix,
                      self.suffix, self.advance, self.limit)

    def low_digits(self):
        """Whether it's written as fewer hex digits than the number has (its
        low digits, for any number, not only small ones)."""
        return self.base == 16 and self.style == "zeros" and self.width * 4 < self.number.bits and self.limit is None

    def one_digit(self):
        """Whether it's one digit, for a number up to 9 (or $0f)."""
        return self.limit == self.base - 1


def _written(left, given, where):
    """The characters a run writes somewhere (see Digits), as a tuple, and
    for a buffer, how much its index went up by (or None), or (None, None)
    if what it writes isn't a run of bytes one after another from the
    start."""
    kind, key = where
    if kind == "printed":
        return left.get("printed"), None
    if kind == "buffer":
        base, index = key
        offsets = left.get(("buffer written", base, index), frozenset())
        if offsets != frozenset(range(len(offsets))):
            return None, None
        chars = tuple(left[("buffer", base, index, k)] for k in range(len(offsets)))
        before, after = given.get(index), left.get(index, given.get(index))
        return chars, None if before is None or after is None else (after - before) & 0xff
    offsets = left.get(("written", key), frozenset())
    if offsets != frozenset(range(len(offsets))):
        return None, None
    return tuple(left[("at", key, k)] for k in range(len(offsets))), None


def _digits_text(value, base, style, width, digit, letter):
    """The characters of a number written in decimal or hex (see Digits)."""
    text = str(value) if base == 10 else "%X" % value
    if style == "zeros":
        text = text.rjust(width, "0")[-width:]
    elif style == "spaces":
        text = text.rjust(width)
    return tuple(digit - 0x10 if c == " " else digit + int(c) if c.isdigit() else letter + ord(c) - ord("A") for c in text)


def _digit_ways(value, char, base):
    """The (what 0 is written as, what 10 is) that could give char as the
    last digit of value: for decimal, any '0' (and no 10); for hex, '0' and
    'A' as in _HEX_LETTERS."""
    last = value % base
    if base == 10:
        digit = char - last
        return [(digit, None)] if 0 <= digit <= 0xf6 else []
    if last < 10:
        return [(char - last, letter) for letter in _HEX_LETTERS.get(char - last, ())]
    letter = char - (last - 10)
    return [(digit, letter) for digit, letters in _HEX_LETTERS.items() if letter in letters]


def find_digits(results, inputs, blocks, strict=True):
    """The numbers a routine writes in decimal or hex (see Digits), from its
    runs: printing them (through a routine that prints, e.g. OSWRCH), or
    writing them at a buffer at an index it reads, or at a pointer (see
    Blocks). In every run the characters must be the number's digits (as
    characters from what the first run says '0' is: in decimal e.g. '0' to
    '9', or 0 to 9; in hex '0' to '9' and 'A' to 'F' or 'a' to 'f', with
    bit 7 set or not), with leading zeros left out ('plain'), or as many
    digits each time, with leading zeros ('zeros', and in hex, perhaps only
    its low digits) or spaces ('spaces'), with the same characters before
    and after each time; with at least MIN_RUNS telling, with MIN_RESULTS
    different numbers (and for 'plain', numbers of different lengths; and
    in hex, a digit from 10 in one), and at most MAX_DIGITS_CHARS characters
    in the first. If not 'strict', at least six, for test()'s first look.
    Or only for numbers less than a power of the base (at least the base),
    if at least half of the runs with numbers from there aren't right
    (e.g. a routine for numbers up to 9999 that writes the thousands digit
    of 20000 as ':'), not just some (e.g. one that leaves out a zero in the
    middle, or doesn't know whether to)."""
    places = [("printed", None)] if blocks.prints else []
    places += [("buffer", key) for key in sorted(blocks.buffers, key=str)]
    places += [("pointer", key) for key in sorted(blocks.pointers, key=str)]
    found = []
    for where in places:
        written = [_written(left, given, where) for given, left in results]
        for number in inputs:
            if number.bits > 32:
                continue
            values = [number.value(given) for given, _ in results]
            tellers = [t for t in range(len(results)) if values[t] is not None and written[t][0] is not None]
            if len(tellers) < (MIN_RUNS if strict else 6):
                continue
            # (The ways the first run's characters could be the number, or
            # the smallest number's of two digits or more, or the smallest
            # number's but 0, in case it's only right for small ones: where
            # its digits are, and how they're written)
            ways = []
            seeds = [tellers[0]]
            for least in (10, 1):
                small = [t for t in tellers if values[t] >= least]
                if small:
                    seeds.append(min(small, key=lambda t: values[t]))
            for t0 in seeds:
                chars = written[t0][0]
                value = values[t0]
                # (Not e.g. a block it copies, see MAX_DIGITS_CHARS)
                if len(chars) > MAX_DIGITS_CHARS:
                    continue
                for base in (10, 16):
                    length = len(str(value) if base == 10 else "%X" % value)
                    for end in range(1, len(chars) + 1):
                        for digit, letter in _digit_ways(value, chars[end - 1], base):
                            for start in range(end):
                                part = chars[start:end]
                                for style in ("plain", "zeros", "spaces"):
                                    if style == "plain" and len(part) != length:
                                        continue
                                    # (In hex, perhaps only its low digits)
                                    if len(part) < length and not (style == "zeros" and base == 16):
                                        continue
                                    if style == "spaces" and digit not in (0x30, 0xb0):
                                        continue
                                    width = len(part)
                                    way = (base, style, width, digit, letter, chars[:start], chars[end:])
                                    if _digits_text(value, base, style, width, digit, letter) == part and way not in ways:
                                        ways.append(way)
            # (The way that's right in the most runs, and only it: e.g. not
            # one digit up to 9, for a routine that's right for numbers up
            # to 99, and only sometimes above)
            best = None
            for way in ways:
                base, style, width, digit, letter, prefix, suffix = way
                good = [t for t in tellers
                        if written[t][0] == prefix + _digits_text(values[t], base, style, width, digit, letter) + suffix]
                if best is None or len(good) > len(best[1]):
                    best = (way, good)
            if best is not None:
                (base, style, width, digit, letter, prefix, suffix), good = best
                best = None
                bad = [t for t in tellers if t not in set(good)]
                limit = None
                ok = True
                if bad:
                    # (Only right for numbers less than a power of the base)
                    lowest = min(values[t] for t in bad)
                    bound = base ** (len(str(lowest) if base == 10 else "%X" % lowest) - 1)
                    above = [t for t in tellers if values[t] >= bound]
                    # (Digits from '0', and all as many as it writes, e.g. not
                    # 2 digits up to 9)
                    if (bound < base or 2 * len(bad) < len(above) or digit not in (0x30, 0xb0)
                            or (style != "plain" and bound < base ** width)):
                        ok = False
                    else:
                        limit = bound - 1
                        good = [t for t in good if values[t] < bound]
                        # (Every byte of the number different in some, e.g.
                        # not Y:A up to 99 for a routine that writes A, with
                        # Y 0)
                        ok = all(len({(values[t] >> (8 * i)) & 0xff for t in good}) > 1 for i in range(len(number.places)))
                # (Fewer for the first look at one only right for small
                # numbers, which few runs have: the more runs have more)
                if ok and len(good) >= (MIN_RUNS if strict else 6 if limit is None else 3):
                    lengths = {len(str(values[t]) if base == 10 else "%X" % values[t]) for t in good}
                    advances = {written[t][1] == len(written[t][0]) for t in good}
                    letters = base == 16 and any(c >= letter for t in good
                                                 for c in written[t][0][len(prefix):len(written[t][0]) - len(suffix)])
                    if not (strict and (len({values[t] for t in good}) < MIN_RESULTS
                                        or (style == "plain" and len(lengths) < 2 and limit != base - 1)
                                        or (base == 16 and not letters))):
                        best = Digits(number, where, base, style, width, digit, letter, prefix, suffix, advances == {True}, limit)
            if best is not None:
                found.append(best)
    # (Right for all numbers rather than only small ones; and of numbers one
    # inside another, the widest written in full: e.g. not A for a routine
    # that prints Y:A; but not the low 8 bits of X:A for one that prints A)
    found = [f for f in found if f.limit is None or not any(g.where == f.where and g.limit is None for g in found)]
    return [f for f in found if not any(g.where == f.where and (
        (set(f.number.places) < set(g.number.places) and not g.low_digits() and g.limit is None)
        or (set(g.number.places) < set(f.number.places) and (f.low_digits() or f.limit is not None))) for g in found)]


class Read:
    """A number read from text (see find_reads()): 'number', where it's
    left; 'base' (10 or 16); 'pointer', the key of the pointer the text is
    read through; 'index', what says where the text starts from the
    pointer ((a Number, e.g. Y, and 0, or 1 if it's one more), or None);
    'after', what's left at the character after it (a Number, e.g. Y, or
    the pointer's name, e.g. 'HL', or None); and 'digits', the most digits it reads (or None for any)."""

    def __init__(self, number, base, pointer, index, after, digits=None):
        self.number = number
        self.base = base
        self.pointer = pointer
        self.index = index
        self.after = after
        self.digits = digits


def _text(rng, base):
    """Text for a run (see test()): a number's digits in 'base' (10, or 16,
    with 'A' to 'F'), one to eight of them (see _TEXT_DIGITS), seldom with a
    leading zero, and then a character that isn't one (see _TEXT_ENDS), as a
    tuple of characters."""
    count = rng.choice(_TEXT_DIGITS)
    digits = [rng.randrange(base) for _ in range(count)]
    if count > 1 and rng.random() < 0.8:
        digits[0] = rng.randrange(1, base)
    return tuple(0x30 + d if d < 10 else 0x41 + d - 10 for d in digits) + (rng.choice(_TEXT_ENDS),)


def _parsed(chars, base, most=None):
    """The number at the start of the characters in 'base' (as text from
    _text()), and how many digits it has, up to the first that isn't one,
    or 'most' of them; or (None, 0) if there isn't a digit."""
    value = count = 0
    for c in chars[:most]:
        digit = c - 0x30 if 0x30 <= c <= 0x39 else c - 0x41 + 10 if base == 16 and 0x41 <= c <= 0x46 else None
        if digit is None:
            break
        value = value * base + digit
        count += 1
    return (value, count) if count else (None, 0)


def _probe_text(digits, base):
    """Text for a run (see _text_runs()) with a number of that many digits
    that starts with 1 (so that it fits in fewer bits than most of that
    many digits: 129 in a byte, 12963 in 16 bits), with 'A' to 'F' in hex."""
    values = [1] + [(j * 7 + 2) % 10 if base == 10 else (j * 5 + 10) % 16 for j in range(digits - 1)]
    return tuple(0x30 + d if d < 10 else 0x41 + d - 10 for d in values) + (0x0d,)


def _text_runs(run_fn, places, rng, highs, count, probes=False):
    """Runs (see test()) with text where the routine reads through a
    pointer (see _text(): 'text' in the values, which the CPU's runner
    gives as the bytes from the first it reads through each pointer), in
    decimal and in hex, in turn, as (the text, what's given, what's left);
    or None if one fails. With 'probes', the first are numbers of one to
    eight digits that start with 1 (see _probe_text()), in each base, so
    that each size of number, and each most digits a routine reads, is
    tried."""
    texts = [_probe_text(digits, base) for base in (10, 16) for digits in range(1, 9)] if probes else []
    results = []
    for i in range(count):
        chars = texts[i] if i < len(texts) else _text(rng, (10, 16)[i % 2])
        values = _values(places, rng, 0.3, highs)
        values["text"] = chars
        left = run_fn(values, rng)
        if left is None:
            return None
        if left is not TOO_LONG:
            results.append((chars, values, left))
    return results


def find_reads(runs, inputs, outputs, blocks, strict=True):
    """The numbers a routine reads from text (see Read), from text runs
    (see _text_runs()): for each pointer it reads through, and each base,
    each number it leaves (of up to 32 bits) that's the number at the start
    of the text in every run in which it fits, with at least MIN_RUNS (if
    not 'strict', six), and MIN_RESULTS different numbers, of which some
    need its top byte; the widest (of those, in memory), for hex first
    (as text with only the digits 0 to 9 is a hex number too, but one with
    'A' to 'F' isn't a decimal number all through). Also what says where
    the text starts from the pointer (a byte it's given that's that in each
    run, e.g. Y), and what it leaves at the character after the number."""
    found = []
    for pointer in sorted(blocks.pointers, key=str):
        tellers = [(chars, given, left) for chars, given, left in runs if ("text read", pointer) in left]
        if len(tellers) < (MIN_RUNS if strict else 6):
            continue
        for base in (16, 10):
            matches = []
            # (Any number of digits, or else at most a few, the most it can
            # be first, e.g. BASIC 4's at &A3C0 reads up to two, into A, not
            # one, into l0049, where it puts the first)
            for most in (None,) + tuple(range(7, 0, -1)):
                parsed = [_parsed(chars, base, most) for chars, _, _ in tellers]
                for number in outputs:
                    if number.bits > 32 or any(isinstance(place, tuple) for place in number.places):
                        continue
                    good = 0
                    seen = set()
                    top = more = False
                    ok = True
                    for (chars, given, left), (value, count) in zip(tellers, parsed):
                        if value is None or value >> number.bits:
                            continue
                        got = number.value(left)
                        if got != value:
                            ok = False
                            break
                        good += 1
                        seen.add(value)
                        top = top or value >> (number.bits - 8) != 0
                        more = more or (most is not None and _parsed(chars, base)[1] > most)
                    if (ok and good >= (MIN_RUNS if strict else 6) and (most is None or more)
                            and (not strict or (len(seen) >= MIN_RESULTS and top))):
                        matches.append(number)
                if matches:
                    break
            if not matches:
                continue
            number = max(matches, key=lambda n: (n.bits, not any(isinstance(place, str) for place in n.places)))
            # (What's the start of the text from the pointer, and what's
            # left at the character after the number, in each run)
            starts = [left[("text read", pointer)] for _, _, left in tellers]
            # (The index, e.g. Y, or one less, e.g. for 'iny : lda (ptr),y';
            # not one that's the same in every run)
            index = None if len(set(starts)) < 2 else next(((n, delta) for delta in (0, 1) for n in inputs if len(n.places) == 1 and not isinstance(n.places[0], tuple)
                          and all(n.value(given) is not None and (n.value(given) + delta) & 0xff == start
                                  for (_, given, _), start in zip(tellers, starts))), None)
            # (An index, e.g. Y, at the start plus the number of digits; or a
            # pointer, e.g. HL, gone on by that, e.g. 'inc hl')
            def after_it(n):
                mask = (1 << n.bits) - 1
                if n.bits > 16 or any(isinstance(place, tuple) for place in n.places):
                    return False
                runs_ = [(n.value(given), n.value(left), (start + count) & mask)
                         for (_, given, left), start, (_, count) in zip(tellers, starts, parsed) if count]
                return (all(end == want for _, end, want in runs_)
                        or all(begin is not None and end is not None and (end - begin) & mask == want for begin, end, want in runs_))
            after = next((n for n in outputs if after_it(n)), None)
            # (Or the pointer itself, e.g. HL after 'inc hl')
            if after is None and all(left.get(("pointer at", pointer)) == start + count
                                     for (_, _, left), start, (_, count) in zip(tellers, starts, parsed) if count):
                after = blocks.pointers[pointer]
            found.append(Read(number, base, pointer, index, after, most))
            break
    return found


def _reads_lines(found, pointer_names):
    """The lines of the comment for find_reads()'s findings: e.g. 'Read a
    hex number from the text at os_text_ptr+Y into l00bc (16 bits), leaving
    Y at the character after it'."""
    lines = []
    for finding in found:
        name = pointer_names.get(finding.pointer, finding.pointer)
        if finding.index is None:
            where = name
        else:
            index, delta = finding.index
            where = utils.LazyString("%s+%s%s", getattr(name, "base_name", name), index.name, "+1" if delta else "")
        kind = "decimal" if finding.base == 10 else "hex"
        if finding.digits == 1:
            kind += " digit"
        elif finding.digits is not None:
            kind = "%s number of up to %d digits" % (kind, finding.digits)
        else:
            kind += " number"
        text = utils.LazyString("Read a %s from the text at %s into %s", kind, where, finding.number.name)
        if finding.after is not None:
            text = utils.LazyString("%s, leaving %s at the character after it", text, getattr(finding.after, "name", finding.after))
        lines.append(text)
    return lines


class StringFinding:
    """What a routine does with strings (see find_strings()): 'kind'
    ('length', a number it leaves that's the length, 'number', counting the
    end if 'plus'; 'end', an index it leaves at the end, 'number';
    'print', with the end if 'plus'; 'copy', to 'dest', a pointer's key,
    or ('buffer', a buffer's key), at
    'dest_index' (as 'index'), with the end if 'plus'; 'compare', with the
    string at 'other', a pointer's key, with what the flags say,
    'flags', e.g. {'z': 'same', 'c': 'not less'}); 'end' (what ends the
    strings, $0d or 0, or None for either); 'pointer', the key of the pointer
    the string is read through, and 'index' (as for Read)."""

    def __init__(self, kind, end, pointer, index, number=None, plus=0, dest=None, dest_index=None, other=None, flags=None):
        self.kind = kind
        self.end = end
        self.pointer = pointer
        self.index = index
        self.number = number
        self.plus = plus
        self.dest = dest
        self.dest_index = dest_index
        self.other = other
        self.flags = flags or {}


def _strings(rng, i):
    """Strings for a run (see _string_runs()): two (for the first pointer
    read through, and another), each some printable characters (often a
    space, or one of _STRING_STOPS), then the end ($0d or 0, in turn), then
    more characters;
    the second the same as the first, or with a character different, or
    another, in turn. Returns (the texts, (the first's characters, the
    second's, the end), what's after the texts: the other end, so that a
    routine that stops at it doesn't stop at the right place)."""
    end = _STRING_ENDS[i % 2]

    def char():
        # (Often a space, or punctuation a routine may stop at, as well as
        # the end, e.g. ':' between BASIC's statements)
        x = rng.random()
        return 0x20 if x < 0.15 else rng.choice(_STRING_STOPS) if x < 0.3 else rng.randrange(0x21, 0x7f)
    first = tuple(char() for _ in range(rng.choice(_STRING_LENGTHS)))
    choice = (i // 2) % 3
    if choice == 0:
        second = first
    elif choice == 1 and first:
        k = rng.randrange(len(first))
        second = first[:k] + (0x21 + (first[k] - 0x21 + rng.randrange(1, 0x5e)) % 0x5e,) + first[k + 1:]
    else:
        second = tuple(char() for _ in range(rng.choice(_STRING_LENGTHS)))
    junk = [tuple(char() for _ in range(6)) for _ in range(2)]
    texts = [first + (end,) + junk[0], second + (end,) + junk[1]]
    return texts, (first, second, end), 0x00 if end == 0x0d else 0x0d


def _string_runs(run_fn, places, rng, highs, count):
    """Runs (see test()) with strings where the routine reads through
    pointers (see _strings(): 'texts' in the values, which the CPU's runner
    gives as the bytes from the first it reads through each pointer, in
    the order they're first read through, and 'text_fill' after them), as
    ((the first string, the second, the end), what's given, what's left);
    or None if one fails."""
    results = []
    for i in range(count):
        texts, strings, fill = _strings(rng, i)
        values = _values(places, rng, 0.3, highs)
        values["texts"] = texts
        values["text_fill"] = fill
        left = run_fn(values, rng)
        if left is None:
            return None
        if left is not TOO_LONG:
            results.append((strings, values, left))
    return results


def _string_index(inputs, runs, pointer):
    """What says where a string starts from the pointer (as for Read's
    'index'), in the runs, or None."""
    starts = [left[("text read", pointer)] for _, _, left in runs]
    # (Not one that's the same in every run, e.g. Y for 'ldy #0')
    if len(set(starts)) < 2:
        return None
    return next(((n, delta) for delta in (0, 1) for n in inputs if len(n.places) == 1 and not isinstance(n.places[0], tuple)
                 and all(n.value(given) is not None and (n.value(given) + delta) & 0xff == start
                         for (_, given, _), start in zip(runs, starts))), None)


def find_strings(runs, inputs, outputs, blocks, strict=True):
    """What a routine does with strings (see StringFinding), from string runs
    (see _string_runs()): for the pointer it first reads through, and each
    end ($0d or 0), in every run with that end, a byte it leaves that's the
    length of the string (or with the end), or an index at the end; or the
    string (and perhaps its end) written through another pointer, or at a
    buffer; or, with the second pointer it reads through, the zero flag set
    if the strings are the same (and perhaps the carry set if the first is
    less, or isn't); with at least MIN_RUNS (if not 'strict', six) runs, and
    different lengths (and strings the same and not); and in at least one
    run with the other end, not (so that it's that end that it stops at)."""
    found = []
    limit = MIN_RUNS if strict else 6
    for pointer in sorted(blocks.pointers, key=str):
        first_runs = [r for r in runs if r[2].get(("text order", pointer)) == 0]
        if len(first_runs) < limit:
            continue
        by_end = {end: [r for r in first_runs if r[0][2] == end] for end in _STRING_ENDS}
        index = _string_index(inputs, first_runs, pointer)

        def holds(test, end):
            # (In every run with the end, and not in one with the other)
            mine = by_end[end]
            other = by_end[_STRING_ENDS[1 - _STRING_ENDS.index(end)]]
            return (len(mine) >= limit / 2 and all(test(r) for r in mine)
                    and any(not test(r) for r in other))
        for end in _STRING_ENDS:
            mine = by_end[end]
            lengths = {len(r[0][0]) for r in mine}
            if strict and len(lengths) < 5:
                continue
            # (A length, or an index at the end)
            for number in outputs:
                if len(number.places) != 1 or isinstance(number.places[0], tuple):
                    continue
                plus = next((plus for plus in (0, 1)
                             if holds(lambda r: number.value(r[2]) == (len(r[0][0]) + plus) & 0xff, end)), None)
                if plus is not None:
                    found.append(StringFinding("length", end, pointer, index, number=number, plus=plus))
                    break
                if index is not None and index[0].places == number.places and holds(
                        lambda r: number.value(r[2]) == (r[2][("text read", pointer)] + len(r[0][0])) & 0xff, end):
                    found.append(StringFinding("end", end, pointer, index, number=number))
                    break
            # (Printing it, e.g. OS 1.20's error messages)
            for plus in (1, 0):
                if holds(lambda r: r[2].get("printed") == r[0][0] + ((end,) if plus else ()), end):
                    found.append(StringFinding("print", end, pointer, index, plus=plus))
                    break
            # (A copy, through another pointer, or at a buffer)
            dests = [("pointer", q) for q in sorted(blocks.pointers, key=str) if q != pointer]
            dests += [("buffer", key) for key in sorted(blocks.buffers, key=str)]
            for dest in dests:
                for plus in (1, 0):
                    def copied(r):
                        chars = r[0][0] + ((end,) if plus else ())
                        kind, key = dest
                        if kind == "pointer":
                            offsets = r[2].get(("written", key))
                            if not offsets:
                                return not chars
                            start = min(offsets)
                            return (offsets == frozenset(range(start, start + len(chars)))
                                    and tuple(r[2].get(("at", key, start + k)) for k in range(len(chars))) == chars)
                        offsets = r[2].get(("buffer written", key[0], key[1]), frozenset())
                        return (offsets == frozenset(range(len(chars)))
                                and tuple(r[2].get(("buffer", key[0], key[1], k)) for k in range(len(chars))) == chars)
                    if holds(copied, end):
                        dest_index = None
                        if dest[0] == "pointer":
                            starts = [min(r[2][("written", dest[1])]) for r in mine if r[2].get(("written", dest[1]))]
                            dest_index = next(((n, 0) for n in inputs if len(n.places) == 1 and not isinstance(n.places[0], tuple)
                                               and all(n.value(r[1]) == start for r, start in zip(
                                                   [r for r in mine if r[2].get(("written", dest[1]))], starts))), None)
                        found.append(StringFinding("copy", end, pointer, index, plus=plus, dest=dest, dest_index=dest_index))
                        break
            # (A comparison with the second string read)
            for other in sorted(blocks.pointers, key=str):
                if other == pointer:
                    continue
                pairs = [r for r in mine if r[2].get(("text order", other)) == 1]
                if len(pairs) < limit / 2 or not {r[0][0] == r[0][1] for r in pairs} == {True, False}:
                    continue
                if not holds(lambda r: r[2].get(("text order", other)) != 1 or r[2].get(("flag", "z")) == int(r[0][0] == r[0][1]), end):
                    continue
                flags = {"z": "same"}
                for meaning in ("less", "not less"):
                    if all(r[0][0] == r[0][1] or r[2].get(("flag", "c")) == int(
                            (r[0][0] + (end,) < r[0][1] + (end,)) == (meaning == "less")) for r in pairs):
                        flags["c"] = meaning
                        break
                found.append(StringFinding("compare", end, pointer, index, other=other,
                                           flags=flags))
                break
        if found:
            break
    # (What it does to the string before what it leaves, e.g. 'Print the
    # string at ...' before 'Move Y to the 0 at its end')
    order = ("print", "copy", "compare", "length", "end")
    return sorted(found, key=lambda finding: order.index(finding.kind))


def _strings_lines(found, pointer_names, buffer_names):
    """The lines of the comment for find_strings()'s findings: e.g. 'Set Y
    to the length of the string at the address in str (up to a 0)', 'Copy
    the string at src+Y, and the CR at its end, to dst+Y', 'Compare the
    strings at a+Y and b+Y, up to a CR: the zero flag set if they're the
    same, the carry set if the first is less'."""
    def at(pointer, index):
        name = pointer_names.get(pointer, pointer)
        if index is None:
            return name
        n, delta = index
        return utils.LazyString("%s+%s%s", getattr(name, "base_name", name), n.name, "+1" if delta else "")
    lines = []
    for finding in found:
        end = _STRING_END_NAMES[finding.end]
        where = at(finding.pointer, finding.index)
        if finding.kind == "length":
            text = utils.LazyString("Set %s to the length of the string at %s (up to %s%s)", finding.number.name, where, end,
                                    ", and it" if finding.plus else "")
        elif finding.kind == "end":
            text = utils.LazyString("Move %s to the %s at the end of the string at %s", finding.number.name, end[2:], where)
        elif finding.kind == "print":
            text = utils.LazyString("Print the string at %s, %s", where,
                                    "and the %s at its end" % end[2:] if finding.plus else "up to %s" % end)
        elif finding.kind == "copy":
            kind, key = finding.dest
            dest = at(key, finding.dest_index) if kind == "pointer" else buffer_names.get(key, key)
            text = utils.LazyString("Copy the string at %s, %s, to %s", where,
                                    "and the %s at its end" % end[2:] if finding.plus else "up to %s" % end, dest)
        else:
            other = at(finding.other, finding.index)
            says = ["the zero flag set if they're the same"]
            if "c" in finding.flags:
                says.append("the carry set if the first %s" % ("is less" if finding.flags["c"] == "less" else "isn't less"))
            text = utils.LazyString("Compare the strings at %s and %s, up to %s: %s", where, other, end, ", ".join(says))
        lines.append(text)
    return lines


def _digits_lines(found, buffer_names, pointer_names):
    """The lines of the comment for find_digits()'s findings: e.g. 'Print A
    in decimal', 'Write A as 3 decimal digits at l0101+l00b2, adding the
    number of characters to l00b2', 'Print A as 2 hex digits', 'Print the
    low 4 bits of A as a hex digit'."""
    lines = []
    for finding in found:
        what = finding.number.name
        kind = "decimal" if finding.base == 10 else "hex"
        if finding.low_digits():
            how = utils.LazyString("the low %d bits of %s as %s", finding.width * 4, what,
                                   "a hex digit" if finding.width == 1 else "%d hex digits" % finding.width)
        elif finding.one_digit():
            how = utils.LazyString("%s as a %s digit", what, kind)
        elif finding.style == "plain":
            how = utils.LazyString("%s in %s", what, kind)
        elif finding.style == "zeros":
            how = utils.LazyString("%s as %d %s digits", what, finding.width, kind)
        else:
            how = utils.LazyString("%s in %s, in %d characters with spaces before it", what, kind, finding.width)
        if finding.digit not in (0x30, 0xb0):
            how = utils.LazyString("%s (digits %s to %s)", how, _hex(finding.digit), _hex(finding.digit + 9))
        if finding.base == 16 and finding.letter in (0x61, 0xe1):
            how = utils.LazyString("%s (in lower case)", how)
        if finding.limit is not None:
            how = utils.LazyString("%s (up to %s)", how, str(finding.limit) if finding.base == 10 else number_text(finding.limit))
        before, after = _quoted(finding.prefix, "before"), _quoted(finding.suffix, "after")
        if before is None or after is None:
            continue
        extra = [x for x in (before, after) if x]
        kind, key = finding.where
        if kind == "printed":
            text = utils.LazyString("Print %s", how)
        else:
            name = buffer_names[key] if kind == "buffer" else pointer_names[key]
            text = utils.LazyString("Write %s at %s", how, name)
            if kind == "buffer" and finding.advance:
                text = utils.LazyString("%s, adding the number of characters to %s", text, buffer_index_name(name))
        for x in extra:
            text = utils.LazyString("%s, %s", text, x)
        lines.append(text)
    return lines


def buffer_index_name(name):
    """The name of a buffer's index, from the buffer's name (see Blocks):
    e.g. 'l00b2' for 'l0101+l00b2'."""
    return name.index_name if hasattr(name, "index_name") else name


class PointerName(utils.LazyString):
    """How a comment names the address in a pointer: e.g. 'the address in
    src', with the pointer's own name 'base_name' ('src'), for e.g. 'the
    text at src+Y'."""

    def __init__(self, base_name):
        super().__init__("the address in %s", base_name)
        self.base_name = base_name


class BufferName(utils.LazyString):
    """How a comment names a buffer at an index: e.g. 'l0101+l00b2', with
    the index's name 'index_name'."""

    def __init__(self, base_name, index_name):
        super().__init__("%s+%s", base_name, index_name)
        self.index_name = index_name


def _quoted(chars, where):
    """Characters written before or after a number (see Digits), as a
    comment says them, e.g. 'with " " before it', or '' if there are none,
    or None if they can't be said (not all printable)."""
    if not chars:
        return ""
    if not all(32 <= c < 127 for c in chars):
        return None
    text = "".join(map(chr, chars))
    quote = "'" if '"' in text else '"'
    return 'with %s%s%s %s it' % (quote, text, quote, where)


def _hex(value):
    """A byte as a comment shows it, e.g. '7' or '$20'."""
    import config
    return str(value) if value < 10 else config.get_assembler().hex2(value)


def number_text(value):
    """A number as a comment shows it, e.g. '7', '$20' or '$0140'."""
    import config
    if value <= 0xff:
        return _hex(value)
    return config.get_assembler().hex4(value) if value <= 0xffff else config.get_assembler().hex(value)


def _sensible(name, args, out):
    """Whether a test's result could be in 'out', as wide as it can be
    (e.g. not a byte for the product of two 16-bit numbers, which would
    tell only when it's less than 256)."""
    widest = max(a.bits for a in args)
    divided = _divided_by(name)
    if divided is not None:
        # (A quotient as wide as the dividend less the divisor's bits, e.g.
        # 16 bits for 16 bits divided by 10; and the dividend wider than the
        # divisor)
        if args[0].bits < divided[1].bit_length():
            return False
        return out.bits >= args[0].bits - (divided[1].bit_length() - 1) if divided[0] == "quotient" else True
    if name.startswith("signed_"):
        name = name[len("signed_"):]
    name = _LIMITED.get(name, name)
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


def _REGISTER_ORDER(register):
    """The order registers are named in, when a result is in several: A,
    X, Y on the 6502; A, then the others in the Z80's order."""
    order = "AXYBCDEHL"
    return (order.index(register) if register in order else len(order), register)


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
        # (A limited test is the same as the test it's the same as otherwise,
        # here: e.g. a quotient's high byte, by the way, of a division only
        # right for some divisors)
        name, other_name = _LIMITED.get(name, name), _LIMITED.get(other_name, other_name)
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
    # (Nor a limited test if the test it's the same as otherwise is found)
    plain = {(name, tuple(a.places for a in args), out.places) for name, args, out in kept}
    kept = [(name, args, out) for name, args, out in kept
            if name not in _LIMITED or (_LIMITED[name], tuple(a.places for a in args), out.places) not in plain]
    best = {}
    for finding in kept:
        name, args, out = finding
        key = (name, frozenset(a.places for a in args))
        if key not in best or (-out.bits, kind(out)) < (-best[key][2].bits, kind(best[key][2])):
            best[key] = finding
    # (A result left in more than one register, e.g. 'tax' at the end, is
    # said to be in each: 'the remainder in A and X')
    result = []
    for finding in kept:
        name, args, out = finding
        key = (name, frozenset(a.places for a in args))
        if best[key] is not finding:
            continue
        if len(out.places) == 1 and isinstance(out.places[0], str):
            registers = sorted({other.places[0] for other_name, other_args, other in kept
                                if (other_name, frozenset(a.places for a in other_args)) == key
                                and len(other.places) == 1 and isinstance(other.places[0], str)}, key=_REGISTER_ORDER)
            if len(registers) > 1:
                finding = (name, args, Number(out.places, " and ".join([", ".join(registers[:-1]), registers[-1]])))
        result.append(finding)
    return result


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
        divided = _divided_by(name)
        if divided is not None:
            # (By a number the routine has itself: 'Divide l0070 (16 bits)
            # by 10, giving the quotient in l0070 and the remainder in A')
            base, divisor = divided
            other = "%s_%d" % ("remainder" if base == "quotient" else "quotient", divisor)
            others = by_args.get((other, tuple(a.places for a in args)), [])
            if others:
                q, r = (out, others[0]) if base == "quotient" else (others[0], out)
                done.add(key(other, args, others[0]))
                lines.append(_Line("Divide %s by %s, giving the quotient in %s and the remainder in %s",
                                   args[0].name, str(divisor), q.name, r.name))
            elif base == "quotient" and out.places == args[0].places:
                lines.append(_Line("Divide %s by %s, rounded down", args[0].name, str(divisor)))
            elif base == "quotient":
                lines.append(_Line("Set %s to %s / %s, rounded down", out.name, args[0].name, str(divisor)))
            else:
                lines.append(_Line("Set %s to %s mod %s", out.name, args[0].name, str(divisor)))
            continue
        if name in ("quotient", "remainder", "quotient_limited", "remainder_limited"):
            limited = name in _LIMITED
            base = _LIMITED.get(name, name)
            # (For a limited test, the most the divisor is, e.g. ', for AUXL
            # up to $7fff')
            limit = (utils.LazyString(", for %s up to %s", _Short(args[1].name), number_text((1 << (args[1].bits - 1)) - 1))
                     if limited else "")
            other = ("remainder" if base == "quotient" else "quotient") + ("_limited" if limited else "")
            others = by_args.get((other, tuple(a.places for a in args)), [])
            if others:
                q, r = (out, others[0]) if base == "quotient" else (others[0], out)
                done.add(key(other, args, others[0]))
                lines.append(_Line("Divide %s by %s, giving the quotient in %s and the remainder in %s%s",
                                   args[0].name, args[1].name, q.name, r.name, limit))
                continue
            if base == "quotient" and out.places == args[0].places:
                lines.append(_Line("Divide %s by %s, rounded down%s", args[0].name, args[1].name, limit))
            elif base == "quotient":
                lines.append(_Line("Set %s to %s / %s, rounded down%s", out.name, args[0].name, args[1].name, limit))
            else:
                lines.append(_Line("Set %s to %s mod %s%s", out.name, args[0].name, args[1].name, limit))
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

