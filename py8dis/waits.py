"""
Polling loops: describing what they wait for

A polling loop reads a byte (of memory, or from a port on the Z80) and goes
round again until something about it changes, e.g. 'loop: bit status : bvc
loop' or 'loop: in a,($fb) : rra : jr nc,loop'. The CPU modules (see
Delays6502.comment_polling_loops() in delays6502.py, and
Z80Loops._comment_polling_loop() in loopsz80.py) work out, for each value
the byte could have, whether the loop goes round again, and describe_wait()
turns that into a comment, e.g. 'Wait until bit 6 of status is set'.
"""

import utils


def add_bit_names(address, names):
    """Say what the bits of the byte at address mean, for the comments on
    loops that wait for one of them (see describe_wait()): 'names' is {bit
    number: meaning}, e.g. {1: 'vertical sync'} for the BBC Micro's System
    VIA interrupt flag register, which gives 'Wait until bit 1 of
    system_via_ifr is set (vertical sync)'."""
    import session
    session.current().extras.setdefault("waits.bit_names", {})[address] = names


def bit_names(address):
    """What the bits of the byte at address mean ({bit number: meaning}),
    as add_bit_names() says, or {}."""
    import session
    return session.current().extras.get("waits.bit_names", {}).get(address, {})


def describe_wait(loops, name, hex, compares=False, names=None):
    """The comment for a polling loop, from 'loops' (a list of 256 bools:
    whether the loop goes round again when the byte it reads is each value),
    'name' (the byte, as text or a label: e.g. 'status' or 'port $fb'),
    'hex' (the assembler's hex formatter) and 'names' (what the byte's bits
    mean, if known: see add_bit_names()), e.g. 'Wait until bit 6 of status
    is set' (with ' (vertical sync)' after it, if that's what the bit
    means), 'Wait until status is 0', 'Wait until status isn't 0', 'Wait
    until any of bits 5 and 6 of status is set' (or clear, e.g. a key
    pressed, 'in a,($fe) : and $1f : cp $1f : jr z,loop'), 'Wait until bits
    5 and 6 of status are clear' (or set), or 'Wait until status is $10 or
    more'; or None if it doesn't wait (or never stops), or what it waits
    for isn't one of these. If the loop 'compares' (with CMP or CP), a
    range is said as a range ('status is $10 or more'), rather than as the
    bits that give it ('any of bits 4 to 7 of status is set')."""
    waits = [v for v in range(256) if loops[v]]
    if not waits or len(waits) == 256:
        return None
    ends = [v for v in range(256) if not loops[v]]

    def value(v):
        return str(v) if v < 10 else hex(v)

    # One bit
    for k in range(8):
        meaning = " ({0})".format(names[k]) if names and k in names else ""
        if all(loops[v] == bool(v >> k & 1) for v in range(256)):
            return _join("bit {0} of ".format(k), name, " is clear" + meaning)
        if all(loops[v] != bool(v >> k & 1) for v in range(256)):
            return _join("bit {0} of ".format(k), name, " is set" + meaning)
    # One value
    if len(ends) == 1:
        return _join("", name, " is {0}".format(value(ends[0])))
    if len(waits) == 1:
        return _join("", name, " isn't {0}".format(value(waits[0])))
    # A range (first, for a compare)
    if compares:
        description = _range(ends, name, value)
        if description is not None:
            return description
    # Some bits, any of which ends it, or all of which must be clear
    mask = 0
    for k in range(8):
        if any(loops[v] != loops[v ^ (1 << k)] for v in range(256)):
            mask |= 1 << k
    bits = [k for k in range(8) if mask >> k & 1]
    listed = "bits " + bit_list(bits)
    if all(loops[v] == (v & mask == 0) for v in range(256)):
        return _join("any of {0} of ".format(listed), name, " is set")
    if all(loops[v] == (v & mask != 0) for v in range(256)):
        return _join(listed + " of ", name, " are clear")
    if all(loops[v] == (v & mask == mask) for v in range(256)):
        return _join("any of {0} of ".format(listed), name, " is clear")
    if all(loops[v] == (v & mask != mask) for v in range(256)):
        return _join(listed + " of ", name, " are set")
    return _range(ends, name, value)


def _range(ends, name, value):
    """For describe_wait(): 'Wait until status is $10 or more' (or less
    than), if the values that end the wait ('ends') are a range from one to
    255 (or from 0); or None."""
    if ends == list(range(ends[0], 256)):
        return _join("", name, " is {0} or more".format(value(ends[0])))
    if ends == list(range(0, ends[-1] + 1)):
        return _join("", name, " is less than {0}".format(value(ends[-1] + 1)))
    return None


def bit_list(bits):
    """Bit numbers in order, as text, with a run of three or more as a
    range: e.g. '5 and 6', or '0 to 4', or '0, 2 and 4 to 7' (also used by
    acornhardware.py)."""
    parts = []
    i = 0
    while i < len(bits):
        j = i
        while j + 1 < len(bits) and bits[j + 1] == bits[j] + 1:
            j += 1
        if j - i >= 2:
            parts.append("{0} to {1}".format(bits[i], bits[j]))
        else:
            parts.extend(str(k) for k in bits[i:j + 1])
        i = j + 1
    return utils.and_list(parts)


def _join(before, name, after):
    """'Wait until ' + before + name + after, as a LazyString if name is a
    label (so that it's named when the output is made)."""
    if isinstance(name, str):
        return "Wait until " + before + name + after
    return utils.LazyString("Wait until %s%s%s", before, name, after)
