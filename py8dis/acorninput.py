"""
Acorn: loops that wait for a key

What OSRDCH and OSBYTE &81 do with the input when a loop that waits for a
key is followed (see waitloops6502.add_input_call()), and how such a loop is
described (see waitloops6502.add_input_describer()):

- OSRDCH returns the character typed in A, with C clear (it's set only for
  Escape, which isn't followed): e.g. 'Wait until 'K' or 'P' is typed
  (either case)' for 'loop jsr OSRDCH : and #&df : cmp #'K' : beq k : cmp
  #'P' : bne loop', or 'Wait until '1' to '4' is typed' (character 96,
  ASCII's backtick, is shown as '£', as the BBC Micro, Electron and Master
  have it);
- OSBYTE &81 with Y &80 or more (usually &ff) and X a negative INKEY
  number tests whether that key is pressed, leaving X and Y &ff and C set
  if it is, 0 and C clear if not (as MOS 1.20 does): e.g. 'Wait until the
  'SPACE' key is pressed' (through a routine that wraps it too, see
  acornwrappers.py), or 'Wait while the 'SHIFT' key is pressed'; with Y
  less than &80 it reads a character with a time limit (X, Y*256 centiseconds), leaving it in X with
  Y 0 and C clear, or Y &ff and C set if none is typed in time;
- OSBYTE &91 with X = 0 reads a character from the keyboard buffer, leaving
  it in Y with C clear, or C set if the buffer is empty;
- OSBYTE &7a and &79 scan the keyboard: &7a (and &79 with X less than
  &80) leaves X the internal key number of the first key pressed from 16
  (or X), or &ff if none is; &79 with X &80 or more tests the key whose
  internal number is X EOR &80, leaving X with bit 7 set if it's pressed
  ('Wait until a key is pressed' if any key will do);
- the System VIA's port A (on the BBC Micro and Master, see
  acorn.hardware()): reading it gives the internal key number stored there
  (with keyboard auto-scanning off) with bit 7 set if the key is pressed,
  for a loop that reads the keyboard directly (or calls a routine that
  does, see acornhardware.py);
- OSBYTE 4, &0b, &0c, 15, 19, 21, &76, &7c, &7e, &d2 and &da (cursor
  editing, auto-repeat, flush buffers, wait for vertical sync, the
  keyboard lights, clear or acknowledge Escape, sound suppression, the VDU
  queue) read nothing, and can be in such a loop; any other OSBYTE
  can't.

(See acorn.register_snippets(), which registers them.)
"""

from prints6502 import _Unknown
import waitloops6502

# OSBYTEs that a loop that waits for a key can make, which read nothing: X
# and Y aren't known afterwards
_HARMLESS_OSBYTES = (0x04, 0x0b, 0x0c, 0x0f, 0x13, 0x15, 0x76, 0x7c, 0x7e, 0xd2, 0xda)

# The negative INKEY numbers (as bytes) of the keys a scan of the keyboard
# finds (internal key numbers 16 to 127)
_SCANNED_KEYS = frozenset(internal ^ 0xff for internal in range(16, 128))

# Names of characters that OSRDCH returns that aren't printable, or that
# aren't what ASCII has: on the BBC Micro, the Electron and the Master,
# character 96 (ASCII's backtick) is the pound sign, which the '£' key
# types
_CHARACTER_NAMES = {
    9: "TAB", 13: "RETURN", 27: "ESCAPE", 32: "SPACE", 96: "'£'", 127: "DELETE", 135: "COPY",
    136: "cursor left", 137: "cursor right", 138: "cursor down", 139: "cursor up",
}

# The most values (or ranges of them) a comment lists
_MAX_LISTED = 6


def _unknown_after(registers, flags, registers_changed="xy"):
    """Forget the registers in registers_changed and the flags N, Z, C and V
    after a call."""
    for register in registers_changed:
        registers[register] = None
    for flag in "nzcv":
        flags[flag] = None


def osrdch_input(registers, flags, scenario, tested):
    """OSRDCH, for a loop that waits for a key: the character typed is in A,
    with C clear; X and Y are kept. (It waits for one: there's no 'nothing
    typed'.)"""
    if scenario["character"] is None:
        raise _Unknown()
    _unknown_after(registers, flags, "")
    registers["a"] = scenario["character"]
    flags["c"] = False
    return "character"


def osbyte_input(registers, flags, scenario, tested):
    """OSBYTE, for a loop that waits for a key: &81 with Y = &ff and a
    negative INKEY number in X tests whether that key is pressed (X and Y
    &ff if it is, otherwise 0); a few read nothing (see
    _HARMLESS_OSBYTES); anything else can't be followed. A is kept."""
    a, x, y = registers["a"], registers["x"], registers["y"]
    if a == 0x81 and y is not None and y >= 0x80 and x is not None and x >= 0x80:
        tested.add(x)
        pressed = x in scenario["keys"]
        _osbyte_exit(registers, flags, a)
        registers["x"] = registers["y"] = 0xff if pressed else 0
        flags["c"] = pressed
        return "key"
    if a == 0x81 and y is not None and y < 0x80 and x is not None:
        # (A character with a time limit)
        character = scenario["character"]
        _osbyte_exit(registers, flags, a)
        if character is None:
            registers["y"], flags["c"] = 0xff, True
        else:
            registers["x"], registers["y"], flags["c"] = character, 0, False
        return "character"
    if a == 0x91 and x == 0:
        # (A character from the keyboard buffer, in Y, with C set if it's
        # empty)
        character = scenario["character"]
        _osbyte_exit(registers, flags, a)
        if character is None:
            flags["c"] = True
        else:
            registers["y"], flags["c"] = character, False
        return "character"
    if (a == 0x7a or (a == 0x79 and x is not None and x < 0x80)) and (a == 0x7a or x is not None):
        # (The first key pressed, from 16 or X)
        first = 16 if a == 0x7a else x
        tested.update(key for key in _SCANNED_KEYS if (key ^ 0xff) >= first)
        pressed = [key ^ 0xff for key in scenario["keys"] if (key ^ 0xff) >= first]
        _osbyte_exit(registers, flags, a)
        registers["x"] = min(pressed) if pressed else 0xff
        return "key"
    if a == 0x79 and x is not None and x >= 0x80:
        key = (x & 0x7f) ^ 0xff
        tested.add(key)
        _osbyte_exit(registers, flags, a)
        registers["x"] = x if key in scenario["keys"] else x & 0x7f
        return "key"
    if a in _HARMLESS_OSBYTES:
        _unknown_after(registers, flags)
        return None
    raise _Unknown()


def _osbyte_exit(registers, flags, a):
    """What OSBYTE leaves that doesn't depend on what it does: A as it was
    (so N and Z from it), V clear; X, Y and C not known (yet)."""
    _unknown_after(registers, flags)
    registers["a"] = a
    flags["n"], flags["z"], flags["v"] = a >= 0x80, a == 0, False


def port_a_input(address, memory, scenario, tested):
    """Reading the System VIA's port A, for a loop that reads the keyboard
    directly (see waitloops6502.add_input_port()): the internal key number
    stored there, with bit 7 set if the key is pressed."""
    stored = memory.get(address)
    if stored is None:
        raise _Unknown()
    internal = stored & 0x7f
    key = internal ^ 0xff
    tested.add(key)
    return internal | (0x80 if key in scenario["keys"] else 0), "key"


def key_table_byte(value, key):
    """The expression for a byte of a table of keys (see
    waitloops6502.add_key_table_describer()) that holds 'value' and tests
    'key' (a negative INKEY number, as a byte): its INKEY constant (see
    acorn.inkey_enum), e.g. 'inkey_key_space' for an INKEY number, '255 -
    inkey_key_space' for an internal key number (as stored to the System
    VIA's port A, or OSBYTE &79 takes), or '(255 - inkey_key_space) EOR
    128' for one with bit 7 set; or None if the key has no name."""
    from acorntables import inkey_enum
    from commands import constant
    from maker import make_eor, make_subtract
    if key not in inkey_enum:
        return None
    name = inkey_enum[key]
    if value == key:
        expression = name
    elif value == key ^ 0xff:
        expression = make_subtract(255, name)
    elif value == (key ^ 0xff) | 0x80:
        expression = make_eor(make_subtract(255, name), 128)
    else:
        return None
    constant(key, name)
    return expression


def character_text(value):
    """How a comment shows a character: e.g. "'K'", or 'RETURN', or
    'character 9'. (See also chains6502.add_character_text().)"""
    if value in _CHARACTER_NAMES:
        return _CHARACTER_NAMES[value]
    if 33 <= value <= 126:
        return "'{0}'".format(chr(value))
    return "character {0}".format(value)


def _kind(value):
    """What sort of character it is, for ranges: digit, upper or lower case
    letter, or None."""
    if 48 <= value <= 57:
        return "digit"
    if 65 <= value <= 90:
        return "upper"
    if 97 <= value <= 122:
        return "lower"
    return None


def describe_typed(values):
    """The comment for a loop that waits until one of the characters
    (numbers) is typed, e.g. "Wait until 'K' or 'P' is typed (either
    case)", "Wait until '1' to '4' is typed" or "Wait until 'Y', 'N' or
    RETURN is typed", or for most characters, those that don't make it
    leave, e.g. 'Wait until a character other than ESCAPE is typed'; or None
    if that's more than _MAX_LISTED values or ranges. A character with bit 7
    set isn't listed if the same with bit 7 clear is."""
    values = set(values)

    def listed(values):
        # (Not characters with bit 7 set whose bit 7 clear is listed too,
        # e.g. 206 with 'N' after 'and #&5f': hardly ever typed)
        values = {v for v in values if v < 0x80 or (v & 0x7f) not in values}
        # (Letters in either case once, and runs of digits or letters, if
        # that's few enough; else runs of any characters, e.g. ''A' to
        # DELETE')
        parts, either_case = _typed_parts(values, True)
        if len(parts) > _MAX_LISTED:
            parts, either_case = _typed_parts(values, False)
        return parts, either_case
    parts, either_case = listed(values)
    # (Or for most characters, if it's shorter, those that don't make it
    # leave, e.g. 'Wait until a character other than ESCAPE is typed')
    other = False
    if len(values) > 128:
        other_parts, other_either_case = listed(set(range(256)) - values)
        if len(other_parts) < len(parts):
            parts, either_case, other = other_parts, other_either_case, True
    if len(parts) > _MAX_LISTED:
        return None
    # (Characters in quotes first, then those with names)
    parts.sort(key=lambda part: not part.startswith("'"))
    if other:
        return "Wait until a character other than {0}{1} is typed".format(waitloops6502.or_list(parts), " (either case)" if either_case else "")
    return "Wait until {0} is typed{1}".format(waitloops6502.or_list(parts), " (either case)" if either_case else "")


def _typed_parts(values, by_kind):
    """The parts of a list of characters (see describe_typed()): runs of
    three or more ('A' to 'Z'), and the rest one by one; with 'by_kind',
    runs only of digits, or letters of one case, and letters in both cases
    once with ' (either case)'. Returns (the parts, whether either case)."""
    if not by_kind:
        parts = []
        ordered = sorted(values)
        i = 0
        while i < len(ordered):
            j = i
            while j + 1 < len(ordered) and ordered[j + 1] == ordered[j] + 1:
                j += 1
            if j - i >= 2:
                parts.append("{0} to {1}".format(character_text(ordered[i]), character_text(ordered[j])))
            else:
                parts.extend(character_text(v) for v in ordered[i:j + 1])
            i = j + 1
        return parts, False
    letters = [v for v in values if _kind(v) in ("upper", "lower")]
    either_case = bool(letters) and all((v ^ 0x20) in values for v in letters)
    if either_case:
        values = {v for v in values if _kind(v) != "lower"}
    parts = []
    ordered = sorted(values)
    i = 0
    while i < len(ordered):
        j = i
        while j + 1 < len(ordered) and ordered[j + 1] == ordered[j] + 1 and _kind(ordered[j + 1]) == _kind(ordered[i]) is not None:
            j += 1
        if j - i >= 2:
            parts.append("{0} to {1}".format(character_text(ordered[i]), character_text(ordered[j])))
        else:
            parts.extend(character_text(v) for v in ordered[i:j + 1])
        i = j + 1
    return parts, either_case


def describe_pressed(keys, held=False):
    """The comment for a loop that waits until one of the keys (negative
    INKEY numbers, as bytes) is pressed, e.g. "Wait until the 'SPACE' key is
    pressed" or "Wait until the 'Z' or 'X' key is pressed", or 'Wait until
    a key is pressed' for any key a scan of the keyboard finds; or with
    'held', one that goes round while one of them is pressed, e.g. "Wait
    while the 'SHIFT' key is pressed", 'Wait until no key is pressed'; or
    None if a key's name isn't known, or there are more than _MAX_LISTED."""
    from acornosbyte import key_name
    if set(keys) >= _SCANNED_KEYS:
        return "Wait until no key is pressed" if held else "Wait until a key is pressed"
    names = [key_name(key) for key in keys]
    if not names or len(names) > _MAX_LISTED or any(not name.startswith("'") for name in names):
        return None
    if held:
        return "Wait while the {0} key is pressed".format(waitloops6502.or_list(names))
    return "Wait until the {0} key is pressed".format(waitloops6502.or_list(names))
