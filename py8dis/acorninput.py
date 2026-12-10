"""
Acorn: loops that wait for a key

What OSRDCH and OSBYTE &81 do with the input when a loop that waits for a
key is followed (see waitloops6502.add_input_call()), and how such a loop is
described (see waitloops6502.add_input_describer()):

- OSRDCH returns the character typed in A, with C clear (it's set only for
  Escape, which isn't followed): e.g. 'Wait until 'K' or 'P' is typed
  (either case)' for 'loop jsr OSRDCH : and #&df : cmp #'K' : beq k : cmp
  #'P' : bne loop', or 'Wait until '1' to '4' is typed';
- OSBYTE &81 with Y = &ff and X a negative INKEY number tests whether that
  key is pressed, leaving X and Y &ff if it is, 0 if not: e.g. 'Wait until
  the 'SPACE' key is pressed' (through a routine that wraps it too, see
  acornwrappers.py);
- OSBYTE 15, 19, 21, &7c and &7e (flush buffers, wait for vertical sync,
  clear or acknowledge Escape) read nothing, and can be in such a loop;
  any other OSBYTE can't.

(See acorn.register_snippets(), which registers them.)
"""

from prints6502 import _Unknown
import waitloops6502

# OSBYTEs that a loop that waits for a key can make, which read nothing: X
# and Y aren't known afterwards
_HARMLESS_OSBYTES = (0x0f, 0x13, 0x15, 0x7c, 0x7e)

# Names of characters that OSRDCH returns that aren't printable
_CHARACTER_NAMES = {
    9: "TAB", 13: "RETURN", 27: "ESCAPE", 32: "SPACE", 127: "DELETE", 135: "COPY",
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
    with C clear; X and Y are kept."""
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
    if a == 0x81 and y == 0xff and x is not None and x >= 0x80:
        tested.add(x)
        _unknown_after(registers, flags)
        registers["x"] = registers["y"] = 0xff if x in scenario["keys"] else 0
        return "key"
    if a in _HARMLESS_OSBYTES:
        _unknown_after(registers, flags)
        return None
    raise _Unknown()


def _character_text(value):
    """How a comment shows a character: e.g. "'K'", or 'RETURN', or
    'character 9'."""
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
    RETURN is typed"; or None if that's more than _MAX_LISTED values or
    ranges."""
    values = set(values)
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
            parts.append("{0} to {1}".format(_character_text(ordered[i]), _character_text(ordered[j])))
        else:
            parts.extend(_character_text(v) for v in ordered[i:j + 1])
        i = j + 1
    if len(parts) > _MAX_LISTED:
        return None
    # (Characters in quotes first, then those with names)
    parts.sort(key=lambda part: not part.startswith("'"))
    return "Wait until {0} is typed{1}".format(waitloops6502.or_list(parts), " (either case)" if either_case else "")


def describe_pressed(keys):
    """The comment for a loop that waits until one of the keys (negative
    INKEY numbers, as bytes) is pressed, e.g. "Wait until the 'SPACE' key is
    pressed" or "Wait until the 'Z' or 'X' key is pressed"; or None if a
    key's name isn't known, or there are more than _MAX_LISTED."""
    from acornosbyte import key_name
    names = [key_name(key) for key in keys]
    if not names or len(names) > _MAX_LISTED or any(not name.startswith("'") for name in names):
        return None
    return "Wait until the {0} key is pressed".format(waitloops6502.or_list(names))
