"""
Acorn

Knowledge of Acorn's 6502 machines (the BBC Micro, B+, Master and Electron)
and their operating system, the MOS. A control file calls bbc(), b_plus(),
master() or electron() after load() (see docs/machines/acorn.md), and
is_sideways_rom() for a paged ROM. (For the Acorn Atom, atom() is here too,
but its OS is a different design, so the work is in acornatom.py.) These:
- name the MOS's entry points (OSWRCH, OSBYTE etc., see mos_labels()), and
  give each a subroutine hook (osfile_hook() etc.) that comments the calls
  to it, e.g. 'Read system clock', with the OSWORD number named where A is
  set and the parameter block's label where X and Y are;
- decode the characters written with OSWRCH as VDU commands
  (comment_vdu_sequences(), an analysis hook, run once the code is traced);
- recognise some common pieces of code (register_snippets()): printing a
  message, printing a character several times, tables of screen addresses,
  and code that sets an OS vector, whose handler is then named and traced;
- name the OS vectors, some OS workspace, the hardware in FRED, JIM and
  SHEILA (&fc00-&feff) for each machine (hardware()), and the regions of
  memory, which group the list of memory locations at the top of the
  output (memory_regions()).

The data (the OS calls' numbers, names and descriptions, the hardware
addresses and so on) is in acorntables.py, the OSBYTE hook in acornosbyte.py,
and helpers the hooks share in acornhelpers.py. This module imports them all,
so a control file can use them as e.g. acorn.inkey_enum.

The CPU calls a subroutine hook (Cpu6502.find_subroutine_calls()) for each
call to the subroutine, once the code has been traced, with the call's
runtime address and the CPU state just before it. The state has two views
of each register: 'optimistic', what's known if the call is reached by
running straight through the code before it, and 'pessimistic', what's
known for certain (forgotten at each label, since other code could jump
there). Mostly a hook names a value where it's set if it's known
optimistically, but says what the call does only if it's known
pessimistically. For a register, get_previous_load_imm_operand() is the
binary address of the operand of the immediate load that set it (e.g. the
nn of 'ldx #nn'), if it hasn't changed since; previous_adjust is the binary
address of the instruction that last set or changed it; and
state.next_use[reg] is the binary address of the first instruction after
the call that reads it before anything changes it, where the hook can say
what the call returned.
"""

from commands import *
import prints6502
import waitloops6502
import acorninput
import chains6502
import combineloops6502
import config
import session
import classification
import machinetype
from memorymanager import BinaryAddr, BinaryLocation, RuntimeAddr
from maker import make_hex, make_lo, make_hi, make_add, make_multiply
from snippets6502 import register_snippet, register_data_snippet
from snippethelper import vector_pattern, vector_handler, vector_handler_name, comment_vector, half_set_vector_text

# The data tables (OS call names, INKEY numbers etc), which control files can
# use as e.g. acorn.inkey_enum
from acorntables import *

# Helpers shared by the OS call hooks
from acornhelpers import xy_addr, enum_lookup, os_call_name, character_streams, register_print_snippets, quotable as _quotable

# OSBYTE (its descriptions, and the hook that uses them)
from acornosbyte import osbyte_hook

# The Acorn Atom (see atom() below)
import acornatom

# What stores straight to the hardware do (see hardware())
import acornhardware

# Calls to routines that wrap OSBYTE and OSWORD (see mos_labels())
import acornwrappers


# ************************************************************************************************
def pre_trace_writing_to_vector(p):
    """Code setting one of the vectors (an effect pattern, see
    snippethelper.vector_pattern()): before tracing, if both bytes are set
    to known values, label the handler (e.g. 'handle_brkv', then
    'handle_brkv_2' etc, unless it has a name already) and trace it."""
    vector = p.binding('vector')
    # The number of handlers found so far for each vector, for naming them
    vector_handler_count = session.current().extras.setdefault("acorn.vector_handler_count", {})

    # (Called by vector_handler() only if the handler hasn't a name already)
    def new_name():
        if vector not in vector_handler_count:
            vector_handler_count[vector] = 2
            return "handle_{0}".format(vectors[vector])
        name = "handle_{0}_{1}".format(vectors[vector], vector_handler_count[vector])
        vector_handler_count[vector] += 1
        return name

    vector_handler(p, new_name)

def post_trace_writing_to_vector(p):
    """Code setting one of the vectors: after tracing, comment it (e.g. "Set
    BRK vector to 'handle_brkv'", or for one with only one byte set to a
    known value, "Set the low byte of econet vector to &36"), and write the
    handler's address as its name's low and high bytes."""
    vector = p.binding('vector')
    description = vector_descriptions[vector]
    if p.matched('lo') and p.matched('hi'):
        name = vector_handler_name(p.value('lo_value') + 256 * p.value('hi_value'))
        text = "Set {0} to '{1}'".format(description, name)
    else:
        text = half_set_vector_text(p, description, config.get_assembler().hex2)
        # A vector set to its extended vector entry (&ff00 + 3 * its number),
        # which calls the routine in the extended vector table for a paged ROM
        # (Only the low byte is known here, so the comment says it's that
        # entry if the high byte is &ff)
        extended = 0xff00 + 3 * ((vector - 0x200) // 2)
        if p.matched('lo') and not p.matched('hi') and p.value('lo_value') == extended & 0xff:
            text += " (its extended vector entry, {0}, if the high byte is {1})".format(
                config.get_assembler().hex4(extended), config.get_assembler().hex2(extended >> 8))
    comment_vector(p, text)

# ************************************************************************************************
# ************************************************************************************************
# VDU sequences: the characters code writes with OSWRCH, decoded as VDU
# commands

# OSWRCH and the other calls that write characters: their addresses, and the
# characters each writes (None for A's): OSWRCH, NVWRCH and OSASCI write A
# (OSASCI writes 13 as a new line, which comment_vdu_sequences() allows for),
# and OSNEWL writes LF and CR
_VDU_CALLS = {0xffee: [None], 0xffcb: [None], 0xffe3: [None], 0xffe7: [10, 13]}

# VDU 0 and 27 do nothing, so a zero in a stream is much more likely to be a
# parameter of an earlier command than a command, and they don't count as
# explaining any characters (see _vdu_parse())
_VDU_NO_OPS = (0, 27)

def _vdu_parse(chars, start):
    """Parse the characters (see acornhelpers.character_streams()) as VDU commands, from index
    'start'. Returns [(index, length)], the index in chars and the number of
    characters of each command, and the number of characters covered by the
    commands that are known (their first character is), other than VDU 0 and
    27.

    A character that isn't known where a command starts is taken to be one
    character (written as itself, e.g. a digit). Parsing stops at a command
    that runs past the end."""
    commands = []
    covered = 0
    i = start
    while i < len(chars):
        code = chars[i]
        if not isinstance(code, int):
            commands.append((i, 1))
            i += 1
            continue
        # (Codes 32 and up, and 127, are characters to print, with no
        # parameters)
        length = 1 + (vdu_parameter_counts.get(code, 0) if code < 32 else 0)
        if i + length > len(chars):
            break
        commands.append((i, length))
        if code not in _VDU_NO_OPS:
            covered += length
        i += length
    return commands, covered

def _vdu_best_parse(chars):
    """The most likely way to parse the characters as VDU commands. The
    first few may be the end of a command that earlier code started, so this
    tries starting at each of the first ten characters (a command has at most
    nine parameters), and takes the parse that explains the most characters
    (see _vdu_parse()): longer runs of commands that fit are more likely to
    be right. Of those, it takes the one with fewer, so longer, known
    commands, and then the earliest start. Returns (start, commands,
    characters explained), as _vdu_parse() does."""
    best = None
    for start in range(0, min(10, len(chars))):
        commands, covered = _vdu_parse(chars, start)
        known = sum(1 for index, length in commands if isinstance(chars[index], int))
        score = (covered, -known, -start)
        if best is None or score > best[0]:
            best = (score, start, commands, covered)
    return best[1], best[2], best[3]

def _vdu_description(code, params):
    """What a VDU command does, e.g. 'Select mode 4', from its code (0-31 or
    127) and parameters (numbers, 'X', 'Y' or None). Returns None for VDU 0
    and 27, which do nothing."""
    # A parameter as text: '?' if it isn't known
    def p(v):
        return "?" if v is None else str(v)
    # A two byte parameter (e.g. a coordinate), low byte first, as a signed
    # number
    def word(lo, hi):
        if isinstance(lo, int) and isinstance(hi, int):
            v = lo + 256 * hi
            return str(v - 65536 if v >= 32768 else v)
        return "?"
    if code in vdu_descriptions:
        return vdu_descriptions[code]
    if code == 1:
        return "Send character {0} to the printer only".format(p(params[0]))
    # (For COLOUR and GCOL, a colour of 128 or more is a background colour)
    if code == 17:
        c = params[0]
        if isinstance(c, int) and c >= 128:
            return "Set the text background colour to {0}".format(c - 128)
        return "Set the text colour to {0}".format(p(c))
    if code == 18:
        c = params[1]
        if isinstance(c, int) and c >= 128:
            return "Set the graphics background colour to {0} (plot action {1})".format(c - 128, p(params[0]))
        return "Set the graphics colour to {0} (plot action {1})".format(p(c), p(params[0]))
    if code == 19:
        return "Set logical colour {0} to physical colour {1}".format(p(params[0]), p(params[1]))
    if code == 22:
        return "Select mode {0}".format(p(params[0]))
    if code == 23:
        # VDU 23,n,... does many things, chosen by n: 0 sets a CRTC register,
        # 1 turns the cursor on or off, and 32-255 define that character
        n = params[0]
        if n == 0:
            return _crtc_description(params[1], params[2])
        if n == 1:
            if params[1] == 0:
                return "Turn the cursor off"
            if params[1] == 1:
                return "Turn the cursor on"
        if isinstance(n, int) and n >= 32:
            return "Define character {0}".format(n)
        return "VDU 23,{0}".format(p(n))
    if code == 24:
        return "Set the graphics window to ({0},{1})-({2},{3})".format(word(*params[0:2]), word(*params[2:4]), word(*params[4:6]), word(*params[6:8]))
    if code == 25:
        # (PLOT 4 and 5 are BASIC's MOVE and DRAW)
        k = params[0]
        if k in (4, 5):
            return "{0} {1},{2}".format("MOVE" if k == 4 else "DRAW", word(*params[1:3]), word(*params[3:5]))
        return "PLOT {0},{1},{2}".format(p(k), word(*params[1:3]), word(*params[3:5]))
    if code == 28:
        return "Set the text window to ({0},{1})-({2},{3})".format(*(p(v) for v in params))
    if code == 29:
        return "Set the graphics origin to ({0},{1})".format(word(*params[0:2]), word(*params[2:4]))
    if code == 31:
        return "Position text cursor at ({0},{1})".format(p(params[0]), p(params[1]))
    return None

# What each of the 6845 CRTC's registers sets (VDU 23,0,R,V writes V to
# register R), for _crtc_description(); 10 has a description of its own
_CRTC_REGISTERS = {
    0: "the horizontal total",
    1: "the characters displayed per row",
    2: "the horizontal sync position",
    3: "the sync pulse widths",
    4: "the vertical total",
    5: "the vertical total adjust",
    6: "the character rows displayed",
    7: "the vertical sync position",
    8: "the interlace and delay",
    9: "the last scan line of each character row",
    11: "the cursor's last scan line",
    12: "the screen start address (high byte)",
    13: "the screen start address (low byte)",
    14: "the cursor address (high byte)",
    15: "the cursor address (low byte)",
}

def _crtc_description(register, value):
    """What VDU 23,0 setting a register of the 6845 CRTC does, e.g.
    'Disable the cursor (CRTC register 10 = 32)', or 'Set the characters
    displayed per row to 80 (CRTC register 1)': for register 10, the
    cursor's blink mode (bits 5 and 6) and first scan line (bits 0 to 4).
    The value can be a number, None ('?') or text (e.g. 'A', for a store
    straight to the CRTC: see acornhardware.py)."""
    def p(v):
        return "?" if v is None else str(v)
    if not isinstance(register, int) or register not in _CRTC_REGISTERS and register != 10:
        return "Set CRTC register {0} to {1}".format(p(register), p(value))
    if register == 10 and isinstance(value, int):
        mode, first = (value >> 5) & 3, value & 31
        if mode == 1:
            text = "Disable the cursor"
        else:
            text = "Show a {0} cursor from scan line {1}".format(("steady", None, "fast blinking", "slow blinking")[mode], first)
        return "{0} (CRTC register 10 = {1})".format(text, value)
    if register == 10:
        return "Set the cursor's blink and first scan line to {0} (CRTC register 10)".format(p(value))
    return "Set {0} to {1} (CRTC register {2})".format(_CRTC_REGISTERS[register], p(value), register)

def _vdu_text(chars, new_line=""):
    """A comment for printable characters (all known numbers), e.g. 'Print
    "Hello"' (or in single quotes, if there's a double quote in it), or
    'Print characters 32, 224, 225' if any isn't ASCII, or there are both
    kinds of quote. 'new_line' (e.g. '\\r\\n', for a new line written
    after them) goes at the end, in the quotes (only for characters that
    are _quotable())."""
    if all(32 <= c < 127 and c != 34 for c in chars):
        return 'Print "{0}{1}"'.format("".join(chr(c) for c in chars), new_line)
    if all(32 <= c < 127 and c != 39 for c in chars):
        return "Print '{0}{1}'".format("".join(chr(c) for c in chars), new_line)
    return "Print characters {0}".format(", ".join(str(c) for c in chars))

def comment_vdu_sequences():
    """Comment the VDU commands that code writes with OSWRCH (e.g. 'Select
    mode 4' before 'lda #22 : jsr oswrch : lda #4 : jsr oswrch'), however A
    is set, and runs of two or more printable characters. Since a stream of
    calls can start part way through a command that earlier code started,
    the parse used is the one that explains the most characters (see
    _vdu_best_parse()); if that skips some first characters, they're
    commented as the end of an earlier sequence. (Run once the code has been
    traced, as an analysis hook.)

    Each comment goes on a line of its own before the code that sets up the
    command's first character. A single printable character isn't commented
    here, since OSWRCH's hook already says e.g. 'Write character 65'."""
    moves = session.current().moves.move_id_for_binary_addr

    # Comment the code at binary_addr, in the move it's in
    def comment(binary_addr, text):
        disassembly.comment_binary(BinaryLocation(BinaryAddr(binary_addr), moves[binary_addr]), text, indent=1, align=Align.AFTER_LABEL, auto_generated=True)

    for stream in character_streams(_VDU_CALLS):
        for index, text in describe_vdu([c.char for c in stream], [c.target for c in stream], single_characters=False):
            comment(stream[index].start, text)

def describe_vdu(chars, targets, single_characters=True, strict=False):
    """What writing the characters does, as VDU commands, for
    comment_vdu_sequences() and for loops that print (see prints6502.py):
    [(the index in chars of the command's first character, e.g. 'Select
    mode 4')], from the characters (numbers, 'X', 'Y' or None) and the
    address of the call that writes each (see _VDU_CALLS). The parse is the
    one that explains the most characters (see _vdu_best_parse()); if that
    skips some first characters, the first is 'The end of a VDU sequence
    that earlier code started'. Runs of printable characters are e.g.
    'Print "Hello"', and a single one too if 'single_characters'
    (comment_vdu_sequences() leaves those to OSWRCH's hook). [] if nothing
    known is written. If 'strict' (for the characters code that prints
    writes, see prints6502.py), None unless the parse from the first
    explains them all, as whole commands, each of which is known (though
    its parameters needn't be, e.g. 'MOVE 32,?')."""
    result = []
    if strict:
        commands, _ = _vdu_parse(chars, 0)
        if sum(length for _, length in commands) != len(chars) or not all(isinstance(chars[index], int) for index, _ in commands):
            return None
        start, covered = 0, len(chars)
    else:
        start, commands, covered = _vdu_best_parse(chars)
    if covered == 0:
        # (Nothing known to describe)
        return result
    if start > 0:
        result.append((0, "The end of a VDU sequence that earlier code started"))
    printable = []      # (index, char) of the run of printable characters so far

    # Describe the run of printable characters so far, if there are two or
    # more (or one, if single_characters), and start a new run. A new line
    # that ends it, e.g. '\r\n', goes at the end of it, in the quotes ('Print
    # "Hello\r\n"'), if it can (see _vdu_text()): returns whether it did.
    def end_printable(new_line=""):
        folded = False
        if len(printable) >= (1 if single_characters else 2):
            codes = [c for _, c in printable]
            folded = bool(new_line) and _quotable(codes)
            result.append((printable[0][0], _vdu_text(codes, new_line if folded else "")))
        printable.clear()
        return folded

    # A new line, at the end of the run of printable characters before it
    # if it can be, e.g. 'Print "Hello\n"', or otherwise on its own
    def new_line(index, text):
        if not end_printable(text):
            result.append((index, "Start a new line"))

    # The indexes of characters already described with the one before
    skip = set()
    for n, (index, length) in enumerate(commands):
        code = chars[index]
        if not isinstance(code, int) or index in skip:
            end_printable()
            continue
        if code >= 32 and code != 127:
            printable.append((index, code))
            continue
        # A VDU command (0-31, or 127 for delete)
        if targets[index] == 0xffe7:
            # (OSNEWL, whose hook comments it, unless it's in a loop)
            if single_characters and index + 1 not in skip:
                new_line(index, "\\n")
                skip.add(index + 1)
            else:
                end_printable()
            continue
        if code == 13 and targets[index] == 0xffe3:
            # (OSASCI writes CR as a new line)
            new_line(index, "\\n")
            continue
        if code in (10, 13) and n + 1 < len(commands) and chars[commands[n + 1][0]] == 23 - code and targets[commands[n + 1][0]] != 0xffe7:
            # CR and LF, or LF and CR (23 - code is the other one), as one
            new_line(index, "\\r\\n" if code == 13 else "\\n\\r")
            skip.add(commands[n + 1][0])
            continue
        end_printable()
        text = _vdu_description(code, chars[index + 1:index + length])
        if text is not None:
            result.append((index, text))
    end_printable()
    return result

# ************************************************************************************************
# ************************************************************************************************
def comment_screen_addresses(p):
    """For a match of a table of the screen address of each of the 32
    character rows (see register_snippets()): mark the table as bytes (a
    table of low bytes and one of high bytes) or words, write each entry as
    an expression, e.g. '<(&5800 + 3 * &0140)', and comment the table.
    Entries already classified are left alone."""
    # The 'low' and 'high' lines of the snippet name the two tables of
    # bytes; a table of words has neither
    low_addr = p.get_binary_address('low')
    high_addr = p.get_binary_address('high')

    is_word = low_addr is None and high_addr is None
    if is_word:
        low_addr = p.get_start_loc().binary_addr
        high_addr = low_addr + 1
        offset_to_next_entry = 2
    else:
        offset_to_next_entry = 1

    # The first row's address, and the distance from one row to the next
    start = p.get_memory(low_addr) + 256*p.get_memory(high_addr)
    second = p.get_memory(low_addr+offset_to_next_entry) + 256*p.get_memory(high_addr+offset_to_next_entry)
    offset = second - start

    # get runtime addresses
    low_addr_runtime = movemanager.b2r(low_addr)
    high_addr_runtime = movemanager.b2r(high_addr)

    for i in range(0,32):
        exp = make_add(make_hex(start), make_multiply(i, make_hex(offset)))
        # (Whether it's classified is looked up by binary address; the
        # commands take the runtime address, which differs in moved code)
        if not is_word:
            if classification.get_classification(low_addr+i) is None and classification.get_classification(high_addr+i) is None:
                byte(low_addr_runtime+i, 1)
                byte(high_addr_runtime+i, 1)
                expr(low_addr_runtime+i, make_lo(exp))
                expr(high_addr_runtime+i, make_hi(exp))
        else:
            if classification.get_classification(low_addr+i*2) is None:
                word(low_addr_runtime+i*2, 1)
                expr(low_addr_runtime+i*2, exp)

    if is_word:
        disassembly.comment_binary(low_addr, "table of screen addresses for each character row", indent=1, align=Align.AFTER_LABEL, auto_generated=True)
    else:
        if low_addr:
            disassembly.comment_binary(low_addr, "table of screen addresses for each character row (low bytes)", indent=1, align=Align.AFTER_LABEL, auto_generated=True)
        if high_addr:
            disassembly.comment_binary(high_addr, "table of screen addresses for each character row (high bytes)", indent=1, align=Align.AFTER_LABEL, auto_generated=True)

# ************************************************************************************************
def comment_screen_offsets(p):
    """For a match of a table of the offset from the start of the screen of
    each of the 32 character rows (see register_snippets()): comment the
    table, or the tables of low and high bytes."""
    low_addr = p.get_binary_address('low')
    high_addr = p.get_binary_address('high')
    if low_addr is None and high_addr is None:
        # A table of words, which has neither line
        disassembly.comment_binary(p.get_start_loc(), "table of offsets for each character row", indent=1, align=Align.AFTER_LABEL, auto_generated=True)
    if low_addr:
        disassembly.comment_binary(low_addr, "table of offsets for each character row (low bytes)", indent=1, align=Align.AFTER_LABEL, auto_generated=True)
    if high_addr:
        disassembly.comment_binary(high_addr, "table of offsets for each character row (high bytes)", indent=1, align=Align.AFTER_LABEL, auto_generated=True)

# ************************************************************************************************
# ************************************************************************************************
# ************************************************************************************************
def register_snippets():
    """Register acorn's snippets with the current session (called by
    mos_labels(), once per session): loops that print a message or a
    character several times with OSWRCH (code snippets, which are traced
    too), tables of the screen address or offset of each character row
    (data snippets), and code that sets one of the OS vectors (an effect
    pattern). See docs/snippets-and-hooks.md."""
    extras = session.current().extras
    if extras.get("acorn.snippets_registered"):
        return
    extras["acorn.snippets_registered"] = True

    register_print_snippets(0xffee)
    # (And what loops that write with them write: see prints6502.py)
    for addr, chars in _VDU_CALLS.items():
        prints6502.add_print_routine(addr, chars, describe_vdu)

    # OSBYTE 19 waits for the next vertical sync, 50 a second, so a loop
    # that calls it N times is 'Wait for N vertical syncs' (see
    # waitloops6502.py)
    waitloops6502.add_wait_call(0xfff4, "vertical sync", "vertical syncs", 50, lambda registers: registers["a"] == 0x13)

    # OSRDCH and OSBYTE &81 read keys, so a loop that calls them until a key
    # is one of some is e.g. 'Wait until 'Y' or 'N' is typed' (see
    # acorninput.py)
    waitloops6502.add_input_call(0xffe0, acorninput.osrdch_input)
    waitloops6502.add_input_call(0xfff4, acorninput.osbyte_input)
    waitloops6502.add_input_describer("character", acorninput.describe_typed)
    waitloops6502.add_input_describer("key", acorninput.describe_pressed)
    waitloops6502.add_key_table_describer(acorninput.key_table_byte)
    # (And characters read, for chains of compares, see chains6502.py)
    chains6502.add_character_text(acorninput.character_text)
    # The screen is laid out in character cells, 640 bytes a character row
    # (modes 0 to 3) or 320 (modes 4 to 6), for loops that go down it (see
    # combineloops6502.py)
    combineloops6502.add_screen_layout((0x280, 0x140))

    # Tables of the 32 character rows' screen addresses: for the screen at
    # &3000, with &280 bytes a row (modes 0-2), and at &5800, with &140 (modes
    # 4 and 5); and of their offsets from the start of the screen (start 0).
    # Each is a data snippet of the table's bytes, in one of three layouts:
    # a table of high bytes then one of low bytes, the other way round, or a
    # table of words. 'order' is (the directive, the index in 'order' of the
    # first table's name, and the names of the tables), so the word table
    # has a single table, with no name.
    #
    # e.g. (the screen at &5800, low bytes first):
    #low
    #    !byte $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0, $00, $40, $80, $c0
    #high
    #    !byte $58, $59, $5a, $5b, $5d, $5e, $5f, $60, $62, $63, $64, $65, $67, $68, $69, $6a, $6c, $6d, $6e, $6f, $71, $72, $73, $74, $76, $77, $78, $79, $7b, $7c, $7d, $7e
    for pair in [(0x3000, 0x280), (0x5800, 0x140), (0x0, 0x280), (0x0, 0x140)]:
        start = pair[0]
        offset = pair[1]
        for length in range(32,33):
            for order in [('!byte', 2, 'high', 'low'), ('!byte', 2, 'low', 'high'), ('!word', 3, '', '')]:
                snip = ""
                for index in range(order[1],4):
                    snip += "\n" + order[index] + "\n    {0}".format(order[0])
                    for i in range(length):
                        v = start + i*offset
                        if order[index] == 'low':
                            snip += " $"+hex(v & 255)[2:]+","
                        elif order[index] == 'high':
                            snip += " $"+hex(v >> 8)[2:]+","
                        else:
                            snip += " $"+hex(v)[2:]+","

                #utils.debug("Snip:{0}".format(snip))
                if start == 0:
                    register_data_snippet(comment_screen_offsets, snip)
                else:
                    register_data_snippet(comment_screen_addresses, snip)

    # ********************************************************************************************
    # ********************************************************************************************
    # ********************************************************************************************
    # Code setting one of the vectors at &0200-&0235, in any order, with any
    # registers (an effect pattern). (Every vector is at an even address.)
    register_snippet(pre_trace_writing_to_vector, post_trace_writing_to_vector, vector_pattern(addr for addr in vectors if addr % 2 == 0))

# ************************************************************************************************
# The subroutine hooks for the OS calls (see the top of this module), each
# called with the address of a call, the CPU state before it, and the
# subroutine.Subroutine for the OS call.

def oswrsc_hook(runtime_addr, state, subroutine):
    """OSWRSC (&ffb3, B+ and Master): write A to the screen, at offset Y
    from a base address. Comments where A and Y are set, and the call."""
    a_adjust_addr = state.optimistic['a'].previous_adjust
    a_runtime_adjust = None if a_adjust_addr is None else movemanager.b2r(a_adjust_addr)
    y_adjust_addr = state.optimistic['y'].previous_adjust
    y_runtime_adjust = None if y_adjust_addr is None else movemanager.b2r(y_adjust_addr)

    auto_comment(a_runtime_adjust, "A=value to be written", align=Align.INLINE)
    auto_comment(y_runtime_adjust, "Y=offset from base address", align=Align.INLINE)
    auto_comment(runtime_addr, "Write byte to screen", align=Align.INLINE)

def osrdsc_hook(runtime_addr, state, subroutine):
    """OSRDSC (&ffb9): read the byte at the address in &f6/&f7 (osrdsc_ptr)
    from paged ROM Y, or from the screen. Comments where Y is set, the call,
    and where A (the byte) is next used."""
    y_adjust_addr = state.optimistic['y'].previous_adjust
    y_runtime_adjust = None if y_adjust_addr is None else movemanager.b2r(y_adjust_addr)
    auto_comment(y_runtime_adjust, "Y=ROM number", align=Align.INLINE)

    # Post-exit
    a_runtime_next_use = None if state.next_use['a'] is None else movemanager.b2r(state.next_use['a'])
    auto_comment(a_runtime_next_use, "A=byte read", align=Align.INLINE)
    auto_comment(runtime_addr, "Read byte from ROM Y or screen", align=Align.INLINE)

def oseven_hook(runtime_addr, state, subroutine):
    """OSEVEN (&ffbf): generate event Y. Names the event number where Y is
    set (from event_enum), and comments the call, with the event's name if
    Y is known for certain."""
    y_addr_optimistic = state.optimistic['y'].get_previous_load_imm_operand()
    y_addr_pessimistic = state.pessimistic['y'].get_previous_load_imm_operand()

    # label the optimistic load immediate
    if y_addr_optimistic is not None:
        event_number = memory_binary[y_addr_optimistic]
        enum_lookup(y_addr_optimistic, event_enum, "Y=event number")

    if y_addr_pessimistic is None:
        auto_comment(runtime_addr, "Generate event Y", align=Align.INLINE)
        return

    event_number = memory_binary[y_addr_pessimistic]
    if event_number in event_names:
        com = "Generate event Y='" + event_names[event_number] + "'"
    else:
        com = "Generate an unknown event Y"
    auto_comment(runtime_addr, com, align=Align.INLINE)

def osfind_hook(runtime_addr, state, subroutine):
    """OSFIND (&ffce): open a file (A=&40 for input, &80 for output, &c0 for
    both, with X and Y the address of its name), or close file Y (A=0; Y=0
    closes them all). Names A where it's set (from osfind_enum), and
    comments the call. If A is known for certain and isn't 0 (so the call
    opens a file), the name's address is written as its label where X and Y
    are set, and the handle returned in A is commented where it's next
    used."""
    a_addr_optimistic = state.optimistic['a'].get_previous_load_imm_operand()

    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()
    x_addr_pessimistic = state.pessimistic['x'].get_previous_load_imm_operand()
    y_addr_pessimistic = state.pessimistic['y'].get_previous_load_imm_operand()

    enum_lookup(a_addr_optimistic, osfind_enum)

    com = "Open or close file(s)"
    if a_addr_pessimistic is not None:
        action_pessimistic = memory_binary[a_addr_pessimistic]
        if action_pessimistic == 0:
            com = "Close one or all files"
            if y_addr_pessimistic is not None:
                com = "Close file Y"
                y = memory_binary[y_addr_pessimistic]
                if y == 0:
                    com = "Close all files (Y=0)"
        elif action_pessimistic == 64:
            com = "Open file for input (A=64)"
        elif action_pessimistic == 128:
            com = "Open file for output (A=128)"
        elif action_pessimistic == 192:
            com = "Open file for random access (A=192)"

        if action_pessimistic != 0:
            xy_addr(x_addr_pessimistic, y_addr_pessimistic)

            # Post-exit
            a_runtime_next_use = None if state.next_use['a'] is None else movemanager.b2r(state.next_use['a'])
            auto_comment(a_runtime_next_use, "A=file handle (or zero on failure)", align=Align.INLINE)

    auto_comment(runtime_addr, com, align=Align.INLINE)

def osrdch_hook(runtime_addr, state, subroutine):
    """OSRDCH (&ffe0) and NVRDCH (&ffc8): read a character into A. Comments
    the call, and where A is next used."""
    auto_comment(runtime_addr, "Read a character from the current input stream", align=Align.INLINE)

    # Post-exit
    a_runtime_next_use = None if state.next_use['a'] is None else movemanager.b2r(state.next_use['a'])
    auto_comment(a_runtime_next_use, "A=character read", align=Align.INLINE)

def osgbpb_hook(runtime_addr, state, subroutine):
    """OSGBPB (&ffd1): read or write a block of bytes or filenames, as A says
    (osgbpb_enum), with a 13 byte parameter block at the address in X and Y.
    Names A where it's set, comments each field of the parameter block (if
    X and Y are known for certain), and comments the call."""
    a_addr_optimistic  = state.optimistic['a'].get_previous_load_imm_operand()
    #x_addr_optimistic = state.optimistic['x'].get_previous_load_imm_operand()
    #y_addr_optimistic = state.optimistic['y'].get_previous_load_imm_operand()

    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()
    x_addr_pessimistic = state.pessimistic['x'].get_previous_load_imm_operand()
    y_addr_pessimistic = state.pessimistic['y'].get_previous_load_imm_operand()

    # label enumeration optimistically
    enum_lookup(a_addr_optimistic, osgbpb_enum)

    # get specific action pessimistically
    action_pessimistic = enum_lookup(a_addr_pessimistic, osgbpb_enum)
    block_addr = xy_addr(x_addr_pessimistic, y_addr_pessimistic)

    if block_addr is not None:
        # (A=8, read filenames, uses the first fields differently)
        if action_pessimistic == 8:
            auto_comment(block_addr, os_call_name("osgbpb") + " block: disc cycle number", align=Align.INLINE)
            auto_comment(RuntimeAddr(block_addr + 1), "address for returned data (4 bytes)", align=Align.INLINE)
            auto_comment(RuntimeAddr(block_addr + 5), "number of filenames (4 bytes)", align=Align.INLINE)
        else:
            auto_comment(block_addr, os_call_name("osgbpb") + " block: file handle", align=Align.INLINE)
            auto_comment(RuntimeAddr(block_addr + 1), "start address of data (4 bytes)", align=Align.INLINE)
            auto_comment(RuntimeAddr(block_addr + 5), "number of bytes to transfer (4 bytes)", align=Align.INLINE)
        auto_comment(RuntimeAddr(block_addr + 9), "sequential pointer value to be used (4 bytes)", align=Align.INLINE)


    if action_pessimistic in osgbpb_desc:
        auto_comment(runtime_addr, osgbpb_desc[action_pessimistic] + " (A=%d)" % action_pessimistic, align=Align.INLINE)
    elif action_pessimistic is not None:
        auto_comment(runtime_addr, "unknown OSGBPB call, (A=%d)" % action_pessimistic, align=Align.INLINE)
    else:
        auto_comment(runtime_addr, "Read or write multiple bytes to an open file", align=Align.INLINE)

def osbput_hook(runtime_addr, state, subroutine):
    """OSBPUT (&ffd4): write the byte in A to the file whose handle is in Y.
    Comments the call (with A's value, if it's known for certain to be
    loaded with an immediate value), and where Y is set."""
    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()
    y_addr_optimistic  = state.optimistic['y'].previous_adjust
    y_runtime_addr_optimistic = None if y_addr_optimistic is None else movemanager.b2r(y_addr_optimistic)

    if a_addr_pessimistic is not None:
        reg = "A=" + str(memory_binary[a_addr_pessimistic])
    else:
        reg = "A"

    com = "Write a single byte %s to an open file Y" % reg
    auto_comment(runtime_addr, com, align=Align.INLINE)
    auto_comment(y_runtime_addr_optimistic, "Y=file handle", align=Align.INLINE)

def osbget_hook(runtime_addr, state, subroutine):
    """OSBGET (&ffd7): read a byte into A from the file whose handle is in
    Y. Comments the call, and where Y is set."""
    y_addr = state.optimistic['y'].previous_adjust
    y_runtime_addr_optimistic = None if y_addr is None else movemanager.b2r(y_addr)

    auto_comment(runtime_addr, "Read a single byte from an open file Y", align=Align.INLINE)
    auto_comment(y_runtime_addr_optimistic, "Y=file handle", align=Align.INLINE)

def osargs_hook(runtime_addr, state, subroutine):
    """OSARGS (&ffda): read or write an open file's attributes (e.g. its
    sequential pointer or length), or with Y=0 the filing system's, as A
    says, with X the zero page address of a four byte block and Y the file
    handle. Comments the call, where X and Y are set, and for A=0, Y=0 (read
    the filing system number) where A is next used. A and Y count as zero
    only when they're known for certain to be loaded with zero."""
    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()
    y_addr_pessimistic = state.pessimistic['y'].get_previous_load_imm_operand()

    x_adjust_addr_optimistic = state.optimistic['x'].previous_adjust
    y_adjust_addr_optimistic = state.optimistic['y'].previous_adjust

    # Runtime equivalents
    x_runtime_adjust_addr_optimistic = None if x_adjust_addr_optimistic is None else movemanager.b2r(x_adjust_addr_optimistic)
    y_runtime_adjust_addr_optimistic = None if y_adjust_addr_optimistic is None else movemanager.b2r(y_adjust_addr_optimistic)

    a_next_use = state.next_use['a']
    # Equivalent runtime addresses
    a_runtime_next_use = None if a_next_use is None else movemanager.b2r(a_next_use)

    a = None if a_addr_pessimistic is None else memory_binary[a_addr_pessimistic]
    y = None if y_addr_pessimistic is None else memory_binary[y_addr_pessimistic]

    if (a == 0) and (y == 0):
        auto_comment(runtime_addr, "Get filing system number (A=0, Y=0)", align=Align.INLINE)
        auto_comment(a_runtime_next_use, "A=filing system number", align=Align.INLINE)
        auto_comment(a_runtime_next_use,
"""A is the filing system number:
    A=0, no filing system selected
    A=1, 1200 baud CFS
    A=2, 300 baud CFS
    A=3, ROM filing system
    A=4, Disc filing system
    A=5, Network filing system
    A=6, Teletext filing system
    A=7, IEEE filing system
    A=8, ADFS
    A=9, Host filing system
    A=10, Videodisc filing system""", indent=1)

    elif a == 0:
        auto_comment(x_runtime_adjust_addr_optimistic, "X=zero page address for result", align=Align.INLINE)
        auto_comment(y_runtime_adjust_addr_optimistic, "Y=file handle", align=Align.INLINE)

        auto_comment(runtime_addr, "Get sequential file pointer into zero page address X (A=0)", align=Align.INLINE)
    elif (a == 1) and (y == 0):
        auto_comment(x_runtime_adjust_addr_optimistic, "X=zero page address for result", align=Align.INLINE)

        auto_comment(runtime_addr, "Get address of remaining command line into zero page address X (A=1, Y=0)", align=Align.INLINE)
    elif a == 1:
        auto_comment(x_runtime_adjust_addr_optimistic, "X=zero page address to write from", align=Align.INLINE)
        auto_comment(y_runtime_adjust_addr_optimistic, "Y=file handle", align=Align.INLINE)

        auto_comment(runtime_addr, "Write sequential file pointer from zero page address X (A=1)", align=Align.INLINE)
    elif a == 2:
        auto_comment(x_runtime_adjust_addr_optimistic, "X=zero page address for result", align=Align.INLINE)
        auto_comment(y_runtime_adjust_addr_optimistic, "Y=file handle", align=Align.INLINE)

        auto_comment(runtime_addr, "Get length of file into zero page address X (A=2)", align=Align.INLINE)
    elif (a == 255) and (y == 0):
        auto_comment(runtime_addr, "Write any buffered data to all pending files (A=255, Y=0)", align=Align.INLINE)

    elif a == 255:
        auto_comment(y_runtime_adjust_addr_optimistic, "Y=file handle", align=Align.INLINE)

        auto_comment(runtime_addr, "Write any buffered data to file Y", align=Align.INLINE)
    elif a is not None:
        auto_comment(runtime_addr, "Read or write a file's attributes (unknown action A=%d)" % a, align=Align.INLINE)
    else:
        auto_comment(runtime_addr, "Read or write a file's attributes", align=Align.INLINE)

def osnewl_hook(runtime_addr, state, subroutine):
    """OSNEWL (&ffe7): comment the call."""
    auto_comment(runtime_addr, "Write newline (characters 10 and 13)", align=Align.INLINE)

def oswrcr_hook(runtime_addr, state, subroutine):
    """OSWRCR (&ffec): comment the call."""
    auto_comment(runtime_addr, "Write carriage return (character 13)", align=Align.INLINE)

def oswrch_hook(runtime_addr, state, subroutine):
    """OSWRCH (&ffee), and OSASCI (&ffe3), NVWRCH (&ffcb) and VDUCHR
    (&ffbc): write the character in A. Comments the call, e.g. 'Write
    character 65' if A is known for certain, or for OSASCI with A=13 (which
    writes a new line) as OSNEWL. (comment_vdu_sequences() describes what a
    run of characters does.)"""
    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()
    # A's value, from an immediate load, or otherwise known (e.g. after 'cmp
    # #13 : bne skip')
    value = memory_binary[a_addr_pessimistic] if a_addr_pessimistic is not None else state.pessimistic['a'].value
    if value is not None:
        a = " " + str(value)

        # If OSASCI with A=13, then OSNEWL is called instead
        if subroutine.label_name.lower() == "osasci" and value == 13:
            osnewl_hook(runtime_addr, state, subroutine)
            return
    else:
        a = " A"
    auto_comment(runtime_addr, "Write character%s" % a, align=Align.INLINE)

def osfile_hook(runtime_addr, state, subroutine):
    """OSFILE (&ffdd): load, save or otherwise act on a whole file, as A says
    (osfile_enum), with an 18 byte parameter block at the address in X and
    Y. Names A where it's set, writes the block's address as its label where
    X and Y are set, and if A is known for certain, comments the call."""
    a_addr_optimistic = state.optimistic['a'].get_previous_load_imm_operand()
    x_addr_optimistic = state.optimistic['x'].get_previous_load_imm_operand()
    y_addr_optimistic = state.optimistic['y'].get_previous_load_imm_operand()

    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()

    # label where the accumulator is being set (optimistically)
    enum_lookup(a_addr_optimistic, osfile_enum)

    # label where the X,Y registers are being set (optimistically)
    xy_addr(x_addr_optimistic, y_addr_optimistic)

    # now label the call to OSFILE itself, pessimistically
    if a_addr_pessimistic is None:
        return

    action_pessimistic = memory_binary[a_addr_pessimistic]

    if action_pessimistic in osfile_descriptions:
        auto_comment(runtime_addr, osfile_descriptions[action_pessimistic] + " (A=%d)" % action_pessimistic, align=Align.INLINE)
    elif action_pessimistic is not None:
        auto_comment(runtime_addr, "unknown OSFILE call (A=%d)" % action_pessimistic, align=Align.INLINE)

def osword_hook(runtime_addr, state, subroutine):
    """OSWORD (&fff1): the call A says (osword_enum), with a parameter block
    at the address in X and Y. Names A where it's set, writes the block's
    address as its label where X and Y are set, and if A is known for
    certain, comments the call and each field of the block (from
    osword_block_descriptions). For OSWORD 0 (read a line), the address of
    the buffer in the block's first two bytes is written as its label too,
    and the line length returned in Y is commented where Y is next used."""
    a_addr_optimistic = state.optimistic['a'].get_previous_load_imm_operand()
    x_addr_optimistic = state.optimistic['x'].get_previous_load_imm_operand()
    y_addr_optimistic = state.optimistic['y'].get_previous_load_imm_operand()

    a_addr_pessimistic = state.pessimistic['a'].get_previous_load_imm_operand()

    # label where the accumulator is being set (optimistically)
    enum_lookup(a_addr_optimistic, osword_enum)

    # label where the X,Y registers are being set (optimistically)
    block_addr = xy_addr(x_addr_optimistic, y_addr_optimistic)

    # now label the call to OSWORD itself, pessimistically
    if a_addr_pessimistic is None:
        return

    action_pessimistic = memory_binary[a_addr_pessimistic]
    if action_pessimistic in osword_descriptions:
        com = osword_descriptions[action_pessimistic]
        # (The MOS's own OSWORDs are 0-15; the others are other ROMs')
        if action_pessimistic >= 16:
            com += " (see https://beebwiki.mdfs.net/OSWORDs)"
        auto_comment(runtime_addr, com, align=Align.INLINE)

    # Block descriptions
    if block_addr is not None:
        if action_pessimistic in osword_block_descriptions:
            desc_dict = osword_block_descriptions[action_pessimistic]

            if action_pessimistic == 0:
                # (Not if more than one move puts data at the block, so it
                # can't be told which)
                input_buffer_addr, _ = movemanager.r2b(block_addr)
                if input_buffer_addr is not None:
                    xy_addr(input_buffer_addr, input_buffer_addr+1)

            for i in desc_dict:
                auto_comment(RuntimeAddr(block_addr + i), desc_dict[i], align=Align.INLINE)

    # Post-exit
    if action_pessimistic == 0:
        y_runtime_next_use = None if state.next_use['y'] is None else movemanager.b2r(state.next_use['y'])
        auto_comment(y_runtime_next_use, "Y contains line length, including carriage return if used.", align=Align.INLINE)

def oscli_hook(runtime_addr, state, subroutine):
    """OSCLI (&fff7): run the * command at the address in X and Y. Writes
    the command's address as its label where X and Y are set."""
    x_addr_optimistic = state.optimistic['x'].get_previous_load_imm_operand()
    y_addr_optimistic = state.optimistic['y'].get_previous_load_imm_operand()
    xy_addr(x_addr_optimistic, y_addr_optimistic)

def memory_regions():
    """Name the regions of the Acorn machines' memory, to group the list of
    memory locations at the top of the output (see memory_region()). (Called
    by mos_labels(), once per session.)"""
    extras = session.current().extras
    if extras.get("acorn.memory_regions"):
        return
    extras["acorn.memory_regions"] = True

    memory_region(0x0000, 0x0100, "Zero page")
    memory_region(0x0100, 0x0200, "Stack")
    memory_region(0x0200, 0x0236, "OS vectors")
    memory_region(0x0236, 0x0400, "OS workspace")
    memory_region(0x0400, 0x0800, "Language workspace")
    memory_region(0x0800, 0x0e00, "OS workspace")
    memory_region(0x0e00, 0x8000, "User memory")
    memory_region(0x8000, 0xc000, "Paged ROM")
    memory_region(0xc000, 0xfc00, "MOS ROM")
    memory_region(0xfc00, 0xff00, "Hardware")
    memory_region(0xff00, 0xffb3, "MOS ROM")

    # The entry points go from &ffb3 (OSWRSC, on the Master and B+) to &fff9
    # (OSCLI). The 6502's NMI, reset and IRQ vectors follow (a region named
    # by the CPU).
    memory_region(0xffb3, 0xfffa, "MOS entry points")

# What OSWRCH, OSASCI and OSNEWL, and OSRDCH, leave behind, as the Electron
# User Guide gives it: OSWRCH, OSASCI and OSNEWL leave A, X and Y unchanged,
# and OSRDCH X and Y, and all of them clear D (the other flags are undefined,
# except OSRDCH's C, which says whether it read a character). As on_exit
# descriptions, which py8dis takes as what's known after a call (see
# Cpu6502.declared_exits()).
_OSWRCH_EXIT = {'a': "(preserved)", 'x': "(preserved)", 'y': "(preserved)", 'd': "(clear)"}
_OSRDCH_EXIT = {'a': "the character read", 'x': "(preserved)", 'y': "(preserved)", 'c': "set if Escape was pressed", 'd': "(clear)"}

# OSBYTE leaves A unchanged, as the Advanced User Guide gives it for each
# call (and as MOS 1.20's code does, getting it back from the stack on the
# way out); X, Y and C depend on the call.
_OSBYTE_EXIT = {'a': "(preserved)"}

# The part of zero page that the MOS and the filing systems use, &90 to &FF
# (the Advanced User Guide gives &00 to &8F to the current language, and the
# user). The calls that only read and write characters, and OSBYTE, write
# nothing else there, so what's known about the rest is kept after a call
# to them (see subroutine()'s zero_page_written). (Not OSWORD, OSFILE,
# OSARGS, OSGBPB or OSCLI, which write to a control block, which can be in
# zero page, or can run anything.)
_OS_ZERO_PAGE = range(0x90, 0x100)

def mos_labels():
    """Set up what all the Acorn machines share: name the MOS's entry points
    (each with a subroutine hook to comment the calls to it), the OS vectors
    and some OS workspace, and register the snippets, the VDU sequence
    analysis hook, the one for calls to routines that wrap OSBYTE and
    OSWORD (see acornwrappers.py) and the memory regions. (bbc(), electron(), b_plus() and
    master() all call this, then name their own hardware.)

    The names are optional labels, so they're only in the output if the
    program uses them, and the entry points aren't traced. After this,
    config.set_upper_case_os_calls() can't be changed (it stops with an
    error), since the OS calls have been named."""
    session.current().extras["os_calls_named"] = True
    register_snippets()
    if comment_vdu_sequences not in session.current().trace.analysis_hooks:
        session.current().trace.analysis_hooks.append(comment_vdu_sequences)
    # (And calls to routines that wrap OSBYTE and OSWORD, see acornwrappers.py)
    if acornwrappers.comment_wrapper_calls not in session.current().trace.analysis_hooks:
        session.current().trace.analysis_hooks.append(acornwrappers.comment_wrapper_calls)
    memory_regions()

    optional_label(0x00f2, "os_text_ptr")
    optional_label(0x00f4, "romsel_copy")
    optional_label(0x00f6, "osrdsc_ptr")

    # Name a two byte vector and its high byte, e.g. 'userv' and 'userv+1'
    def ol2(addr, name):
        optional_label(addr    , name)
        optional_label(addr + 1, "%s+1" % name, addr)

    for vector in vectors:
        ol2(vector, vectors[vector])

    # (GSINIT and GSREAD have no hook)
    optional_label(0xffc2, os_call_name("gsinit"))
    optional_label(0xffc5, os_call_name("gsread"))

    subroutine(0xffb9, os_call_name("osrdsc"),  None, None, hook=osrdsc_hook, is_entry_point=False)
    subroutine(0xffbc, os_call_name("vduchr"),  None, None, hook=oswrch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffbf, os_call_name("oseven"),  None, None, hook=oseven_hook, is_entry_point=False)
    subroutine(0xffce, os_call_name("osfind"),  None, None, hook=osfind_hook, is_entry_point=False)
    subroutine(0xffc8, os_call_name("nvrdch"),  None, None, hook=osrdch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffcb, os_call_name("nvwrch"),  None, None, hook=oswrch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffd1, os_call_name("osgbpb"),  None, None, hook=osgbpb_hook, is_entry_point=False)
    subroutine(0xffd4, os_call_name("osbput"),  None, None, hook=osbput_hook, is_entry_point=False)
    subroutine(0xffd7, os_call_name("osbget"),  None, None, hook=osbget_hook, is_entry_point=False)
    subroutine(0xffda, os_call_name("osargs"),  None, None, hook=osargs_hook, is_entry_point=False)
    subroutine(0xffe0, os_call_name("osrdch"),  None, None, on_exit=_OSRDCH_EXIT, hook=osrdch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffe3, os_call_name("osasci"),  None, None, on_exit=_OSWRCH_EXIT, hook=oswrch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffe7, os_call_name("osnewl"),  None, None, on_exit=_OSWRCH_EXIT, hook=osnewl_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xffec, os_call_name("oswrcr"),  None, None, hook=oswrcr_hook, is_entry_point=False)
    subroutine(0xffee, os_call_name("oswrch"),  None, None, on_exit=_OSWRCH_EXIT, hook=oswrch_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xfff4, os_call_name("osbyte"),  None, None, on_exit=_OSBYTE_EXIT, hook=osbyte_hook, is_entry_point=False, zero_page_written=_OS_ZERO_PAGE)
    subroutine(0xfff1, os_call_name("osword"),  None, None, hook=osword_hook, is_entry_point=False)
    subroutine(0xffdd, os_call_name("osfile"),  None, None, hook=osfile_hook, is_entry_point=False)
    subroutine(0xfff7, os_call_name("oscli"),   None, None, hook=oscli_hook,  is_entry_point=False)

def is_sideways_rom():
    """Name and classify the header of a sideways (paged) ROM loaded at
    &8000, and trace its entry points.

    The header is: at &8000 and &8003, the language and service entries
    (each a JMP, if the ROM has one); &8006, the ROM type; &8007, the offset
    from &8000 of the zero byte before the copyright string; &8008, the
    binary version number; then from &8009 the title, a zero byte, an
    optional version string and zero byte, and the copyright string (which
    starts "(C)"), ending in a zero byte."""
    auto_comment(0x8000, "Sideways ROM header")
    label(0x8000, "rom_header")

    # If there's a JMP at the entry, label it (e.g. 'service_entry'), trace
    # it, and label its target (e.g. 'service_handler')
    def check_entry(runtime_addr, entry_type):
        runtime_addr = RuntimeAddr(runtime_addr)
        jmp_abs_opcode = 0x4c
        if memory[runtime_addr] == jmp_abs_opcode:
            label(runtime_addr, entry_type + "_entry")
            entry(runtime_addr)
            label(memorymanager.get_u16_runtime(runtime_addr + 1), entry_type + "_handler")
    check_entry(0x8000, "language")
    check_entry(0x8003, "service")
    label(0x8006, "rom_type")
    label(0x8007, "copyright_offset")
    copyright_offset = memory[0x8007]
    auto_expr(0x8007, "copyright - rom_header - 1")
    label(0x8008, "binary_version")
    label(0x8009, "title")
    # (The title's zero byte isn't part of the string.) What follows it is
    # the version string, if that's before the copyright string; otherwise
    # the title's zero byte is the one before the copyright string.
    version_address = stringz(0x8009, True)
    if version_address < (0x8000 + copyright_offset + 1):
        label(version_address, "version")
    label(0x8000 + copyright_offset + 1, "copyright")

    if not classification.is_classified(0x8000 + copyright_offset + 1):
        stringz(0x8000 + copyright_offset + 1)
    # ENHANCE: If bit 5 of the ROM type is set, a Tube relocation address
    # follows the copyright string, which could be labelled.

def label_tube(base, name):
    """Name the Tube's eight registers from 'base' (a status and a data
    register for each of R1 to R4), e.g. 'tube_parasite_r1_status'. Like the
    other hardware, they're always defined as 'name = value', never inline."""
    optional_label(base + 0, "tube_%s_r1_status" % name, definable_inline=False)
    optional_label(base + 1, "tube_%s_r1_data" % name, definable_inline=False)
    optional_label(base + 2, "tube_%s_r2_status" % name, definable_inline=False)
    optional_label(base + 3, "tube_%s_r2_data" % name, definable_inline=False)
    optional_label(base + 4, "tube_%s_r3_status" % name, definable_inline=False)
    optional_label(base + 5, "tube_%s_r3_data" % name, definable_inline=False)
    optional_label(base + 6, "tube_%s_r4_status" % name, definable_inline=False)
    optional_label(base + 7, "tube_%s_r4_data" % name, definable_inline=False)

def hardware(machine):
    """Name the hardware addresses of the given machine (a
    machinetype.MachineType; see hardware_labels in acorntables.py), and say
    that FRED, JIM and SHEILA (&fc00-&feff) are I/O (see io_range()). For a
    machine with a 6845 CRTC (all but the Electron), the register numbers
    stored to crtc_address_register are named too (from
    crtc_registers_enum), and what stores to the CRTC, video ULA, ROM select
    register and VIAs do is commented (see acornhardware.py).

    For the 6502 second processor, it names only its side of the Tube's
    registers, at &fef8-&feff, and marks only those as I/O."""
    if machine == machinetype.MachineType.MACHINE_6502SP:
        label_tube(0xfef8, "parasite")
        io_range(0xfef8, 0xff00)
        return

    # FRED, JIM and SHEILA
    io_range(0xfc00, 0xff00)

    for hardware_label in hardware_labels:
        if machine in hardware_label.machines:
            optional_label(hardware_label.addr, hardware_label.name, definable_inline=hardware_label.definable_inline)

    if machine != machinetype.MachineType.MACHINE_ELECTRON:
        # Name the CRTC register numbers stored to crtc_address_register
        # (e.g. 'lda #crtc_cursor_start : sta crtc_address_register'),
        # defining the constants used
        for instruction, reg in [("sta crtc_address_register", 'a'), ("stx crtc_address_register", 'x'), ("sty crtc_address_register", 'y')]:
            session.current().trace.substitute_constant_list.append(cpu6502.SubConst(instruction, reg, crtc_registers_enum, True))

        # Comment what stores straight to the CRTC, the video ULA, the ROM
        # select register and the VIAs do (see acornhardware.py)
        session.current().extras["acorn.hardware_machine"] = machine
        if acornhardware.comment_hardware not in session.current().trace.analysis_hooks:
            session.current().trace.analysis_hooks.append(acornhardware.comment_hardware)
        # (And what the bits of the VIAs' interrupt flags mean, for loops
        # that wait for one, e.g. vertical sync)
        acornhardware.add_bit_names()
        # (And reading the keyboard through the System VIA's port A, for
        # loops that wait for a key, see acorninput.py)
        for port_a in (0xfe4f, 0xfe41):
            waitloops6502.add_input_port(port_a, acorninput.port_a_input)

def add_oswrsc():
    """Name OSWRSC (&ffb3), which only the B+ and Master have, with its
    hook."""
    subroutine(0xffb3, os_call_name("oswrsc"),  None, None, hook=oswrsc_hook, is_entry_point=False)

def hardware_bbc():
    """Name the BBC Micro's hardware (see hardware())."""
    hardware(machinetype.MachineType.MACHINE_BBC)

def hardware_b_plus():
    """Name the B+'s hardware (see hardware())."""
    hardware(machinetype.MachineType.MACHINE_BPLUS)

def hardware_master():
    """Name the Master's hardware (see hardware())."""
    hardware(machinetype.MachineType.MACHINE_MASTER)

def hardware_electron():
    """Name the Electron's hardware (see hardware())."""
    hardware(machinetype.MachineType.MACHINE_ELECTRON)

def hardware_6502sp():
    """Name the 6502 second processor's Tube registers (see hardware())."""
    hardware(machinetype.MachineType.MACHINE_6502SP)

def electron():
    """Set up for a program for the Electron: the MOS (see mos_labels())
    and the Electron's hardware."""
    mos_labels()
    hardware_electron()
    # (BRK raises an error, which doesn't return)
    config.set_machine_brk_returns(False)

def bbc():
    """Set up for a program for the BBC Micro: the MOS (see mos_labels())
    and the BBC Micro's hardware."""
    mos_labels()
    hardware_bbc()
    # (BRK raises an error, which doesn't return)
    config.set_machine_brk_returns(False)

def b_plus():
    """Set up for a program for the B+: the MOS (see mos_labels()), with
    OSWRSC, and the B+'s hardware."""
    mos_labels()
    add_oswrsc()
    hardware_b_plus()
    # (BRK raises an error, which doesn't return)
    config.set_machine_brk_returns(False)

def master():
    """Set up for a program for the Master: the MOS (see mos_labels()), with
    OSWRSC, and the Master's hardware."""
    mos_labels()
    add_oswrsc()
    hardware_master()
    # (BRK raises an error, which doesn't return)
    config.set_machine_brk_returns(False)

def atom():
    """Set up for a program for the Acorn Atom: its OS calls, vectors,
    kernel routines, workspace and hardware. The Atom's OS is a different
    design from the MOS, so this is in acornatom.py (see acornatom.atom())."""
    acornatom.atom()

def atom_basic_program(runtime_addr=acornatom.ATOM_BASIC_START):
    """Classify the Atom BASIC program at runtime_addr (by default #2900),
    listing its lines in comments, and trace the machine code its LINKs
    call. Returns the address after it, or None if there isn't a valid
    program there. (See acornatom.basic_program().)"""
    return acornatom.basic_program(runtime_addr)
