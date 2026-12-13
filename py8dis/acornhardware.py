"""
Acorn hardware: what code writes straight to the BBC Micro's hardware

Programs, games especially, often write to the hardware in SHEILA themselves
rather than through the OS: the 6845 CRTC, the video ULA, the paged ROM
select register and the two 6522 VIAs. comment_hardware() comments each
store of a known value (or, for the CRTC, of a register it names) with what
it does, on a line of its own before the code that does it (the store and
the code that sets it up, as for VDU sequences), e.g.:

- 'lda #&20 : sta crtc_register_data', after selecting register 10: 'Disable
  the cursor (CRTC register 10 = 32)', or for a value that isn't known, 'Set
  the screen start address (high byte) to A (CRTC register 12)' (the same
  descriptions as for VDU 23,0: see acorn._crtc_description());
- the video ULA's control register: 'Set video ULA control: 80 columns,
  2 MHz clock, cursor segment 0' (as for OSBYTE &9A); and its palette: 'Set
  palette entry 1 to physical colour 6 (cyan)' (the top four bits are the
  entry, the bottom four the physical colour EOR 7);
- the paged ROM select register: 'Page in sideways ROM 4';
- the System VIA's port B, which writes the addressable latch: e.g. 'Enable
  the sound chip', 'Disable keyboard auto-scanning', 'Turn the CAPS LOCK light
  on', and the screen start for hardware scrolling (C0 and C1);
- either VIA's interrupt enable and flag registers ('Enable User VIA
  interrupts: timer 1', 'Clear System VIA interrupt flags: vertical sync'),
  auxiliary control register ('Set System VIA auxiliary control: timer 1
  continuous, timer 2 one-shot'), data direction registers ('Make System VIA
  port A all outputs') and timers ('Start User VIA timer 1 at 10000
  (counting down at 1 MHz)').

The System VIA's port A is the slow data bus, which the keyboard and the
sound chip are on. A byte stored there and then sent to the sound chip (the
latch's line 0 set low) is described as the SN76489 takes it, e.g. 'Silence
tone 1 (sound chip byte &9F)' (see sound_chip_text()); a key's internal
number stored there and read back (with keyboard auto-scanning off, bit 7
is set if it's pressed) as "Is the 'SPACE' key pressed? (reading the
keyboard directly)". A routine that does either with a register it's
called with (see _hardware_routine()) gets a comment after its label ('Write
A to the sound chip (SN76489)', 'Test whether the key whose internal key
number is in X is pressed ...') and a name ('write_a_to_sound_chip',
'test_key_x'), and each call to it with the register known gets the
comment for that value.

A loop that sets CRTC registers from a table (see _comment_crtc_tables())
gets e.g. 'Set CRTC registers 0 to 13 from the table at l3494', and each
byte of the table says what it sets, e.g. 'Set the characters displayed
per row to 40 (CRTC register 1)'.

A loop that sets the palette (see _comment_palette_loops()) gets e.g.
'Set 16 palette entries from the table at l2000', with each byte of the
table saying what it sets ('Set palette entry 1 to physical colour 1
(red)'), or, if what it writes doesn't come from a table, what the palette
ends up as: 'Set palette entries 0 to 15 to physical colour 0 (black)'.

add_bit_names() also says what the bits of the VIAs' interrupt flag
registers are, for loops that wait for one: 'Wait until bit 1 of
system_via_ifr is set (vertical sync)' (see waits.add_bit_names()).

The bits' meanings are from the MOS's own use of them (see e.g.
https://tobylobster.github.io/mos/mos/S-s3.html).

It's for the machines with this hardware (the BBC Micro, B+ and Master; see
acorn.hardware()), as an analysis hook, run once the code has been traced. A
value is known only if it's known for certain (the pessimistic CPU state),
and what earlier stores set (the CRTC register selected, a timer's low byte,
C0 and C1) is remembered only through a straight run of code (see
Cpu6502.straight_runs()) up to a JSR.
"""

import classification
import config
import disassembly
import movemanager
import recognise
import session
import utils
import waits
from align import Align
import memorymanager
from binaryaddrtype import BinaryAddrType
from memorymanager import BinaryAddr, BinaryLocation, RuntimeAddr
from acornosbyte import ula_control_text

# The longest loop (in bytes) that sets CRTC registers from a table (see
# _comment_crtc_tables()), and the most times round it's followed
_MAX_CRTC_LOOP = 40
_MAX_CRTC_ROUNDS = 32

# The most runs of palette entries a loop that sets them (from no table)
# is described by (see _palette_summary())
_MAX_PALETTE_GROUPS = 3

# The hardware's addresses
CRTC_ADDRESS = 0xfe00
CRTC_DATA = 0xfe01
ULA_CONTROL = 0xfe20
ULA_PALETTE = 0xfe21
ROMSEL = 0xfe30
SYSTEM_VIA = 0xfe40
USER_VIA = 0xfe60

# The VIAs' registers (offsets from their base addresses) that are described
_ORB, _ORA, _DDRB, _DDRA, _ORA_NH = 0x0, 0x1, 0x2, 0x3, 0xf
_T1C_L, _T1C_H, _T1L_L, _T1L_H, _T2C_L, _T2C_H = 0x4, 0x5, 0x6, 0x7, 0x8, 0x9
_ACR, _IFR, _IER = 0xb, 0xd, 0xe

# The stores of a register to an absolute address (STA, STX, STY, and the
# 65C02's STZ, which stores 0), and the register each stores
_STORES = {0x8d: "a", 0x8e: "x", 0x8c: "y", 0x9c: None}
_JSR = 0x20

# The reads of an absolute address (LDA, LDX, LDY, BIT, CMP)
_READS = (0xad, 0xae, 0xac, 0x2c, 0xcd)

# The most instructions in a routine that writes to the sound chip or
# tests a key that's followed (see _walk())
_MAX_WALK = 40

# The physical colours (0-7, then 8-15 flashing between two)
_COLOURS = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"]

# What each bit of a VIA's interrupt flag and enable registers is, for each
# VIA: the System VIA's are wired to the keyboard, vertical sync, the light
# pen and the analogue to digital converter (the timers' and the shift
# register's are the 6522's own); the User VIA's CA1 is the printer's
# acknowledge
_INTERRUPTS = {
    SYSTEM_VIA: ["keyboard", "vertical sync", "shift register", "light pen", "analogue conversion", "timer 2", "timer 1"],
    USER_VIA: ["CA2", "printer (CA1)", "shift register", "CB2", "CB1", "timer 2", "timer 1"],
}
_VIA_NAMES = {SYSTEM_VIA: "System VIA", USER_VIA: "User VIA"}

# The screen start for hardware scrolling, from the addressable latch's C0
# and C1 (the screen's size, so where addresses past &7fff wrap round to)
_SCREEN_STARTS = {(0, 0): 0x4000, (0, 1): 0x5800, (1, 0): 0x6000, (1, 1): 0x3000}


def add_bit_names():
    """Say what the bits of the VIAs' interrupt flag registers mean, for
    loops that wait for one (see waits.add_bit_names()), e.g. 'Wait until bit
    1 of system_via_ifr is set (vertical sync)'. (Bit 7 is set when any of
    the others that's enabled is.)"""
    for via, names in _INTERRUPTS.items():
        meanings = dict(enumerate(names))
        meanings[7] = "any enabled interrupt"
        waits.add_bit_names(via + _IFR, meanings)


def sound_chip_text(value):
    """What writing a byte to the SN76489 sound chip does, e.g. 'Silence
    tone 1 (sound chip byte &9F)'. A byte with bit 7 set picks a register
    (bits 5-6: tone 1, 2 or 3, or the noise; bit 4: its volume, or its
    pitch, or for the noise its kind) and sets it, or its low 4 bits, from
    bits 0-3 (the volume as an attenuation: 0 loudest, 15 silent); one with
    bit 7 clear sets the high 6 bits of the last tone pitch picked."""
    hex2 = config.get_assembler().hex2
    channel = ("tone 1", "tone 2", "tone 3", "the noise")[(value >> 5) & 3]
    data = value & 15
    if not value & 0x80:
        text = "Set the high 6 bits of the pitch to {0}".format(value & 0x3f)
    elif value & 0x10:
        if data == 15:
            text = "Silence {0}".format(channel)
        else:
            text = "Set {0}'s volume to {1} out of 15".format(channel, 15 - data)
            text = text[0].upper() + text[1:]
    elif channel == "the noise":
        rate = ("the high rate", "the medium rate", "the low rate", "tone 3's frequency")[data & 3]
        text = "Set the noise to {0} noise at {1}".format("white" if data & 4 else "periodic", rate)
    else:
        text = "Set the low 4 bits of {0}'s pitch to {1}".format(channel, data)
    return "{0} (sound chip byte {1})".format(text, hex2(value))


def key_text(key):
    """The comment for testing a key by its internal key number (as the
    keyboard is scanned directly, through the System VIA's port A), e.g.
    "Is the 'SPACE' key pressed? (reading the keyboard directly)"; or None
    if its name isn't known."""
    from acornosbyte import key_name
    name = key_name((key & 0x7f) ^ 0xff)
    if not name.startswith("'"):
        return None
    return "Is the {0} key pressed? (reading the keyboard directly)".format(name)


def _is_port_a(address):
    """Whether address is the System VIA's port A (with or without
    handshake), which the keyboard and the sound chip are on."""
    return address in (SYSTEM_VIA + _ORA, SYSTEM_VIA + _ORA_NH)


def _walk(cpu, start):
    """Follow the routine at start (a binary address) to its RTS, for
    _hardware_routine(), keeping track of where each register's value came
    from: ('entry', register) for a register as the routine was called
    with it, ('const', value) for an immediate, or None. Returns [(what:
    'store' or 'read', address, value, binary address)] for each store to
    or read from an absolute or zero page address (not indexed), or None if
    the routine does something it can't follow (a forward branch, a JSR, a
    JMP, more than _MAX_WALK instructions). A backward branch (a delay) is
    taken as falling through, and a register it changes isn't known."""
    regs = {r: ("entry", r) for r in "axy"}
    stack = []
    memory = {}
    effects = []
    binary_addr = start
    memory_binary = session.current().memory.binary
    for _ in range(_MAX_WALK):
        c = classification.get_classification(binary_addr)
        if not isinstance(c, cpu.Opcode):
            return None
        mnemonic = c.mnemonic.lower()
        template = c.instruction_template.upper()
        plain = c.operand_length in (1, 2) and "#" not in template and "(" not in template and "," not in template
        operand = None
        if c.operand_length in (1, 2):
            operand = memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8 if c.operand_length == 2 else 0)
        if mnemonic in ("lda", "ldx", "ldy"):
            if "#" in template:
                regs[mnemonic[2]] = ("const", operand)
            elif plain:
                effects.append(("read", operand, None, binary_addr))
                regs[mnemonic[2]] = memory.get(operand)
            else:
                regs[mnemonic[2]] = None
        elif mnemonic in ("sta", "stx", "sty", "stz"):
            if not plain:
                return None
            value = ("const", 0) if mnemonic == "stz" else regs[mnemonic[2]]
            effects.append(("store", operand, value, binary_addr))
            memory[operand] = value
        elif mnemonic in ("tax", "tay", "txa", "tya"):
            regs[mnemonic[2]] = regs[mnemonic[1]]
        elif mnemonic == "pha":
            stack.append(regs["a"])
        elif mnemonic == "php":
            stack.append(None)
        elif mnemonic in ("pla", "plp"):
            if not stack:
                return None
            value = stack.pop()
            if mnemonic == "pla":
                regs["a"] = value
        elif mnemonic in ("nop", "sei", "cli", "clc", "sec", "cld", "sed", "clv"):
            pass
        elif mnemonic in ("bit", "cmp", "cpx", "cpy"):
            if plain:
                effects.append(("read", operand, None, binary_addr))
        elif mnemonic in ("and", "ora", "eor", "adc", "sbc"):
            if plain:
                effects.append(("read", operand, None, binary_addr))
            regs["a"] = None
        elif mnemonic in ("asl", "lsr", "rol", "ror", "inc", "dec"):
            if c.operand_length == 0:
                regs["a"] = None
            elif plain:
                memory[operand] = None
        elif mnemonic in ("inx", "dex"):
            regs["x"] = None
        elif mnemonic in ("iny", "dey"):
            regs["y"] = None
        elif mnemonic in ("bne", "beq", "bpl", "bmi", "bcc", "bcs", "bvc", "bvs"):
            target, _ = movemanager.r2b(c.target(BinaryAddr(binary_addr)))
            if target is None or target > binary_addr:
                return None
        elif mnemonic == "rts":
            return effects
        else:
            return None
        binary_addr += c.length()
    return None


def _hardware_routine(cpu, start):
    """What the routine at start does with the hardware, if it's one of: a
    routine that writes a register's value as it's called with to the sound
    chip (to the System VIA's port A, then sets the sound chip's write
    enable low, then high: the addressable latch's line 0), as ('sound',
    the register); or one that tests a key, by its internal key number in
    a register, by writing it to port A with keyboard auto-scanning off
    (line 3 low) and reading port A (bit 7 is set if it's pressed), as
    ('key', the register). Else None."""
    effects = _walk(cpu, start)
    if effects is None:
        return None
    port_a = None
    latch = []
    auto_scan_off = False
    for k, (what, address, value, _) in enumerate(effects):
        if what == "store" and _is_port_a(address) and value is not None and value[0] == "entry" and port_a is None:
            port_a = (k, value[1])
        elif what == "store" and address == SYSTEM_VIA + _ORB and value is not None and value[0] == "const":
            latch.append((k, value[1] & 15))
            if value[1] & 15 == 3:
                auto_scan_off = True
        elif what == "read" and _is_port_a(address) and port_a is not None and auto_scan_off:
            return "key", port_a[1]
    if port_a is not None:
        after = [v for k, v in latch if k > port_a[0]]
        if 0 in after and 8 in after[after.index(0):]:
            return "sound", port_a[1]
    return None


def colour_name(colour):
    """A physical colour's name (0-15), e.g. 'cyan', or 'flashing red and
    cyan'."""
    if colour < 8:
        return _COLOURS[colour]
    return "flashing {0} and {1}".format(_COLOURS[colour - 8], _COLOURS[15 - colour])


def palette_text(value):
    """What writing value to the video ULA's palette register does: the top
    four bits are the palette entry (the logical colour in a 16 colour
    mode; in the others, each logical colour has several entries), and the
    bottom four the physical colour EOR 7, e.g. for &16: 'Set palette entry
    1 to physical colour 1 (red)'."""
    colour = (value & 15) ^ 7
    return "Set palette entry {0} to physical colour {1} ({2})".format(value >> 4, colour, colour_name(colour))


def romsel_text(value, machine):
    """What writing value to the paged ROM select register does: page in the
    sideways ROM (or RAM) in the bottom four bits; on the B+ and Master, bit
    7 pages in the private RAM too."""
    import machinetype
    text = "Page in sideways ROM {0}".format(value & 15)
    if value & 0x80 and machine in (machinetype.MachineType.MACHINE_BPLUS, machinetype.MachineType.MACHINE_MASTER):
        text += ", with the private RAM"
    return text


def latch_text(value, c0, c1, hex4):
    """What writing value to the System VIA's port B does: the bottom three
    bits are which line of the addressable latch to set, and bit 3 the value
    to set it to. c0 and c1 are what C0 and C1 are known to be (0, 1 or
    None) after this store, for lines 4 and 5, which together give the
    screen start for hardware scrolling."""
    line, high = value & 7, (value >> 3) & 1
    if line == 0:
        return "Disable the sound chip" if high else "Enable the sound chip"
    if line == 1:
        return "Disable reading speech" if high else "Enable reading speech"
    if line == 2:
        return "Disable writing speech" if high else "Enable writing speech"
    if line == 3:
        return "Enable keyboard auto-scanning" if high else "Disable keyboard auto-scanning"
    if line in (4, 5):
        if c0 is not None and c1 is not None:
            return "Set the screen start for hardware scrolling to {0} (C0 = {1}, C1 = {2})".format(hex4(_SCREEN_STARTS[(c0, c1)]), c0, c1)
        return "Set {0} to {1} (with {2}, the screen start for hardware scrolling)".format(
            "C0" if line == 4 else "C1", high, "C1" if line == 4 else "C0")
    light = "CAPS LOCK" if line == 6 else "SHIFT LOCK"
    return "Turn the {0} light {1}".format(light, "off" if high else "on")


def interrupts_text(via, value, enable):
    """What writing value to a VIA's interrupt enable register (if enable)
    or flag register does, e.g. 'Enable System VIA interrupts: vertical sync
    and timer 1', 'Disable all User VIA interrupts' or 'Clear System VIA
    interrupt flags: vertical sync'; or None if it changes none. (Bit 7 of
    the enable register says whether to enable or disable those set in bits
    0-6; writing 1s to the flag register clears those flags.)"""
    bits = [bit for bit in range(7) if value & (1 << bit)]
    if not bits:
        return None
    name = _VIA_NAMES[via]
    sources = [_INTERRUPTS[via][bit] for bit in bits if bit < 5 or 5 not in bits or 6 not in bits]
    if 5 in bits and 6 in bits:
        # (Both timers, as 'timers 1 and 2')
        sources.append("timers 1 and 2")
    if enable:
        verb = "Enable" if value & 0x80 else "Disable"
        if len(bits) == 7:
            return "{0} all {1} interrupts".format(verb, name)
        return "{0} {1} interrupts: {2}".format(verb, name, utils.and_list(sources))
    if len(bits) == 7:
        return "Clear all {0} interrupt flags".format(name)
    return "Clear {0} interrupt flags: {1}".format(name, utils.and_list(sources))


def acr_text(via, value):
    """What writing value to a VIA's auxiliary control register sets: timer
    1's mode (bits 6-7), timer 2's (bit 5), and the shift register's mode
    (bits 2-4) and port latching (bits 0-1) if they're used."""
    timer1 = ("one-shot", "continuous", "one-shot, pulsing PB7", "continuous, with a square wave on PB7")[value >> 6]
    timer2 = "counting pulses on PB6" if value & 0x20 else "one-shot"
    parts = ["timer 1 " + timer1, "timer 2 " + timer2]
    shift = (value >> 2) & 7
    if shift:
        parts.append("shift register mode {0}".format(shift))
    if value & 1:
        parts.append("port A latched")
    if value & 2:
        parts.append("port B latched")
    return "Set {0} auxiliary control: {1}".format(_VIA_NAMES[via], ", ".join(parts))


def direction_text(via, port, value):
    """What writing value to a VIA's data direction register does: each bit
    set makes that line an output, e.g. 'Make System VIA port A all outputs'
    or 'Make bits 0 to 6 of System VIA port A outputs, and bit 7 an
    input'."""
    name = "{0} port {1}".format(_VIA_NAMES[via], port)
    if value == 0xff:
        return "Make {0} all outputs".format(name)
    if value == 0:
        return "Make {0} all inputs".format(name)
    outputs = [bit for bit in range(8) if value & (1 << bit)]
    inputs = [bit for bit in range(8) if not value & (1 << bit)]

    def bits(numbers, plural, singular):
        return ("bits " if len(numbers) > 1 else "bit ") + waits.bit_list(numbers), plural if len(numbers) > 1 else singular
    out_bits, out_word = bits(outputs, "outputs", "an output")
    in_bits, in_word = bits(inputs, "inputs", "an input")
    return "Make {0} of {1} {2}, and {3} {4}".format(out_bits, name, out_word, in_bits, in_word)


def comment_hardware():
    """Comment the stores straight to the hardware (see the module's
    docstring). Each comment goes on a line of its own before the code that
    has the effect: the store, and the code before it in the run that sets
    up the value stored (where the register was loaded or last changed);
    for the CRTC's data register, the store that selected the register and
    its set-up too, and for a timer, the store of its low byte and its
    set-up. That's only back to the previous store commented, as for VDU
    sequences (see acorn.comment_vdu_sequences()). Two stores in a row that
    set C0 and C1 are one comment, 'Set the screen start for hardware
    scrolling to &3000 (C0 = 1, C1 = 1)'. (Run once the code has been
    traced, as an analysis hook; acorn.hardware() adds it for the machines
    with this hardware.)"""
    from acorn import _crtc_description
    cpu = session.current().cpu
    memory_binary = session.current().memory.binary
    moves = session.current().moves.move_id_for_binary_addr
    machine = session.current().extras.get("acorn.hardware_machine")
    hex4 = config.get_assembler().hex4

    def comment(binary_addr, text):
        """Comment the code at binary_addr on a line before it, in the move
        it's in."""
        disassembly.comment_binary(BinaryLocation(BinaryAddr(binary_addr), moves[binary_addr]), text,
                                   indent=1, align=Align.AFTER_LABEL, auto_generated=True)

    for run in cpu.straight_runs():
        index = {binary_addr: k for k, binary_addr in enumerate(run)}
        # The comments for the run: [index in the run where its code
        # starts, text, the line of the latch it sets (4 or 5, for C0 or
        # C1) or None]
        effects = []
        # The index of the last store commented (the code before it isn't
        # set-up for the next)
        boundary = -1

        def setup_start(k, register):
            """Where the code that sets up the store at index k in the run
            starts: where the register stored (None for STZ) was loaded with
            an immediate, or last changed, if that's in the run since the
            last store commented; otherwise the store itself."""
            start = k
            if register is not None:
                value = cpu.state_before(run[k])[register]
                for binary_addr in (value.previous_adjust, value.previous_load_imm):
                    i = index.get(binary_addr)
                    if i is not None and boundary < i < k:
                        start = min(start, i)
            return start

        # What earlier stores in the run set: the CRTC register selected
        # (and the store's index in the run), each timer's low byte (by
        # VIA and timer, with the store's index), and C0 and C1 (None if
        # it isn't known)
        crtc_register = crtc_store = None
        timer_lows = {}
        c0 = c1 = None
        # (And the last value stored to the System VIA's port A, with the
        # store's index in the run and register, or None)
        port_a = None
        for k, binary_addr in enumerate(run):
            opcode = memory_binary[binary_addr]
            if opcode == _JSR:
                # (The subroutine could write to the hardware too)
                crtc_register = crtc_store = None
                timer_lows = {}
                c0 = c1 = None
                port_a = None
                continue
            if opcode not in _STORES:
                continue
            address = memory_binary[binary_addr + 1] + 256 * memory_binary[binary_addr + 2]
            if not (CRTC_ADDRESS <= address <= USER_VIA + 0xf):
                continue
            register = _STORES[opcode]
            if register is None:
                value = 0
            else:
                value = cpu.state_before(binary_addr)[register].value
            text = None
            line = None
            # (Other stores whose set-up is part of this one's: the CRTC
            # register's selection, a timer's low byte)
            also = []
            if address == CRTC_ADDRESS:
                crtc_register, crtc_store = value, (k, register)
            elif address == CRTC_DATA:
                if crtc_register is not None:
                    text = _crtc_description(crtc_register, value if value is not None else register.upper())
                    also.append(crtc_store)
            elif address == ULA_CONTROL:
                if value is not None:
                    text = ula_control_text(value)
            elif address == ULA_PALETTE:
                if value is not None:
                    text = palette_text(value)
            elif address == ROMSEL:
                if value is not None:
                    text = romsel_text(value, machine)
            elif address & 0xfff0 in _VIA_NAMES:
                via, offset = address & 0xfff0, address & 0xf
                name = _VIA_NAMES[via]
                if offset in (_ORA, _ORA_NH) and via == SYSTEM_VIA:
                    port_a = (value, k, register)
                    # (A key's number, then a read of port A: a key test)
                    if value is not None and any(memory_binary[later] in _READS and _is_port_a(
                            memory_binary[later + 1] + 256 * memory_binary[later + 2]) for later in run[k + 1:k + 3]):
                        text = key_text(value)
                elif offset == _ORB:
                    if via == SYSTEM_VIA and value is not None:
                        line, high = value & 7, (value >> 3) & 1
                        if line == 4:
                            c0 = high
                        elif line == 5:
                            c1 = high
                        text = latch_text(value, c0, c1, hex4)
                        if line == 0 and not high and port_a is not None and port_a[0] is not None:
                            # (A byte on port A, then the sound chip's
                            # write enable low: the byte goes to the chip)
                            text = sound_chip_text(port_a[0])
                            also.append(port_a[1:])
                        if line in (4, 5) and effects and effects[-1][2] == 9 - line and c0 is not None and c1 is not None:
                            # (The other of C0 and C1 set by the store
                            # before: one comment for both, before that
                            # one's code)
                            effects[-1][1] = text
                            effects[-1][2] = None
                            boundary = k
                            continue
                elif offset in (_DDRA, _DDRB):
                    if value is not None:
                        text = direction_text(via, "A" if offset == _DDRA else "B", value)
                elif offset in (_T1C_L, _T1L_L):
                    timer_lows[(via, 1)] = (value, (k, register))
                elif offset == _T2C_L:
                    timer_lows[(via, 2)] = (value, (k, register))
                elif offset in (_T1C_H, _T2C_H):
                    timer = 1 if offset == _T1C_H else 2
                    low, low_store = timer_lows.get((via, timer), (None, None))
                    text = "Start {0} timer {1}".format(name, timer)
                    if low is not None and value is not None:
                        text += " at {0} (counting down at 1 MHz)".format(low + 256 * value)
                        also.append(low_store)
                elif offset == _T1L_H:
                    low, low_store = timer_lows.get((via, 1), (None, None))
                    if low is not None and value is not None:
                        text = "Set {0} timer 1's latch to {1}".format(name, low + 256 * value)
                        also.append(low_store)
                elif offset == _ACR:
                    if value is not None:
                        text = acr_text(via, value)
                elif offset in (_IFR, _IER):
                    if value is not None:
                        text = interrupts_text(via, value, offset == _IER)
            if text is not None:
                start = setup_start(k, register)
                for other_k, other_register in also:
                    if other_k > boundary:
                        start = min(start, other_k, setup_start(other_k, other_register))
                effects.append([start, text, line if line in (4, 5) else None])
                boundary = k
        for start, text, _ in effects:
            comment(run[start], text)
    _comment_hardware_routines(cpu, comment)
    _comment_crtc_tables(cpu)
    _comment_palette_loops(cpu)


def _comment_crtc_tables(cpu):
    """Comment each loop that sets CRTC registers from a table (up to
    _MAX_CRTC_LOOP bytes, with stores to the CRTC's address and data
    registers and a load at an index), e.g. 'Set CRTC registers 0 to 13
    from the table at l3494' (or '... (their numbers from the table at
    ...)', or 'from the table of registers and values at ...' for each
    register's number then its value), and each byte of the table with what
    it sets, e.g. 'Set the characters displayed per row to 32 (CRTC
    register 1)'. Only for registers the 6845 has (0 to 17). The loop is
    followed (with Prints6502._follow(), from what's known coming in) until
    it leaves; each value stored to the data register must be the byte of
    the binary read last before it (as loaded, if the program changes it,
    which the comment says)."""
    from acorn import _crtc_description
    from prints6502 import _Unknown
    if not hasattr(cpu, "_written"):
        cpu._written = cpu._written_addresses()
    if not hasattr(cpu, "print_routines"):
        cpu.print_routines = session.current().extras.get("print_routines", {})
    memory_binary = session.current().memory.binary
    moves = session.current().moves.move_id_for_binary_addr
    done = set()
    for start, end in sorted(cpu._loops_calling(None, _MAX_CRTC_LOOP, called=True, needs_call=False), key=lambda loop: loop[0] - loop[1]):
        instructions = cpu._instructions(start, end)
        stores = {_operand(b, c) for b, c in instructions if c.mnemonic.lower() in ("sta", "stx", "sty") and _plain(c)}
        indexed = any(c.mnemonic.lower() in ("lda", "ldx", "ldy") and c.operand_length == 2
                      and c.instruction_template.upper().endswith((",X", ",Y")) for _, c in instructions)
        if not (CRTC_ADDRESS in stores and CRTC_DATA in stores and indexed) or start in done:
            continue
        region = {b for b, _ in instructions}
        state = cpu._state_coming_in(start)
        if state is None or cpu._called(start, region):
            continue
        recent = []
        sets = []
        selected = [None]
        changed = set()
        # (The bytes the loop reads at addresses it names, not at an index:
        # its variables, which aren't taken as they're loaded)
        named = {_operand(b, c) for b, c in instructions if _plain(c)}

        def read_hook(address, memory):
            if address not in memory and address not in named:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
                if binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    recent.append((address, memory_binary[binary_addr]))
                    # (A table the program changes is taken as loaded)
                    if address in cpu._written:
                        changed.add(address)
                        return memory_binary[binary_addr]
            return None

        def store_hook(address, value):
            if address == CRTC_ADDRESS:
                source = recent[-1][0] if recent and recent[-1][1] == value else None
                selected[0] = (value, source)
            elif address == CRTC_DATA:
                source = recent[-1][0] if recent and recent[-1][1] == value else None
                sets.append((selected[0], value, source))

        known, memory = cpu._registers(state), cpu._stored_before(start)
        cpu.follow_read_hook, cpu.follow_store_hook = read_hook, store_hook
        previous = None
        try:
            for _ in range(_MAX_CRTC_ROUNDS):
                cpu.follow_exit = None
                cpu._follow(start, known, memory, region, None, again=True)
                if cpu.follow_exit != "again" or cpu.follow_state == previous:
                    break
                previous = cpu.follow_state
                known, memory = cpu.follow_state
        except _Unknown:
            continue
        finally:
            cpu.follow_read_hook = cpu.follow_store_hook = None
        # (Each a register known, one the 6845 has (0 to 17), set to a byte
        # of the table, each byte once)
        if len(sets) < 2 or any(selected_ is None or selected_[0] is None or not 0 <= selected_[0] <= 17
                                or value is None or source is None for selected_, value, source in sets):
            continue
        sources = [source for _, _, source in sets]
        if len(set(sources)) != len(sources) or max(sources) - min(sources) >= 256:
            continue
        registers = [selected_[0] for selected_, _, _ in sets]
        # (Not a table any of whose bytes is part of an instruction)
        if any(classification.in_code(movemanager.r2b(RuntimeAddr(source))[0]) for source in sources):
            continue
        for (register, _), value, source in sets:
            binary_addr, _ = movemanager.r2b(RuntimeAddr(source))
            classification.separate_byte(binary_addr)
            disassembly.comment_binary(BinaryLocation(BinaryAddr(binary_addr), moves[binary_addr]),
                                       _crtc_description(register, value), align=Align.INLINE, auto_generated=True)
        table = disassembly.get_label(RuntimeAddr(min(sources)), BinaryAddr(start), binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
        ordered = sorted(set(registers))
        if ordered == list(range(ordered[0], ordered[-1] + 1)) and len(ordered) > 2:
            numbers = "{0} to {1}".format(ordered[0], ordered[-1])
        else:
            numbers = ", ".join(str(r) for r in ordered[:-1]) + " and " + str(ordered[-1])
        register_sources = [source for (_, source), _, _ in sets]
        notes = []
        what = "the table at"
        if all(source is not None for source in register_sources) and len(set(register_sources)) == len(register_sources):
            register_table = disassembly.get_label(RuntimeAddr(min(register_sources)), BinaryAddr(start),
                                                   binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            if all(r + 1 == v for r, v in zip(register_sources, sources)):
                # (Each register's number, then its value)
                table, what = register_table, "the table of registers and values at"
            else:
                notes.append(utils.LazyString("their numbers from the table at %s", register_table))
        read = [source for source in sources + register_sources if source is not None]
        if changed & set(read) and cpu._stores_into(min(read), max(read)):
            notes.append("as loaded: the program changes them")
        text = utils.LazyString("Set CRTC registers %s from %s %s", numbers, what, table)
        if notes:
            text += utils.LazyString(" (" + "; ".join(["%s"] * len(notes)) + ")", *notes)
        disassembly.comment_loop(BinaryAddr(start), text, cpu._state_coming_in(start) is not None)
        done.add(start)


def _comment_palette_loops(cpu):
    """Comment each loop (up to _MAX_CRTC_LOOP bytes) that stores to the
    video ULA's palette register, followed as CRTC tables are (see
    _comment_crtc_tables()): if each value it writes is a byte of a table
    (read last before it), 'Set 16 palette entries from the table at l2000'
    (with '(as loaded: the program changes them)' if it does), with each
    byte of the table commented with what it sets (or, for a table that
    isn't in the program, if each value is stored as it's loaded, without);
    otherwise, if every value
    is known, what the palette entries it writes end up as, e.g. 'Set
    palette entries 0 to 15 to physical colour 0 (black)' (or 'Set palette
    entries 0 to 7 to ..., and entries 8 to 15 to ...', up to
    _MAX_PALETTE_GROUPS)."""
    from prints6502 import _Unknown
    if not hasattr(cpu, "_written"):
        cpu._written = cpu._written_addresses()
    if not hasattr(cpu, "print_routines"):
        cpu.print_routines = session.current().extras.get("print_routines", {})
    memory_binary = session.current().memory.binary
    moves = session.current().moves.move_id_for_binary_addr
    done = set()
    for start, end in sorted(cpu._loops_calling(None, _MAX_CRTC_LOOP, called=True, needs_call=False), key=lambda loop: loop[0] - loop[1]):
        instructions = cpu._instructions(start, end)
        stores = {_operand(b, c) for b, c in instructions if c.mnemonic.lower() in ("sta", "stx", "sty") and _plain(c)}
        if ULA_PALETTE not in stores or start in done or disassembly.is_loop_commented(BinaryAddr(start)):
            continue
        region = {b for b, _ in instructions}
        state = cpu._state_coming_in(start)
        if state is None or cpu._called(start, region):
            continue
        recent = []
        writes = []
        changed = set()
        named = {_operand(b, c) for b, c in instructions if _plain(c)}

        # (A table not in the program, e.g. in RAM, is taken only if each
        # value is stored as it's loaded: 'lda table,x : sta palette')
        as_loaded = any(c.mnemonic.lower() == "lda" and c.operand_length == 2 and
                        c.instruction_template.upper().endswith((",X", ",Y")) and
                        k + 1 < len(instructions) and instructions[k + 1][1].mnemonic.lower() == "sta" and
                        _plain(instructions[k + 1][1]) and _operand(*instructions[k + 1]) == ULA_PALETTE
                        for k, (b, c) in enumerate(instructions))

        def read_hook(address, memory):
            if address not in memory and address not in named:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(address))
                if binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    recent.append((address, memory_binary[binary_addr]))
                    if address in cpu._written:
                        changed.add(address)
                        return memory_binary[binary_addr]
                else:
                    recent.append((address, None))
            return None

        def store_hook(address, value):
            if address == ULA_PALETTE:
                if value is None:
                    source = recent[-1][0] if as_loaded and recent and recent[-1][1] is None else None
                else:
                    source = recent[-1][0] if recent and recent[-1][1] == value else None
                writes.append((value, source))

        known, memory = cpu._registers(state), cpu._stored_before(start)
        cpu.follow_read_hook, cpu.follow_store_hook = read_hook, store_hook
        previous = None
        try:
            for _ in range(_MAX_CRTC_ROUNDS):
                cpu.follow_exit = None
                cpu._follow(start, known, memory, region, None, again=True)
                if cpu.follow_exit != "again" or cpu.follow_state == previous:
                    break
                previous = cpu.follow_state
                known, memory = cpu.follow_state
        except _Unknown:
            continue
        finally:
            cpu.follow_read_hook = cpu.follow_store_hook = None
        if len(writes) < 2:
            continue
        sources = [source for _, source in writes]
        text = None
        if all(value is None for value, _ in writes):
            # (From a table that isn't in the program: each byte once)
            if any(source is None for source in sources) or len(set(sources)) != len(sources) or max(sources) - min(sources) >= 256:
                continue
            table = disassembly.get_label(RuntimeAddr(min(sources)), BinaryAddr(start),
                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            text = utils.LazyString("Set %s from the table at %s",
                                    utils.count_with_units(len(writes), "palette entry", "palette entries"), table)
        elif any(value is None for value, _ in writes):
            continue
        elif all(source is not None for source in sources):
            # (From a table: each byte once, and none part of an instruction)
            if len(set(sources)) != len(sources) or max(sources) - min(sources) >= 256:
                continue
            if any(classification.in_code(movemanager.r2b(RuntimeAddr(source))[0]) for source in sources):
                continue
            for value, source in writes:
                binary_addr, _ = movemanager.r2b(RuntimeAddr(source))
                classification.separate_byte(binary_addr)
                disassembly.comment_binary(BinaryLocation(BinaryAddr(binary_addr), moves[binary_addr]),
                                           palette_text(value), align=Align.INLINE, auto_generated=True)
            table = disassembly.get_label(RuntimeAddr(min(sources)), BinaryAddr(start),
                                          binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            text = utils.LazyString("Set %s from the table at %s",
                                    utils.count_with_units(len(writes), "palette entry", "palette entries"), table)
            if changed & set(sources) and cpu._stores_into(min(sources), max(sources)):
                text += utils.LazyString(" (as loaded: the program changes them)")
        elif all(source is None for source in sources):
            text = _palette_summary([value for value, _ in writes])
        if text is None:
            continue
        disassembly.comment_loop(BinaryAddr(start), text, cpu._state_coming_in(start) is not None)
        done.add(start)


def _palette_summary(values):
    """What writing each of values to the palette register leaves the
    entries it writes as, e.g. 'Set palette entries 0 to 15 to physical
    colour 0 (black)', or None if that takes more than
    _MAX_PALETTE_GROUPS runs of entries."""
    final = {}
    for value in values:
        final[value >> 4] = (value & 15) ^ 7
    groups = []
    for entry in sorted(final):
        if groups and groups[-1][1] == entry - 1 and groups[-1][2] == final[entry]:
            groups[-1][1] = entry
        else:
            groups.append([entry, entry, final[entry]])
    if len(groups) > _MAX_PALETTE_GROUPS:
        return None
    parts = []
    for first, last, colour in groups:
        entries = "entry {0}".format(first) if first == last else "entries {0} to {1}".format(first, last)
        parts.append("{0} to physical colour {1} ({2})".format(entries, colour, colour_name(colour)))
    if len(parts) == 1:
        return "Set palette " + parts[0]
    return "Set palette " + ", ".join(parts[:-1]) + ", and " + parts[-1]


def _operand(binary_addr, c):
    """The address (or value) an instruction has as its operand."""
    memory_binary = session.current().memory.binary
    if c.operand_length == 1:
        return memory_binary[binary_addr + 1]
    return memory_binary[binary_addr + 1] | (memory_binary[binary_addr + 2] << 8)


def _plain(c):
    """Whether an instruction's operand is an address, not indexed or
    indirect."""
    template = c.instruction_template.upper()
    return c.operand_length in (1, 2) and "#" not in template and "(" not in template and "," not in template


def _comment_hardware_routines(cpu, comment):
    """Comment the routines that write to the sound chip or test a key (see
    _hardware_routine()), after their labels, give them names
    ('write_a_to_sound_chip', 'test_key_x'), and comment each call to one
    where the register is known with what it does: e.g. 'Silence tone 1
    (sound chip byte &9F)' or "Is the 'SPACE' key pressed? (reading the
    keyboard directly)", before the code that sets the register (see
    comment_hardware())."""
    moves = session.current().moves.move_id_for_binary_addr
    classifications = session.current().classifications.classifications
    calls = {}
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
        routine = _hardware_routine(cpu, target)
        if routine is None:
            continue
        kind, register = routine
        if kind == "sound":
            text = "Write {0} to the sound chip (SN76489)".format(register.upper())
            name = "write_{0}_to_sound_chip".format(register)
        else:
            text = "Test whether the key whose internal key number is in {0} is pressed (reading the keyboard directly: bit 7 of the System VIA's port A is set if it is)".format(register.upper())
            name = "test_key_{0}".format(register)
        disassembly.comment_binary(BinaryLocation(BinaryAddr(target), moves[target]), text, word_wrap=True,
                                   indent=1, align=Align.AFTER_LABEL, auto_generated=True)
        recognise.add_routine_name(target, name)
        for caller in callers:
            state = cpu.state_before(caller)
            value = state[register].value
            if value is None:
                continue
            call_text = sound_chip_text(value) if kind == "sound" else key_text(value)
            if call_text is None:
                continue
            comment(_setup_start(cpu, caller, state[register]), call_text)


def _setup_start(cpu, binary_addr, value):
    """Where the code that sets up a register for the instruction at
    binary_addr starts: the instruction that loaded it with an immediate,
    or last changed it (a RegState's previous_load_imm and
    previous_adjust), if that's in the code just before it (back to a
    label, or a JSR, at most 8 instructions); otherwise binary_addr."""
    wanted = {value.previous_load_imm, value.previous_adjust} - {None}
    labels = session.current().labels.labels
    start = binary_addr
    at = binary_addr
    for _ in range(8):
        if movemanager.b2r(BinaryAddr(at)) in labels and at != binary_addr:
            break
        before = cpu._before(at)
        if before is None:
            break
        c = classification.get_classification(before)
        if c.mnemonic.lower() in ("jsr", "rts", "rti", "jmp", "brk"):
            break
        at = before
        if at in wanted:
            start = at
    return start
