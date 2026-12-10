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

import config
import disassembly
import session
import utils
import waits
from align import Align
from memorymanager import BinaryAddr, BinaryLocation
from acornosbyte import ula_control_text

# The hardware's addresses
CRTC_ADDRESS = 0xfe00
CRTC_DATA = 0xfe01
ULA_CONTROL = 0xfe20
ULA_PALETTE = 0xfe21
ROMSEL = 0xfe30
SYSTEM_VIA = 0xfe40
USER_VIA = 0xfe60

# The VIAs' registers (offsets from their base addresses) that are described
_ORB, _DDRB, _DDRA = 0x0, 0x2, 0x3
_T1C_L, _T1C_H, _T1L_L, _T1L_H, _T2C_L, _T2C_H = 0x4, 0x5, 0x6, 0x7, 0x8, 0x9
_ACR, _IFR, _IER = 0xb, 0xd, 0xe

# The stores of a register to an absolute address (STA, STX, STY, and the
# 65C02's STZ, which stores 0), and the register each stores
_STORES = {0x8d: "a", 0x8e: "x", 0x8c: "y", 0x9c: None}
_JSR = 0x20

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
        for k, binary_addr in enumerate(run):
            opcode = memory_binary[binary_addr]
            if opcode == _JSR:
                # (The subroutine could write to the hardware too)
                crtc_register = crtc_store = None
                timer_lows = {}
                c0 = c1 = None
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
                if offset == _ORB:
                    if via == SYSTEM_VIA and value is not None:
                        line, high = value & 7, (value >> 3) & 1
                        if line == 4:
                            c0 = high
                        elif line == 5:
                            c1 = high
                        text = latch_text(value, c0, c1, hex4)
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
