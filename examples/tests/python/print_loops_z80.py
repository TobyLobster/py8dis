"""ZX Spectrum loops that print (see asm/print_loops_z80.asm), with
spectrum.spectrum48(): loops that print with RST $10, commented with what
they print (up to a zero, a count with DJNZ, the last character with bit 7
set, a string with AT, and 10 spaces), calls to a routine that prints the
string at HL with what each prints (the routine itself recognised by
running it, 'Print the string at HL, up to a 0', and named print_string),
and calls to the ROM's PR-STRING and
PO-MSG with what they print. A loop whose data isn't known isn't
commented."""

from commands import *
import spectrum

load(0x8000, "orig/print_loops_z80.orig", "z80", "b625997132d1a962e3bb4ac4cc6ee3cb")
spectrum.spectrum48()

entry(0x8000, "start")
label(0x807f, "hello")
label(0x8085, "world")
label(0x808a, "done")
label(0x808e, "score")
label(0x8097, "lives")
label(0x809d, "time")
label(0x80a2, "hi")
label(0x80a5, "messages")
byte(0x807f, 0x80ac - 0x807f)

go()
