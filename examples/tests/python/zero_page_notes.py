"""Zero page in the On Entry and On Exit notes (see
asm/zero_page_notes.asm), with where each thing noted is read: the bytes of
zero page a subroutine reads before changing them, following them through
registers and the stack (so saving one and putting it back doesn't read
it), with what's known about them from all the calls, and the bytes it
leaves known at all its returns that the code after the calls reads."""

from commands import *

load(0x2000, "orig/zero_page_notes.orig", "6502", "a05eedf0f183954fc065072178a75110")
label(0x70, "count")
label(0x72, "ptr")
label(0x74, "temp")
label(0x75, "flag")
label(0x76, "counter")
label(0x77, "result")
entry(0x2000, "start")

config.set_subroutine_exit_uses(True)
go()
