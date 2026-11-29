"""Z80 subroutines that use the data after the calls (and RSTs) to them (see
asm/inline_data_z80.asm), with no hooks: py8dis follows what each does for
each call (see config.set_find_inline_data()), marks the data, and goes on
where it returns to: after a string ending with a zero (found with EX
(SP),HL), after a counted string (returning with JP (HL), with both ways
followed where what's printed depends on something that isn't known),
after two bytes it skips by changing its return address on the stack
through IX, after the call (for one that takes its return address off the
stack and puts it back), after the character an RST prints, and nowhere
after an error's number (the error sets SP to one it saved, so it doesn't
return)."""

from commands import *

load(0x0000, "orig/inline_data_z80.orig", "z80", "03ae4c6d38c30d45305e5091e23a194a")
entry(0x0000)

go()
