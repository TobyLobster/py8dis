"""A BBC Micro program (see asm/palette_loops.asm), disassembled with
acorn.bbc(): loops that set the palette (see acornhardware.py), e.g. 'Set
16 palette entries from the table at colours', with each byte of the table
commented with what it sets ('Set palette entry 1 to physical colour 6
(cyan)'), counting down or up; from a table that isn't in the program
('Set 8 palette entries from the table at ram_table'); and with no table,
what the palette ends up as: 'Set palette entries 0 to 15 to physical
colour 0 (black)', or 'Set palette entries 0 to 7 to physical colour 0
(black), and entries 8 to 15 to physical colour 7 (white)'. A loop that changes
each byte of a table that isn't in the program before it writes it isn't
commented."""

from commands import *
import acorn

load(0x2000, "orig/palette_loops.orig", "6502", "f292ae1032268233147707ad7fff8a36")
acorn.bbc()
entry(0x2000, "start")
label(0x0700, "ram_table")
label(0x2056, "colours")
label(0x2066, "four")

go()
