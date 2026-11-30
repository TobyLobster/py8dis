"""Tables of one-byte offsets in Z80 code (see asm/offset_tables_z80.asm),
each entry the offset from itself to where it points, found from how the code
works out where it jumps or reads ('ld e,(hl) : add hl,de'), with an index
whose values are known: with JP (HL); with the address pushed, then
something else, then RET; with the address pushed, then a jump to a
subroutine that returns to it; and a table of offsets to data that the code
reads through. Each entry is written as 'label - $'."""

from commands import *

load(0x8000, "orig/offset_tables_z80.orig", "z80", "88d2d64f2103876648b99586041479f1")
entry(0x8000, "start")

go()
