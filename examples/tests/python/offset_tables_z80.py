"""Tables of one-byte offsets in Z80 code (see asm/offset_tables_z80.asm),
each entry the offset from itself to where it points, found from how the code
works out where it jumps or reads ('ld e,(hl) : add hl,de'), with an index
whose values are known: with JP (HL); with the address pushed, then
something else, then RET; with the address pushed, then a jump to a
subroutine that returns to it; and a table of offsets to data that the code
reads through. Each entry is written as 'label - $'. Also: an index known
only roughly (0 to 31, from a copy of A), with a table that ends where its
first entry points; one narrowed by 'sub n' and a jump on the carry, with
the entry read through after a jump to other code; and a note for a table
whose index isn't known."""

from commands import *

load(0x8000, "orig/offset_tables_z80.orig", "z80", "d57ccc80c4c1b20cc2ceba9abd43ed3b")
entry(0x8000, "start")

go()
