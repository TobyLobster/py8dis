"""asm/offset_tables_z80.asm's jump table of one-byte offsets whose index
isn't known (case 7, see python/offset_tables_z80.py), with the note that
suggests the control file line that would mark it."""

from commands import *

load(0x8000, "orig/offset_tables_z80.orig", "z80", "d57ccc80c4c1b20cc2ceba9abd43ed3b")
entry(0x8000, "start")

go()
