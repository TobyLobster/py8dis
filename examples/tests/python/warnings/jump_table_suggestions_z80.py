"""asm/tables_z80.asm's jump table whose index isn't known (see
python/tables_z80.py), with the note that suggests the control file lines
that would mark it."""

from commands import *

load(0x8000, "orig/tables_z80.orig", "z80", "92ed074d644ad8485947dd560a51a820")
entry(0x8000, "start")

go()
