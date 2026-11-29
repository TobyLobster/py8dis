"""asm/tables_z80.asm's jump table whose index isn't known (see
python/tables_z80.py), with the note that suggests the control file lines
that would mark it."""

from commands import *

load(0x8000, "orig/tables_z80.orig", "z80", "fbddab4ac6b9f2c3852b98f97824fe12")
entry(0x8000, "start")

go()
