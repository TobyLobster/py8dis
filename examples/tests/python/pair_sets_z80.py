"""Register pairs known to be one of a few values (see
asm/pair_sets_z80.asm): HL is $4000 or $5800 at the start of a subroutine
called with each (in its 'On Entry' note), BC is 16 or 32 at an LDIR, from
two ways into a label ('Copy 16 or 32 bytes'), and the values follow INC HL
and EX DE,HL into a subroutine's 'On Entry' note."""

from commands import *

load(0x8000, "orig/pair_sets_z80.orig", "z80", "803989a5995542aeb5e25c8105b4999b")
entry(0x8000, "start")

go()
