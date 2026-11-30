"""Register pairs known to be one of a few values (see
asm/pair_sets_z80.asm): HL is $4000 or $5800 at the start of a subroutine
called with each (in its 'On Entry' note), BC is 16 or 32 at an LDIR, from
two ways into a label ('Copy 16 or 32 bytes'), and the values follow INC HL
and EX DE,HL into a subroutine's 'On Entry' note. A table whose address is
one of a few, from before a call (so the code that uses it doesn't set it),
is found for each of them: two jump tables, and two tables of bytes. (With
the CPU state shown after each instruction, where a pair known to be one of
a few values gives them, e.g. 'HL:1000/2000'.)"""

from commands import *

load(0x8000, "orig/pair_sets_z80.orig", "z80", "3450cc0ca227ed656bb62acd0020ef53")
entry(0x8000, "start")

config.set_show_cpu_state(True)

go()
