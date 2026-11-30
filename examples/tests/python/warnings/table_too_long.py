"""A table of addresses that the control file marks as too long (see
asm/table_too_long.asm): the code reads a table of data from inside it,
running on past its end, so py8dis prints a note saying it may be too long,
and how many entries it has if it ends where that data starts."""

from commands import *

load(0x2000, "orig/table_too_long.orig", "6502", "7fbfa7885f9455a98da252daf46ef3d7")
entry(0x2000, "start")
wordentry(0x2018, 5)

go()
