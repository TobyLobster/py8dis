"""A jump table used with the RTS trick in a subroutine (see
asm/rts_tables.asm): its index is bounded by the code that calls the
subroutine (what's known at the start of a subroutine is what all the calls
agree on), and the RTS is also where a branch goes to return, so the code
that pushes the address is in the run of code before it. The table is found,
and the code its entries point to is traced."""

from commands import *

load(0x2000, "orig/rts_tables.orig", "6502", "81dbdd2a177cd77a51f216395c089150")
entry(0x2000, "start")

go()
