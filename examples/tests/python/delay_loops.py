"""Delay loops (see asm/delay_loops.asm): loops that only count, each
commented with how many cycles it takes ('Wait for 1279 cycles'), from what's
known coming into it: a single loop, nested loops, X and Y as one 16-bit
count, a loop with NOPs, a count that isn't known ('Wait for 5*X-1 cycles'),
an outer count in memory stored before the loop, and one that isn't known,
a count that's one of two values (a range of cycles), a short wait inside a
loop that isn't one, and a branch back to another page (4 cycles when it's
taken). A loop that takes X+1 from Y isn't a delay."""

from commands import *

load(0x2000, "orig/delay_loops.orig", "6502", "af5964ac392d36b19383a663d0e44a62")
entry(0x2000, "start")

config.set_label_references(True)
go()
