"""Polling loops (see asm/polling_loops.asm): loops that read a byte until
something about it changes, each commented with what it waits for, worked
out from what the loop does with each value the byte could have: a bit set
or clear (with BIT, LDA and a branch on N, or ROR into the carry), the byte
0 or not 0, a bit of a mask held in A ('bit status : beq'), any of some bits
set, or all clear (AND), a value or a range (CMP), the byte changing (A
loaded from it just before the loop), and the byte equal to X (not known, or
known). A loop that writes what it reads isn't one."""

from commands import *

load(0x2000, "orig/polling_loops.orig", "6502", "73e84348462188bbfe598d4b0550b527")
entry(0x2000, "start")
label(0xfe60, "status")
label(0x70, "timer")

config.set_label_references(True)
go()
