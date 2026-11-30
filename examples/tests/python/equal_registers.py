"""Registers known to hold the same value (see asm/equal_registers.asm):
after a transfer (TAX, TAY, TXA, TYA), what a branch that isn't taken shows
about one of them is true of the other too, until either changes. So the
RTS trick's table is marked when the compare is on A after TAX, A is known
to be 0 after 'tay : bne' (so the EOR gives $FF), a compare on Y after 'txa :
tay' bounds X (so the table it indexes is sized), and a compare on A after
'tax : inx' says nothing about X."""

from commands import *

load(0x2000, "orig/equal_registers.orig", "6502", "dfd6285a5f755d62de46712ed1628bca")
entry(0x2000, "start")

go()
