"""What the C128's Kernal calls leave unchanged, as commodore.c128()
declares it (see asm/os_preserved.asm): the registers that neither the C128
Programmer's Reference Guide nor the Kernal's code says a call changes, e.g.
X across BASIN (CHRIN), Y across INDFET, and A, X and Y across PRIMM; but
not X across SCNKEY, or Y across CHKIN (which sets Y to 0 on an error).
CHROUT writes only $90-$ff of zero page. (With the CPU state shown after
each instruction.)"""

from commands import *
import commodore

load(0x2000, "orig/os_preserved_c128.orig", "6502", "aa86e727bb3c77515b84659601256264")
commodore.c128()
entry(0x2000, "start")

config.set_show_cpu_state(True)
config.set_label_references(True)
go()
