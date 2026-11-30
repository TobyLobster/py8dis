"""What the Apple II Monitor's routines leave unchanged, as apple.apple2()
declares it (see asm/os_preserved.asm): the registers that neither the
Apple II Reference Manual nor the Monitor's code says a routine changes,
e.g. A, X and Y across COUT1, so a loop that prints with it keeps its
counter (and its message is sized as a table), X and Y across WAIT and
PLOT, and A and X across SETINV; but nothing across COUT, which goes
through CSW. (With the CPU state shown after each instruction.)"""

from commands import *
import apple

load(0x2000, "orig/os_preserved_apple2.orig", "6502", "655062262ec00a8bef3ff15ce6d04ff2")
apple.apple2()
entry(0x2000, "start")

config.set_show_cpu_state(True)
config.set_label_references(True)
go()
