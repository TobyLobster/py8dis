"""What the Plus/4's Kernal calls leave unchanged, as commodore.plus4()
declares it (see asm/os_preserved.asm): the registers that neither the
Programmer's Reference Guide for the Commodore Plus/4 nor the Kernal's code
says a call changes, e.g. X and Y across BASIN (CHRIN), A across CIOUT, and
A, X and Y across PRIMM; but not Y across CLOSE. (With the CPU state shown
after each instruction.)"""

from commands import *
import commodore

load(0x2000, "orig/os_preserved_plus4.orig", "6502", "8018617ce6ad723c06dc96ea7fde73d1")
commodore.plus4()
entry(0x2000, "start")

config.set_show_cpu_state(True)
config.set_label_references(True)
go()
