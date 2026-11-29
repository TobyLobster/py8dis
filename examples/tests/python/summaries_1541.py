"""1541 drive code with a BRK (see asm/summaries_1541.asm), disassembled
with commodore.drive1541(), with the CPU state shown after each
instruction: the drive's interrupt routine doesn't look for BRK, so a BRK
returns two bytes on, with the registers and flags as they were (see
config.set_brk_returns()). The code after it is traced, and what's known
after a call to the subroutine with the BRK in it is known."""

from commands import *
import commodore

load(0x0500, "orig/summaries_1541.orig", "6502", "31f725d6cb947115d07c7028f8b30147")
commodore.drive1541()
entry(0x0500, "start")

config.set_show_cpu_state(True)
config.set_subroutine_exit_uses(True)

config.set_label_references(True)
go()
