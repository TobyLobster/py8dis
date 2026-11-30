"""What the PET's Kernal calls leave unchanged, as commodore.pet() declares
it (see asm/os_preserved.asm): Y across CHROUT, so a loop that prints with
it keeps its counter (and its message is sized as a table), and Y across
CLRCHN. With BASIC 4, CHROUT writes only $8d-$ff of zero page. (With the
CPU state shown after each instruction.)"""

from commands import *
import commodore

load(0x2000, "orig/os_preserved_pet.orig", "6502", "845c85926d91501c2ed211ad0dac5467")
commodore.pet(basic=4)
entry(0x2000, "start")

config.set_show_cpu_state(True)
config.set_label_references(True)
go()
