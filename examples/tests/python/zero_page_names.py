"""Bytes of zero page that have different names in different subroutines
(see asm/zero_page_names.asm), given with local_label(): the 'On Entry' and
'On Exit' notes name each byte as the subroutine they're for names it, e.g.
'count: 1' for the subroutine that calls $70 'count', and 'speed: 2' for the
one that calls it 'speed', though the code elsewhere calls it 'workspace'. A
byte the subroutine only reads in a subroutine it calls is named as that one
names it. The high byte of a pointer the subroutine reads through is named
from the pointer's name there ('source+1') where that's a local label, and
otherwise by its own name ('ptr_high'). The bytes of a variable of more than
one byte, named with suffixes (e.g. 'ptr1_low' and 'ptr1_high', or 'iac_low',
'iac_mid1', 'iac_mid2' and 'iac_high'), are noted as the variable ('ptr1 and
iac are inputs', 'ptr2: $4000', 'res: $1234')."""

from commands import *

load(0x2000, "orig/zero_page_names.orig", "6502", "37caf8ce3e2c5f2aa6e13fd90d554261")
entry(0x2000, "start")

label(0x2033, "first")
label(0x2038, "second")
label(0x203d, "third")
label(0x2042, "fourth")
label(0x2048, "fifth")
label(0x204d, "sixth")
label(0x2054, "seventh")
label(0x205b, "eighth")
label(0x206d, "ninth")

label(0x70, "workspace")
local_label(0x70, "count", 0x2033, 0x2038)
local_label(0x70, "speed", 0x2038, 0x203d)
label(0x71, "temp")
local_label(0x71, "result", 0x203d, 0x2042)
label(0x73, "flags")
local_label(0x73, "level", 0x2048, 0x204d)
label(0x74, "ptr")
label(0x75, "ptr_high")
local_label(0x74, "source", 0x204d, 0x2054)

label(0x76, "ptr1_low")
label(0x77, "ptr1_high")
label(0x78, "iac_low")
label(0x79, "iac_mid1")
label(0x7a, "iac_mid2")
label(0x7b, "iac_high")
label(0x80, "ptr2_low")
label(0x81, "ptr2_high")
label(0x86, "res_lo")
label(0x87, "res_hi")

config.set_subroutine_exit_uses(True)
go()
