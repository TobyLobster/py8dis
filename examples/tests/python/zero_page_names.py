"""Bytes of zero page that have different names in different subroutines
(see asm/zero_page_names.asm), given with local_label(): the 'On Entry' and
'On Exit' notes name each byte as the subroutine they're for names it, e.g.
'count: 1' for the subroutine that calls $70 'count', and 'speed: 2' for the
one that calls it 'speed', though the code elsewhere calls it 'workspace'. A
byte the subroutine only reads in a subroutine it calls is named as that one
names it. The high byte of a pointer the subroutine reads through is named
from the pointer's name there ('source+1') where that's a local label, and
otherwise by its own name ('ptr_high')."""

from commands import *

load(0x2000, "orig/zero_page_names.orig", "6502", "0bbe1e24c0fddb5b847fe21ebbe61503")
entry(0x2000, "start")

label(0x201f, "first")
label(0x2024, "second")
label(0x2029, "third")
label(0x202e, "fourth")
label(0x2034, "fifth")
label(0x2039, "sixth")
label(0x2040, "seventh")

label(0x70, "workspace")
local_label(0x70, "count", 0x201f, 0x2024)
local_label(0x70, "speed", 0x2024, 0x2029)
label(0x71, "temp")
local_label(0x71, "result", 0x2029, 0x202e)
label(0x73, "flags")
local_label(0x73, "level", 0x2034, 0x2039)
label(0x74, "ptr")
label(0x75, "ptr_high")
local_label(0x74, "source", 0x2039, 0x2040)

config.set_subroutine_exit_uses(True)
go()
