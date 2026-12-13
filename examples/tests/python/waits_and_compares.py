"""Polling loops that compare two bytes of memory or OR them, delay loops
with CPX or CPY, and loops that compare two numbers of several bytes (see
asm/waits_and_compares.asm): 'Wait until timer is limit or more', 'Wait
until timer isn't limit', 'Wait until count (16 bits) is 0', 'Wait until
timer is less than limits,X'; 'Wait for 629 cycles' ('dex : cpx #0 :
bne'), 'Wait for 34 cycles' ('iny : cpy #5 : bne'); and 'Compare the
3-byte numbers at score and hiscore (high byte last): go to smaller if
score is smaller, larger if it's larger', or '(high byte first)' with the
indexes going up, one of them through a pointer ('(ptr)+2'). A compare
with an index that isn't known coming in isn't commented. Disassembled
with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/waits_and_compares.orig", "6502", "e4a01294ec7c466f69173b3190f6db95")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "timer")
label(0x0071, "limit")
label(0x0072, "count")
label(0x0074, "ptr")
label(0x2100, "score")
label(0x2103, "hiscore")
label(0x2110, "limits")
label(0x205d, "smaller")
label(0x205e, "larger")

go()
