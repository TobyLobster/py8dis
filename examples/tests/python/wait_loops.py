"""A BBC Micro program (see asm/wait_loops.asm) with loops that wait for
vertical sync (OSBYTE 19) a number of times, disassembled with acorn.bbc():
waitloops6502.py comments each with how many, e.g. 'Wait for 25 vertical
syncs (about 0.5 seconds)', or for a count that isn't known coming in, 'Wait
for A vertical syncs (0 for 256)' or 'Wait for N vertical syncs, N being
count2 (0 for 256)'. Of two loops one inside the other, the outer is
commented. A count in X that OSBYTE doesn't keep, and a loop that also
reads a key, aren't commented. A count up to a limit that isn't known is
said as a call (countloops6502.py): 'Call OSBYTE limit times (0 for 256),
with A = osbyte_vsync'."""

from commands import *
import acorn

load(0x2000, "orig/wait_loops.orig", "6502", "1fe4e480c1b8bfe2c0c04a1badcce8d2")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "count")
label(0x0071, "inner")
label(0x0072, "limit")
label(0x0073, "count2")
config.set_label_references(True)
go()
