"""Loops that combine bytes of memory, or add them up (see
asm/combine_loops.asm), which combineloops6502.py comments with what they
do: e.g. 'Exclusive-OR 8 bytes from (src) onto (dst)', 'Exclusive-OR X+1
bytes from (src)+Y onto (dst)+Y', 'Exclusive-OR 6 bytes at (dst)+23 (every
8th byte) with $3c', 'Invert 16 bytes at table', 'Mask 8 bytes at (dst)
with (mask) and OR in (src)', 'Set A to the sum of 71 bytes from table (and
the carries)', 'Add 4 bytes from table to sum' or 'Exclusive-OR 1024 bytes
at (dst) with $7f' (the pointer's high byte going up a page at a time). A
loop that changes its pointer otherwise, has a JSR, or uses a byte twice
isn't commented. ('(src)+count' for an index read from count in the
loop.)"""

from commands import *

load(0x2000, "orig/combine_loops.orig", "6502", "fab9d9dec580c5d674fb5a009d64814b")
entry(0x2000, "start")
label(0x0070, "src")
label(0x0072, "dst")
label(0x0074, "mask")
label(0x0076, "count")
label(0x0077, "sum")
label(0x0078, "zpblock")
label(0x20e4, "table")
go()
