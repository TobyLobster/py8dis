"""Loops that copy or fill memory in shapes the copy and fill snippets
don't match (see asm/followed_copies.asm), which combineloops6502.py follows
and comments once the snippets are done: e.g. 'Copy 8 bytes of memory from
table1 to workspace', 'Copy 16-X bytes of memory from table1+X to
buffer+X', 'Copy bytes of memory from table1 to buffer, up to and
including the first 9 (at most 256 bytes)', 'Set 40 bytes of memory at
(dst) to fill_byte'. Loops the snippets and the page copy idiom comment keep
their comments, as does a subroutine recognised as a whole. Two pages
copied in one loop are one run ('Copy 512 bytes of memory from l3000 to
l4000'), and bytes exchanged are 'Swap 4 bytes of memory at table2 with
buffer'."""

from commands import *

load(0x2000, "orig/followed_copies.orig", "6502", "dae18ad6abf0bac2bb29ab5e44043d7f")
entry(0x2000, "start")
entry(0x2061, "up_from_x")
entry(0x20cc, "not_known")
label(0x0070, "workspace")
label(0x0080, "src")
label(0x0082, "dst")
label(0x0084, "fill_byte")
label(0x0085, "end_index")
label(0x2110, "table1")
label(0x2131, "table2")
label(0x213b, "message")
label(0x2141, "buffer")
go()
