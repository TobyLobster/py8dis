"""Loops that copy or fill memory in shapes the copy and fill snippets
don't match (see asm/followed_copies.asm), which combineloops6502.py follows
and comments once the snippets are done: e.g. 'Copy 8 bytes of memory from
table1 to workspace', 'Copy 16-X bytes of memory from table1+X to
buffer+X', 'Copy bytes of memory from table1 to buffer, up to and
including the first 9 (at most 256 bytes)', 'Set 40 bytes of memory at
(dst) to fill_byte'. Loops the snippets and the page copy idiom comment keep
their comments, as does a subroutine recognised as a whole. Two pages
copied in one loop are one run ('Copy 512 bytes of memory from l3000 to
l4000'), bytes exchanged are 'Swap 4 bytes of memory at table2 with
buffer', and pages cleared in one loop, overlapping, are as few runs as
they make ('Clear 640 bytes of memory at l3000', 'Clear 512 bytes of
memory at l3400'). Bytes from part way into a run are named by the first
('Copy 4 bytes of memory from (src)+12 to l2177', with the operand written
as 'l2177 - 12'), with the comment before the 'ldy #12' that sets them up;
and the bytes below an index not known coming in are below it ('Set 10
bytes of memory at l3006+X to 9' for 'dex : sta $3010,x')."""

from commands import *

load(0x2000, "orig/followed_copies.orig", "6502", "548de1f33cfd0f4ff9595ed6706761c3")
entry(0x2000, "start")
entry(0x2064, "up_from_x")
entry(0x20cf, "not_known")
entry(0x2129, "part_way")
entry(0x2136, "below_x")
label(0x0070, "workspace")
label(0x0080, "src")
label(0x0082, "dst")
label(0x0084, "fill_byte")
label(0x0085, "end_index")
label(0x2142, "table1")
label(0x2163, "table2")
label(0x216d, "message")
label(0x2173, "buffer")
go()
