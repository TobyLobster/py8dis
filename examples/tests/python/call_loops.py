"""Loops that call subroutines a number of times (see asm/call_loops.asm),
in the forms count_loops doesn't have, which countloops6502.py comments:
entered at their count by a JMP just before them ('Call quiet 7 times',
'Call quiet N-1 times, N being count (0 for 256)', 'Call draw_row X-1 times
(0 for 256), with X counting down to 1'), the comment going before the JMP
and the load that sets it up; a count loaded after it's stepped ('dec
count : lda count : bne', 'Call quiet 5 times'), or into X to compare
('Call use_count 4 times, with count from 0 up to 3'); the count first and
the test at the end ('Call use_count 3 times, with count from 2 down to
0'); compared with a byte of memory, a limit ('Call quiet limit-count times
(0 for 256)', 'Call quiet limit times (once if it's 0)'); and stepped by 2
('Call draw_row 8 times, with X from $0e down to 0 in steps of 2', 'Call
quiet X/2 times (X even, 0 for 256)'); and a loop that prints from a
buffer up to a limit ('Print the limit characters at l0600 (once if it's
0)'). A subroutine that writes the limit,
and a loop entered at its count from somewhere else as well, rightly leave
their loops with no comment. Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/call_loops.orig", "6502", "d6bb55667ee9fde8ca1c5d28d286ef21")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "count")
label(0x0071, "lo")
label(0x0072, "limit")
label(0x20a4, "first")
label(0x20aa, "draw_row")
label(0x20b1, "quiet")
label(0x20b7, "use_count")
label(0x20bd, "clobber_limit")
label(0x20c2, "table")
go()
