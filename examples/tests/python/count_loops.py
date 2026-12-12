"""Small counted loops (see asm/count_loops.asm), which countloops6502.py
comments once everything else has: loops that call subroutines a number of
times ('Call draw_row 8 times, with X from 8 down to 1', 'Call quiet N
times, N being count (0 for 256)', 'Call show 4 times, with A from the 4
bytes at table (last first)'), with the counter kept by the subroutines or
saved round them; loops that print a character ('Print "*", X times (0 for
256)', 'Print Y+1 spaces') or from a buffer ('Print the 12 characters at
buffer'); loops that shift a number ('Shift lo (16 bits) left 3 places');
runs of bytes of memory pushed and pulled ('Push save0 to save2, lo and
other onto the stack', and a number's bytes by its name: 'Push ptr onto
the stack'); and 'Loop forever'. A subroutine that changes the
counter, or writes the byte that counts, rightly leaves its loop with no
comment. Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/count_loops.orig", "6502", "2c14860460dca4846969aa3a8f4b220d")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "count")
label(0x0071, "lo")
label(0x0072, "hi")
label(0x0073, "save0")
label(0x0074, "save1")
label(0x0075, "save2")
label(0x0076, "other")
label(0x0077, "ptr_lo")
label(0x0078, "ptr_hi")
label(0x0900, "buffer")
label(0x2161, "table")
label(0x2145, "draw_row")
label(0x214c, "quiet")
label(0x2152, "clobber_x")
label(0x2158, "clobber_count")
label(0x215d, "show")
go()
