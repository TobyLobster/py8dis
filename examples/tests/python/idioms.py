"""Small idioms (see asm/idioms.asm): code that turns a number from 0 to 15
into the character of its hex digit, e.g. "Convert A (0 to 15) to a hex
digit ('0' to '9', 'A' to 'F')" (or the low 4 bits of A, after 'and #$0f';
using decimal mode; in lower case; with bit 7 set); negating A ('Negate A',
'Set A to 9 - A', 'Set A to count - A', and 'Set vol to -A (16 bits)' with
the arithmetic on vol); and loops that copy or set whole pages of memory
through pointers ('Copy X pages of memory from the address in src to the
address in dst', 'Clear 4 pages ...', 'Set N pages ... to $20, N being
count (0 for 256)'). There's no comment for code that gets a hex digit
wrong, for a conditional EOR, or for a page loop with Y not known to be 0
coming in."""

from commands import *

load(0x2000, "orig/idioms.orig", "6502", "fba258aea382483f0a00e0676cbdf451")
label(0x2000, "start")
wordentry(0x2000, 17)
label(0x70, "src")
label(0x72, "dst")
label(0x74, "count")
label(0x75, "vol_lo")
label(0x76, "vol_hi")

go()
