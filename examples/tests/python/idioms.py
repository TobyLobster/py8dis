"""Small idioms (see asm/idioms.asm): code that turns a number from 0 to 15
into the character of its hex digit, e.g. "Convert A (0 to 15) to a hex
digit ('0' to '9', 'A' to 'F')" (or the low 4 bits of A, after 'and #$0f';
using decimal mode; in lower case; with bit 7 set); negating A ('Negate A',
'Set A to 9 - A', 'Set A to count - A', and 'Set vol to -A (16 bits)' with
the arithmetic on vol); loops that copy or set whole pages of memory
through pointers ('Copy X pages of memory from the address in src to the
address in dst', 'Clear 4 pages ...', 'Set N pages ... to $20, N being
count (0 for 256)'); and absolute values and differences ('Set A to the
absolute value of count', 'Set A to the difference between src and count',
and with only 'eor #$ff', '..., less 1 if the first is smaller'). There's
no comment for code that gets a hex digit wrong, for negating A after a
label, for a page loop with Y not known to be 0 coming in, or for a
difference whose branch skips more than negating A."""

from commands import *

load(0x2000, "orig/idioms.orig", "6502", "5dc34b47dbd699d4b4c6cf4dd2f7fce7")
label(0x2000, "start")
wordentry(0x2000, 22)
label(0x70, "src")
label(0x72, "dst")
label(0x74, "count")
label(0x75, "vol_lo")
label(0x76, "vol_hi")

go()
