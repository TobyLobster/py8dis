"""Small idioms (see asm/idioms.asm): code that turns a number from 0 to 15
into the character of its hex digit, e.g. "Convert A (0 to 15) to a hex
digit ('0' to '9', 'A' to 'F')" (or the low 4 bits of A, after 'and #$0f';
using decimal mode; in lower case; with bit 7 set); negating A ('Negate A',
'Set A to 9 - A', 'Set A to count - A', and 'Set vol to -A (16 bits)' with
the arithmetic on vol); loops that copy or set whole pages of memory
through pointers ('Copy X pages of memory from the address in src to the
address in dst', 'Clear 4 pages ...', 'Set N pages ... to $20, N being
count (0 for 256)', and with Y going down), or through absolute operands
whose high bytes the loop changes ('Copy 2 pages of memory from l3000 to
l0400', 'Copy 33 pages ...' up to $79, 'Copy 98 pages ...' until the high
byte passes $7f, 'Clear Y+1 pages of memory at l5800'); and absolute values and differences ('Set A to the
absolute value of count', 'Set A to the difference between src and count',
and with only 'eor #$ff', '..., less 1 if the first is smaller'). There's
no comment for code that gets a hex digit wrong, for negating A after a
label, for a page loop with Y not known to be 0 coming in, or with an
operand set from a value that isn't known, or for a difference whose
branch skips more than negating A."""

from commands import *

load(0x2000, "orig/idioms.orig", "6502", "8bf6c6aad5d1055ce14fa714a560c295")
label(0x2000, "start")
wordentry(0x2000, 28)
label(0x70, "src")
label(0x72, "dst")
label(0x74, "count")
label(0x75, "vol_lo")
label(0x76, "vol_hi")

go()
