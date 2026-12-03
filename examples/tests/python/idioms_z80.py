"""Small idioms on the Z80 (see asm/idioms_z80.asm): code that turns a number
from 0 to 15 into the character of its hex digit ("Convert the low 4 bits
of A to a hex digit ('0' to '9', 'A' to 'F')", with CP and with DAA); 'sbc
a,a', which sets A from the carry, with where the carry comes from ('Set A
to $ff if bit 7 of B is set, otherwise 0', 'Set A to 2 if B < 3, otherwise
0', 'Set A to $ff if D > 7, otherwise 0', 'Sign-extend E into DE');
negating A ('Negate A' for 'cpl : inc a', 'Set A to 9 - A', 'Set A to -B');
and absolute values and differences ('Set A to the absolute value of B',
after 'and a : jp p', 'bit 7,a : jr z' and 'rlca : rrca : jr nc'; 'Set A to
the difference between B and C', and with only 'cpl', '..., less 1 if the
first is smaller'). There's no comment for code that gets a hex digit
wrong, for 'sbc a,a' with the carry known, or for a jump that doesn't go to
just after the negation."""

from commands import *

load(0x8000, "orig/idioms_z80.orig", "z80", "b4c69c4fa6fb046e11a64404d6c96a1c")
label(0x8000, "start")
wordentry(0x8000, 23)

go()
