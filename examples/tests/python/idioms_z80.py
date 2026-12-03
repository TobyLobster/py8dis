"""Small idioms on the Z80 (see asm/idioms_z80.asm): code that turns a
number from 0 to 15 into the character of its hex digit ("Convert the low 4
bits of A to a hex digit ('0' to '9', 'A' to 'F')", with CP and with DAA);
'sbc a,a', which sets A from the carry, with where the carry comes from
('Set A to $ff if bit 7 of B is set, otherwise 0', 'Set A to 2 if B < 3,
otherwise 0', 'Set A to $ff if D > 7, otherwise 0', 'Sign-extend E into
DE'); and negating A ('Negate A' for 'cpl : inc a', 'Set A to 9 - A', 'Set
A to -B'). There's no comment for code that gets a hex digit wrong, or for
'sbc a,a' with the carry known."""

from commands import *

load(0x8000, "orig/idioms_z80.orig", "z80", "bd5fd6a618179f77d53d5c6b37a7b3cd")
label(0x8000, "start")
wordentry(0x8000, 17)

go()
