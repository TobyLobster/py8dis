"""Additions and subtractions in decimal mode (see asm/bcd_arithmetic.asm),
which arith6502.py comments as arithmetic on numbers in binary-coded
decimal, e.g. 'Add 25 to score (6 digits, BCD)', 'Decrement time (4 digits,
BCD)', 'Add table+Y (4 digits) to score (6 digits, BCD)' or 'Set total to
first + second (4 digits, BCD)'. 'bcc : inc' (INC isn't decimal) and an
immediate number with a digit that isn't 0 to 9 aren't commented."""

from commands import *

load(0x2000, "orig/bcd_arithmetic.orig", "6502", "2e82b1a18eb635dabc0d78213ad5c647")
entry(0x2000, "start")
label(0x0070, "score")
label(0x0073, "time")
label(0x0075, "lives")
label(0x0076, "points")
label(0x0077, "total")
label(0x0079, "first")
label(0x007b, "second")
label(0x007d, "bonus")
label(0x007e, "flag")
label(0x20bb, "table")
go()
