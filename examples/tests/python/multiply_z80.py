"""Multiplying by a constant on the Z80 (see asm/multiply_z80.asm): runs of
doublings (ADD HL,HL, ADD A,A, SLA), copies (LD, EX DE,HL) and additions
that multiply a byte or a register pair by a constant that isn't a power of
two, or make a register pair of a byte times 4 or more, commented with what
they work out: 'Multiply HL by 10', 'Set HL to A * 8 + table', 'Set HL to
(B + 2) * 4 + DE', 'Set DE to A * 4'. There's no comment for a power of
two."""

from commands import *

load(0x8000, "orig/multiply_z80.orig", "z80", "a4e3caad5f2784b3b578cf08c5a121d1")
label(0x8000, "start")
wordentry(0x8000, 9)
label(0x9000, "table")
# (ld de,table)
expr(0x8020, "table")

go()
