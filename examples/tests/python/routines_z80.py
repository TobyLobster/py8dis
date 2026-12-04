"""Z80 subroutines recognised by running them (see asm/routines_z80.asm):
HL times DE, left in HL, as the Spectrum ROM's HL-MULT ('Multiply HL by
DE'), H times E into HL, HL divided by C ('Divide HL by C, giving the
quotient in HL and the remainder in A'), binary to binary-coded decimal
with DAA ('Convert A to binary-coded decimal'), and a product of 16-bit
numbers in memory ('Set product (16 bits) to first (16 bits) * second (16
bits)'); and through register pairs, a fill ('Set B bytes at HL to A'), a
copy ('Copy B bytes from HL to DE') and a product of bytes at IX ('Set the
16 bits at IX+2 to the byte at IX * the byte at IX+1'); and a comparison
of 16-bit numbers in memory ('Compare first (16 bits) with second (16
bits): the carry set if first < second, the zero flag if they're the
same'); and signed calculations: a comparison ('Compare HL with DE
(signed): the carry set if HL < DE, the zero flag if they're the same'), H
times E ('Set HL to E * H (signed)') and negating DE:HL. There's no comment
for a routine that calls outside the binary, or comparisons whose flags say
something about other numbers too: the bytes at HL and DE, say."""

from commands import *

load(0x8000, "orig/routines_z80.orig", "z80", "dc1eb1b1ab913b544bf926ebc7e77862")
entry(0x8000, "start")
label(0x80f7, "first")
label(0x80f9, "second")
label(0x80fb, "product")
word(0x80f7, 3)

go()
