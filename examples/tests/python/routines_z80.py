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
something about other numbers too: the bytes at HL and DE, say. Each CALL
to a routine that's recognised says what it does, with the values the
registers are known to have there (a register pair as the 'ld' that set
it shows it): 'Multiply HL by $0a', 'Set 8 bytes at buffer to 0'. Each
routine that's recognised is named from what it does, with the numbers it
takes, as registers or the control file name them: multiply_hl_by_de,
multiply_e_by_h, divide_hl_by_c, a_to_bcd, signed_compare_hl_with_de,
signed_multiply_e_by_h, multiply_first_by_second,
compare_first_with_second; or without, for numbers that have no such
name: multiply (the bytes at IX), negate (DE:HL)."""

from commands import *

load(0x8000, "orig/routines_z80.orig", "z80", "6a734b8a07b0fe21720c2174d2cdd482")
entry(0x8000, "start")
label(0x8100, "buffer")
label(0x8108, "first")
label(0x810a, "second")
label(0x810c, "product")
word(0x8108, 3)
expr(0x801d, "buffer")

go()
