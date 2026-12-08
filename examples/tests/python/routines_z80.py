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
it shows it): 'Multiply HL by $0a', 'Set 8 bytes at buffer to 0'. Strings
get 'Set B to the length of the string at HL (up to a 0)', 'Copy the string
at HL, and the CR at its end, to DE', 'Compare the strings at DE and HL, up
to a CR: the zero flag set if they're the same, the carry set if the first
is less' (a count of bytes compared, 11, isn't a string). Each
routine that's recognised is named from what it does, with the numbers it
takes, as registers or the control file name them: multiply_hl_by_de,
multiply_e_by_h, divide_hl_by_c, a_to_bcd, signed_compare_hl_with_de,
signed_multiply_e_by_h, multiply_first_by_second,
compare_first_with_second; or without, for numbers that have no such
name: multiply (the bytes at IX), negate (DE:HL), string_length,
copy_string, compare_strings."""

from commands import *

load(0x8000, "orig/routines_z80.orig", "z80", "827749f483427e92556539a51e97d6dc")
entry(0x8000, "start")
label(0x8125, "buffer")
label(0x812d, "first")
label(0x812f, "second")
label(0x8131, "product")
word(0x812d, 3)
expr(0x801d, "buffer")

go()
