"""Subroutines recognised by running them (see asm/routines.asm): an 8x8
multiply ('Set product (16 bits) to num1 * num2'), a 16x16 one into 32
bits, a 16-bit by 8-bit divide ('Divide dividend (16 bits) by divisor,
giving the quotient in dividend (16 bits) and the remainder in A'), a
16-bit square root, binary to binary-coded decimal (with SED) and back, and
the high byte of a product ('Set A to num1 * num2 / 256, rounded down');
and through pointers in zero page, a fill ('Set X bytes at the address in
dst to A'), a copy ('Copy Y bytes from the address in src to the address in
dst') and a product of the bytes at a pointer; and a 16-bit comparison
('Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero
flag if they're the same'); and signed calculations: a signed 8x8
multiply ('Set product (16 bits) to num1 * num2 (signed)'), negating and
an absolute value ('Negate a (16 bits)', 'Set b (16 bits) to its absolute
value'), and a signed comparison ('Compare a (16 bits) with b (16 bits)
(signed): the N flag set if a < b'). There's no comment for a routine that
calls the OS, or one that gets the product wrong, or comparisons whose
flags say something about other numbers too: the bytes at X and Y, say;
nor for negating a number high byte first, which 'Negate result+3' would
only say part of. Making b positive and then adding it to result gets 'Set
b (16 bits) to its absolute value', and storing the digit of Y / A at
buffer+count 'Set Y to Y mod A', as part of what they do (but they aren't
named from it, nor are their calls commented with it). Writing A's digits there, without leading zeros, gets
'Write A in decimal at buffer+count, adding the number of characters to
count'. Each JSR to a routine that's recognised says what it
does, with the values the registers are known to have there (as the
'lda #' and the like that set them show them): 'Set $10 bytes at the
address in dst to $20'. Each routine that's recognised is named from what
it does, with the numbers it takes, as registers or the control file name
them: multiply_num1_by_num2, multiply_a_by_b, divide_dividend_by_divisor,
square_root_n, bin_to_bcd, a_from_bcd, multiply_num1_by_num2_high (the
product / 256), compare_a_with_b, signed_multiply_num1_by_num2, negate_a,
abs_b, signed_compare_a_with_b (which also leaves the unsigned carry),
write_a_in_decimal; or without, for numbers that have no such name:
fill_bytes, copy_bytes, multiply (the bytes at a pointer)."""

from commands import *

load(0x2000, "orig/routines.orig", "6502", "5ffd7f6abd5cfaf219a86451b875e846")
label(0x70, "num1")
label(0x71, "num2")
label(0x72, "product_lo")
label(0x73, "product_hi")
label(0x74, "a_lo")
label(0x75, "a_hi")
label(0x76, "b_lo")
label(0x77, "b_hi")
label(0x78, "result")
label(0x7c, "dividend")
label(0x7e, "divisor")
label(0x80, "n_lo")
label(0x81, "n_hi")
label(0x82, "root")
label(0x83, "rem")
label(0x84, "bin")
label(0x85, "bcd")
label(0x87, "temp")
label(0x88, "src")
label(0x8a, "dst")
label(0x8c, "count")
label(0x0400, "buffer")
label(0xffee, "oswrch")
entry(0x2000, "start")

go()
