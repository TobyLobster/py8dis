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
named from it, nor are their calls commented with it). Writing A's
digits there, without leading zeros, gets 'Write A in decimal at
buffer+count, adding the number of characters to count'; in hex, 'Write A
as 2 hex digits (in lower case) at buffer+count, ...', and for one digit,
'Write the low 4 bits of A as a hex digit (in lower case) ...'. Reading
the digits at a pointer gets 'Read a decimal number from the text at
text_ptr+Y into number (16 bits), leaving Y at the character after it';
and strings, 'Set Y to the length of the string at the address in str1 (up
to a 0)', 'Copy the string at str1+Y, and the CR at its end, to str2+Y',
'Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set
if they're the same, the carry set if the first isn't less'; and Woz's
division, 'Divide long (32 bits) by dvs (16 bits), giving the quotient in
long (16 bits) and the remainder in l0097 (16 bits), for dvs up to $7fff',
as it's wrong for bigger divisors (so its call isn't commented), named
divide_long_by_dvs. One that divides by a number it has itself: 'Set A
to A mod 10', named a_mod_10; and a loop inside a bigger routine that does:
'Divide number (16 bits) by 10, giving the quotient in number (16 bits)
and the remainder in A'. One that leaves the remainder where the number
was, as well as in A: 'Divide X by 5, giving the quotient in Y and the
remainder in A and X'. Two 16-bit numbers compared a byte at a time, whose
carry says nothing: 'Set the zero flag if a (16 bits) and b (16 bits) are
the same', though random numbers are seldom the same; and no comment for
a routine that compares a number's two bytes with each other, or leaves
the zero flag for n_lo * 52 + n_hi * 13, which would otherwise look as if
they test whether n is 0 (but not for $0101, or $0080).
Each JSR
to a routine that's recognised says what it does, with the values the registers are known to have there (as the
'lda #' and the like that set them show them): 'Set $10 bytes at the
address in dst to $20'. Each routine that's recognised is named from what
it does, with the numbers it takes, as registers or the control file name
them: multiply_num1_by_num2, multiply_a_by_b, divide_dividend_by_divisor,
square_root_n, bin_to_bcd, a_from_bcd, multiply_num1_by_num2_high (the
product / 256), compare_a_with_b, signed_multiply_num1_by_num2, negate_a,
abs_b, signed_compare_a_with_b (which also leaves the unsigned carry),
write_a_in_decimal, write_a_in_hex, read_decimal_number, string_length,
copy_string, compare_strings; or without, for numbers that have no
such name: fill_bytes, copy_bytes, multiply (the bytes at a pointer),
write_hex_digit."""

from commands import *

load(0x2000, "orig/routines.orig", "6502", "8e2024a91791fc5aec3e2afccb045fd5")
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
label(0x8d, "text_ptr")
label(0x8f, "number")
label(0x91, "str1")
label(0x93, "str2")
label(0x95, "long")
label(0x99, "dvs")
label(0x0400, "buffer")
label(0xffee, "oswrch")
entry(0x2000, "start")

go()
