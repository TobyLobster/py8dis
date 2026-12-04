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
only say part of."""

from commands import *

load(0x2000, "orig/routines.orig", "6502", "4c53faae9c0ed8ae609802547d9e90c7")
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
label(0xffee, "oswrch")
entry(0x2000, "start")

go()
