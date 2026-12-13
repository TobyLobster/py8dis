"""Multiplying by a constant (see asm/multiply.asm): runs of shifts (ASL, and
ROL into a high byte), copies and additions that multiply a byte or a 16-bit
number by a constant that isn't a power of two, or make a 16-bit number of a
byte times 4 or more, commented with what they work out: 'Multiply A by 10',
'Multiply n by 5 (16 bits)', 'Set ptr to A * 4 + table (16 bits)', 'Set
hi:A to (X - 1) * 4 (16 bits)', 'Add m * 10 to A', and with a table of low
bytes and one of high bytes, 'Set A:X to A * 8 + values,Y (16 bits)'.
There's no comment for a power of two, or past an instruction that isn't
linear (AND). A run longer than 16 instructions is followed to its end, and
its comment goes where what it works out starts: 'Set A:n to n * 8 (16
bits)' at 'lda #0', after a run of its own."""

from commands import *

load(0x2000, "orig/multiply.orig", "6502", "be6e4a587fd4cbe48af24cf7b9302b76")
label(0x2000, "start")
wordentry(0x2000, 13)
label(0x70, "ptr")
label(0x72, "t")
label(0x73, "m")
label(0x74, "n")
label(0x76, "hi")
label(0x77, "u")
label(0x2400, "table")
label(0x2500, "values_low")
label(0x2510, "values_high")
constant(ord("0"), "digit_zero")

# 'adc #<table' and 'adc #>table', and 'adc #digit_zero'
expr(0x204d + 1, make_lo("table"))
expr(0x2053 + 1, make_hi("table"))
expr(0x2099 + 1, "digit_zero")

go()
