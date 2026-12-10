"""Arithmetic on numbers in memory (see asm/arith16.asm): runs of
instructions that increment, decrement, add to or subtract from a number of
two or more bytes, commented with what they do, e.g. 'Add $28 to ptr (16
bits)'. A number is named by its low byte (e.g. 'ptr'), or by each of its
bytes if they aren't next to each other (e.g. 'speed_high:speed_low'), or by
its high byte if all are three bytes or more, high byte first; or by the
name its bytes' labels share, e.g. 'dest' for 'dest_lo' and 'dest_hi',
'score' for 'score_lo' and 'score_hi', and 'values,X' for 'values_low,X' and
'values_high,X', unless that's a label somewhere else ('speed'); and with
byte_names(), 'total' for 'total_fraction', 'total_pixels' and
'total_screens', and 'big' for 'big_top', 'big_middle' and 'big_bottom'
(high byte first). In decimal mode, the numbers are in binary-coded
decimal ('Increment ptr (4 digits, BCD)', see bcd_arithmetic). There's no
comment through a pointer, with the carry not known, or with the same byte
twice in a number."""

from commands import *

load(0x2000, "orig/arith16.orig", "6502", "7b6b77e9e24ca10eee2150381b8b04f1")
entry(0x2000, "start")
label(0x70, "ptr")
label(0x72, "dest_lo")
label(0x73, "dest_hi")
label(0x74, "count")
# Words for which byte of a number a label is, besides e.g. '_lo' and '_hi':
# 'total' is total_fraction, total_pixels and total_screens (low byte
# first), and 'big' is big_top, big_middle and big_bottom (high byte first)
byte_names("fraction", "pixels", "screens")
byte_names("bottom", "middle", "top")
label(0x75, "total_fraction")
label(0x76, "total_pixels")
label(0x77, "total_screens")
label(0x78, "big_top")
label(0x79, "big_middle")
label(0x7a, "big_bottom")
label(0x7b, "big2_top")
label(0x7c, "big2_middle")
label(0x7d, "big2_bottom")
label(0x7e, "score_hi")
label(0x7f, "score_lo")
label(0x80, "speed_low")
label(0x88, "speed_high")
label(0x8f, "speed")
label(0x2400, "table")
label(0x2500, "values_low")
label(0x2510, "values_high")

# 'lda #<table' and 'lda #>table', and the same for 'adc'
expr(0x20ac + 1, make_lo("table"))
expr(0x20b2 + 1, make_hi("table"))
expr(0x21be + 1, make_lo("table"))
expr(0x21c4 + 1, make_hi("table"))

go()
