"""16-bit arithmetic on the Z80 (see asm/arith_z80.asm): SBC HL with the
carry known, commented as a compare ('sbc hl,de : add hl,de', or with PUSH HL
and POP HL), a subtraction (from DE with EX DE,HL before and after), 'Set HL
to $8000 - DE' with HL known, or for 'sbc hl,hl', 'Set HL to 0' (or to $ffff
if the carry is set, when it isn't known); and numbers in memory loaded into
a register pair (HL, DE or IX), changed (INC, DEC, ADD, SBC) and stored back:
'Increment counter (16 bits)', 'Subtract 8 from ptr (16 bits)', 'Set dest to
src + offset (16 bits)'. There's no comment with the carry not known, or
with memory written before the store."""

from commands import *

load(0x8000, "orig/arith_z80.orig", "z80", "e266d0d99816c0cbfeeeeada3a333d3c")
label(0x8000, "start")
wordentry(0x8000, 24)
label(0x4000, "screen")
label(0x9000, "counter")
label(0x9002, "ptr")
label(0x9004, "src")
label(0x9006, "dest")
label(0x9008, "offset")
label(0x900a, "total")
label(0x900c, "amount")
# (ld de,screen)
expr(0x803c, "screen")

go()
