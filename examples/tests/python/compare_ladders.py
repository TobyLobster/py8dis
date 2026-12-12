"""Chains of compares with long branches, and ladders (see
asm/compare_ladders.asm), which chains6502.py comments: cases too far for a
BEQ ('cmp #&32 : bne not_32 : jmp thirty_two : not_32'), with BEQs too ('If
A is $30 go to thirty, if $32 go to thirty_two, if $34 go to thirty_four,
otherwise go to return_1'); and cases whose code is inline, each ending with
a JMP or RTS ('If X is 1 go to c2028, if 2 go to c2031, if 3 go to c203a,
otherwise go to c203f'). A case whose code runs on into the next compare,
or whose end other code comes to, rightly leaves its chain uncommented.
Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/compare_ladders.orig", "6502", "6db8b01394aa3fc62201521ffd5feeb4")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "result")
label(0x0071, "flag")
label(0x200d, "long_branches")
label(0x2022, "ladder")
label(0x2044, "runs_on")
label(0x205b, "comes_in")
label(0x206e, "thirty")
label(0x2073, "thirty_two")
label(0x2078, "thirty_four")
go()
