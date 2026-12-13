"""Chains of compares with long branches, and ladders (see
asm/compare_ladders.asm), which chains6502.py comments: cases too far for a
BEQ ('cmp #&32 : bne not_32 : jmp thirty_two : not_32'), with BEQs too ('If
A is $30 go to thirty, if $32 go to thirty_two, if $34 go to thirty_four,
otherwise go to return_1'); and cases whose code is inline, each ending with
a JMP or RTS ('If X is 1 go to c2028, if 2 go to c2031, if 3 go to c203a,
otherwise go to c203f'); and chains that only choose a value: 'Set A to $15
if X is 1, $2a if 2 or 3, $3f otherwise, then go to store_it', 'Set flag to
1 if A is $30, 2 if $31 or $32, 0 otherwise, then return'. A case whose code runs on into the next compare,
or whose end other code comes to, rightly leaves its chain uncommented.
Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/compare_ladders.orig", "6502", "67b8353b4d358ad8a3569d9006204dde")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "result")
label(0x0071, "flag")
label(0x2013, "long_branches")
label(0x2028, "ladder")
label(0x204a, "runs_on")
label(0x2061, "comes_in")
label(0x2074, "thirty")
label(0x2079, "thirty_two")
label(0x207e, "thirty_four")
label(0x2083, "value_ladder")
label(0x20a2, "store_it")
label(0x20a5, "chosen_values")
go()
