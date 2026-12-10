"""A BBC Micro program (see asm/compare_chains.asm) with chains of compares,
disassembled with acorn.bbc(): each is commented with where each value goes
(see chains6502.py), e.g. 'If A is 2 go to two, if &0d go to thirteen, if
&1a go to twenty_six, if &52 go to eighty_two, otherwise go to other', 'If A
is 1, 3 or 5 go to odd, otherwise go to even', with characters read from the
keyboard as characters ("If A is 'Y' go to two, if 'N' go to thirteen, if
RETURN go to twenty_six"; '£' for character 96) and a constant's name where
the code has one. Two compares, and a chain with a label inside it, aren't
commented."""

from commands import *
import acorn

load(0x2000, "orig/compare_chains.orig", "6502", "aaac8f8dbf68c9afe5be8549c404f313")
acorn.bbc()
config.set_show_char_literals(False)
entry(0x2000, "start")
label(0x0070, "state")
entry(0x2015, "odd_test")
label(0x2023, "odd")
label(0x2025, "even")
entry(0x2036, "four")
label(0x2048, "two")
label(0x2049, "thirteen")
label(0x204a, "twenty_six")
label(0x204b, "eighty_two")
label(0x204c, "other")
label(0x204d, "case5")
constant(3, "three")
expr(0x2075, "three")
expr(0x207d, "three")
go()
