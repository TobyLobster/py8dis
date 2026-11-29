"""Subroutines that use the data after the JSRs that call them (see
asm/inline_data.asm), with no hooks: py8dis follows what each does for each
call (see config.set_find_inline_data()), marks the data, and goes on where
it returns to: after a string ending with a zero, at the byte after a
string that has bit 7 set, after two bytes it skips by changing its return
address on the stack, after the call (for one that takes its return address
off the stack and puts it back), and nowhere after an error's message (a
BRK, on the BBC Micro, doesn't return)."""

from commands import *
import acorn

load(0x2000, "orig/inline_data.orig", "6502", "545e71ab5ef32f782c1ad1b11635b77b")
acorn.bbc()
entry(0x2000, "start")

go()
