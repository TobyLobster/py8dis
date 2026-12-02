"""Loops that print on the BBC Micro (see asm/print_loops.asm): py8dis follows
each one to work out what it writes with OSWRCH or OSASCI, and describes it
as VDU commands: a message up to a 0 (with OSASCI's new line), a VDU
sequence stored last byte first, the same character ten times ('Print 10
spaces'), the same characters three times from straight-line code in a loop,
and a message whose last character has bit 7 set. Bytes that aren't whole
VDU commands aren't described (acorn's snippet says 'print message'). Also
code that prints through a pointer: a loop with the pointer set just before
it, a routine given a message's address in X and Y (each call says what it
prints), a routine that prints the same thing each time (its calls don't),
a message with a VDU parameter the code changes ('MOVE 257,?', printed by a
routine that counts its bytes), and a row of underscores ('Print "_", 40
times')."""

from commands import *
import acorn

load(0x2000, "orig/print_loops.orig", "6502", "7d920eb500935b636d6f0e4059f2ef96")
acorn.bbc()
entry(0x2000, "start")

config.set_label_references(True)
go()
