"""Loops that print on the BBC Micro (see asm/print_loops.asm): py8dis follows
each one to work out what it writes with OSWRCH or OSASCI, and describes it
as VDU commands: a message up to a 0 (with OSASCI's new line), a VDU
sequence stored last byte first, the same character ten times ('Print 10
spaces'), the same characters three times from straight-line code in a loop,
and a message whose last character has bit 7 set. Bytes that aren't whole
VDU commands aren't described (acorn's snippet says 'print message')."""

from commands import *
import acorn

load(0x2000, "orig/print_loops.orig", "6502", "0a572bd90a70e6f64baa8f9e22a6acd7")
acorn.bbc()
entry(0x2000, "start")

config.set_label_references(True)
go()
