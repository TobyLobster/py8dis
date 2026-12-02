"""Loops that print on the C64 (see asm/print_loops_c64.asm): py8dis follows
each one to work out what it outputs with CHROUT, and describes it in
PETSCII, with its control codes (clear screen, RETURN, red). Bytes sent to
a disk drive (code, not text) aren't described."""

from commands import *
import commodore

load(0xc000, "orig/print_loops_c64.orig", "6502", "b80c385dea2a08079eeb7252ef414649")
commodore.c64()
entry(0xc000, "start")

config.set_label_references(True)
go()
