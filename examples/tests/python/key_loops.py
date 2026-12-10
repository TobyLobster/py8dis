"""A BBC Micro program (see asm/key_loops.asm) with loops that wait for a
key, disassembled with acorn.bbc(): each is commented with what it waits
for (see waitloops6502.py and acorninput.py), e.g. "Wait until 'K' or 'P' is
typed (either case)", "Wait until '1' to '4' is typed", "Wait until 'Y', 'N'
or RETURN is typed", "Wait until the 'SPACE' key is pressed" or "Wait until
the 'Z' or 'X' key is pressed" (through a routine that wraps OSBYTE &81). A
compare with memory that isn't known, and a loop that any key leaves,
aren't commented."""

from commands import *
import acorn

load(0x2000, "orig/key_loops.orig", "6502", "05aec0e48fc70763b8bfa5cce2aa8add")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "wanted")
label(0x0071, "choice")
go()
