"""A BBC Micro program (see asm/os_wrappers.asm) with routines that set A
(and Y) and call OSBYTE or OSWORD, leaving X (and Y) to the caller,
disassembled with acorn.bbc(): acornwrappers.py comments each call to one as
the OS call it makes, when the caller loads X (and Y for OSWORD) with an
immediate value: e.g. 'Is the 'SPACE' key pressed?', with the key's name at
the caller's LDX, or SOUND with its parameter block commented. A call with
X from memory, a routine that sets every register, and one that does
something else first, aren't commented."""

from commands import *
import acorn

load(0x2000, "orig/os_wrappers.orig", "6502", "1a325642961518c64c04bebccaae91d7")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "key")
go()
