"""The subroutines of asm/summaries_z80.asm (orig/notes_all_z80.orig is a
copy of its binary), with config.set_subroutine_notes_all(True): the 'On
Exit' notes after each subroutine's label list everything it leaves (each
register's and flag's value, if it's known at all its returns, and the
registers and flags it doesn't change, a half of a register pair at a time
if it changes the other half; the alternate set too, if it changes any of
it), whether or not the code after a call reads them, and how many bytes of
the stack it uses after its return address, with the subroutines it
calls."""

from commands import *

load(0x8000, "orig/notes_all_z80.orig", "z80", "851874fc44bc7f8ada045552d0c84ad0")
entry(0x8000, "start")
label(0x8074, "result")

config.set_subroutine_notes_all(True)
go()
