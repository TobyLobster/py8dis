"""The subroutines of asm/subroutine_summaries.asm (orig/subroutine_notes_all.orig
is a copy of its binary), with
config.set_subroutine_notes_all(True): the 'On Exit' notes after each
subroutine's label list everything it leaves (each register's and flag's
value, and each byte of zero page it writes, if it's known at all its
returns, and the registers and flags it doesn't change), whether or not the
code after a call reads them, and how many bytes of the stack it uses after
its return address, with the subroutines it calls."""

from commands import *

load(0x2000, "orig/subroutine_notes_all.orig", "6502", "fbc727620e1bbeba619f04f6494bb1fa")
entry(0x2000, "start")

config.set_subroutine_notes_all(True)
go()
