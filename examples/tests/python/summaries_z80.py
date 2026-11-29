"""What's known across Z80 code (see asm/summaries_z80.asm), shown after
each instruction: at a label, from all the ways into it (e.g. after a DJNZ
loop); at the start of a subroutine, from all the calls to it; and after a
call, from what the subroutine leaves behind (what it doesn't change,
counting what it pushes and pops back, and what's known at all its
returns, or for one that leaves a register holding another's value, that
value), after a tail call and after CALL cc too, but not after a call to a
subroutine that pops its return address. With the 'On Entry' and 'On Exit'
notes, and where what they note is read."""

from commands import *

load(0x8000, "orig/summaries_z80.orig", "z80", "851874fc44bc7f8ada045552d0c84ad0")
entry(0x8000, "start")
label(0x8074, "result")

config.set_show_cpu_state(True)
config.set_subroutine_exit_uses(True)

config.set_label_references(True)
go()
