"""What subroutines leave behind (see
asm/subroutine_summaries.asm), with the CPU state
shown after each instruction: what a subroutine doesn't change, and what's
known at all its returns, are known after a call to it, and noted after its
label ('On Exit') where the code after a call relies on them; a tail call leaves
what the subroutine it jumps to leaves; nothing is known after a call to a
subroutine that throws its return address away; registers and flags saved
on the stack and got back are as they were after the call, unless the
subroutine changes what it saved. What the code after a call uses goes on
at the target of a branch that's always taken (not into the code after
it), and past a call to a subroutine whose summary is known (counting what
that reads), and a flag saved with PHP is only used if it's read after the
PLP that gets it back. (With config.set_subroutine_exit_uses(True), the 'On Exit'
notes also list where each thing noted is used after a call.)"""

from commands import *

load(0x2000, "orig/subroutine_summaries.orig", "6502", "fbc727620e1bbeba619f04f6494bb1fa")
entry(0x2000, "start")

config.set_show_cpu_state(True)
config.set_subroutine_exit_uses(True)

config.set_label_references(True)
go()
