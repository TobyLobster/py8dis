"""What subroutines rely on at their start (see
asm/subroutine_entries.asm), with the CPU state shown after each
instruction: what's known at the start of a subroutine is what all the
calls to it agree on (one value, a few, or a range of them, and the flags),
unless an expression names it (here in a table of addresses) or the
control file gives it an entry(); its 'On Entry' notes list what it reads.
BIT doesn't read A (unless the Z flag it sets is read), a register pushed
and pulled back isn't read, and one given back in another register is read
if the code after the call reads that. The code is followed through a JMP,
both ways at a branch, and, at an RTS, on after the calls (but what a
subroutine leaves as it was isn't then read by it). A value saved on the
stack and read from there through X after a TSX is read only where it's
read, and what's saved and got back is preserved; ORA with a byte that isn't
known keeps the bits of A that were set, so a BNE after it can be always
taken. (With
config.set_subroutine_exit_uses(True), the notes also list where each thing
noted is read.)"""

from commands import *

load(0x2000, "orig/subroutine_entries.orig", "6502", "07935c752f83885f9c74d33233e92375")
entry(0x2000, "start")
entry(0x2074, "declared")
label(0x206f, "in_table")
word(0x20b2)
expr(0x20b2, "in_table")

config.set_show_cpu_state(True)
config.set_subroutine_exit_uses(True)

config.set_label_references(True)
go()
