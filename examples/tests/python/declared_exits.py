"""What subroutines that py8dis can't follow leave behind, as their
subroutine() declares it (see asm/declared_exits.asm):
on_exit descriptions of '(preserved)' (for a register or flag), or '(clear)'
or '(set)' (for a flag), are what's known after a call, and what's known
about zero page is kept after it, but for the addresses its
zero_page_written gives. acorn.bbc() declares them for OSWRCH (A, X and Y
preserved, D clear) and OSRDCH (X and Y), and that they write only &90 to
&FF, so a loop that prints with OSWRCH keeps its counter, and its message is
sized as a table; the control file declares them for a routine outside the
binary, and for one in it that jumps through a vector; and a routine outside
the binary whose on_exit gives A and Y values ('0' and '$05'), which are
known after a call to it. (With the CPU state shown after each instruction.)"""

from commands import *
import acorn

load(0x2000, "orig/declared_exits.orig", "6502", "4d1a27711e18ec4e40257e0760d13e92")
acorn.bbc()
entry(0x2000, "start")

config.set_show_cpu_state(True)

subroutine(0x3000, "external_routine", on_exit={'x': "(preserved)", 'c': "(clear)"}, is_entry_point=False, zero_page_written=[0x81])
subroutine(0x3010, "external_values", on_exit={'a': "0", 'y': "$05"}, is_entry_point=False)
subroutine(0x2064, "vectored", "Jump through the vector at &0230", on_exit={'y': "(preserved)"})

config.set_label_references(True)
go()
