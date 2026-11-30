"""What Z80 subroutines that py8dis can't follow leave behind, as their
subroutine() declares it (see asm/declared_exits_z80.asm): on_exit
descriptions of '(preserved)' (for a register, a register pair, 'f' or a
flag), '(clear)' or '(set)' (for a flag, e.g. 'carry' or 'zero'), or a
number (for a register or a register pair, e.g. 'a': "0" or 'hl': "$4000",
and those of the alternate set, e.g. "hl'") are what's known after a call,
and a value declared for a subroutine in the binary is taken as true after a
call to it too.
(With the CPU state shown after each instruction.)"""

from commands import *

load(0x8000, "orig/declared_exits_z80.orig", "z80", "995e1472c2e73021a7ff8272cb4d27d8")
entry(0x8000, "start")

config.set_show_cpu_state(True)

subroutine(0x9000, "outside", "Do something", on_exit={'bc': "(preserved)", 'de': "(preserved)", 'a': "0", 'carry': "(clear)"}, is_entry_point=False)
subroutine(0x9010, "outside2", "Do something else", on_exit={'hl': "$4000", 'zero': "(set)", "hl'": "$1234"}, is_entry_point=False)
subroutine(0x8030, "inside", on_exit={'a': "5"})

go()
