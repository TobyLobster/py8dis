"""Subroutines that leave the code in other ways than RTS (see
asm/summaries_bbc.asm), on the BBC Micro, with the CPU state shown after
each instruction: a BRK raises an error, which doesn't return, so a
subroutine with one is still understood; a jump to an OS routine or through
a vector is taken to return to the caller, changing what the routine isn't
declared to preserve (acorn.bbc() declares that OSWRCH preserves A, X and
Y); and a call to a subroutine with a hook goes on where the hook says (after
a string), or nowhere if it doesn't return. So what's known after a call to
each of them is known."""

from commands import *
import acorn

load(0x2000, "orig/summaries_bbc.orig", "6502", "6317b05d2896d2381dce512dd5e30c44")
acorn.bbc()
entry(0x2000, "start")
label(0x2059, "print_inline")
hook_subroutine(0x2059, "print_inline", stringz_hook)
label(0x2078, "fatal")
hook_subroutine(0x2078, "fatal", lambda target, addr: None)

config.set_show_cpu_state(True)
config.set_subroutine_exit_uses(True)

config.set_label_references(True)
go()
