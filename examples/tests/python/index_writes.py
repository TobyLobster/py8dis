"""Where subroutines write with an index or through a pointer (see
asm/index_writes.asm), with the CPU state shown after each instruction: what
the index or the pointer is known to be says where they write, so a
subroutine that saves A on the stack and writes with an index that doesn't
reach the stack, or through a pointer to elsewhere, preserves A, and one
that writes part of zero page leaves the rest as it was."""

from commands import *

load(0x2000, "orig/index_writes.orig", "6502", "7fa27317f4e3026d8fc441489e2ead29")
entry(0x2000, "start")

config.set_show_cpu_state(True)
go()
