"""Tables of addresses loaded into a pointer (see asm/address_tables.asm),
which Cpu6502._find_loaded_pointer_tables() marks: an entry copied into a
pointer used somewhere else (through '(ptr),y' in a subroutine, or as the
operand of an instruction the code changes), with the index known ('A table
of 3 pointers (loaded at $2005)') or not, when a table is as many entries as
point into the program, up to another table, perhaps after a first entry
that's a placeholder. The entries are written as their labels, and the
loads say 'Set ptr to the address at sprites+X', or for low and high bytes
apart, 'Set ptr to the address at messages_lo+X (low byte) and
messages_hi+X (high byte)'. A table of addresses of screen memory, outside
the program, with the index not known, is rightly left as bytes.
Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/address_tables.orig", "6502", "97a53580129bce259843d8c6276b8547")
acorn.bbc()
entry(0x2000, "start")
entry(0x20e1, "read_other")
label(0x0070, "ptr")
label(0x0072, "ptr2")
label(0x0074, "which")
label(0x2087, "messages_lo")
label(0x208a, "messages_hi")
label(0x208d, "sprites")
label(0x2095, "other_table")
label(0x209d, "levels")
label(0x20a5, "rows")
go()
