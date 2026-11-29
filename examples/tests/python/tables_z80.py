"""Tables in Z80 code (see asm/tables_z80.asm), found from how the code works
out the address it jumps to, or reads: jump tables (a table of words with JP
(HL), low and high bytes read through IX with 'push hl : ret', and two ways
into one 'ex (sp),hl : ret', each with a table of its own), marked where
what the index can be is known (from 'cp n' and a conditional return, or
'and n'), and tables of data (bytes, words, and bytes written through IX).
The table whose index isn't known isn't marked, and the note that would
suggest how to mark it is turned off (see
warnings/jump_table_suggestions_z80.py)."""

from commands import *

load(0x8000, "orig/tables_z80.orig", "z80", "92ed074d644ad8485947dd560a51a820")
entry(0x8000, "start")

config.set_jump_table_suggestions(False)
go()
