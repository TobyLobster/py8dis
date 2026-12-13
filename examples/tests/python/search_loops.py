"""Loops that search a table for a byte, loops that compare two tables (with
one index register or two), and loops that clear memory with the 65C02's
STZ, commented by the built in snippets (see
py8dis/snippets6502.py and asm/search_loops.asm for
what each loop does)."""

from commands import *

load(0x2000, "orig/search_loops.orig", "65c02", "8a621e938f56aec9876a8ec81c8e5770")
entry(0x2000, "start")

label(0x212d, "key_table")
label(0x213d, "table2")
label(0x2143, "table6")
label(0x214b, "table7")
label(0x2200, "string3")
label(0x2300, "buffer4")
label(0x2328, "text5")
label(0x2428, "table8")
label(0x2438, "table9")

# (A value the 21st loop looks for)
constant(0x20, "space")
expr(0x211f, "space")

config.set_label_references(True)
go()
