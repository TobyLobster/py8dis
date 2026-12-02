"""Tables in Z80 code that the control file marks itself (see
asm/marked_tables_z80.asm): a jump table of words (with code_ptr(), named),
a jump table of one-byte offsets (without a name), whose index is 2 to 4,
and a table of bytes (named). py8dis still finds them from the code, so the
'ld rr,nn' that loads each one's address is written as its label, or as
'label - 2' for the one whose index starts at 2 (the address loaded is the
end of the code before it). Also a table of bytes that py8dis marks itself,
whose index is 1 to 3, so the address loaded is written as 'label - 1'."""

from commands import *

load(0x8000, "orig/marked_tables_z80.orig", "z80", "cd6f549e6cd7833af026c5ea8a875c28")
entry(0x8000, "start")

# 1. A jump table of words
label(0x801f, "jumps")
for i in range(4):
    code_ptr(0x801f + 2 * i)

# 2. A jump table of one-byte offsets
for a in range(0x8046, 0x8049): byte(a); expr(a, entry(a + get_u8_runtime(a)) + " - $")

# 3. A table of bytes
label(0x8060, "masks")
byte(0x8060, 8)

config.set_label_references(True)
go()
