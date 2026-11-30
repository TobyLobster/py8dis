"""Jump tables stored in a vector that code elsewhere jumps through (see
asm/vector_tables.asm): a table of words whose entry is stored in a vector,
for a 'jmp (vector)' in another subroutine, is marked as a jump table (the
code also compares the vector's high byte, which is allowed), but one whose
entry is stored in a pointer in zero page that the code also reads through
('lda (pointer),y') isn't. The code at the end that nothing traced reaches is
left as data (see the warning test untraced_code for the note about it)."""

from commands import *

load(0x2000, "orig/vector_tables.orig", "6502", "4d38479349aefaebd600fb33083670c6")
entry(0x2000, "start")

go()
