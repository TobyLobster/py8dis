"""Code that nothing traced reaches (see asm/vector_tables.asm): bytes that
decode as code calling a subroutine that the code calls get a note with the
entry() that would trace them. (The same control file as vector_tables.)"""

from commands import *

load(0x2000, "orig/vector_tables.orig", "6502", "4d38479349aefaebd600fb33083670c6")
entry(0x2000, "start")

go()
