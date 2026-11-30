"""Z80 code that nothing traced reaches (see asm/untraced_code_z80.asm):
bytes that decode as code calling a subroutine that the code calls get a
note with the entry() that would trace them."""

from commands import *

load(0x8000, "orig/untraced_code_z80.orig", "z80", "69cfe84baf709391375a4764a50fa19b")
entry(0x8000, "start")

go()
