"""Loops in Z80 code (see asm/loops_z80.asm): block instructions (LDIR,
LDDR, CPIR) and DJNZ loops that copy, set, search, swap or wait, commented
from what's known before them (e.g. 'Copy 8 bytes of memory from source to
dest', 'Clear 16 bytes of memory from buffer onwards', 'Set 11 bytes of
memory from DE onwards to 32', 'Wait for 50 interrupts'), with the 'ld hl'
and 'ld de' that load known addresses written as their labels."""

from commands import *

load(0x8000, "orig/loops_z80.orig", "z80", "59c4583a12b69f65879b855fe8757bd2")
entry(0x8000, "start")
label(0x9000, "buffer")
label(0x9100, "dest")
label(0x9200, "dest2")
label(0x80a3, "source")
label(0x80ab, "table")

go()
