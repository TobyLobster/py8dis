"""Loops that search (see asm/searches.asm), which search6502.py comments
where the snippets' search loop doesn't: 'Search 6 bytes from table for
key' (a compare with a byte of memory), 'Search 7 bytes from l2077 (last
byte first) for a byte whose bits $aa are $28' (two index registers, and a
mask), 'Search the bytes from (ptr)+2 (every 3rd byte) for key, up to a 0',
'Search the bytes from text for $41 or $42' (no count), and 'Search the
bytes from l207f down for A' (the branch back is the test). One that
stores rightly isn't commented. Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/searches.orig", "6502", "3711eb06cc65e6104407527de552ee1d")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "ptr")
label(0x0072, "key")
label(0x0073, "found")
label(0x2076, "table")
label(0x2082, "text")
go()
