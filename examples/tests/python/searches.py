"""Loops that search (see asm/searches.asm), which search6502.py comments
where the snippets' search loop doesn't: 'Search 6 bytes from table for
key' (a compare with a byte of memory), 'Search 7 bytes from l20a0 (last
byte first) for a byte whose bits $aa are $28' (two index registers, and a
mask), 'Search the bytes from (ptr)+2 (every 3rd byte) for key, up to a 0',
'Search the bytes from text for $41 or $42' (no count), 'Search the bytes
from l20a8 down for A' (the branch back is the test), 'Search the bytes
from (ptr)+1 for cr' (A known coming in, named by the constant), and
'Search 9 bytes from table for a byte of A or more' (BCC and BEQ after one
compare; and with a value, 'a byte of $20 or less'). One that stores
rightly isn't commented. Disassembled with acorn.bbc()."""

from commands import *
import acorn

load(0x2000, "orig/searches.orig", "6502", "bd2304d5fbee01901ba71cb8da2cf4d2")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "ptr")
label(0x0072, "key")
label(0x0073, "found")
constant(13, "cr")
expr(0x2078, "cr")
label(0x209f, "table")
label(0x20ab, "text")
go()
