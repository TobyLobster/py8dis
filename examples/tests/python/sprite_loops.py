"""Loops that draw sprites on the BBC Micro's screen (see
asm/sprite_loops.asm), which combineloops6502.py comments with what they
do, following a pointer that goes about the screen with values for its low
byte: e.g. 'Exclusive-OR 24 bytes from sprite1 onto (screen), a row at a
time down the screen (640 bytes a character row)', '... 2 bytes across by
16 rows down the screen ...', 'OR 10 bytes from sprite3 onto (screen)
(every 8th byte)'; and from an address the code writes into the
instruction, shifted ('..., shifted right 4 bits, onto (dst)'), last byte
first, skipping bytes of 0, and two runs of bytes into a third place
('Exclusive-OR 16 bytes from background with sprite4 into buffer')."""

from commands import *
import acorn

load(0x2000, "orig/sprite_loops.orig", "6502", "a35ebbd9c07264784b007537ae022ab0")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "screen")
label(0x0072, "src")
label(0x0074, "dst")
label(0x3000, "buffer")
go()
