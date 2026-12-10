"""A BBC Micro program (see asm/sound_keys.asm) that writes to the SN76489
sound chip and reads the keyboard straight through the System VIA,
disassembled with acorn.bbc(): acornhardware.py names a routine that writes
A to the sound chip (write_a_to_sound_chip) and one that tests the key
whose internal number is in X (test_key_x), comments each call to one with
a known value, e.g. 'Silence tone 1 (sound chip byte &9F)' or "Is the
'SPACE' key pressed? (reading the keyboard directly)", and the same for a
write and a key test in straight-line code. A call with A from memory, and
a routine with a forward branch, aren't commented."""

from commands import *
import acorn

load(0x2000, "orig/sound_keys.orig", "6502", "0eb686804f6d6b12b3e1965085de37c3")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "volume")
go()
