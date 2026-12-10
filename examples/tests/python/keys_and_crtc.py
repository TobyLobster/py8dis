"""A BBC Micro program (see asm/keys_and_crtc.asm), disassembled with
acorn.bbc(): more loops that wait for a key (see waitloops6502.py and
acorninput.py), e.g. "Wait until the 'SPACE' key is pressed" (OSBYTE &81
with the result in C, or the keyboard read directly through a routine),
"Wait while the 'SHIFT' key is pressed", 'Wait until a key is pressed'
(OSBYTE &7A), "Wait until a character other than 'J' is typed" (with a
routine in the loop that can't be followed), "Wait until 'Y' is typed"
(with a time limit), 'Wait until SPACE to '~' is typed'; loops that test
keys from a table, e.g. 'Test the 4 keys in the table at keys', with each
byte of the table shown as its key, e.g. 'inkey_key_z'; and loops that set
CRTC registers from a table (see acornhardware.py), e.g. 'Set CRTC
registers 0 to 13 from the table at crtc', with each byte of the table
commented with what it sets."""

from commands import *
import acorn

load(0x2000, "orig/keys_and_crtc.orig", "6502", "fc129471207d299094c06d262ee25cc1")
acorn.bbc()
entry(0x2000, "start")
label(0x0070, "count")
label(0x0071, "bits")
label(0x0072, "ptr")
label(0x2117, "keys")
label(0x211b, "key_bits")
label(0x2122, "crtc")
label(0x2130, "pairs")
label(0x2136, "registers")
label(0x2138, "values")
label(0x213a, "bad_registers")
go()
