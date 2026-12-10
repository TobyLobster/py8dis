"""A BBC Micro program (see asm/acorn_hardware.asm) that writes straight to
the hardware, disassembled with acorn.bbc(): acornhardware.py comments what
each store does, before the code that sets it up (for the CRTC, from where
the register is selected; for a timer, from its low byte), e.g. 'Disable the cursor (CRTC register 10 = 32)', 'Set the
screen start address (high byte) to A (CRTC register 12)', 'Set palette
entry 1 to physical colour 1 (red)', 'Page in sideways ROM 4', 'Disable
keyboard auto-scanning', 'Set the screen start for hardware scrolling to
&3000 (C0 = 1, C1 = 1)' (for two stores), 'Enable System VIA interrupts: vertical sync' and
'Start User VIA timer 1 at 10000 (counting down at 1 MHz)'; and loops that
wait for an interrupt flag say what it is: 'Wait until bit 1 of
system_via_ifr is set (vertical sync)'. Stores to a CRTC
register that isn't known (from a table, or after a label), of values that
aren't known, and a timer's low byte before a JSR, aren't commented."""

from commands import *
import acorn

load(0x2000, "orig/acorn_hardware.orig", "6502", "eae4d7c5602ee1a1659eef281eeb7d3d")
acorn.bbc()
entry(0x2000, "start")
config.set_label_references(True)
go()
