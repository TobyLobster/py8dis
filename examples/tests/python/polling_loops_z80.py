"""Polling loops on the Z80 (see asm/polling_loops_z80.asm): loops that read
a byte from a port or memory until something about it changes, each
commented with what it waits for: a bit of a port set (IN A,(n) and RRA)
or clear (IN A,(C), with BC known), any of the bits a key sets clear (AND
and CP), a byte not 0 (OR A), a bit set through HL (BIT 7,(HL)), a byte
changing (A loaded from it just before the loop, then CP (HL)), and a byte
at least a value (CP n and JR C)."""

from commands import *

load(0x8000, "orig/polling_loops_z80.orig", "z80", "440f372dd0a0376514a58a5f318a40a0")
entry(0x8000, "start")
label(0x9000, "flag")
label(0x9001, "timer")
label(0x9002, "counter")

config.set_label_references(True)
go()
