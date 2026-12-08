"""CP/M loops that print, on the Z80 (see asm/print_loops_cpm.asm), with
cpm.cpm(): C_WRITESTR, commented with the string it prints; a loop that
writes characters with C_WRITE, commented with what it prints; and calls to
a routine that prints the string at HL, with what each prints (a carriage
return and line feed as '\\r\\n', and a bell described); the routine itself
recognised by running it (see recognise.find_strings()), 'Print the string
at HL, up to a 0', and named print_string."""

from commands import *
import cpm

load(0x0100, "orig/print_loops_cpm.orig", "z80", "d39aa3e44bae8ffba11d9a33106c68b5")
cpm.cpm()

entry(0x0100, "start")
label(0x0147, "line_text")
label(0x014e, "ready")
label(0x0156, "ding")
byte(0x0147, 0x015c - 0x0147)

go()
