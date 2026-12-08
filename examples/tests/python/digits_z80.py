"""ZX Spectrum routines that print a number in decimal or hex (see
asm/digits_z80.asm), with spectrum.spectrum48() (for RST $10), recognised by
running them (see recognise.py): 'Print A in decimal', 'Print A as 2 hex
digits', 'Print the low 4 bits of A as a hex digit', and through HL, 'Write
A as 2 hex digits at HL' and 'Write the low 4 bits of A as a hex digit at
HL'; and 'Print HL in decimal (up to 9999)', for a routine that's only right
for numbers up to 9999 (as the Spectrum ROM's OUT-NUM-1), whose call isn't
commented, as the call may not keep to that. The routine that prints the
digit of A / C unless it's a leading zero gets 'Set A to A mod C', as part
of what it does, and isn't named from it (the one for HL / -BC gets
nothing). Each of the others is named from what it does: print_a_in_decimal,
print_a_in_hex, print_hex_digit, write_a_in_hex, write_hex_digit,
print_hl_in_decimal. Reading the digits at HL gets 'Read a hex number from
the text at HL into DE, leaving HL at the character after it', named
read_hex_number."""

from commands import *
import spectrum

load(0x8000, "orig/digits_z80.orig", "z80", "48a9f44849338a8fd3870b098ffe2231")
spectrum.spectrum48()

entry(0x8000, "start")

go()
