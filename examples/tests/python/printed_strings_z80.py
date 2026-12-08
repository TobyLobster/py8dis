"""Text that ZX Spectrum code prints, shown as strings (see
asm/printed_strings_z80.asm), with spectrum.spectrum48(): the messages that
loops and calls print from the binary are strings, a line at a time, with
their line endings and the byte that ends them ('db "Hello", $0d, 0'), the
last character written with bit 7 set ("db "Don", $80 + 'e'"), from
PR-STRING and PO-MSG too ("db "tw", $80 + 'o'"), and split at a label. A
message with AT in it stays as it is. The routine that prints the string at
HL is recognised by running it, 'Print the string at HL, up to a 0', and
named print_string."""

from commands import *
import spectrum

load(0x8000, "orig/printed_strings_z80.orig", "z80", "5522ad3de7888f612f102bbb4b766c92")
spectrum.spectrum48()

entry(0x8000, "start")
label(0x8077, "bye")

go()
