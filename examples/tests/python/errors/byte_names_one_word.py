"""byte_names() with only one word (it needs one for each byte of a
number, low byte first)."""

from commands import *

load(0x2000, "orig/helloworld.orig", "6502")
byte_names("fraction")
go()
