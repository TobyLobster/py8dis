"""Random number generators (see asm/random_numbers.asm), which
random6502.py finds by running them and comments, e.g. 'Step the random
number generator in seed to seed+2 (a 24-bit shift register), and set A to
seed', '... with its taps in taps to taps+2', '..., as BBC BASIC's RND
does (32 steps of a 33-bit shift register)'; a subroutine that is one is
named next_random. A plain shift, and one that adds too, aren't
commented."""

from commands import *

load(0x2000, "orig/random_numbers.orig", "6502", "cb9b8a0afa9fdf50a41ab170c1f4a1b3")
entry(0x2000, "start")
label(0x000d, "rnd")
label(0x0070, "seed")
label(0x0074, "galois")
label(0x0078, "taps")
label(0x007c, "other")
label(0x0080, "counter")
go()
