"""Random number generators (see asm/random_numbers.asm), which
random6502.py finds by running them and comments, e.g. 'Step the random
number generator in seed to seed+2 (a 24-bit shift register), and set A to
seed', '... with its taps in taps to taps+2', '..., as BBC BASIC's RND
does (32 steps of a 33-bit shift register)'; a subroutine that is one is
named next_random. A call of one that leaves a byte of its state in A,
masked with 'and #n' (n one less than a power of two), is 'Set A to a
random number from 0 to 7', narrowed by tests that go back to the call:
'Set A to a random number from 1 to 9'. A plain shift, one that adds too,
and a mask that isn't a run of low bits, aren't commented."""

from commands import *

load(0x2000, "orig/random_numbers.orig", "6502", "28fb26a2127b748faf17f3e147a6a04d")
entry(0x2000, "start")
label(0x000d, "rnd")
label(0x0070, "seed")
label(0x0074, "galois")
label(0x0078, "taps")
label(0x007c, "other")
label(0x0080, "counter")
go()
