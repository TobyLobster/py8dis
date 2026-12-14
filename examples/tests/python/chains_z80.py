"""Z80 chains of compares and loops that call subroutines (see
asm/chains_z80.asm), with spectrum.spectrum48(): 'cp n' followed by JR Z,
JP Z or RET Z ('If A is 1 go to one, if 2 go to two, if 3 return,
otherwise go to other'), values going to the same place said together
('If A is $61, $65 or $69 go to vowel, otherwise go to consonant'), a
ladder of cases inline (labels made for them), a chain that only sets A
('Set A to $15 if A is 1, $2a if 2 or 3, $3f otherwise, then return'), and
one ending with RET NZ ('..., if 3 go on, otherwise return'); not two
compares. DJNZ loops that call subroutines: 'Call changes_b 8 times' (BC
saved round the call), 'Print B spaces (0 for 256)' (RST $10 with A a
space, B not known), 'Call keeps_b B times, with A = 7' (A from before
the loop; B isn't 0) and 'Call keeps_b then keeps_b_2, 3 times'; not a
loop whose subroutine changes B."""

from commands import *
import spectrum

load(0x8000, "orig/chains_z80.orig", "z80", "7b7500ffae3d933c76a82e7b494bb098")
spectrum.spectrum48()

entry(0x8000, "start")
label(0x8050, "chain")
label(0x805f, "same_place")
label(0x806d, "ladder")
label(0x808a, "chosen")
label(0x809f, "too_short")
label(0x80a8, "return_otherwise")
label(0x80b6, "saves_b")
label(0x80c0, "spaces")
label(0x80c9, "with_a")
label(0x80d4, "two_calls")
label(0x80df, "not_saved")
label(0x80e7, "changes_b")
label(0x80ea, "keeps_b")
label(0x80ee, "keeps_b_2")
label(0x8043, "one")
label(0x8046, "two")
label(0x8049, "other")
label(0x804c, "consonant")
label(0x806b, "vowel")
label(0x804f, "done")
label(0x80f3, "store")

go()
