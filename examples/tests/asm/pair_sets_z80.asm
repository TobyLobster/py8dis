; Register pairs known to be one of a few values (November 2026), for
; pair_sets_z80 (see its control file). Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/pair_sets_z80.orig pair_sets_z80.asm
;
; (It isn't meant to do anything useful when run.)

flag = $9000                        ; (not loaded: so what's read there isn't known)

    ORG $8000

start:
    ld hl,$4000
    call clear_screen
    ld hl,$5800
    call clear_screen
    call copy
    call swapped
    ret

; 1. Called with HL $4000 or $5800: the 'On Entry' note says so
clear_screen:
    ld (hl),0
    ret

; 2. BC is 16 or 32 where the two ways join, so the LDIR copies 16 or 32
;    bytes
copy:
    ld a,(flag)
    and a
    ld bc,16
    jr z,copy_count_known
    ld bc,32
copy_count_known:
    ld hl,$6000
    ld de,$7000
    ldir
    ret

; 3. HL is $1000 or $2000 after the join, then $1001 or $2001 (INC HL), and
;    after EX DE,HL it's DE that's one of them, as the 'On Entry' note of
;    the subroutine called says
swapped:
    ld a,(flag)
    and a
    ld hl,$1000
    jr z,swapped_known
    ld hl,$2000
swapped_known:
    inc hl
    ex de,hl
    call use_de
    ret

use_de:
    ld a,(de)
    ret
