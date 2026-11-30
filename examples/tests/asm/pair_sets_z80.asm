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
    call two_jump_tables
    call two_data_tables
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

; 4. HL is table_a or table_b, from before a call (which keeps HL), so the
;    run that jumps through it, after a label, doesn't see where it was set:
;    each of its values gives a jump table, indexed by A (0 or 1, from the
;    call), and both are marked
two_jump_tables:
    ld a,(flag)
    and a
    ld hl,table_a
    jr z,two_jump_tables_known
    ld hl,table_b
two_jump_tables_known:
    call get_index
    jr two_jump_tables_dispatch
two_jump_tables_dispatch:
    add a,a
    ld e,a
    ld d,0
    add hl,de
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    jp (hl)

table_a:
    defw target_a0
    defw target_a1
table_b:
    defw target_b0
    defw target_b1

target_a0:
    ld a,1
    ret
target_a1:
    ld a,2
    ret
target_b0:
    ld a,3
    ret
target_b1:
    ld a,4
    ret

; 5. Likewise, HL is bytes_a or bytes_b, and each is a table of 2 bytes,
;    indexed by DE (0 or 1)
two_data_tables:
    ld a,(flag)
    and a
    ld hl,bytes_a
    jr z,two_data_tables_known
    ld hl,bytes_b
two_data_tables_known:
    call get_index
    jr two_data_tables_read
two_data_tables_read:
    ld e,a
    ld d,0
    add hl,de
    ld a,(hl)
    ret

bytes_a:
    defb 10, 20
bytes_b:
    defb 30, 40

; A is 0 or 1, and HL is as it was
get_index:
    ld a,(flag)
    and a
    ld a,0
    ret z
    ld a,1
    ret
