; Tables in Z80 code that the control file marks itself (December 2026), for
; marked_tables_z80 (see its control file): py8dis still finds them from the
; code, so the 'ld rr,nn' that loads each one's address is written as its
; label. Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/marked_tables_z80.orig marked_tables_z80.asm
;
; (It isn't meant to do anything useful when run.)

index = $9000                       ; (not loaded: so what's read there isn't known)

    ORG $8000

start:
    call case1
    call case2
    call case3
    call case4
    ret

; 1. A jump table of words, which the control file marks with code_ptr() and
;    names: A is 0 to 3 (from 'and 3'), doubled
case1:
    ld a,(index)
    and 3
    add a,a
    ld e,a
    ld d,0
    ld hl,jumps
    add hl,de
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    jp (hl)

jumps:
    defw routine1, routine2, routine3, routine4

routine1:
    ld b,1
    ret
routine2:
    ld b,2
    ret
routine3:
    ld b,3
    ret
routine4:
    ld b,4
    ret

; 2. A jump table of one-byte offsets, which the control file marks without
;    a name: A is 2 to 4 (from 'cp 2 : ret c' and 'cp 5 : ret nc'), so the
;    address loaded is 2 before the table's, and is written as 'label - 2'
;    (it's the end of the code before)
case2:
    ld a,(index)
    cp 2
    ret c
    cp 5
    ret nc
    ld e,a
    ld d,0
    ld hl,offsets - 2
    add hl,de
    ld e,(hl)
    add hl,de
    jp (hl)

offsets:
    defb routine5 - $
    defb routine6 - $
    defb routine7 - $

routine5:
    ld c,5
    ret
routine6:
    ld c,6
    ret
routine7:
    ld c,7
    ret

; 3. A table of bytes, which the control file marks with byte() and names: A
;    is 0 to 7 (from 'and 7')
case3:
    ld a,(index)
    and 7
    ld c,a
    ld b,0
    ld hl,masks
    add hl,bc
    ld a,(hl)
    ret

masks:
    defb 1, 2, 4, 8, 16, 32, 64, 128

; 4. A table of bytes that py8dis marks itself, with A 1 to 3 (from 'cp 1 :
;    ret c' and 'cp 4 : ret nc'): the address loaded is 1 before the table's
;    (the RET before it), so it's written as 'label - 1'
case4:
    ld a,(index)
    cp 1
    ret c
    cp 4
    ret nc
    ld c,a
    ld b,0
    ld hl,bytes - 1
    add hl,bc
    ld a,(hl)
    ret

bytes:
    defb 10, 20, 30
