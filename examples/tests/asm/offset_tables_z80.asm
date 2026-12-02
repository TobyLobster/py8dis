; Tables of one-byte offsets in Z80 code (November 2026), for
; offset_tables_z80 (see its control file): each entry is the offset from
; itself to where it points, found from 'ld e,(hl) : add hl,de' (as in the ZX
; Spectrum's ROM). Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/offset_tables_z80.orig offset_tables_z80.asm
;
; (It isn't meant to do anything useful when run.)

index = $9000                       ; (not loaded: so what's read there isn't known)

    ORG $8000

start:
    call case1
    call case2
    call case3
    call case4
    call case5
    call case6
    call case6b
    call case7
    call fetch
    ret

; 1. A jump table of offsets, with JP (HL): A is 0 to 3 (from 'and 3')
case1:
    ld a,(index)
    and 3
    ld e,a
    ld d,0
    ld hl,table1
    add hl,de
    ld e,(hl)
    add hl,de
    jp (hl)

table1:
    defb routine1 - $               ; (one to a line: '$' is the line's address)
    defb routine2 - $
    defb routine3 - $
    defb routine4 - $

routine1:
    ld a,1
    ret
routine2:
    ld a,2
    ret
routine3:
    ld a,3
    ret
routine4:
    ld a,4
    ret

; 2. The address pushed, then something else, then RET (as the Spectrum's
;    editing keys do): A is 5 to 7, from 'cp 5 : ret c' and 'cp 8 : ret nc',
;    and the table's address is 5 before it
case2:
    ld a,(index)
    cp 5
    ret c
    cp 8
    ret nc
    ld c,a
    ld b,0
    ld hl,table2 - 5
    add hl,bc
    ld c,(hl)
    add hl,bc
    push hl
    ld hl,(index)
    ret

table2:
    defb routine5 - $
    defb routine6 - $
    defb routine7 - $

routine5:
    ld b,5
    ret
routine6:
    ld b,6
    ret
routine7:
    ld b,7
    ret

; 3. The address pushed, then a jump to a subroutine, which returns to it
;    (as the Spectrum's control characters do): A is 0 or 1. (The subroutine
;    is called from elsewhere too, so the table is found from the jump, not
;    from its RET)
case3:
    ld a,(index)
    and 1
    ld e,a
    ld d,0
    ld hl,table3
    add hl,de
    ld e,(hl)
    add hl,de
    push hl
    jp fetch

table3:
    defb routine8 - $
    defb routine9 - $

routine8:
    ld c,8
    ret
routine9:
    ld c,9
    ret

; 4. A table of offsets to data, read through: A is 0 to 2 (from 'cp 3 : ret
;    nc')
case4:
    ld a,(index)
    cp 3
    ret nc
    ld e,a
    ld d,0
    ld hl,table4
    add hl,de
    ld e,(hl)
    add hl,de
    ld a,(hl)
    ret

table4:
    defb data1 - $
    defb data2 - $
    defb data3 - $

data1:
    defb 10
data2:
    defb 20, 21
data3:
    defb 30, 31, 32

; 5. As the Spectrum's parameter classes: C is a copy of A, so it's 0 to 31
;    after 'cp $20 : ret nc', as A is, though the table has only 3 entries:
;    it ends where its first entry points, which is where the code starts
case5:
    ld a,(index)
    ld c,a
    cp $20
    ret nc
    ld hl,table5
    ld b,0
    add hl,bc
    ld c,(hl)
    add hl,bc
    push hl
    ret

table5:
    defb routine10 - $
    defb routine11 - $
    defb routine12 - $

routine10:
    ld d,10
    ret
routine11:
    ld d,11
    ret
routine12:
    ld d,12
    ret

; 6. As the Spectrum's commands' offsets to their parameter tables: A is 0 to
;    2 after 'sub $fd' and 'jp c' (it was $fd to $ff), and the entry is read
;    through in the code that a jump goes to, which another way into doesn't
;    know HL
case6:
    ld a,(index)
    sub $fd
    jp c,fetch
    ld c,a
    ld b,0
    ld hl,table6
    add hl,bc
    ld c,(hl)
    add hl,bc
    jr read6

case6b:
    ld hl,(index)
read6:
    ld a,(hl)
    ret

table6:
    defb data4 - $
    defb data5 - $
    defb data6 - $

data4:
    defb 40
data5:
    defb 50, 51
data6:
    defb 60, 61, 62

; 7. A jump table of offsets whose index isn't known: it isn't marked, but a
;    note gives the control file lines that would mark the entries it seems
;    to have (2: the third would be where the first points)
case7:
    ld a,(index)
    ld e,a
    ld d,0
    ld hl,table7
    add hl,de
    ld e,(hl)
    add hl,de
    jp (hl)

table7:
    defb routine13 - $
    defb routine14 - $

routine13:
    ld e,13
    ret
routine14:
    ld e,14
    ret

fetch:
    ld a,(index)
    ret
