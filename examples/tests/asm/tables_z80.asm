; Tables in Z80 code (November 2026), for tables_z80 (see its control file)
; and the warning test jump_table_suggestions_z80: jump tables, found from
; how the code works out the address it jumps to, and marked where what the
; index can be is known; and tables of data that the code indexes.
; Assemble with: z88dk-z80asm -mz80 -b -o../orig/tables_z80.orig tables_z80.asm
;
; (It isn't meant to do anything useful when run.)

index = $9000                       ; (not loaded: so what's read there isn't known)

    ORG $8000

start:
    call case1
    call case2
    call case3a
    call case3b
    call case4
    call case5
    ret

; 1. A table of words, with JP (HL): A is less than 3 (from 'cp 3 : ret
;    nc'), so the table has 3 entries
case1:
    ld a,(index)
    cp 3
    ret nc
    add a,a
    ld e,a
    ld d,0
    ld hl,table1
    add hl,de
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    jp (hl)

table1:
    defw routine1, routine2, routine3

; 2. A table split into low and high bytes, read through IX, with 'push hl
;    : ret': A is 0 to 3 (from 'and 3')
case2:
    ld a,(index)
    and 3
    ld e,a
    ld d,0
    ld ix,table2_low
    add ix,de
    ld l,(ix+0)
    ld ix,table2_high
    add ix,de
    ld h,(ix+0)
    push hl
    ret

table2_low:
    defb routine4 & $ff, routine5 & $ff, routine6 & $ff, routine7 & $ff
table2_high:
    defb routine4 >> 8, routine5 >> 8, routine6 >> 8, routine7 >> 8

; 3. Two ways into the same jump, with 'ex (sp),hl : ret', each with a table
;    of its own: one with A less than 2, the other with A less than 3
case3a:
    ld a,(index)
    cp 2
    ret nc
    push hl
    ld hl,table3a
    jr dispatch3
case3b:
    ld a,(index)
    cp 3
    ret nc
    push hl
    ld hl,table3b
dispatch3:
    add a,a
    ld c,a
    ld b,0
    add hl,bc
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    ex (sp),hl
    ret

table3a:
    defw routine1, routine2
table3b:
    defw routine3, routine4, routine5

; 4. A table whose index isn't known: not marked, but the warning test
;    gives the control file lines that would mark the 2 entries it seems to
;    have (the bytes after them aren't the addresses of code)
case4:
    ld a,(index)
    add a,a
    ld e,a
    ld d,0
    ld hl,table4
    add hl,de
    ld e,(hl)
    inc hl
    ld d,(hl)
    ex de,hl
    jp (hl)

table4:
    defw routine6, routine7

; 5. Tables of data: 8 bytes indexed by BC (from 'and 7'), 4 words indexed
;    by DE (from 'and 3 : add a,a'), and 5 bytes written through IX (from
;    'cp 5 : ret nc')
case5:
    ld a,(index)
    and 7
    ld c,a
    ld b,0
    ld hl,masks
    add hl,bc
    ld a,(hl)
    ld (index),a
    ld a,(index)
    and 3
    add a,a
    ld e,a
    ld d,0
    ld hl,words
    add hl,de
    ld e,(hl)
    inc hl
    ld d,(hl)
    ld (index),de
    ld a,(index)
    cp 5
    ret nc
    ld e,a
    ld d,0
    ld ix,buffer
    add ix,de
    ld (ix+0),a
    ret

masks:
    defb $80, $40, $20, $10, 8, 4, 2, 1
words:
    defw $1234, $5678, $9abc, $def0
buffer:
    defb 0, 0, 0, 0, 0
    defm "The end"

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
routine5:
    ld a,5
    ret
routine6:
    ld a,6
    ret
routine7:
    ld a,7
    ret

; 6. (At the end, so the addresses above don't move: the control file gives
;    it as an entry point.) A table of pointers to messages, an entry of
;    which is read and then used as a pointer: A is 0 to 3 (from 'and 3')
case6:
    ld a,(index)
    and 3
    add a,a
    ld e,a
    ld d,0
    ld hl,messages
    add hl,de
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    ld a,(hl)
    ld (index),a
    ret

messages:
    defw message0, message1, message2, message3
message0:
    defm "Zero", 0
message1:
    defm "One", 0
message2:
    defm "Two", 0
message3:
    defm "Three", 0
