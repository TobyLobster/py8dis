; Loops in Z80 code (November 2026), for loops_z80 (see its control file):
; block instructions and DJNZ loops that copy, set, search or wait, with
; comments saying so, from what's known before them.
; Assemble with: z88dk-z80asm -mz80 -b -o../orig/loops_z80.orig loops_z80.asm
;
; (It isn't meant to do anything useful when run.)

buffer  = $9000                     ; (not loaded: RAM)
dest    = $9100
dest2   = $9200
count   = $9300
ptr     = $9302
key     = $9304

    ORG $8000

start:
    ; 1. LDIR, with everything known: 'Copy 8 bytes of memory from source to
    ;    dest' (and the 'ld hl' and 'ld de' are written with the labels)
    ld hl,source
    ld de,dest
    ld bc,8
    ldir
    ; 2. LDIR copying each byte to the next: 'Clear 16 bytes of memory from
    ;    buffer onwards' (the 'ld de' is written as 'buffer+1')
    ld hl,buffer
    ld de,buffer+1
    ld bc,15
    ld (hl),0
    ldir
    ; 3. The same, setting them to 255
    ld hl,buffer
    ld de,buffer+1
    ld bc,15
    ld (hl),$ff
    ldir
    ; 4. LDDR: 'Copy 8 bytes of memory ending at source+7 to those ending
    ;    at dest2+7, last byte first'
    ld hl,source+7
    ld de,dest2+7
    ld bc,8
    lddr
    ; 5. CPIR: 'Search 10 bytes from table for $5a'
    ld hl,table
    ld bc,10
    ld a,'Z'
    cpir
    ; 6. LDIR with the count not known: 'Copy BC bytes of memory from
    ;    source to dest'
    ld bc,(count)
    ld hl,source
    ld de,dest
    ldir
    ; 7. LDIR with nothing known: no comment
    ld hl,(ptr)
    ld de,(ptr)
    ld bc,(count)
    ldir
    ; 8. A DJNZ loop setting bytes through DE, which isn't known: 'Set 11
    ;    bytes of memory from DE onwards to 32'
    ld de,(ptr)
    ld b,11
    ld a,32
loop8:
    ld (de),a
    inc de
    djnz loop8
    ; 9. A DJNZ loop copying downwards
    ld hl,source+3
    ld de,dest+3
    ld b,4
loop9:
    ld a,(hl)
    ld (de),a
    dec hl
    dec de
    djnz loop9
    ; 10. A DJNZ loop searching for A: 'Search 8 bytes from table for A'
    ld hl,table
    ld a,(key)
    ld b,8
loop10:
    cp (hl)
    jr z,found10
    inc hl
    djnz loop10
found10:
    ; 11. A DJNZ loop swapping bytes: 'Swap 5 bytes of memory at DE with
    ;     those at HL'
    ld hl,(ptr)
    ld de,(ptr)
    ld b,5
loop11:
    ld a,(de)
    ld c,(hl)
    ld (hl),a
    ex de,hl
    ld (hl),c
    ex de,hl
    inc hl
    inc de
    djnz loop11
    ; 12. Waiting for interrupts: 'Wait for 50 interrupts'
    ld b,50
loop12:
    halt
    djnz loop12
    ; 13. A delay: 'Wait for 125 cycles'
    ld b,10
loop13:
    djnz loop13
    ; 14. A DJNZ loop that does something else: no comment
    ld a,(key)
    ld b,3
loop14:
    rlca
    djnz loop14
    ld (key),a
    ret

source:
    defb 1, 2, 3, 4, 5, 6, 7, 8
table:
    defm "ABCDEFGHIJ"
