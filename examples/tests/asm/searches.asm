; Loops that search (December 2026), for python/searches.py, which
; search6502.py comments where the snippets' search loop doesn't: a compare
; with a byte of memory, two index registers, a mask, every 3rd byte, a byte
; that ends what's searched, two values, a branch back that's the test, and
; what's looked for loaded each time round, and what's in A coming in, by
; the value it's known to hold, and leaving on one compare two ways (less,
; or equal). One that stores rightly isn't commented.
; Assemble with:
;
;   acme -o ../orig/searches.orig searches.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

ptr = $70
key = $72
found = $73

    * = $2000

start
    ; 1. 'Search 6 bytes from table for key'
    ldy #0
loop1
    lda table,y
    cmp key
    beq found1
    iny
    cpy #6
    bne loop1
found1
    ; 2. 'Search 8 bytes from table (last byte first) for key'
    ldx #7
loop2
    lda table,x
    cmp key
    beq found2
    dex
    bpl loop2
found2
    ; 3. 'Search the bytes from (ptr)+2 (every 3rd byte) for key, up to a 0'
    ldy #2
loop3
    lda (ptr),y
    beq found3
    cmp key
    beq found3
    iny
    iny
    iny
    bne loop3
found3
    ; 4. Two index registers and a mask: 'Search 7 bytes from table+1 (last
    ; byte first) for a byte whose bits $aa are $28'
    ldy #0
    ldx #7
loop4
    lda table,x
    and #$aa
    cmp #$28
    beq found4
    dex
    iny
    cpy #7
    bne loop4
found4
    ; 5. Two values, and no count: 'Search the bytes from text for 'A' or
    ; 'B''
    ldx #0
loop5
    lda text,x
    cmp #'A'
    beq found5
    cmp #'B'
    beq found5
    inx
    jmp loop5
found5
    ; 6. The branch back is the test: 'Search the bytes from table+9 down
    ; for A'
    lda key
    ldx #10
loop6
    dex
    cmp table,x
    bne loop6
    ; 7. What's looked for loaded each time round: 'Search 4 bytes from
    ; table for key'
    ldy #0
loop7
    lda key
    cmp table,y
    beq found7
    iny
    cpy #4
    bcc loop7
found7
    ; 8. Not commented: it stores
    ldy #0
loop8
    lda table,y
    sta found
    cmp key
    beq found8
    iny
    cpy #4
    bne loop8
found8
    ; 9. What's looked for is in A coming in, and known: 'Search the bytes
    ; from (ptr)+1 for cr' (the control file names the constant)
    ldy #0
    lda #13
loop9
    iny
    cmp (ptr),y
    bne loop9
    ; 10. Out on one compare two ways (BCC and BEQ): 'Search 9 bytes from
    ; table for a byte of A or more'
    lda key
    ldy #0
loop10
    cmp table,y
    bcc found10
    beq found10
    iny
    cpy #9
    bcc loop10
found10
    ; 11. The same, with each byte compared with a byte of memory: 'Search
    ; 9 bytes from table for a byte of key or less' (a label in the comment,
    ; named once the trace is done)
    ldy #0
loop11
    lda table,y
    cmp key
    bcc found11
    beq found11
    iny
    cpy #9
    bne loop11
found11
    rts

table
    !byte 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
text
    !text "Hello, World", 0
