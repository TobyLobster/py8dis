; Loops that combine bytes of memory, or add them up (December 2026), for
; python/combine_loops.py: combineloops6502.py follows each and comments what
; it does, e.g. 'Exclusive-OR 8 bytes from (src) onto (dst)' (drawing a
; sprite), with a count or index not known coming in ('X+1 bytes', '(dst)+Y',
; 'N bytes, N being count'), every 8th byte, a value (EOR, AND, ORA, and
; 'Invert' for EOR &FF), bytes masked with a value, a mask then OR, and sums
; and exclusive-ORs into A or a byte of memory, whole pages (the pointer's
; high byte going up a page at a time), and an index from memory. Not
; commented: a loop that changes its pointer otherwise, a loop with a JSR,
; and one that uses a byte twice. Assemble with:
;
;   acme -o ../orig/combine_loops.orig combine_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

src = $70
dst = $72
mask = $74
count = $76
sum = $77
zpblock = $78

    * = $2000

start
    ; 1. Exclusive-OR 8 bytes from (src) onto (dst)
    ldy #7
loop1
    lda (src),y
    eor (dst),y
    sta (dst),y
    dey
    bpl loop1

    ; 2. X+1 bytes, from where Y is (in a subroutine called with Y 0 or 8)
    ldy #0
    jsr eor_rows
    ldy #8
    jsr eor_rows

    ; 3. Every 8th byte with a value
    ldy #23
    ldx #6
loop3
    lda (dst),y
    eor #$3c
    sta (dst),y
    tya
    clc
    adc #8
    tay
    dex
    bne loop3

    ; 4. Invert 16 bytes
    ldx #15
loop4
    lda table,x
    eor #$ff
    sta table,x
    dex
    bpl loop4

    ; 5. OR a table onto bytes in zero page
    ldx #3
loop5
    lda zpblock,x
    ora table,x
    sta zpblock,x
    dex
    bpl loop5

    ; 6. Bytes masked with a value
    ldy #7
loop6
    lda (src),y
    and #$0f
    eor (dst),y
    sta (dst),y
    dey
    bpl loop6

    ; 7. A mask, then OR
    ldy #7
loop7
    lda (dst),y
    and (mask),y
    ora (src),y
    sta (dst),y
    dey
    bpl loop7

    ; 8. A count in memory
    ldy #0
loop8
    lda (src),y
    eor (dst),y
    sta (dst),y
    iny
    dec count
    bne loop8

    ; 9. Sums: with the carries, by EOR, and into a byte of memory
    ldx #71
    lda #0
loop9
    adc table-1,x
    dex
    bne loop9
    ldy #0
    tya
loop10
    eor (src),y
    iny
    bne loop10
    ldx #3
loop11
    lda sum
    clc
    adc table,x
    sta sum
    dex
    bpl loop11

    ; 10. Whole pages: the pointer's high byte goes up a page at a time
    ldy #0
    ldx #4
loop15
    lda (dst),y
    eor #$7f
    sta (dst),y
    dey
    bne loop15
    inc dst+1
    dex
    bne loop15

    ; 11. An index from a byte of memory
    jsr nothing
    ldx #4
loop16
    ldy count
    lda (src),y
    eor (dst),y
    sta (dst),y
    inc count
    dex
    bne loop16

    ; Not commented: the pointer changes, a JSR, a byte twice
    ldy #0
    ldx #4
loop12
    lda (src),y
    eor (dst),y
    sta (dst),y
    inc dst
    dex
    bne loop12
    ldy #7
loop13
    lda (src),y
    jsr nothing
    eor (dst),y
    sta (dst),y
    dey
    bpl loop13
    ldy #7
loop14
    lda (src),y
    eor (dst),y
    sta (dst),y
    eor (mask),y
    sta (dst),y
    dey
    bpl loop14
nothing
    rts

eor_rows
    ldx count
loop2
    lda (dst),y
    eor (src),y
    sta (dst),y
    iny
    dex
    bpl loop2
    rts

table
    !fill 80, 0
