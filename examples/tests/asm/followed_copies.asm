; Loops that copy or fill memory (December 2026), for python/followed_copies.py:
; shapes the copy and fill snippets (snippets6502.py) don't match, which
; combineloops6502.py follows and comments: zero page operands, both through
; pointers, two copies in one loop, two index registers, a register not
; known coming in counting up, a count to a byte in memory, copying until a
; byte is a value (included or not), fills with a byte from memory, two
; pages in one loop (one run), bytes swapped, pages cleared in one loop
; that overlap (as few runs as they make), bytes from part way into a run
; (the operand written as the first byte less the difference), and bytes
; below an index not known coming in.
; Loops the snippets or the page copy idiom comment keep their comments, as
; does a subroutine recognised as a whole (a string copy), and one loop with
; too much not known isn't commented. Assemble with:
;
;   acme -o ../orig/followed_copies.orig followed_copies.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

workspace = $70
src = $80
dst = $82
fill_byte = $84
end_index = $85

    * = $2000

start
    jsr to_zero_page
    jsr through_pointers
    jsr two_copies
    jsr two_registers
    jsr to_end_index
    jsr until_return
    jsr until_zero
    jsr clear_zero_page
    jsr fill_from_memory
    jsr snippet_copy
    jsr page_copy
    jsr until_nine
    jsr two_pages
    jsr swap
    jsr clear_pages
    rts

    ; 1. To zero page (the snippets want absolute operands)
to_zero_page
    ldx #7
loop1
    lda table1,x
    sta workspace,x
    dex
    bpl loop1
    rts

    ; 2. Both through pointers, 256 bytes
through_pointers
    ldy #0
loop2
    lda (src),y
    sta (dst),y
    iny
    bne loop2
    rts

    ; 3. Two copies in one loop
two_copies
    ldx #3
loop3
    lda table1,x
    sta buffer,x
    lda table2,x
    sta buffer+4,x
    dex
    bpl loop3
    rts

    ; 4. Two index registers, the copy reversed
two_registers
    ldx #0
    ldy #9
loop4
    lda table2,x
    sta buffer,y
    inx
    dey
    bpl loop4
    rts

    ; 5. X not known coming in (an entry point), counting up to 16
up_from_x
    lda table1,x
    sta buffer,x
    inx
    cpx #16
    bne up_from_x
    rts

    ; 6. Down to an index in memory
to_end_index
    ldy #32
loop6
    lda table1,y
    sta buffer,y
    dey
    cpy end_index
    bne loop6
    rts

    ; 7. Until a byte is 13, which is copied too: a subroutine recognised as a
    ; whole (see routines6502.py), which keeps its comment
until_return
    ldy #0
loop7
    lda (src),y
    sta (dst),y
    cmp #13
    beq done7
    iny
    bne loop7
done7
    rts

    ; 8. Until a byte is 0, which isn't
until_zero
    ldx #0
loop8
    lda message,x
    beq done8
    sta buffer,x
    inx
    bne loop8
done8
    rts

    ; 9. Clear zero page
clear_zero_page
    lda #0
    ldx #15
loop9
    sta workspace,x
    dex
    bpl loop9
    rts

    ; 10. Fill with a byte from memory
fill_from_memory
    lda fill_byte
    ldy #0
loop10
    sta (dst),y
    iny
    cpy #40
    bne loop10
    rts

    ; 11. One the copy snippet comments
snippet_copy
    ldx #8
loop11
    lda table1-1,x
    sta buffer-1,x
    dex
    bne loop11
    rts

    ; 12. Pages, which the page copy idiom comments
page_copy
    ldx #4
    ldy #0
loop12
    lda (src),y
    sta (dst),y
    iny
    bne loop12
    inc src+1
    inc dst+1
    dex
    bne loop12
    rts

    ; 13. Not commented: both X and the count not known (an entry point)
not_known
    lda table1,x
    sta buffer,x
    inx
    cpx end_index
    bne not_known
    rts

    ; 14. Until a byte is 9, which is copied too, in a subroutine that does
    ; more
until_nine
    ldx #0
loop14
    lda table1,x
    sta buffer,x
    cmp #9
    beq done14
    inx
    bne loop14
done14
    stx end_index
    rts

    ; 15. Two pages, a store for each: one run of 512 bytes
two_pages
    ldx #0
loop15
    lda $3000,x
    sta $4000,x
    lda $3100,x
    sta $4100,x
    inx
    bne loop15
    rts

    ; 16. Swapped
swap
    ldx #3
loop16
    lda table2,x
    pha
    lda buffer,x
    sta table2,x
    pla
    sta buffer,x
    dex
    bpl loop16
    rts

    ; 17. Pages cleared, one overlapping another, and two apart: two runs
    ; (more stores than the clear snippet takes)
clear_pages
    lda #0
    tay
loop17
    sta $3000,y
    sta $3100,y
    sta $3180,y
    sta $3400,y
    sta $3500,y
    iny
    bne loop17
    rts

    ; 18. Starting part way into the bytes: the operand written as the
    ; first byte less 12 ('sta buffer+4 - 12,y'), and the comment before
    ; the 'ldy #12' that starts it (entered from the control file)
part_way
    ldy #12
loop18
    lda (src),y
    sta buffer+4-12,y
    iny
    cpy #16
    bcc loop18
    rts

    ; 19. The bytes below an index not known coming in ('dex' first):
    ; 'l3006+X', not 'l3106+X' (entered from the control file)
below_x
    lda #9
    ldy #9
loop19
    dex
    sta $3010,x
    dey
    bpl loop19
    rts

table1
    !byte 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    !byte 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33
table2
    !byte $a0, $a1, $a2, $a3, $a4, $a5, $a6, $a7, $a8, $a9
message
    !text "HELLO", 0
buffer
