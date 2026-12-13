; Small counted loops (December 2026), for python/count_loops.py: loops
; that call subroutines a number of times (with the count known, or said by
; the register or byte that counts), the counter kept by the subroutines or
; saved round them; calls with A the same each time or from a table; loops
; that print a character, or from a buffer; a subroutine called with the
; counter in A, or with A stepped each time round, or reading the byte that
; counts; loops that add a value to A, or divide A by subtracting; loops
; that shift a number a
; number of places; runs of bytes of memory pushed and pulled (a number's
; bytes by its name); and a loop
; forever. Some are rightly not commented: a subroutine that changes the
; counter, one that writes the byte that counts, and a loop that does more
; than call. Assemble with:
;
;   acme -o ../orig/count_loops.orig count_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

oswrch = $ffee
osbyte = $fff4

count = $70
lo = $71
hi = $72
save0 = $73
save1 = $74
save2 = $75
other = $76
ptr_lo = $77
ptr_hi = $78
buffer = $0900

    * = $2000

start
    ; 1. 'Call draw_row 8 times, with X from 8 down to 1' (draw_row reads X)
    ldx #8
loop1
    jsr draw_row
    dex
    bne loop1

    ; 2. 'Call quiet 5 times' (Y from 4 down to 0, with BPL)
    ldy #4
loop2
    jsr quiet
    dey
    bpl loop2

    ; 3. 'Call quiet 10 times' (a byte of memory counts)
    lda #10
    sta count
loop3
    jsr quiet
    dec count
    bne loop3

    ; 4. X saved round a subroutine that changes it: 'Call clobber_x 3 times'
    ldx #3
loop4
    txa
    pha
    jsr clobber_x
    pla
    tax
    dex
    bne loop4

    ; 5. Not commented: the subroutine changes X, the counter
    ldx #3
loop5
    jsr clobber_x
    dex
    bne loop5

    ; 6. Two subroutines: 'Call quiet then draw_row, 4 times, with X from 4
    ; down to 1'
    ldx #4
loop6
    jsr quiet
    jsr draw_row
    dex
    bne loop6

    ; 7. The same one twice: 'Call quiet 8 times'
    ldy #4
loop7
    jsr quiet
    jsr quiet
    dey
    bne loop7

    ; 8. A from a table in the binary: 'Call show 4 times, with A from the
    ; 4 bytes at table (last first)'
    ldx #3
loop8
    lda table,x
    jsr show
    dex
    bpl loop8

    ; 9. Characters from a buffer that isn't in the binary: 'Print the 12
    ; characters at buffer'
    ldx #0
loop9
    lda buffer,x
    jsr oswrch
    inx
    cpx #12
    bne loop9

    ; 10. A the same each time: 'Call show 6 times, with A = $15'
    ldy #6
loop10
    lda #21
    ldx #0
    jsr show
    dey
    bne loop10

    ; 10a. Not commented: OSBYTE may change Y, the counter
    ldy #6
loop10a
    lda #21
    ldx #0
    jsr osbyte
    dey
    bne loop10a

    ; 11. Not commented: the subroutine writes the byte that counts
    lda #4
    sta count
loop11
    jsr clobber_count
    dec count
    bne loop11

    ; 12. Shifts: 'Shift A right 4 places', 'Shift lo (16 bits) left 3
    ; places' and 'Shift hi:lo:A (24 bits) right 2 places'
    lda lo
    ldy #4
loop12
    lsr
    dey
    bne loop12
    ldx #3
loop13
    asl lo
    rol hi
    dex
    bne loop13
    ldx #2
loop14
    lsr hi
    ror lo
    ror
    dex
    bne loop14

    ; 13. Not commented: a shift that doesn't start with ASL or LSR (the
    ; carry comes in from outside)
    ldx #2
loop15
    rol lo
    dex
    bne loop15

    ; 14. Bytes of memory pushed and pulled: 'Push save0 to save2, lo and
    ; other onto the stack', and the reverse
    lda save0
    pha
    lda save1
    pha
    lda save2
    pha
    lda lo
    pha
    lda other
    pha
    jsr quiet
    pla
    sta other
    pla
    sta lo
    pla
    sta save2
    pla
    sta save1
    pla
    sta save0
    jsr counts_not_known
    jsr prints
    ; 15. 'Loop forever'
hang
    jmp hang

counts_not_known
    ; 16. Counts not known coming in: 'Call quiet X times (0 for 256)',
    ; 'Call quiet Y+1 times', 'Call quiet 10-X times', 'Call quiet N times,
    ; N being count (0 for 256)' and 'Call draw_row X times, with X counting
    ; down to 1 (0 for 256)'
    ldx count
loop16
    jsr quiet
    dex
    bne loop16
    ldy count
loop17
    jsr quiet
    dey
    bpl loop17
    ldx count
loop18
    jsr quiet
    inx
    cpx #10
    bne loop18
loop19
    jsr quiet
    dec count
    bne loop19
    ldx other
loop20
    jsr draw_row
    dex
    bne loop20
    ; 17. Shifts by a count not known: 'Shift lo (16 bits) left X places (0
    ; for 256)', and (after 'beq', so X isn't 0) 'Shift A right X places'
    ldx count
loop21
    asl lo
    rol hi
    dex
    bne loop21
    lda hi
    ldx other
    beq skip
loop22
    lsr
    dex
    bne loop22
skip
    rts

prints
    ; 18. A character a number of times not known: 'Print "*", X times (0
    ; for 256)' and 'Print Y+1 spaces'
    ldx count
loop23
    lda #'*'
    jsr oswrch
    dex
    bne loop23
    ldy other
loop24
    lda #' '
    jsr oswrch
    dey
    bpl loop24
    ; 19. A set up before the loop: 'Print "-", X times (0 for 256)', before
    ; the 'lda #'-''
    ldx count
    lda #'-'
loop25
    jsr oswrch
    dex
    bne loop25
    ; 20. The counter in A for the subroutine: 'Call show 4 times, with A
    ; from $10 up to $13'
    ldy #$10
loop26
    tya
    pha
    jsr show
    pla
    tay
    iny
    cpy #$14
    bne loop26
    ; 21. A number's bytes, named as its: 'Push ptr onto the stack', 'Pull
    ; ptr from the stack'
    lda ptr_hi
    pha
    lda ptr_lo
    pha
    jsr quiet
    pla
    sta ptr_lo
    pla
    sta ptr_hi
    ; 22. A stepped each time round: 'Call show 3 times, with A = $9f, $bf
    ; and $df'
    ldx #3
    lda #$9f
loop_a_step
    jsr show
    clc
    adc #$20
    dex
    bne loop_a_step
    ; 23. A byte of memory that counts, which the subroutine reads: 'Call
    ; use_count 4 times, with count from 1 up to 4'
    lda #1
    sta count
loop_count_read
    jsr use_count
    inc count
    lda count
    cmp #5
    bne loop_count_read
    ; 24. A value added to A a number of times: 'Add lo to A Y times (0 for
    ; 256)' (A isn't known coming in: if it were, 'Set A to 5 + lo * Y')
    lda hi
    ldy count
loop_add
    clc
    adc lo
    dey
    bne loop_add
    ; 25. A divided by subtracting: 'Divide A by 10, adding the quotient
    ; to Y and leaving the remainder in A'
    ldy #0
loop_divide
    cmp #10
    bcc divided
    iny
    sbc #10
    bcs loop_divide
divided
    sta lo
    ; 26. And with the subtraction first: 'Divide A by hi, adding the
    ; quotient to other (A is left as the remainder less hi)'
loop_divide2
    sec
    sbc hi
    bcc divided2
    inc other
    jmp loop_divide2
divided2
    rts

draw_row
    lda table,x
    sta $3000,x
    rts

quiet
    lda #0
    sta $3100
    rts

clobber_x
    ldx #0
    stx $3101
    rts

clobber_count
    lda #0
    sta count
    rts

show
    sta $3102
    rts

use_count
    lda count
    sta $3103
    rts

table
    !byte 1, 2, 3, 4, 5, 6, 7, 8, 9
