; What subroutines rely on at their start (November 2026), for
; subroutine_entries (see its control file): what's known at the start of a
; subroutine, from what's known at all the calls to it, and its 'On Entry'
; notes for what it reads; and how the code is followed for the notes
; (through a JMP, both ways at a branch, and back to the callers at an
; RTS). Assemble with:
;
;   acme -o ../orig/subroutine_entries.orig subroutine_entries.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    ; 1. Every call to print_digit has Y=0 first, so Y is 0 at its start,
    ;    and A is 1 or 2: its 'On Entry' notes say both (it reads both)
    ldy #0
    lda #1
    jsr print_digit
    ldy #0
    lda #2
    jsr print_digit

    ; 2. take_range is called with X from 0 to 9 and the carry clear
    ;    (after the guard)
    ldx $70
    cpx #10
    bcs +
    jsr take_range
+
    ; 3. in_table is called with the carry clear, but its address is also
    ;    in a table (which the control file writes as 'in_table'), so it
    ;    could be called from elsewhere: nothing is known at its start ('C is
    ;    an input')
    clc
    jsr in_table

    ; 4. declared is called with X=5, but the control file gives it an
    ;    entry(), so nothing is known at its start ('X is an input')
    ldx #5
    jsr declared

    ; 5. tests_bits reads X, but not A: BIT doesn't read A, and the BVC
    ;    after it reads V, which BIT sets from memory
    ldx #1
    lda #2
    jsr tests_bits

    ; 6. returns_x gives X back in A, which the code after the call
    ;    stores, so it reads X ('X: 3')
    ldx #3
    jsr returns_x
    sta $71

    ; 7. saves_a pushes A and pulls it back before it returns, so it
    ;    doesn't read A (only Y)
    lda #4
    ldy #5
    jsr saves_a

    ; 8. After the call to keeps_xy, the code goes on at the target of the
    ;    JMP, and both ways at the BEQ: X is stored after the JMP, and Y
    ;    only where the BEQ branches to, so its 'On Exit' notes say both
    ;    are preserved
    ldx #7
    ldy #8
    jsr keeps_xy
    jmp +
+
    stx $73
    beq +
    lda #0
    beq ++                  ; ALWAYS branch
+
    sty $74
++
    ; 9. passes_x_on leaves X as it was, and the code after the call to it
    ;    stores X: so keeps_x's 'On Exit' notes say X is preserved (the
    ;    code after the call to it goes on after the call to passes_x_on
    ;    when passes_x_on returns), but passes_x_on doesn't read X
    ldx #9
    jsr passes_x_on
    stx $75

    ; 10. saves_all saves the flags, A and X on the stack, reads A from
    ;     there, and gets them all back before it returns: so its 'On
    ;     Entry' notes say it reads A (but not the flags or X, which it only
    ;     saves), and its 'On Exit' notes that the carry is preserved, since
    ;     the code after the call reads it. (The BNE in it is always taken,
    ;     since ORA with a byte that isn't known leaves bit 6 of A set: so
    ;     it doesn't run on into next_routine with what it saved still on
    ;     the stack, which would leave nothing known after a call to it)
    lda #$41
    sec
    jsr saves_all
    bcc +
    nop
+
    jsr next_routine

    lda #0
    tax
    tay
    rts

print_digit
    sty $76
    clc
    adc #$30
    sta $77
    rts

take_range
    txa
    adc #1
    sta $78
    rts

in_table
    bcc +
    inc $79
+
    rts

declared
    stx $7a
    rts

tests_bits
    bit $7b
    bvc +
    stx $7c
+
    rts

returns_x
    txa
    rts

saves_a
    pha
    lda $7d
    ora #1
    sta $7d
    sty $7e
    pla
    rts

keeps_xy
    lda $7f
    rts

passes_x_on
    jsr keeps_x
    rts

keeps_x
    lda #0
    rts

saves_all
    php
    pha
    txa
    pha
    tsx
    lda $0102,x
    sta $80
    lda #$40
    ora $1000,x
    sta $81
    bne +                   ; ALWAYS branch
next_routine
    lda #0
    sta $82
    rts
+
    pla
    tax
    pla
    plp
    rts

table
    !word in_table
