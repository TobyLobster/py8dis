; What subroutines leave behind (November 2026), for subroutine_summaries
; (see its control file): what's known after a JSR, from what the subroutine
; doesn't change and what's known at all its returns, and its 'On Exit'
; notes for what callers rely on (and where: see the control file). Assemble
; with:
;
;   acme -o ../orig/subroutine_summaries.orig subroutine_summaries.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    ; 1. clear_carry always returns with the carry clear, and doesn't change
    ;    X: so X is still 4 after the call, and the BCC always branches.
    ;    Its 'On Exit' notes say both (the code after the call uses both),
    ;    but not that it leaves Y alone, since nothing uses that
    ldx #4
    ldy #6
    jsr clear_carry
    stx $70                 ; X=4
    bcc +                   ; ALWAYS branch
+
    ; 2. get_flag returns with A 0 or $80 (from both returns), so after it
    ;    the low bits of A are known: AND #$7f gives 0
    jsr get_flag
    and #$7f                ; A=0
    sta $71

    ; 3. tail_call jumps to clear_carry, so what it leaves is what that
    ;    leaves: the carry is clear after it too
    jsr tail_call
    bcc +                   ; ALWAYS branch
+
    ; 4. drop_return throws its return address away (PLA : PLA), so a call
    ;    to it doesn't return here: nothing is known after it
    ldx #9
    jsr calls_drop_return
    stx $72                 ; (X isn't known)

    ; 5. save_all saves the flags, A, X and Y on the stack (X and Y
    ;    through A) and gets them back before it returns, so they're all
    ;    as they were after the call. Its 'On Exit' notes say so on one
    ;    line: 'A, X, Y and C are preserved'
    lda #1
    ldx #2
    ldy #3
    clc
    jsr save_all
    sta $75                 ; A=1
    stx $76                 ; X=2
    sty $77                 ; Y=3
    bcc +                   ; ALWAYS branch
+
    ; 6. change_saved_a changes the A it saved, on the stack, before
    ;    pulling it: so A isn't as it was after the call
    lda #1
    jsr change_saved_a
    sta $78                 ; (A isn't known)

    ; 7. clc_only returns with the carry clear, and doesn't change X or Y.
    ;    The BCC after the call is always taken, so the STY after it never
    ;    runs after the call: the 'On Exit' notes say what the code at the
    ;    branch's target uses (C and X), but not Y
    ldx #5
    ldy #7
    jsr clc_only
    bcc +                   ; ALWAYS branch
    sty $79
+   stx $7a

    ; 8. keeps_flags doesn't change the flags. After the call they're saved
    ;    with PHP and got back with PLP, and then only the carry is used:
    ;    so the 'On Exit' notes say C is preserved, but not the other flags
    ;    that PHP saves
    jsr keeps_flags
    php
    sei
    plp
    bcc +
    nop
+
    ; 9. sets_a doesn't change Y, and the code after the call doesn't read
    ;    Y, but the subroutine it calls next, stores_y, does (it doesn't
    ;    change it either): so the 'On Exit' notes say Y is preserved
    ldy #2
    jsr sets_a
    jsr stores_y
    rts

clear_carry
    lda $73
    beq +
    clc
    rts
+
    clc
    rts

get_flag
    lda $74
    bmi +
    lda #0
    rts
+
    lda #$80
    rts

tail_call
    ldy #1
    jmp clear_carry

calls_drop_return
    jsr drop_return
    ldx #2
    rts

drop_return
    pla
    pla
    rts

save_all
    php
    pha
    txa
    pha
    tya
    pha
    lda $79
    tax
    tay
    sec
    pla
    tay
    pla
    tax
    pla
    plp
    rts

change_saved_a
    pha
    lda #7
    tsx
    sta $0101,x
    pla
    rts

clc_only
    clc
    rts

keeps_flags
    nop
    rts

sets_a
    lda #1
    rts

stores_y
    sty $7c
    rts
