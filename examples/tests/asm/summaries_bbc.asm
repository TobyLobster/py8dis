; Subroutines that leave the code in other ways than RTS (November 2026),
; for summaries_bbc (see its control file, which uses acorn.bbc()): what's
; known after a call to a subroutine with a BRK in it (on the BBC Micro, a
; BRK raises an error, which doesn't return), one that jumps to an OS
; routine or through a vector (taken to return to the caller), and one
; that calls a subroutine with a hook (going on where the hook says, or
; nowhere if it doesn't return). Assemble with:
;
;   acme -o ../orig/summaries_bbc.orig summaries_bbc.asm
;
; (It isn't meant to do anything useful when run.)

oswrch = $ffee

    * = $2000

start
    ; 1. raise_if_big raises an error with BRK when A is 10 or more, and
    ;    otherwise returns with the carry clear, not changing X: the BRK
    ;    doesn't return, so after the call X is still 3 and the BCC is
    ;    always taken
    ldx #3
    lda $70
    jsr raise_if_big
    stx $71                 ; X=3
    bcc +                   ; ALWAYS branch
    nop
+
    ; 2. print_char ends by jumping to OSWRCH, which preserves A, X and Y
    ;    (as acorn.bbc() declares), so after the call X is still 5
    ldx #5
    lda #$41
    jsr print_char
    stx $72                 ; X=5

    ; 3. via_vector jumps through a vector, to code that isn't known, which
    ;    is taken to return, changing everything: so set_y, which calls it,
    ;    is still understood, and Y is 9 after the call to set_y
    jsr set_y
    sty $73                 ; Y=9

    ; 4. greet calls print_inline, which prints the string after the JSR and
    ;    returns after it (the control file gives it a hook): so greet is
    ;    understood, and Y is 4 after the call to greet
    jsr greet
    sty $74                 ; Y=4

    ; 5. check calls fatal, which doesn't return (its hook says so), when
    ;    $75 is 0: so check is understood, and X is 2 after the call
    jsr check
    stx $76                 ; X=2
    rts

raise_if_big
    cmp #10
    bcc +
    brk
    !byte 1
    !text "Too big", 0
+
    clc
    rts

print_char
    ora #$20
    jmp oswrch

set_y
    jsr via_vector
    ldy #9
    rts

via_vector
    jmp ($0230)

greet
    jsr print_inline
    !text "Hello", 0
    ldy #4
    rts

check
    lda $75
    bne +
    jsr fatal
+
    ldx #2
    rts

; Prints the string after the JSR to it, and returns after the string
print_inline
    pla
    sta $80
    pla
    sta $81
    ldy #0
-   inc $80
    bne +
    inc $81
+   lda ($80),y
    beq +
    jsr oswrch
    jmp -
+   lda $81
    pha
    lda $80
    pha
    rts

; Doesn't return
fatal
    lda #0
    sta $77
-   jmp -
