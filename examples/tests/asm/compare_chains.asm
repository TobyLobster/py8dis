; A BBC Micro program (December 2026), for python/compare_chains.py: chains
; of compares, which chains6502.py comments with where each value goes,
; e.g. 'If A is 1, 3 or 5 go to odd, otherwise go to even'. Cases: a switch
; ending in a BNE whose fall-through is a JMP; values that go to the same
; place, falling through to it; a chain ending in a BEQ then a JMP
; ('otherwise'), or then other code (nothing said); CPX; characters read with
; OSRDCH (made upper case) and from the keyboard buffer (OSBYTE &91); a
; constant's name; a value tested twice. Not commented: two compares, and a
; chain with a label inside it. Assemble with:
;
;   acme -o ../orig/compare_chains.orig compare_chains.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

osrdch = $ffe0
osbyte = $fff4

state = $70

    * = $2000

start
    ; 1. A switch: the last BNE falls through to a JMP
    lda state
    cmp #2
    beq two
    cmp #13
    beq thirteen
    cmp #26
    beq twenty_six
    cmp #82
    bne other
    jmp eighty_two

    ; 2. Values that go to the same place, falling through to it
odd_test
    lda state
    cmp #1
    beq odd
    cmp #3
    beq odd
    cmp #5
    bne even
odd
    inc state
even
    ; 3. A BEQ, then a JMP ('otherwise')
    lda state
    cmp #7
    beq two
    cmp #8
    beq thirteen
    cmp #9
    beq thirteen
    jmp other

    ; 4. A BEQ, then other code (nothing said)
four
    ldx state
    cpx #$10
    beq two
    cpx #$11
    beq two
    cpx #$12
    beq thirteen
    inx
    jmp case5

two
    rts
thirteen
    rts
twenty_six
    rts
eighty_two
    rts
other
    rts

    ; 5. Characters read with OSRDCH, made upper case
case5
    jsr osrdch
    and #$df
    cmp #'Y'
    beq two
    cmp #'N'
    beq thirteen
    cmp #13
    beq twenty_six

    ; 6. A character from the keyboard buffer (OSBYTE &91)
    lda #$91
    ldx #0
    jsr osbyte
    tya
    cmp #'Q'
    beq two
    cmp #' '
    beq thirteen
    cmp #$60
    beq twenty_six

    ; 7. A constant's name, and a value tested twice
    lda state
    cmp #3
    beq two
    cmp #4
    beq thirteen
    cmp #3
    beq twenty_six

    ; Not commented: two compares, and a label inside a chain
    lda state
    cmp #1
    beq two
    cmp #2
    beq thirteen
    lda state
    cmp #1
    beq two
inside
    cmp #2
    beq thirteen
    cmp #3
    beq twenty_six
    jmp inside

    rts
