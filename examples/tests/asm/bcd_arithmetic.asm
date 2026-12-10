; Additions and subtractions in decimal mode (December 2026), for
; python/bcd_arithmetic.py: arith6502.py comments them as arithmetic on
; numbers in binary-coded decimal, two digits a byte, e.g. 'Add 25 to score
; (6 digits, BCD)', with the carry coming in counted, a number of one byte
; (which in binary isn't commented), a byte or a table added to a longer
; number, the result going somewhere else, and a run after SED that doesn't
; start with the arithmetic. Some aren't commented: 'bcc : inc' (INC isn't
; decimal), and an immediate number with a digit that isn't 0 to 9.
; Assemble with:
;
;   acme -o ../orig/bcd_arithmetic.orig bcd_arithmetic.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

score = $70             ; 3 bytes
time = $73              ; 2 bytes
lives = $75
points = $76
total = $77             ; 2 bytes
first = $79             ; 2 bytes
second = $7b            ; 2 bytes
bonus = $7d
flag = $7e

    * = $2000

start
    ; Increment lives (2 digits)
    sed
    clc
    lda lives
    adc #1
    sta lives
    cld

    ; Add 25 to score (6 digits)
    sed
    clc
    lda score
    adc #$25
    sta score
    lda score+1
    adc #0
    sta score+1
    lda score+2
    adc #0
    sta score+2
    cld

    ; Add 150 to score
    sed
    clc
    lda score
    adc #$50
    sta score
    lda score+1
    adc #$01
    sta score+1
    lda score+2
    adc #0
    sta score+2
    cld

    ; Add the byte at points to score
    sed
    clc
    lda score
    adc points
    sta score
    lda score+1
    adc #0
    sta score+1
    lda score+2
    adc #0
    sta score+2
    cld

    ; Add a 4 digit number from a table to score
    ldy flag
    sed
    clc
    lda score
    adc table,y
    sta score
    lda score+1
    adc table+1,y
    sta score+1
    lda score+2
    adc #0
    sta score+2
    cld

    ; Decrement time (4 digits)
    sed
    sec
    lda time
    sbc #1
    sta time
    lda time+1
    sbc #0
    sta time+1
    cld

    ; Increment lives, with the carry set
    sed
    sec
    lda lives
    adc #0
    sta lives
    cld

    ; Set total to first + second
    sed
    clc
    lda first
    adc second
    sta total
    lda first+1
    adc second+1
    sta total+1
    cld

    ; Add A (loaded before) to time
    lda bonus
    sed
    clc
    adc time
    sta time
    lda time+1
    adc #0
    sta time+1
    cld

    ; Decimal mode already on: add 2 to lives
    sed
    lda #0
    sta flag
    clc
    lda lives
    adc #2
    sta lives
    cld

    ; Not commented: 'bcc : inc' (INC isn't decimal)
    sed
    clc
    lda time
    adc #1
    sta time
    bcc skip
    inc time+1
skip
    cld

    ; Not commented: a digit that isn't 0 to 9
    sed
    clc
    lda lives
    adc #$1a
    sta lives
    cld
    rts

table
    !byte $00, $01, $50, $02
