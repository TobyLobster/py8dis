; A table of addresses that the control file marks as too long (November
; 2026), for the warning test table_too_long (see its control file): the code
; reads a table of data that starts inside it and runs on past its end, so
; py8dis says the table may be too long, and how long it would be if it
; ended where the data starts. Assemble with:
;
;   acme -o ../orig/table_too_long.orig table_too_long.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    ldx #9
loop
    lda values-1,x          ; (X is 1 to 9)
    jsr print
    dex
    bne loop
    rts

print
    sta $70
    rts

handler0
    lda #0
    rts
handler1
    lda #1
    rts
handler2
    lda #2
    rts

; The table of addresses has 3 entries, but the control file marks 5: the
; last 2 are the first 4 bytes of 'values' (which happen to be $2000 twice)
handlers
    !word handler0, handler1, handler2

values
    !byte $00, $20, $00, $20, 1, 2, 3, 4, 5
