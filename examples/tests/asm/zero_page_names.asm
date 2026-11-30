; Bytes of zero page that have different names in different subroutines
; (November 2026), for zero_page_names (see its control file): the 'On Entry'
; and 'On Exit' notes name each byte as the subroutine they're for names it.
; Assemble with:
;
;   acme -o ../orig/zero_page_names.orig zero_page_names.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    lda #1
    sta $70
    jsr first               ; (first reads $70, which it calls 'count')
    lda #2
    sta $70
    jsr second              ; (second reads $70, which it calls 'speed')
    jsr third               ; (third writes $71, which it calls 'result')
    lda $71                 ; (which the code here calls 'temp')
    sta $72
    jsr fourth              ; (fourth calls 'fifth', which reads $73)
    jsr sixth               ; (sixth reads through the pointer at $74, which it calls 'source')
    jsr seventh             ; (seventh reads through it as 'ptr', with 'ptr_high')
    rts

first
    lda $70
    cmp #1
    rts

second
    ldy $70
    cpy #2
    rts

third
    lda #5
    sta $71
    rts

fourth
    lda #0
    jsr fifth
    rts

fifth
    ldx $73
    cpx #4
    rts

sixth
    ldy #0
    lda ($74),y
    cmp #5
    rts

seventh
    ldy #1
    lda ($74),y
    cmp #6
    rts
