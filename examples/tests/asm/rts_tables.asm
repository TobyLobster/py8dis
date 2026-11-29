; A jump table used with the RTS trick in a subroutine (November 2026), for
; rts_tables (see its control file): the index is bounded by the code that
; calls the subroutine, and the RTS is also where a branch goes to return,
; so it starts a run of code of its own. py8dis finds the table, and traces
; the code its entries point to. Assemble with:
;
;   acme -o ../orig/rts_tables.orig rts_tables.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    lda $70
    bmi done                ; (to the RTS in dispatch)
    cmp #3
    bcs done2
    tax                     ; X is 0, 1 or 2
    jsr dispatch
done2
    rts

dispatch
    lda handlers_high,x
    pha
    lda handlers_low,x
    pha
    lda #0                  ; (something else before the RTS)
done
    rts

handlers_low
    !byte <(handler0 - 1), <(handler1 - 1), <(handler2 - 1)
handlers_high
    !byte >(handler0 - 1), >(handler1 - 1), >(handler2 - 1)

handler0
    lda #'A'
    sta $0400
    rts

handler1
    lda #'B'
    sta $0401
    rts

handler2
    lda #'C'
    sta $0402
    rts
