; Registers known to hold the same value (November 2026), for
; equal_registers (see its control file): after a transfer (TAX, TAY, TXA,
; TYA), what a branch shows about one of the registers is true of the other
; too, until either changes. Assemble with:
;
;   acme -o ../orig/equal_registers.orig equal_registers.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

start
    jsr dispatch
    jsr zero
    jsr chain
    jsr changed
    rts

; 1. The RTS trick, with the compare on A after TAX: X is 0, 1 or 2 too, so
;    the table is marked
dispatch
    lda $70
    tax
    cmp #3
    bcs done
    lda handlers_high,x
    pha
    lda handlers_low,x
    pha
done
    rts

handlers_low
    !byte <(handler0 - 1), <(handler1 - 1), <(handler2 - 1)
handlers_high
    !byte >(handler0 - 1), >(handler1 - 1), >(handler2 - 1)

handler0
    lda #0
    rts
handler1
    lda #1
    rts
handler2
    lda #2
    rts

; 2. A is 0 after 'tay : bne' (it's what Y was copied from), so the EOR
;    gives $FF
zero
    lda $71
    tay
    bne zero_done
    eor #$ff
    sta $72
zero_done
    rts

; 3. A chain of transfers: after 'txa : tay', a compare on Y bounds X, so
;    the table that X indexes is 4 bytes
chain
    ldx $73
    txa
    tay
    cpy #4
    bcs chain_done
    lda table4,x
    sta $74
chain_done
    rts

table4
    !byte 10, 20, 30, 40

; 4. X changes after TAX, so the compare on A says nothing about it: the
;    table it indexes isn't sized
changed
    lda $75
    tax
    inx
    cmp #2
    bcs changed_done
    lda table_unknown,x
    sta $76
changed_done
    rts

table_unknown
    !byte 1, 2, 3
