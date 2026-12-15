; A BBC Micro program (December 2026), for python/wait_loops.py: loops that
; wait for vertical sync (OSBYTE 19) a number of times, which
; waitloops6502.py comments with how many, e.g. 'Wait for 25 vertical syncs
; (about 0.5 seconds)'. The counts are in X (saved round the call, since
; OSBYTE doesn't keep it), or in memory, counted down to 0 or past it, or up
; to a limit; with two waits each time round; through a subroutine that
; waits; one loop inside another; and in a subroutine that's called with the
; count in A, or whose count is in memory. Some aren't commented: X counted
; without saving it, and a loop that also reads a key. A count up to a limit
; that isn't known is said as countloops6502.py says it ('Call OSBYTE limit
; times (0 for 256), with A = osbyte_vsync'). Assemble with:
;
;   acme -o ../orig/wait_loops.orig wait_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

osbyte = $fff4

count = $70
inner = $71
limit = $72
count2 = $73

    * = $2000

start
    ; 25, in X
    ldx #25
loop1
    txa
    pha
    lda #19
    jsr osbyte
    pla
    tax
    dex
    bne loop1

    ; 50, in memory
    lda #50
    sta count
loop2
    lda #19
    jsr osbyte
    dec count
    bne loop2

    ; 11 (10 down to 0, then -1)
    lda #10
    sta count
loop3
    lda #19
    jsr osbyte
    dec count
    bpl loop3

    ; 8 (two waits each time round)
    lda #4
    sta count
loop4
    lda #19
    jsr osbyte
    jsr osbyte
    dec count
    bne loop4

    ; 30, counting up
    lda #0
    sta count
loop5
    lda #19
    jsr osbyte
    inc count
    lda count
    cmp #30
    bne loop5

    ; 15, through a subroutine
    lda #15
    sta count
loop6
    jsr vsync
    dec count
    bne loop6

    ; 30, one loop inside another (3 times 10)
    lda #3
    sta count
outer
    lda #10
    sta inner
loop7
    lda #19
    jsr osbyte
    dec inner
    bne loop7
    dec count
    bne outer

    ; Calls to the subroutines with a count
    lda #100
    jsr wait_a
    lda #25
    jsr wait_a
    lda #7
    sta count2
    jsr wait_count2

    ; Not commented: X counted without saving it round OSBYTE
    ldx #5
loop8
    lda #19
    jsr osbyte
    dex
    bne loop8

    ; Not commented: a loop that also reads a key
    lda #20
    sta count
loop9
    lda #19
    jsr osbyte
    lda #$81
    ldx #$9d
    ldy #$ff
    jsr osbyte
    cpx #$ff
    beq done
    dec count
    bne loop9

    ; Up to a limit that isn't known: not as a wait, but as a call ('Call
    ; OSBYTE limit times (0 for 256), with A = osbyte_vsync')
    lda #0
    sta count
loop10
    lda #19
    jsr osbyte
    inc count
    lda count
    cmp limit
    bne loop10
done
    rts

; Wait for A vertical syncs
wait_a
    sta count
loop11
    lda #19
    jsr osbyte
    dec count
    bne loop11
    rts

; Wait for count2 vertical syncs
wait_count2
    lda #19
    jsr osbyte
    dec count2
    bne wait_count2
    rts

vsync
    lda #19
    jsr osbyte
    rts
