; A BBC Micro program (December 2026), for python/key_loops.py: loops that
; wait for a key, which waitloops6502.py and acorninput.py comment with what
; they wait for, by following them for each character OSRDCH could return
; (or with no key pressed, then each key OSBYTE &81 tests): 'K' or 'P' in
; either case, '1' to '4', RETURN, 'Y', 'N' or RETURN, SPACE in a routine,
; and the SPACE key, the Z or X key (through a routine that wraps OSBYTE),
; and SPACE with a wait for vertical sync too. Not commented: a compare with
; memory that isn't known, and a loop that any key leaves. Assemble with:
;
;   acme -o ../orig/key_loops.orig key_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

osrdch = $ffe0
osbyte = $fff4

wanted = $70
choice = $71

    * = $2000

start
    ; K or P, either case
loop1
    jsr osrdch
    and #$df
    cmp #'K'
    beq got_k
    cmp #'P'
    bne loop1
got_k
    ; 1 to 4
loop2
    jsr osrdch
    sec
    sbc #'1'
    cmp #4
    bcs loop2
    sta choice
    ; RETURN
loop3
    jsr osrdch
    cmp #13
    bne loop3
    ; Y, N or RETURN
loop4
    jsr osrdch
    cmp #'Y'
    beq got_answer
    cmp #'N'
    beq got_answer
    cmp #13
    bne loop4
got_answer
    jsr wait_space

    ; The SPACE key
loop5
    lda #$81
    ldx #$9d
    ldy #$ff
    jsr osbyte
    cpx #$ff
    bne loop5
    ; The Z or X key, through a routine
loop6
    ldx #$9e
    jsr inkey
    beq got_key
    ldx #$bd
    jsr inkey
    bne loop6
got_key
    ; The SPACE key, waiting for vertical sync each time round
loop7
    lda #19
    jsr osbyte
    ldx #$9d
    jsr inkey
    bne loop7

    ; Not commented: a compare with memory that isn't known
loop8
    jsr osrdch
    cmp wanted
    bne loop8
    ; Not commented: any key leaves
loop9
    jsr osrdch
    bcs loop9
    rts

wait_space
    jsr osrdch
    cmp #' '
    bne wait_space
    rts

inkey
    lda #$81
    ldy #$ff
    jsr osbyte
    cpx #$ff
    rts
