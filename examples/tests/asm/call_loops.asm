; Loops that call subroutines a number of times, in the forms that
; count_loops doesn't have (December 2026), for python/call_loops.py: loops
; entered at their count by a JMP just before them; a count loaded after
; it's stepped ('dec count : lda count : bne'), or loaded into X to compare
; ('inc count : ldx count : cpx #4'); the count first and the test at the
; end ('dec count : jsr sub : lda count : bne'); a byte of memory the count
; is compared with, a limit ('inc count : lda count : cmp limit : bne'); and
; a count stepped by 2 ('dex : dex : bpl'); and a loop that prints from a
; buffer up to a limit. Some are rightly not commented:
; a subroutine that writes the limit, and a loop entered at its count from
; somewhere else as well. Assemble with:
;
;   acme -o ../orig/call_loops.orig call_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

oswrch = $ffee

count = $70
lo = $71
limit = $72

    * = $2000

start
    ; 1. Entered at its count: 'Call quiet 7 times' (the comment before the
    ; LDX that sets it up and the JMP)
    ldx #8
    jmp next1
loop1
    jsr quiet
next1
    dex
    bne loop1

    ; 2. The same with a count in memory that isn't known: 'Call quiet N-1
    ; times, N being count (0 for 256)'
    jsr first
    jmp next2
loop2
    jsr quiet
next2
    dec count
    bne loop2

    ; 3. With X not known: 'Call draw_row X-1 times (0 for 256), with X
    ; counting down to 1'
    ldx lo
    jmp next3
loop3
    jsr draw_row
next3
    dex
    bne loop3

    ; 4. 'dec count : lda count : bne': 'Call quiet 5 times'
    lda #5
    sta count
loop4
    jsr quiet
    dec count
    lda count
    bne loop4

    ; 5. 'inc count : ldx count : cpx #4 : bne': 'Call use_count 4 times,
    ; with count from 0 up to 3'
    lda #0
    sta count
loop5
    jsr use_count
    inc count
    ldx count
    cpx #4
    bne loop5

    ; 6. The count first: 'Call use_count 3 times, with count from 2 down
    ; to 0'
    lda #3
    sta count
loop6
    dec count
    jsr use_count
    lda count
    bne loop6

    ; 7. Up to a limit, neither known: 'Call quiet limit-count times (0
    ; for 256)'
loop7
    jsr quiet
    inc count
    lda count
    cmp limit
    bne loop7

    ; 8. Up to a limit from 0, with BCC: 'Call quiet limit times (once if
    ; it's 0)'
    lda #0
    sta count
loop8
    jsr quiet
    inc count
    lda count
    cmp limit
    bcc loop8

    ; 9. By 2: 'Call draw_row 8 times, with X from $0e down to 0 in steps
    ; of 2'
    ldx #14
loop9
    jsr draw_row
    dex
    dex
    bpl loop9

    ; 10. By 2, not known: 'Call quiet X/2 times (X even, 0 for 256)'
    ldx lo
loop10
    jsr quiet
    dex
    dex
    bne loop10

    ; 11. Not commented: the subroutine writes the limit
loop11
    jsr clobber_limit
    inc count
    lda count
    cmp limit
    bne loop11

    ; 13. Printing from a buffer up to a limit, from 0: 'Print the limit
    ; characters at l0600 (once if it's 0)'
    lda lo
    sta limit
    ldx #0
loop13
    lda $0600,x
    jsr oswrch
    inx
    cpx limit
    bcc loop13

    ; 12. Not commented: entered at its count from somewhere else too
    ldy #4
    lda lo
    beq next12
    jmp next12
loop12
    jsr quiet
next12
    dey
    bne loop12
    rts

first
    lda #0
    sta $3104
    rts

draw_row
    lda table,x
    sta $3000,x
    rts

quiet
    lda #0
    sta $3100
    rts

use_count
    lda count
    sta $3103
    rts

clobber_limit
    lda #0
    sta limit
    rts

table
    !byte 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
