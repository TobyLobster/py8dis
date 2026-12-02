; Delay loops (December 2026), for delay_loops (see its control file): loops
; that only count, which py8dis comments with how many cycles they take.
; Assemble with: acme -o ../orig/delay_loops.orig delay_loops.asm

count = $70                         ; (what's there isn't known)
outer_count = $71
other_count = $72

    * = $2000

start
    jsr single
    jsr nested
    jsr sixteen
    jsr nops
    jsr unknown
    jsr memory
    jsr unknown_memory
    jsr two_values
    jsr inside
    jsr not_a_delay
    jsr page
    rts

; 1. 256 times round: 256*2 + 255*3 + 2 = 1279 cycles
single
    ldx #0
single_loop
    dex
    bne single_loop
    rts

; 2. Nested, with the inner count set each time round: 1281 cycles
nested
    ldx #2
nested_outer
    ldy #$7f
nested_inner
    dey
    bne nested_inner
    dex
    bne nested_outer
    rts

; 3. X and Y as one 16-bit count, both branches going back to the start:
;    15*1284 + 1283 = 20543 cycles
sixteen
    ldy #$10
    ldx #0
sixteen_loop
    dex
    bne sixteen_loop
    dey
    bne sixteen_loop
    rts

; 4. With NOPs: 10*6 + 9*3 + 2 = 89 cycles
nops
    ldy #10
nops_loop
    nop
    nop
    dey
    bne nops_loop
    rts

; 5. A count that isn't known: 5*X-1 cycles
unknown
    ldx count
unknown_loop
    dex
    bne unknown_loop
    rts

; 6. The outer count in memory, stored before the loop: 3*1289 - 1 = 3866
;    cycles
memory
    lda #3
    sta outer_count
memory_outer
    ldx #0
memory_inner
    dex
    bne memory_inner
    dec outer_count
    bne memory_outer
    rts

; 7. The outer count in memory, not known: 1289*N-1 cycles
unknown_memory
    ldx #0
unknown_memory_outer
    ldy #0
unknown_memory_inner
    dey
    bne unknown_memory_inner
    dec other_count
    bne unknown_memory_outer
    rts

; 8. A count that's 2 or 3: 9 to 14 cycles
two_values
    lda count
    and #1
    ora #2
    tax
two_values_loop
    dex
    bne two_values_loop
    rts

; 9. A short wait inside a loop that isn't one (it stores A each time
;    round): only the inner loop is commented, 4*2 + 3*3 + 2 = 19 cycles
inside
    ldx #3
inside_outer
    sta $7000,x
    ldy #4
inside_inner
    dey
    bne inside_inner
    dex
    bne inside_outer
    rts

; 10. Not a delay: it takes X+1 from Y
not_a_delay
    dey
    dex
    bpl not_a_delay
    rts

; 11. The branch back goes to another page, so it takes 4 cycles when it's
;     taken: 3*2 + 2*4 + 2 = 16 cycles
    !fill $20fc - *, 0
page
    ldx #3
page_loop
    dex
    bne page_loop
    rts
