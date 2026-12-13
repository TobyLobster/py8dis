; Chains of compares with long branches, and ladders (December 2026), for
; python/compare_ladders.py: chains whose cases are too far for a BEQ
; ('cmp #n : bne next : jmp there : next'), mixed with BEQs; ladders, whose
; cases' code is inline, each ending with a JMP or RTS ('cmp #n : bne next :
; (code) : rts : next'); chains that only choose a value ('Set A to $15 if X
; is 1, ...'); and two that rightly aren't commented: a case whose
; code runs on into the next compare, and one whose end other code comes
; to. Assemble with:
;
;   acme -o ../orig/compare_ladders.orig compare_ladders.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

result = $70
flag = $71

    * = $2000

start
    jsr long_branches
    jsr ladder
    jsr runs_on
    jsr comes_in
    jsr value_ladder
    jsr chosen_values
    rts

long_branches
    ; 1. 'If A is &30 go to thirty, if &32 go to thirty_two, if &34 go to
    ; thirty_four, otherwise go to (the code after)'
    lda result
    cmp #$30
    beq thirty
    cmp #$32
    bne not_32
    jmp thirty_two
not_32
    cmp #$34
    bne not_34
    jmp thirty_four
not_34
    rts

ladder
    ; 2. A ladder: 'If X is 1 go to (its code), if 2 go to (its code), if 3
    ; go to (its code), otherwise go to (what's after)'
    ldx result
    cpx #1
    bne not_1
    lda #$15
    jmp done
not_1
    cpx #2
    bne not_2
    lda #$2a
    jmp done
not_2
    cpx #3
    bne not_3
    lda #0
    sta flag
    rts
not_3
    lda #$3f
done
    sta result
    rts

runs_on
    ; 3. Not commented: the first case's code runs on into the next compare
    lda result
    cmp #1
    bne not_1b
    inc flag
not_1b
    cmp #2
    bne not_2b
    jmp thirty
not_2b
    cmp #3
    bne not_3b
    jmp thirty
not_3b
    rts

comes_in
    ; 4. Not commented as one chain: other code comes to where the first
    ; case ends
    lda result
    beq not_1c
    cmp #1
    bne not_1c
    jmp thirty
not_1c
    cmp #2
    bne not_2c
    jmp thirty
not_2c
    rts

thirty
    lda #1
    sta flag
    rts

thirty_two
    lda #2
    sta flag
    rts

thirty_four
    lda #3
    sta flag
    rts

value_ladder
    ; 5. A ladder that only chooses a value: 'Set A to $15 if X is 1, $2a if
    ; 2 or 3, $3f otherwise, then go to store_it'
    ldx result
    cpx #1
    bne v_not_1
    lda #$15
    jmp store_it
v_not_1
    cpx #2
    bne v_not_2
    lda #$2a
    jmp store_it
v_not_2
    cpx #3
    bne v_not_3
    lda #$2a
    jmp store_it
v_not_3
    lda #$3f
store_it
    sta result
    rts

chosen_values
    ; 6. BEQs to code that only stores a value: 'Set flag to 1 if A is $30,
    ; 2 if $31 or $32, 0 otherwise, then return'
    lda result
    cmp #$30
    beq set_1
    cmp #$31
    beq set_2
    cmp #$32
    beq set_2
    lda #0
    sta flag
    rts
set_1
    lda #1
    sta flag
    rts
set_2
    lda #2
    sta flag
    rts
