; Random number generators (December 2026), for python/random_numbers.py:
; random6502.py runs each subroutine (and each run of code with a chain of
; rotates of bytes of memory) that might be one, and comments those that do
; to the bytes they read and write only exclusive-ORs of their bits (a
; linear feedback shift register), e.g. 'Step the random number generator
; in seed to seed+2 (a 24-bit shift register), and set A to seed'. Cases: a
; 24-bit register with its feedback from an AND and an ADC, eight steps a
; call; a 32-bit one that exclusive-ORs its taps in (from memory, and as
; immediates); BBC BASIC's RND (32 steps, and 1); and two runs of code that
; aren't subroutines of their own; and calls of one that leaves a byte in
; A, masked to a range ('Set A to a random number from 0 to 7'). Not
; commented: a plain shift, and a generator that adds as well. Assemble
; with:
;
;   acme -o ../orig/random_numbers.orig random_numbers.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

rnd = $0d
seed = $70
galois = $74
taps = $78
other = $7c
counter = $80

    * = $2000

start
    lda #$a5
    sta taps
    lda #$1d
    sta taps+1
    jsr step8
    jsr galois_taps
    jsr galois_constant
    jsr basic_rnd
    jsr basic_once
    jsr plain_shift
    jsr adds_too

    ; An inline step, not a subroutine
    jsr nothing
    lda seed
    and #$48
    adc #$38
    asl
    asl
    rol seed+2
    rol seed+1
    rol seed

    ; A loop inside a bigger routine
    jsr in_routine

    ; Random numbers from a generator that leaves a byte of its state in A,
    ; masked: 'Set A to a random number from 0 to 7'
    jsr step8
    and #7
    sta counter
    ; and narrowed by tests that go back to the call: 'Set A to a random
    ; number from 1 to 9'
retry
    jsr step8
    and #$0f
    beq retry
    cmp #10
    bcs retry
    sta counter
    ; Not commented: a mask that isn't a run of low bits
    jsr step8
    and #$81
    sta counter
    rts

nothing
    rts

; 1. A 24-bit register, eight steps
step8
    ldx #8
loop1
    lda seed
    and #$48
    adc #$38
    asl
    asl
    rol seed+2
    rol seed+1
    rol seed
    dex
    bne loop1
    lda seed
    rts

; 2. A 32-bit register that exclusive-ORs in its taps (in memory)
galois_taps
    ldy #8
loop2
    clc
    lda galois+3
    bpl skip2
    ldx #2
loop2b
    lda galois,x
    eor taps,x
    sta galois,x
    dex
    bpl loop2b
    sec
skip2
    rol galois
    rol galois+1
    rol galois+2
    rol galois+3
    dey
    bne loop2
    lda galois+3
    rts

; 3. The same, with its taps as immediates
galois_constant
    ldy #8
loop3
    clc
    lda other+3
    bpl skip3
    lda other+2
    eor #$76
    sta other+2
    lda other+1
    eor #$b5
    sta other+1
    lda other
    eor #$53
    sta other
    sec
skip3
    rol other
    rol other+1
    rol other+2
    rol other+3
    dey
    bne loop3
    rts

; 4. BBC BASIC's RND
basic_rnd
    ldy #32
loop4
    lda rnd+2
    lsr
    lsr
    lsr
    eor rnd+4
    ror
    rol rnd
    rol rnd+1
    rol rnd+2
    rol rnd+3
    rol rnd+4
    dey
    bne loop4
    rts

; 5. One step of it
basic_once
    lda rnd+2
    lsr
    lsr
    lsr
    eor rnd+4
    ror
    rol rnd
    rol rnd+1
    rol rnd+2
    rol rnd+3
    rol rnd+4
    rts

; Not commented: a plain shift (no feedback), and one that adds too
plain_shift
    asl counter
    rol counter+1
    rol counter+2
    rts
adds_too
    lda seed
    and #$30
    adc #$26
    asl
    asl
    rol seed+2
    rol seed+1
    rol seed
    adc seed
    sta seed
    rts

; 6. A loop inside a routine that does more
in_routine
    txa
    pha
    ldy #4
loop6
    lda seed
    and #$48
    adc #$38
    asl
    asl
    rol seed+2
    rol seed+1
    rol seed
    dey
    bne loop6
    pla
    tax
    lda seed
    and #$0f
    sta counter
    rts
