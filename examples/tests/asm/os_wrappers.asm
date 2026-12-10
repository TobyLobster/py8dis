; A BBC Micro program (December 2026), for python/os_wrappers.py: routines
; that set A (and Y) and call OSBYTE or OSWORD, leaving X (and Y) to the
; caller. acornwrappers.py comments each call to one whose caller loads X
; (and Y) with an immediate value as the OS call it makes: a key test (the
; key named), *FX 15 (by JMP), and SOUND and ENVELOPE with their parameter
; blocks. Not commented: a call with X from memory, a routine that sets
; every register, and one that does something else first. Assemble with:
;
;   acme -o ../orig/os_wrappers.orig os_wrappers.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

osbyte = $fff4
osword = $fff1

key = $70

    * = $2000

start
    ; Key tests
    ldx #$9d
    jsr inkey
    ldx #$9e
    jsr inkey
    ldx key
    jsr inkey

    ; Flush buffers: all of them, then the input buffer
    ldx #0
    jsr flush
    ldx #1
    jsr flush

    ; An envelope, then a sound
    ldx #<envelope1
    ldy #>envelope1
    jsr envelope
    ldx #<sound1
    ldy #>sound1
    jsr sound

    ; Not commented: every register set in the routine, and a routine that
    ; does something else first
    jsr vsync
    ldx #$9d
    jsr not_a_wrapper
    rts

inkey
    lda #$81
    ldy #$ff
    jsr osbyte
    cpx #$ff
    rts

flush
    lda #15
    jmp osbyte

sound
    lda #7
    jmp osword

envelope
    lda #8
    jsr osword
    rts

vsync
    lda #19
    ldx #0
    ldy #0
    jmp osbyte

not_a_wrapper
    pha
    lda #$81
    ldy #$ff
    jsr osbyte
    pla
    rts

sound1
    !word 1, -15, 100, 20
envelope1
    !byte 1, 1, 0, 0, 0, 0, 0, 0, 126, 0, 0, -126, 126, 0
