; Assemble with Merlin 32, which writes the program to the file DSK names
; (print_loops_c64_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . print_loops_c64_merlin32.asm

    typ $06
    dsk print_loops_c64_merlin32

; Memory locations

; Kernal entry points ($ff81-$fff9)
CHROUT  equ $ffd2

    org $c000

pydis_start
start
    jsr sub_cc007                                                     ; c000: 20 07 c0     ..
    jsr sub_cc015                                                     ; c003: 20 15 c0     ..
    rts                                                               ; c006: 60          .

; $c007 referenced 1 time by $c000
sub_cc007
    ldx #0                                                            ; c007: a2 00       ..
    ; Output $93 (clear screen)
    ; Print "hello\n"
    ; Output $1c (red)
    ; Print "there"
; $c009 referenced 1 time by $c012
loop_cc009
    lda lc023,x                                                       ; c009: bd 23 c0    .#. ; A=character to output
    beq return_1                                                      ; c00c: f0 06       ..
    jsr CHROUT                                                        ; c00e: 20 d2 ff     R. ; Output a character
    inx                                                               ; c011: e8          .
    bne loop_cc009                                                    ; c012: d0 f5       P.
; $c014 referenced 1 time by $c00c
return_1
    rts                                                               ; c014: 60          .

; $c015 referenced 1 time by $c003
sub_cc015
    ; Call CHROUT 6 times, with A from the 6 bytes at lc031
    ldy #0                                                            ; c015: a0 00       ..
; $c017 referenced 1 time by $c020
loop_cc017
    lda lc031,y                                                       ; c017: b9 31 c0    .1. ; A=character to output
    jsr CHROUT                                                        ; c01a: 20 d2 ff     R. ; Output a character
    iny                                                               ; c01d: c8          H
    cpy #6                                                            ; c01e: c0 06       ..
    bne loop_cc017                                                    ; c020: d0 f5       P.
    rts                                                               ; c022: 60          .

; $c023 referenced 1 time by $c009
lc023
    dfb $93                                                           ; c023: 93          .
    dfb $48, $45, $4c, $4c, $4f ; petscii "hello"                     ; c024: 48 45 4c... hel
    dfb $0d, $1c                                                      ; c029: 0d 1c       ..
    dfb $54, $48, $45, $52, $45 ; petscii "there"                     ; c02b: 54 48 45... the
    dfb 0                                                             ; c030: 00          .
; A table of 6 bytes, indexed by Y (0 to 5), read at $c017
; $c031 referenced 1 time by $c017
lc031
    dfb $a9, 0, $8d, 0, $1c, $60                                      ; c031: a9 00 8d... ...
pydis_end


; Label references by decreasing frequency:
;     CHROUT:       2
;     lc023:        1
;     lc031:        1
;     loop_cc009:   1
;     loop_cc017:   1
;     return_1:     1
;     sub_cc007:    1
;     sub_cc015:    1

; Automatically generated labels:
;     lc023
;     lc031
;     loop_cc009
;     loop_cc017
;     return_1
;     sub_cc007
;     sub_cc015

; Stats:
;
;     Total size (Code + Data) = 55 bytes
;     Code                     = 35 bytes (64%)
;     Data                     = 20 bytes (36%)
;
;     Number of instructions   = 17
;     Number of data bytes     = 10 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 10 bytes
;     Number of strings        = 2
